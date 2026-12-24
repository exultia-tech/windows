# cython: annotation_typing=False
"""
Exultia Continuous Zero-Trust Self-Updater.

Keeps Exultia daemon & CLI binaries continuously up to date via the same
Ed25519-signed TUF mirror manifest (`https://mirror.exultia.tech/manifest.json`)
used by the Vantage threat feed, preserving Exultia's zero-inbound-ports,
pull-only security model.

Security invariants (all fail-closed):
  1. Verifies TUF `manifest.json` Ed25519 signature, non-expiry (`expiresAt`),
     and monotonic `snapshotSeq` against the compiled-in pinned public key.
  2. Never sends operator credentials / `Authorization` headers to mirrors.
  3. Verifies exact SHA-256 of the downloaded archive/binary against the signed
     manifest AND verifies the SLSA v1.0 In-Toto DSSE Ed25519 provenance
     attestation against the exact extracted binary SHA-256.
  4. Rejects version downgrades unless both `--force` and `--allow-downgrade`
     are explicitly specified by an operator.
  5. Stages to a private sibling file, applies strict root/SYSTEM permissions,
     and runs a pre-flight smoke test (`--version` + `self-update --verify-runtime`)
     BEFORE replacing the live binary.
  6. Preserves the previous binary (`<exe>.prev`), records `pending_update.json`
     + `pending_update.attempts`, and supports automatic rollback on repeated
     failed startups as well as manual `exultia self-update --rollback`.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .provenance import ProvenanceVerifier
from .runtime_env import (
    clean_host_env,
    detect_bundled_ca_bundle,
    get_self_update_binary_override,
    open_url,
)


DEFAULT_UPDATE_MIRRORS: Tuple[str, ...] = ("https://mirror.exultia.tech",)
DEFAULT_UPDATE_CHECK_INTERVAL_SEC: int = 3600
MAX_BINARY_DOWNLOAD_BYTES: int = 256 * 1024 * 1024  # 256 MiB safety cap
MIN_BINARY_SIZE_BYTES: int = 1024  # Allows small synthetic binaries in unit tests; real binaries > 10MB


def parse_semver(version_str: str) -> Tuple[int, int, int, str]:
    """Parse 'X.Y.Z' (ignoring '+build' metadata, keeping '-prerelease') into a comparable tuple."""
    raw = str(version_str or "").strip()
    if raw.lower().startswith("v"):
        raw = raw[1:]
    # Strip SemVer +build metadata per SemVer 2.0 section 10 (build metadata does not affect precedence)
    raw = raw.split("+", 1)[0]
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z._-]+))?$", raw)
    if not m:
        raise ValueError(f"Invalid semantic version string: {version_str!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4) or "")


def _compare_prerelease(pre_a: str, pre_b: str) -> int:
    if pre_a == pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    parts_a = pre_a.split(".")
    parts_b = pre_b.split(".")
    for ia, ib in zip(parts_a, parts_b):
        if ia == ib:
            continue
        na = ia.isdigit()
        nb = ib.isdigit()
        if na and nb:
            return -1 if int(ia) < int(ib) else 1
        if na != nb:
            return -1 if na else 1
        return -1 if ia < ib else 1
    return -1 if len(parts_a) < len(parts_b) else 1


def compare_versions(a: str, b: str) -> int:
    """Compare two semver strings per SemVer 2.0. Returns -1 if a < b, 0 if equal, 1 if a > b."""
    ma, mia, pa, pre_a = parse_semver(a)
    mb, mib, pb, pre_b = parse_semver(b)
    core_a = (ma, mia, pa)
    core_b = (mb, mib, pb)
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    return _compare_prerelease(pre_a, pre_b)


def detect_platform_key() -> str:
    """Return canonical release platform key: 'linux-x86_64', 'windows-amd64', 'freebsd-amd64', etc."""
    sys_name = platform.system().lower()
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64", "x64"):
        norm_arch = "amd64" if sys_name in ("windows", "freebsd") else "x86_64"
    elif arch in ("aarch64", "arm64"):
        norm_arch = "arm64"
    else:
        norm_arch = arch or "unknown"

    if sys_name == "windows":
        return f"windows-{norm_arch}"
    if sys_name == "linux":
        return f"linux-{norm_arch}"
    if sys_name == "freebsd":
        return f"freebsd-{norm_arch}"
    return f"{sys_name}-{norm_arch}"


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _atomic_write_json(path: Path, data: Dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
            tf.flush()
            os.fsync(tf.fileno())
        if os.name != "nt":
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_reexec_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """
    Build a clean environment for spawning or exec'ing a freshly updated PyInstaller / staticx
    standalone binary. Crucially strips `_PYI_*`, `_MEIPASS*`, `STATICX_*`, `PYTHONHOME`,
    `PYTHONPATH`, and loader paths so PyInstaller 6.x never reuses the old process's
    `_PYI_APPLICATION_HOME_DIR` when executing a newly replaced binary at the same path.
    """
    env = clean_host_env()
    for key in list(env.keys()):
        if (
            key.startswith(("_PYI_", "_MEIPASS", "STATICX_"))
            or key in ("PYTHONHOME", "PYTHONPATH", "PYTHONEXECUTABLE")
        ):
            env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def _run_preflight_env_for_runtime(runtime_dir: Path) -> Dict[str, str]:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    extra: Dict[str, str] = {}
    if os.name == "nt":
        extra["TEMP"] = str(runtime_dir)
        extra["TMP"] = str(runtime_dir)
    else:
        extra["TMPDIR"] = str(runtime_dir)
    return _clean_reexec_env(extra)


def resolve_running_binary_path(explicit_path: Optional[str] = None) -> Optional[Path]:
    """
    Resolve the real on-disk path of the running Exultia standalone binary.
    Handles staticx wrappers (`STATICX_PROG_PATH`), PyInstaller frozen binaries
    (`sys.frozen`), and symlinks (`/usr/local/bin/xul` -> `/usr/local/bin/exultia`).
    Returns None when running from an unfrozen Python interpreter unless overridden.
    """
    if explicit_path:
        return Path(os.path.realpath(explicit_path))

    env_override = get_self_update_binary_override()
    if env_override:
        return Path(os.path.realpath(env_override))

    # staticx sets STATICX_PROG_PATH to the invoked ELF path on disk
    staticx_prog = (os.environ.get("STATICX_PROG_PATH") or "").strip()
    if staticx_prog and os.path.isfile(staticx_prog):
        return Path(os.path.realpath(staticx_prog))

    if getattr(sys, "frozen", False):
        exe = sys.executable
        if exe and os.path.isfile(exe):
            return Path(os.path.realpath(exe))

    return None


def _harden_windows_file_acl(path: Path) -> None:
    """Apply strict SYSTEM + Administrators Full Control ACL on Windows (best effort)."""
    if os.name != "nt":
        return
    try:
        subprocess.run(
            [
                "icacls.exe",
                str(path),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
            ],
            capture_output=True,
            timeout=10,
        )
    except Exception:
        pass


def _copy_file_atomic(src: Path, dst: Path, *, mode: Optional[int] = None) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(dst.parent),
            prefix=f".{dst.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp = Path(tf.name)
            with src.open("rb") as rf:
                shutil.copyfileobj(rf, tf, length=1048576)
            tf.flush()
            os.fsync(tf.fileno())
        if os.name != "nt" and mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, dst)
        if os.name == "nt":
            _harden_windows_file_acl(dst)
    except Exception:
        if tmp and tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def _verify_binary_magic(path: Path, platform_key: str) -> Tuple[bool, str]:
    """Ensure staged binary matches expected executable header (ELF on Linux/BSD, PE MZ on Windows)."""
    try:
        size = path.stat().st_size
        min_bytes = 1_000_000 if getattr(sys, "frozen", False) else MIN_BINARY_SIZE_BYTES
        if size < min_bytes:
            return (False, f"Staged binary too small ({size} bytes; minimum {min_bytes})")
        with path.open("rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        return (False, f"Cannot read staged binary: {exc}")

    if platform_key.startswith("windows"):
        if not magic.startswith(b"MZ"):
            return (False, f"Staged Windows binary missing PE 'MZ' header (got {magic!r})")
    elif platform_key.startswith(("linux", "freebsd")):
        # Allow ELF binaries; POSIX shebang scripts only permitted outside frozen standalone binaries
        if magic == b"\x7fELF":
            return (True, "OK")
        if not getattr(sys, "frozen", False) and magic.startswith(b"#!"):
            return (True, "OK")
        return (False, f"Staged POSIX binary missing ELF header (got {magic!r})")
    return (True, "OK")


def _extract_binary_from_tarball(
    tarball_path: Path,
    dest_path: Path,
    expected_member: Optional[str] = None,
) -> Path:
    """
    Safely extract the Exultia binary from a .tar.gz archive without path traversal
    or symlink attacks. Writes directly to `dest_path`.
    """
    preferred_names = []
    if expected_member:
        preferred_names.append(expected_member.lstrip("./"))
    preferred_names.extend(["exultia-linux/bin/exultia", "bin/exultia", "exultia"])

    with tarfile.open(str(tarball_path), mode="r:gz") as tf:
        chosen = None
        members = tf.getmembers()
        for pref in preferred_names:
            for m in members:
                norm_name = m.name.lstrip("./")
                if norm_name == pref or norm_name.endswith("/" + pref):
                    chosen = m
                    break
            if chosen is not None:
                break

        if chosen is None:
            raise ValueError(f"Release archive does not contain expected binary ({preferred_names[0]})")

        if not chosen.isfile() or chosen.issym() or chosen.islnk():
            raise ValueError(f"Archive member '{chosen.name}' is not a regular file (rejected)")

        parts = Path(chosen.name).parts
        if ".." in parts or chosen.name.startswith("/"):
            raise ValueError(f"Path traversal rejected in archive member '{chosen.name}'")

        if chosen.size <= 0 or chosen.size > MAX_BINARY_DOWNLOAD_BYTES:
            raise ValueError(f"Archive member '{chosen.name}' has invalid size: {chosen.size} bytes")

        extracted_stream = tf.extractfile(chosen)
        if extracted_stream is None:
            raise ValueError(f"Failed to read archive member '{chosen.name}'")

        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with dest_path.open("wb") as out_fh:
            written = 0
            while True:
                chunk = extracted_stream.read(1048576)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_BINARY_DOWNLOAD_BYTES:
                    raise ValueError("Extracted binary exceeded maximum permitted size")
                out_fh.write(chunk)
            out_fh.flush()
            os.fsync(out_fh.fileno())

    return dest_path


def run_runtime_self_check() -> Dict[str, Any]:
    """
    Pre-flight self-check executed by the newly staged binary (`exultia self-update --verify-runtime --json`)
    BEFORE replacing the live binary. Validates core imports, Ed25519 verification, and TLS CA setup.
    """
    checks: Dict[str, Any] = {}
    ok = True

    # 1. Core module imports
    try:
        from . import engine as _eng  # noqa: F401
        from . import daemon as _dae  # noqa: F401
        from . import primitives as _prim  # noqa: F401
        from . import runtime_env as _renv
        checks["imports"] = "ok"
    except Exception as exc:
        checks["imports"] = f"error: {exc}"
        ok = False

    # 2. Ed25519 RFC 8032 cryptographic verification self-test (keypair -> sign -> verify)
    try:
        from .provenance import generate_ed25519_keypair, sign_ed25519_message, verify_ed25519_signature
        seed_hex, pub_hex = generate_ed25519_keypair(b"\x42" * 32)
        test_msg = b"exultia-self-update-runtime-check-v1"
        sig = sign_ed25519_message(bytes.fromhex(seed_hex), test_msg)
        verified = verify_ed25519_signature(bytes.fromhex(pub_hex), test_msg, sig)
        tampered = verify_ed25519_signature(bytes.fromhex(pub_hex), test_msg + b"!", sig)
        if verified and not tampered:
            checks["ed25519"] = "ok"
        else:
            checks["ed25519"] = "failed"
            ok = False
    except Exception as exc:
        checks["ed25519"] = f"error: {exc}"
        ok = False

    # 3. TLS context + CA bundle initialization
    try:
        from .runtime_env import build_tls_context
        _ctx = build_tls_context()
        checks["tls_context"] = "ok"
        checks["bundled_ca"] = bool(detect_bundled_ca_bundle())
    except Exception as exc:
        checks["tls_context"] = f"error: {exc}"
        ok = False

    return {
        "ok": ok,
        "version": __version__,
        "platform": detect_platform_key(),
        "checks": checks,
    }


class SelfUpdater:
    """
    Manages zero-trust continuous binary self-updates, pre-flight smoke verification,
    atomic binary swaps, crash-safe boot confirmation, and automatic rollback.
    """

    def __init__(
        self,
        state_dir: Path,
        *,
        mirror_urls: Optional[List[str]] = None,
        channel: str = "stable",
        check_interval_sec: int = DEFAULT_UPDATE_CHECK_INTERVAL_SEC,
        allow_downgrade: bool = False,
        target_binary: Optional[str] = None,
        current_version: Optional[str] = None,
        pubkey_hex: Optional[str] = None,
        audit_callback: Optional[Any] = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.config_dir = self.state_dir / "config"
        self.runtime_dir = self.state_dir / ".runtime"
        self.state_file = self.state_dir / "self_update_state.json"
        self.pending_file = self.state_dir / "pending_update.json"
        self.attempts_file = self.state_dir / "pending_update.attempts"
        self.blocked_versions_file = self.state_dir / "blocked_update_versions.json"
        self.manifest_seq_file = self.config_dir / "mirror_seq_self_update.json"

        self.mirror_urls = self._resolve_mirrors(mirror_urls)
        self.channel = (channel or "stable").strip().lower()
        self.check_interval_sec = max(60, int(check_interval_sec or DEFAULT_UPDATE_CHECK_INTERVAL_SEC))
        self.allow_downgrade = bool(allow_downgrade)
        self.target_binary = resolve_running_binary_path(target_binary)
        self._initial_binary_sha256: Optional[str] = None
        if self.target_binary and self.target_binary.is_file():
            try:
                self._initial_binary_sha256 = sha256_file(self.target_binary)
            except OSError:
                self._initial_binary_sha256 = None
        self.current_version = str(current_version or __version__).strip()
        env_custom = (
            os.environ.get("EXULTIA_PROVENANCE_PUBKEY")
            if ProvenanceVerifier.allows_custom_pubkey()
            else None
        )
        self._has_explicit_pubkey_override = bool(pubkey_hex or (env_custom and env_custom.strip()))
        self.pubkey_hex = (
            pubkey_hex
            or env_custom
            or ProvenanceVerifier.DEFAULT_ED25519_PUBKEY_HEX
        ).strip().lower()
        self.audit_callback = audit_callback
        ProvenanceVerifier.load_trusted_keys_state(self.config_dir / "trusted_keys.json")

    @staticmethod
    def _resolve_mirrors(explicit: Optional[List[str]]) -> List[str]:
        urls: List[str] = []
        if explicit:
            for item in explicit:
                u = str(item or "").strip().rstrip("/")
                if u and u.startswith(("https://", "http://")) and u not in urls:
                    urls.append(u)
        env_raw = (os.environ.get("EXULTIA_UPDATE_MIRROR_URLS") or "").strip()
        if not urls and env_raw:
            for item in env_raw.split(","):
                u = item.strip().rstrip("/")
                if u and u.startswith(("https://", "http://")) and u not in urls:
                    urls.append(u)
        if not urls:
            urls = list(DEFAULT_UPDATE_MIRRORS)
        return urls

    def _record_audit(self, action: str, status: str, details: str) -> None:
        if callable(self.audit_callback):
            try:
                self.audit_callback(action, "EXULTIA-SELF-UPDATE", status, details)
            except Exception:
                pass

    def load_state(self) -> Dict[str, Any]:
        if not self.state_file.is_file():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def save_state(self, state: Dict[str, Any]) -> None:
        try:
            _atomic_write_json(self.state_file, state)
        except Exception:
            pass

    def load_pending_update(self) -> Optional[Dict[str, Any]]:
        if not self.pending_file.is_file():
            return None
        try:
            data = json.loads(self.pending_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def load_blocked_versions(self) -> Dict[str, Any]:
        if not self.blocked_versions_file.is_file():
            return {}
        try:
            data = json.loads(self.blocked_versions_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _block_version(self, version: str, reason: str) -> None:
        blocked = self.load_blocked_versions()
        blocked[version] = {"blocked_at": _utc_now_iso(), "reason": reason}
        try:
            _atomic_write_json(self.blocked_versions_file, blocked)
        except Exception:
            pass

    def get_status(self) -> Dict[str, Any]:
        """Return structured self-update status for `exultia status` and `exultia self-update --status`."""
        st = self.load_state()
        pending = self.load_pending_update()
        blocked = self.load_blocked_versions()
        backup_path = self._backup_path_for(self.target_binary) if self.target_binary else None
        return {
            "current_version": self.current_version,
            "platform": detect_platform_key(),
            "binary_path": str(self.target_binary) if self.target_binary else None,
            "self_update_supported": self.target_binary is not None,
            "channel": self.channel,
            "check_interval_sec": self.check_interval_sec,
            "mirror_urls": self.mirror_urls,
            "last_checked_at": st.get("last_checked_at"),
            "last_remote_version": st.get("last_remote_version"),
            "last_result": st.get("last_result"),
            "backup_available": bool(backup_path and backup_path.is_file()),
            "backup_path": str(backup_path) if (backup_path and backup_path.is_file()) else None,
            "pending_update": pending,
            "blocked_versions": sorted(blocked.keys()),
        }

    @staticmethod
    def _backup_path_for(binary_path: Path) -> Path:
        return Path(str(binary_path) + ".prev")

    def confirm_healthy_boot(self) -> Optional[Dict[str, Any]]:
        """
        Called once the daemon has booted cleanly and initialized its engine.
        Marks any matching unconfirmed pending_update as confirmed and clears
        the boot-attempt counter so the rollback watchdog stands down.
        """
        pending = self.load_pending_update()
        if not pending or pending.get("confirmed") or pending.get("rolled_back"):
            if self.attempts_file.is_file():
                try:
                    self.attempts_file.unlink()
                except OSError:
                    pass
            return None

        target_ver = str(pending.get("to_version") or "").strip()
        if target_ver and target_ver == self.current_version:
            pending["confirmed"] = True
            pending["confirmed_at"] = _utc_now_iso()
            _atomic_write_json(self.pending_file, pending)
            if self.attempts_file.is_file():
                try:
                    self.attempts_file.unlink()
                except OSError:
                    pass
            self._record_audit(
                "SELF_UPDATE_CONFIRMED",
                "SUCCESS",
                f"Confirmed healthy boot of Exultia v{target_ver} (upgraded from v{pending.get('from_version')})",
            )
            return pending
        return None

    def check_boot_watchdog(self, *, already_counted_boot: Optional[bool] = None) -> Optional[Dict[str, Any]]:
        """
        Crash-safe boot watchdog: if `pending_update.json` is still unconfirmed across
        more than `max_boot_attempts` startups, automatically restores `<exe>.prev`
        and blocks the crashing version from being immediately re-applied.
        """
        pending = self.load_pending_update()
        if not pending or pending.get("confirmed") or pending.get("rolled_back"):
            return None

        max_attempts = max(1, int(pending.get("max_boot_attempts") or 2))
        ext_attempts = 0
        if self.attempts_file.is_file():
            try:
                raw_cnt = "".join(ch for ch in self.attempts_file.read_text(encoding="utf-8", errors="ignore") if ch.isdigit())
                ext_attempts = int(raw_cnt) if raw_cnt else 0
            except Exception:
                ext_attempts = 0
        boot_attempts = int(pending.get("boot_attempts") or 0)
        if already_counted_boot is None:
            already_counted_boot = ext_attempts > boot_attempts
        attempts = max(boot_attempts, ext_attempts) if already_counted_boot else (max(boot_attempts, ext_attempts) + 1)
        pending["boot_attempts"] = attempts
        pending["last_boot_attempt_at"] = _utc_now_iso()
        _atomic_write_json(self.pending_file, pending)
        try:
            self.attempts_file.write_text(f"{attempts}\n", encoding="utf-8")
            if os.name != "nt":
                try:
                    os.chmod(self.attempts_file, 0o600)
                except OSError:
                    pass
        except OSError:
            pass

        if attempts <= max_attempts:
            return None

        # Exceeded max unconfirmed boot attempts -> trigger automatic rollback!
        bin_p = Path(str(pending.get("binary_path") or "")) if pending.get("binary_path") else self.target_binary
        bak_p = Path(str(pending.get("backup_path") or "")) if pending.get("backup_path") else (
            self._backup_path_for(bin_p) if bin_p else None
        )
        failed_ver = str(pending.get("to_version") or "unknown")
        from_ver = str(pending.get("from_version") or "unknown")

        if bin_p and bak_p and bak_p.is_file():
            rb_res = self.rollback_to_previous(
                binary_path_override=bin_p,
                backup_path_override=bak_p,
                reason=f"Auto-rollback after {attempts} unconfirmed boot attempts on v{failed_ver}",
            )
            pending["rolled_back"] = True
            pending["rolled_back_at"] = _utc_now_iso()
            _atomic_write_json(self.pending_file, pending)
            self._block_version(failed_ver, f"Unconfirmed crash loop ({attempts} boot attempts)")
            if self.attempts_file.is_file():
                try:
                    self.attempts_file.unlink()
                except OSError:
                    pass
            return {
                "rolled_back": rb_res.get("rolled_back", False),
                "from_version": failed_ver,
                "restored_version": from_ver,
                "message": rb_res.get("message", ""),
            }
        return None

    def should_check_now(self, force: bool = False) -> bool:
        if force:
            return True
        st = self.load_state()
        last_ts = float(st.get("last_checked_epoch") or 0.0)
        return (time.time() - last_ts) >= self.check_interval_sec

    def _http_get_bytes(self, url: str, *, timeout: float = 30.0, max_bytes: int = MAX_BINARY_DOWNLOAD_BYTES) -> bytes:
        req = urllib.request.Request(url)
        req.add_header("User-Agent", f"Exultia-Unified-Daemon/{self.current_version}")
        req.add_header("Accept", "*/*")
        # Security invariant: NEVER attach Authorization / operator tokens to mirror fetches
        with open_url(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise RuntimeError(f"HTTP {status} fetching {url}")
            chunks: List[bytes] = []
            total = 0
            while True:
                buf = resp.read(1048576)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise ValueError(f"Download from {url} exceeded max size ({max_bytes} bytes)")
                chunks.append(buf)
            data = b"".join(chunks)
            enc = str(resp.headers.get("Content-Encoding") or "").lower() if hasattr(resp, "headers") else ""
            if "gzip" in enc and not url.endswith(".gz") and data[:2] == b"\x1f\x8b":
                data = gzip.decompress(data)
            return data

    def fetch_verified_manifest(self) -> Tuple[str, Dict[str, Any]]:
        """
        Fetch and cryptographically verify `manifest.json` from the first reachable mirror.
        Checks Ed25519 signature, non-expiry, and monotonic snapshotSeq.
        """
        last_err: Optional[Exception] = None
        for base in self.mirror_urls:
            manifest_url = f"{base}/manifest.json"
            try:
                raw = self._http_get_bytes(manifest_url, timeout=20.0, max_bytes=16 * 1024 * 1024)
                if raw[:2] == b"\x1f\x8b":
                    raw = gzip.decompress(raw)
                manifest = json.loads(raw.decode("utf-8"))
                explicit_pk = (
                    self.pubkey_hex
                    if (self._has_explicit_pubkey_override and self.pubkey_hex != ProvenanceVerifier.DEFAULT_ED25519_PUBKEY_HEX)
                    else None
                )
                ok, msg = ProvenanceVerifier.verify_mirror_manifest(
                    manifest,
                    state_path=self.manifest_seq_file,
                    allow_unkeyed=False,
                    explicit_pubkey_hex=explicit_pk,
                )
                if not ok:
                    raise ValueError(f"Manifest verification failed ({base}): {msg}")
                return (base, manifest)
            except Exception as exc:
                last_err = exc
                continue
        raise RuntimeError(f"Unable to fetch/verify signed release manifest from mirrors {self.mirror_urls}: {last_err}")

    def _resolve_release_descriptor(
        self,
        manifest: Dict[str, Any],
        platform_key: str,
    ) -> Optional[Dict[str, Any]]:
        """Extract platform release descriptor from verified manifest (`clientRelease` or `releases`)."""
        client_rel = manifest.get("clientRelease")
        releases = manifest.get("releases") or {}

        if isinstance(client_rel, dict):
            platforms = client_rel.get("platforms") or {}
            pinfo = platforms.get(platform_key)
            if isinstance(pinfo, dict):
                ver = str(pinfo.get("version") or client_rel.get("version") or "").strip()
                if ver:
                    return {
                        "version": ver,
                        "min_version": str(client_rel.get("minVersion") or "").strip() or None,
                        "channel": str(client_rel.get("channel") or "stable").strip().lower(),
                        "released_at": client_rel.get("releasedAt") or manifest.get("generatedAt"),
                        "binary_path": pinfo.get("binaryPath"),
                        "binary_sha256": str(pinfo.get("binarySha256") or "").lower(),
                        "archive_path": pinfo.get("archivePath"),
                        "archive_sha256": str(pinfo.get("archiveSha256") or "").lower(),
                        "archive_member": pinfo.get("archiveMember"),
                        "provenance_path": pinfo.get("provenancePath"),
                        "size_bytes": pinfo.get("sizeBytes"),
                    }

        # Fallback: inspect flat `releases` map if `clientRelease` is omitted
        if platform_key == "windows-amd64":
            entry = releases.get("exultia.exe")
            if isinstance(entry, dict) and entry.get("version"):
                return {
                    "version": str(entry["version"]).strip(),
                    "min_version": None,
                    "channel": str(entry.get("channel") or "stable").strip().lower(),
                    "released_at": manifest.get("generatedAt"),
                    "binary_path": entry.get("path"),
                    "binary_sha256": str(entry.get("binarySha256") or entry.get("sha256") or "").lower(),
                    "archive_path": None,
                    "archive_sha256": "",
                    "archive_member": None,
                    "provenance_path": entry.get("provenancePath") or "releases/exultia.exe.provenance.json",
                    "size_bytes": entry.get("sizeBytes"),
                }
        elif platform_key == "linux-x86_64":
            raw_entry = releases.get("exultia")
            tar_entry = releases.get("exultia-linux.tar.gz")
            entry = raw_entry if (isinstance(raw_entry, dict) and raw_entry.get("version")) else tar_entry
            if isinstance(entry, dict) and entry.get("version"):
                return {
                    "version": str(entry["version"]).strip(),
                    "min_version": None,
                    "channel": str(entry.get("channel") or "stable").strip().lower(),
                    "released_at": manifest.get("generatedAt"),
                    "binary_path": raw_entry.get("path") if isinstance(raw_entry, dict) else None,
                    "binary_sha256": str(
                        (raw_entry.get("sha256") if isinstance(raw_entry, dict) else None)
                        or entry.get("binarySha256")
                        or ""
                    ).lower(),
                    "archive_path": tar_entry.get("path") if isinstance(tar_entry, dict) else None,
                    "archive_sha256": str(tar_entry.get("sha256") or "").lower() if isinstance(tar_entry, dict) else "",
                    "archive_member": "exultia-linux/bin/exultia",
                    "provenance_path": entry.get("provenancePath") or "releases/exultia.provenance.json",
                    "size_bytes": entry.get("sizeBytes"),
                }
        return None

    @staticmethod
    def _strip_sha_prefix(val: str) -> str:
        s = str(val or "").strip().lower()
        return s[7:] if s.startswith("sha256:") else s

    def check_for_update(self, *, force: bool = False) -> Dict[str, Any]:
        """
        Check the signed TUF mirror for an available client update without modifying disk.
        """
        platform_key = detect_platform_key()
        now_epoch = time.time()
        state = self.load_state()

        try:
            mirror_base, manifest = self.fetch_verified_manifest()
        except Exception as exc:
            state["last_checked_at"] = _utc_now_iso()
            state["last_checked_epoch"] = now_epoch
            state["last_result"] = f"error: {exc}"
            self.save_state(state)
            return {
                "status": "error",
                "update_available": False,
                "current_version": self.current_version,
                "platform": platform_key,
                "error": str(exc),
            }

        desc = self._resolve_release_descriptor(manifest, platform_key)
        if not desc:
            state["last_checked_at"] = _utc_now_iso()
            state["last_checked_epoch"] = now_epoch
            state["last_result"] = f"no_release_for_platform:{platform_key}"
            self.save_state(state)
            return {
                "status": "unsupported_platform",
                "update_available": False,
                "current_version": self.current_version,
                "platform": platform_key,
                "mirror": mirror_base,
                "message": f"No signed release entry published for platform '{platform_key}'.",
            }

        remote_ver = desc["version"]
        rel_channel = str(desc.get("channel") or (manifest.get("clientRelease") or {}).get("channel") or "").strip().lower()
        wanted_channel = str(self.channel or "stable").strip().lower()
        if rel_channel and wanted_channel and rel_channel != wanted_channel:
            state["last_checked_at"] = _utc_now_iso()
            state["last_checked_epoch"] = now_epoch
            state["last_result"] = f"channel_mismatch:{rel_channel}!={wanted_channel}"
            self.save_state(state)
            return {
                "status": "up_to_date",
                "update_available": False,
                "current_version": self.current_version,
                "remote_version": remote_ver,
                "channel": rel_channel,
                "platform": platform_key,
                "mirror": mirror_base,
                "reason": f"channel_mismatch:{rel_channel}!={wanted_channel}",
            }
        cmp_res = compare_versions(remote_ver, self.current_version)
        blocked = self.load_blocked_versions()
        is_blocked = (remote_ver in blocked) and not force

        current_sha = sha256_file(self.target_binary) if (self.target_binary and self.target_binary.is_file()) else None
        remote_bin_sha = self._strip_sha_prefix(desc.get("binary_sha256") or "")

        update_available = False
        reason = "up_to_date"
        if is_blocked:
            reason = f"version_blocked_after_rollback:{remote_ver}"
        elif cmp_res > 0:
            update_available = True
            reason = f"newer_version:{self.current_version}->{remote_ver}"
        elif cmp_res < 0:
            if force and self.allow_downgrade:
                update_available = True
                reason = f"forced_downgrade:{self.current_version}->{remote_ver}"
            else:
                reason = f"downgrade_rejected:{remote_ver}<{self.current_version}"
        else:
            # Same version
            if force and remote_bin_sha and current_sha and not hmac.compare_digest(current_sha, remote_bin_sha):
                update_available = True
                reason = f"forced_reinstall_digest_diff:{remote_ver}"
            elif force and not current_sha:
                update_available = True
                reason = f"forced_reinstall:{remote_ver}"
            else:
                reason = "up_to_date"

        state.update({
            "last_checked_at": _utc_now_iso(),
            "last_checked_epoch": now_epoch,
            "last_remote_version": remote_ver,
            "last_mirror": mirror_base,
            "last_manifest_seq": manifest.get("snapshotSeq"),
            "last_result": reason,
        })
        self.save_state(state)

        return {
            "status": "update_available" if update_available else ("blocked" if is_blocked else "up_to_date"),
            "update_available": update_available,
            "reason": reason,
            "current_version": self.current_version,
            "remote_version": remote_ver,
            "current_sha256": current_sha,
            "remote_binary_sha256": remote_bin_sha or None,
            "platform": platform_key,
            "mirror": mirror_base,
            "manifest_seq": manifest.get("snapshotSeq"),
            "descriptor": desc,
            "manifest_releases": manifest.get("releases") or {},
        }

    def _run_preflight_smoke_test(
        self,
        staged_bin: Path,
        expected_version: str,
        *,
        require_verify_runtime: bool = True,
    ) -> Tuple[bool, str]:
        """Execute staged binary (`--version` + `self-update --verify-runtime --json`) before swapping."""
        env = _run_preflight_env_for_runtime(self.runtime_dir)

        try:
            p_ver = subprocess.run(
                [str(staged_bin), "--version"],
                capture_output=True,
                text=True,
                timeout=25,
                env=env,
            )
        except Exception as exc:
            return (False, f"Pre-flight --version execution failed: {exc}")

        if p_ver.returncode != 0:
            err_snip = (p_ver.stderr or p_ver.stdout or "").strip()[:240]
            return (False, f"Pre-flight --version exited rc={p_ver.returncode}: {err_snip}")

        ver_out = (p_ver.stdout or p_ver.stderr or "").strip()
        if expected_version not in ver_out:
            return (
                False,
                f"Pre-flight --version mismatch: expected '{expected_version}' in output {ver_out!r}",
            )

        if require_verify_runtime:
            try:
                p_rt = subprocess.run(
                    [str(staged_bin), "self-update", "--verify-runtime", "--json"],
                    capture_output=True,
                    text=True,
                    timeout=25,
                    env=env,
                )
            except Exception as exc:
                return (False, f"Pre-flight runtime self-check failed to launch: {exc}")

            if p_rt.returncode != 0:
                err_snip = (p_rt.stderr or p_rt.stdout or "").strip()[:240]
                return (False, f"Pre-flight runtime self-check exited rc={p_rt.returncode}: {err_snip}")
            try:
                rt_doc = json.loads(p_rt.stdout.strip())
                if not isinstance(rt_doc, dict) or not rt_doc.get("ok"):
                    return (False, f"Pre-flight runtime self-check reported failure: {rt_doc}")
            except Exception as exc:
                return (False, f"Pre-flight runtime self-check returned non-JSON output: {exc}")

        return (True, f"Pre-flight smoke tests PASSED ({ver_out})")

    def _update_windows_sibling_aliases(self, primary_exe: Path) -> None:
        """Keep `xul.exe` (installed alongside `exultia.exe` by install.ps1) in lockstep."""
        if os.name != "nt":
            return
        sibling = primary_exe.parent / ("xul.exe" if primary_exe.name.lower() == "exultia.exe" else "exultia.exe")
        if not sibling.is_file():
            return
        try:
            sib_new = primary_exe.parent / f".{sibling.name}.update.new"
            sib_prev = Path(str(sibling) + ".prev")
            _copy_file_atomic(primary_exe, sib_new)
            for _attempt in range(3):
                try:
                    try:
                        if sib_prev.exists():
                            sib_prev.unlink()
                    except OSError:
                        pass
                    try:
                        os.replace(sibling, sib_prev)
                    except OSError:
                        pass
                    os.replace(sib_new, sibling)
                    _harden_windows_file_acl(sibling)
                    break
                except OSError:
                    if _attempt < 2:
                        time.sleep(0.5)
                    else:
                        try:
                            sib_new.unlink(missing_ok=True)
                        except OSError:
                            pass
        except Exception:
            pass

    def _update_posix_sibling_aliases(self, primary_bin: Path, mode: int = 0o700) -> None:
        """Keep a non-symlink sibling `xul` / `exultia` binary in lockstep on POSIX hosts."""
        if os.name == "nt":
            return
        sibling_name = "xul" if primary_bin.name == "exultia" else ("exultia" if primary_bin.name == "xul" else "")
        if not sibling_name:
            return
        sibling = primary_bin.parent / sibling_name
        try:
            if not sibling.exists() or sibling.is_symlink() or not sibling.is_file():
                return
            sib_new = primary_bin.parent / f".{sibling.name}.update.new.{os.getpid()}"
            _copy_file_atomic(primary_bin, sib_new, mode=mode)
            os.replace(sib_new, sibling)
        except Exception:
            pass

    def _swap_binary_atomically(
        self,
        staged_bin: Path,
        target_bin: Path,
        *,
        from_version: str,
        to_version: str,
        from_sha: str,
        to_sha: str,
        preserve_existing_backup: bool = False,
    ) -> Path:
        """
        Atomically replace `target_bin` with `staged_bin`, saving previous binary to `<target>.prev`
        and writing `pending_update.json` + `pending_update.attempts` before swap.
        """
        backup_path = self._backup_path_for(target_bin)

        pending_doc = {
            "from_version": from_version,
            "to_version": to_version,
            "from_sha256": from_sha,
            "to_sha256": to_sha,
            "binary_path": str(target_bin),
            "backup_path": str(backup_path),
            "applied_at": _utc_now_iso(),
            "boot_attempts": 0,
            "max_boot_attempts": 2,
            "confirmed": False,
            "rolled_back": False,
        }

        preserve_existing_backup = bool(
            preserve_existing_backup
            or (from_sha and to_sha and hmac.compare_digest(from_sha, to_sha) and backup_path.is_file())
        )
        if os.name == "nt":
            # Windows: rename running exe -> .prev, then move staged -> exe
            _harden_windows_file_acl(staged_bin)
            if not preserve_existing_backup and backup_path.exists():
                try:
                    backup_path.unlink()
                except OSError:
                    stale_prev = Path(str(backup_path) + f".old.{os.getpid()}")
                    try:
                        os.replace(backup_path, stale_prev)
                    except OSError:
                        pass

            _atomic_write_json(self.pending_file, pending_doc)
            try:
                self.attempts_file.write_text("0\n", encoding="utf-8")
            except OSError:
                pass

            if preserve_existing_backup:
                stale_same = Path(str(target_bin) + f".same.{os.getpid()}")
                os.replace(target_bin, stale_same)
                try:
                    os.replace(staged_bin, target_bin)
                except Exception:
                    try:
                        os.replace(stale_same, target_bin)
                    except OSError:
                        pass
                    raise
                try:
                    stale_same.unlink()
                except OSError:
                    pass
            else:
                os.replace(target_bin, backup_path)
                try:
                    os.replace(staged_bin, target_bin)
                except Exception:
                    # Immediately roll back rename if moving new binary into place failed!
                    try:
                        os.replace(backup_path, target_bin)
                    except OSError:
                        pass
                    raise
            _harden_windows_file_acl(target_bin)
            self._update_windows_sibling_aliases(target_bin)
        else:
            # POSIX (Linux/FreeBSD): preserve permissions, save backup atomically, atomic os.replace()
            try:
                st_mode = stat.S_IMODE(target_bin.stat().st_mode)
            except OSError:
                st_mode = 0o700
            if not preserve_existing_backup:
                _copy_file_atomic(target_bin, backup_path, mode=st_mode)
            try:
                os.chmod(staged_bin, st_mode)
            except OSError:
                pass
            _atomic_write_json(self.pending_file, pending_doc)
            try:
                self.attempts_file.write_text("0\n", encoding="utf-8")
                os.chmod(self.attempts_file, 0o600)
            except OSError:
                pass
            os.replace(staged_bin, target_bin)
            self._update_posix_sibling_aliases(target_bin, mode=st_mode)

        return backup_path

    def rollback_to_previous(
        self,
        *,
        binary_path_override: Optional[Path] = None,
        backup_path_override: Optional[Path] = None,
        reason: str = "Manual operator rollback",
    ) -> Dict[str, Any]:
        """Restore `<binary>.prev` back to `<binary>` safely on both POSIX and Windows."""
        target_bin = binary_path_override or self.target_binary
        if not target_bin:
            return {"rolled_back": False, "message": "Cannot determine binary path (not running standalone binary)."}

        backup_path = backup_path_override or self._backup_path_for(target_bin)
        if not backup_path.is_file():
            return {"rolled_back": False, "message": f"No backup binary found at {backup_path}"}

        try:
            if os.name == "nt":
                failed_stash = Path(str(target_bin) + f".failed.{os.getpid()}")
                if target_bin.exists():
                    os.replace(target_bin, failed_stash)
                try:
                    _copy_file_atomic(backup_path, target_bin)
                except Exception:
                    if failed_stash.exists() and not target_bin.exists():
                        os.replace(failed_stash, target_bin)
                    raise
                self._update_windows_sibling_aliases(target_bin)
            else:
                try:
                    st_mode = stat.S_IMODE(backup_path.stat().st_mode)
                except OSError:
                    st_mode = 0o700
                staged_restore = target_bin.parent / f".{target_bin.name}.rollback.{os.getpid()}"
                _copy_file_atomic(backup_path, staged_restore, mode=st_mode)
                os.replace(staged_restore, target_bin)
                self._update_posix_sibling_aliases(target_bin, mode=st_mode)
        except Exception as exc:
            self._record_audit("SELF_UPDATE_ROLLBACK", "FAILED", f"{reason}: {exc}")
            return {"rolled_back": False, "message": f"Rollback failed: {exc}"}

        restored_sha = sha256_file(target_bin)
        self._record_audit("SELF_UPDATE_ROLLBACK", "SUCCESS", f"{reason} (restored sha256={restored_sha[:16]}...)")
        return {
            "rolled_back": True,
            "binary_path": str(target_bin),
            "backup_path": str(backup_path),
            "restored_sha256": restored_sha,
            "message": f"Restored previous binary from {backup_path} -> {target_bin}",
        }

    def perform_update(
        self,
        *,
        check_only: bool = False,
        force: bool = False,
        dry_run: bool = False,
        respect_cooldown: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute the full zero-trust self-update workflow:
          1. Cooldown check (if daemon loop)
          2. Fetch & Ed25519-verify TUF `manifest.json`
          3. Semver upgrade check (reject downgrades unless force + allow_downgrade)
          4. Download binary/archive & verify SHA-256 against signed manifest
          5. Extract binary (if tar.gz) & verify binary header + binarySha256
          6. Fetch & verify SLSA v1.0 In-Toto DSSE Ed25519 provenance against binary
          7. Pre-flight smoke test (`--version` + `self-update --verify-runtime`)
          8. Atomic swap + backup (`<exe>.prev`) + `pending_update.json`
        """
        if respect_cooldown and not self.should_check_now(force=force):
            return {
                "status": "cooldown",
                "updated": False,
                "current_version": self.current_version,
                "message": "Update check cooldown active.",
            }

        if not check_only and not dry_run and self.target_binary is None:
            return {
                "status": "skipped",
                "updated": False,
                "current_version": self.current_version,
                "message": "Skipping self-update: running from Python interpreter rather than standalone Exultia binary.",
            }

        check = self.check_for_update(force=force)
        if check_only or not check.get("update_available"):
            return {
                "status": check.get("status", "up_to_date"),
                "updated": False,
                "update_available": bool(check.get("update_available")),
                "current_version": self.current_version,
                "remote_version": check.get("remote_version"),
                "reason": check.get("reason") or check.get("error") or check.get("message"),
                "mirror": check.get("mirror"),
                "platform": check.get("platform"),
            }

        mirror_base = str(check["mirror"]).rstrip("/")
        desc = check["descriptor"]
        manifest_releases = check.get("manifest_releases") or {}
        remote_ver = str(desc["version"])
        platform_key = str(check["platform"])

        # Decide whether to download raw binary directly (preferred if published in manifest) or tarball
        use_archive = False
        download_rel = desc.get("binary_path")
        expected_dl_sha = self._strip_sha_prefix(desc.get("binary_sha256") or "")
        if not download_rel and desc.get("archive_path"):
            use_archive = True
            download_rel = desc["archive_path"]
            expected_dl_sha = self._strip_sha_prefix(desc.get("archive_sha256") or "")

        if not download_rel or not expected_dl_sha or not re.fullmatch(r"[0-9a-f]{64}", expected_dl_sha):
            return {
                "status": "error",
                "updated": False,
                "error": "Signed manifest release entry missing required artifact path or SHA-256 digest (fail-closed).",
            }

        prov_rel = str(desc.get("provenance_path") or "").strip().lstrip("/")
        if not prov_rel:
            return {
                "status": "error",
                "updated": False,
                "error": "Signed manifest release entry missing required DSSE provenancePath (fail-closed).",
            }

        # Stage inside the same filesystem/directory as target binary for atomic os.replace()
        if dry_run or self.target_binary is None:
            self.runtime_dir.mkdir(parents=True, exist_ok=True)
            stage_parent = self.runtime_dir
        else:
            stage_parent = self.target_binary.parent
            if not os.access(str(stage_parent), os.W_OK):
                return {
                    "status": "error",
                    "updated": False,
                    "error": f"Insufficient permissions to update binary in {stage_parent} (run as root/Administrator).",
                }

        _dl_fd, _dl_path = tempfile.mkstemp(prefix=".exultia.dl.", suffix=".tmp", dir=str(stage_parent))
        os.close(_dl_fd)
        tmp_dl = Path(_dl_path)
        _sb_fd, _sb_path = tempfile.mkstemp(
            prefix=".exultia.new.",
            suffix=".exe" if platform_key.startswith("windows") else "",
            dir=str(stage_parent),
        )
        os.close(_sb_fd)
        staged_bin = Path(_sb_path)

        try:
            # 1. Download artifact (with cache-busting sha prefix)
            dl_url = f"{mirror_base}/{download_rel.lstrip('/')}?sha={expected_dl_sha[:12]}"
            raw_dl = self._http_get_bytes(dl_url, timeout=120.0)
            actual_dl_sha = hashlib.sha256(raw_dl).hexdigest().lower()
            if not hmac.compare_digest(actual_dl_sha, expected_dl_sha):
                raise ValueError(
                    f"Artifact SHA-256 mismatch for {download_rel}: got {actual_dl_sha}, expected {expected_dl_sha}"
                )

            with tmp_dl.open("wb") as fh:
                fh.write(raw_dl)
                fh.flush()
                os.fsync(fh.fileno())
            if os.name != "nt":
                os.chmod(tmp_dl, 0o600)

            # 2. Extract if tarball, else move to staged_bin
            if use_archive:
                _extract_binary_from_tarball(
                    tmp_dl,
                    staged_bin,
                    expected_member=desc.get("archive_member"),
                )
                try:
                    tmp_dl.unlink()
                except OSError:
                    pass
            else:
                os.replace(tmp_dl, staged_bin)

            if os.name != "nt":
                os.chmod(staged_bin, 0o700)
            else:
                _harden_windows_file_acl(staged_bin)

            # 3. Verify executable magic header & binarySha256 (if specified separately from archive)
            magic_ok, magic_msg = _verify_binary_magic(staged_bin, platform_key)
            if not magic_ok:
                raise ValueError(magic_msg)

            staged_sha = sha256_file(staged_bin)
            expected_bin_sha = self._strip_sha_prefix(desc.get("binary_sha256") or "")
            if expected_bin_sha and not hmac.compare_digest(staged_sha, expected_bin_sha):
                raise ValueError(
                    f"Extracted binary SHA-256 mismatch: got {staged_sha}, expected {expected_bin_sha}"
                )

            # 4. Fetch & verify SLSA v1.0 In-Toto DSSE Ed25519 provenance attestation
            prov_name = Path(prov_rel).name
            prov_manifest_entry = manifest_releases.get(prov_name)
            exp_prov_sha = (
                self._strip_sha_prefix(prov_manifest_entry["sha256"])
                if isinstance(prov_manifest_entry, dict) and prov_manifest_entry.get("sha256")
                else ""
            )
            prov_url = (
                f"{mirror_base}/{prov_rel}?sha={exp_prov_sha[:12]}"
                if exp_prov_sha
                else f"{mirror_base}/{prov_rel}"
            )
            prov_raw = self._http_get_bytes(prov_url, timeout=30.0, max_bytes=4 * 1024 * 1024)

            if exp_prov_sha:
                got_prov_sha = hashlib.sha256(prov_raw).hexdigest().lower()
                if not hmac.compare_digest(got_prov_sha, exp_prov_sha):
                    raise ValueError(
                        f"Provenance file SHA-256 mismatch for {prov_rel}: got {got_prov_sha}, expected {exp_prov_sha}"
                    )

            att_doc = json.loads(prov_raw.decode("utf-8"))
            explicit_dsse_pk = (
                self.pubkey_hex
                if (self._has_explicit_pubkey_override and self.pubkey_hex != ProvenanceVerifier.DEFAULT_ED25519_PUBKEY_HEX)
                else None
            )
            raw_art_ref = desc.get("binary_path")
            if not raw_art_ref:
                if use_archive:
                    raw_art_ref = desc.get("archive_member") or (
                        "exultia.exe" if platform_key.startswith("windows") else "exultia"
                    )
                else:
                    raw_art_ref = download_rel
            exp_art_name = Path(str(raw_art_ref)).name
            if use_archive and exp_art_name.endswith((".tar.gz", ".tgz")):
                exp_art_name = "exultia.exe" if platform_key.startswith("windows") else "exultia"
            dsse_ok, dsse_detail = ProvenanceVerifier.verify_dsse_attestation(
                att_doc,
                artifact_path=str(staged_bin),
                pubkey_hex=explicit_dsse_pk,
                expected_artifact_name=exp_art_name or None,
            )
            if not dsse_ok:
                raise ValueError(f"DSSE Ed25519 provenance verification FAILED: {dsse_detail.get('error')}")

            # 5. Pre-flight smoke test on the staged binary BEFORE touching the live binary!
            req_rt = compare_versions(remote_ver, "2.5.0") >= 0
            smoke_ok, smoke_msg = self._run_preflight_smoke_test(
                staged_bin,
                remote_ver,
                require_verify_runtime=req_rt,
            )
            if not smoke_ok:
                raise ValueError(smoke_msg)

            if dry_run:
                return {
                    "status": "dry_run_verified",
                    "updated": False,
                    "would_update": True,
                    "from_version": self.current_version,
                    "to_version": remote_ver,
                    "staged_sha256": staged_sha,
                    "dsse_key_id": dsse_detail.get("keyId"),
                    "smoke_test": smoke_msg,
                    "mirror": mirror_base,
                }

            assert self.target_binary is not None
            disk_from_sha = sha256_file(self.target_binary) if self.target_binary.is_file() else ""
            from_sha = disk_from_sha
            external_replace_detected = bool(
                disk_from_sha and hmac.compare_digest(disk_from_sha, staged_sha)
            )
            if external_replace_detected:
                if self._initial_binary_sha256 and not hmac.compare_digest(self._initial_binary_sha256, staged_sha):
                    from_sha = self._initial_binary_sha256
                    self._record_audit(
                        "SELF_UPDATE_BACKUP_PRESERVED",
                        "WARN",
                        f"Target binary already matched staged SHA-256 ({staged_sha[:16]}...); refusing to overwrite existing .prev backup.",
                    )
                else:
                    self._record_audit(
                        "SELF_UPDATE_ALREADY_ON_DISK",
                        "WARN",
                        f"Target binary and initial process image already match staged SHA-256 ({staged_sha[:16]}...); skipping redundant swap to preserve .prev and pending_update.json.",
                    )
                    state = self.load_state()
                    state["last_result"] = f"already_installed_on_disk:{remote_ver}"
                    self.save_state(state)
                    return {
                        "status": "already_installed_on_disk",
                        "updated": False,
                        "from_version": self.current_version,
                        "to_version": remote_ver,
                        "binary_path": str(self.target_binary),
                        "from_sha256": self._initial_binary_sha256 or disk_from_sha,
                        "to_sha256": staged_sha,
                        "dsse_key_id": dsse_detail.get("keyId"),
                        "smoke_test": smoke_msg,
                        "mirror": mirror_base,
                        "restart_required": True,
                    }

            # 6. Atomic swap + backup + pending_update.json
            backup_path = self._swap_binary_atomically(
                staged_bin,
                self.target_binary,
                from_version=self.current_version,
                to_version=remote_ver,
                from_sha=from_sha,
                to_sha=staged_sha,
                preserve_existing_backup=external_replace_detected,
            )

            state = self.load_state()
            state.update({
                "last_updated_at": _utc_now_iso(),
                "last_updated_from": self.current_version,
                "last_updated_to": remote_ver,
                "last_result": f"updated:{self.current_version}->{remote_ver}",
            })
            self.save_state(state)

            self._record_audit(
                "SELF_UPDATE_APPLIED",
                "SUCCESS",
                f"Upgraded Exultia v{self.current_version} -> v{remote_ver} "
                f"(sha256={staged_sha[:16]}..., keyId={dsse_detail.get('keyId')})",
            )

            return {
                "status": "updated",
                "updated": True,
                "from_version": self.current_version,
                "to_version": remote_ver,
                "binary_path": str(self.target_binary),
                "backup_path": str(backup_path),
                "from_sha256": from_sha,
                "to_sha256": staged_sha,
                "dsse_key_id": dsse_detail.get("keyId"),
                "smoke_test": smoke_msg,
                "mirror": mirror_base,
                "restart_required": True,
            }

        except Exception as exc:
            self._record_audit(
                "SELF_UPDATE_FAILED",
                "FAILED",
                f"Aborted self-update v{self.current_version} -> v{remote_ver}: {exc}",
            )
            state = self.load_state()
            state["last_result"] = f"failed:{exc}"
            self.save_state(state)
            return {
                "status": "error",
                "updated": False,
                "from_version": self.current_version,
                "to_version": remote_ver,
                "error": str(exc),
            }
        finally:
            for leftover in (tmp_dl, staged_bin):
                if leftover.exists():
                    try:
                        leftover.unlink()
                    except OSError:
                        pass


def handoff_to_updated_binary(
    binary_path: Path,
    argv: Optional[List[str]] = None,
    *,
    quiet: bool = False,
) -> int:
    """
    Seamlessly transition execution to the freshly installed binary.
    - Under systemd (`INVOCATION_ID` set on POSIX): returns 0 so caller exits cleanly and
      systemd `Restart=always` boots the new binary under a fresh invocation (running
      `ExecStartPre` watchdog).
    - Foreground POSIX / OpenRC / Docker: `os.execve()` replaces the process in-place.
    - Windows: spawns the new binary with identical args (with loop-prevention env guard)
      and returns its exit code.
    """
    eff_args = list(sys.argv[1:] if argv is None else argv)
    env = _clean_reexec_env({"EXULTIA_SELF_UPDATE_REEXEC": "1"})
    log_stream = sys.stderr if quiet else sys.stdout

    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass

    if os.name == "nt":
        proc = subprocess.run([str(binary_path)] + eff_args, env=env)
        return int(proc.returncode)

    if os.environ.get("INVOCATION_ID"):
        # Supervised by systemd (`Restart=always`) — exit cleanly to let systemd restart
        log_stream.write(f"[Exultia Self-Update] Supervised by systemd; exiting cleanly to boot updated {binary_path}...\n")
        log_stream.flush()
        return 0

    log_stream.write(f"[Exultia Self-Update] Re-executing updated binary in-place: {binary_path}...\n")
    log_stream.flush()
    os.execve(str(binary_path), [str(binary_path)] + eff_args, env)
    return 0  # unreachable
