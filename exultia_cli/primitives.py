"""Typed, schema-validated remediation primitives (shell=False)."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import platform
import posixpath
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .runtime_env import clean_host_env

PKG_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,96}$")
APP_PKG_NAME_RE = re.compile(r"^(?:@[a-zA-Z0-9._-]+/|[a-zA-Z0-9._-]+/)?[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}$")
VERSION_RE = re.compile(r"^(?:[0-9]+:)?[0-9]+(?:\.[0-9]+){0,4}(?:[-+._~a-zA-Z0-9]{0,64})?$")
ROUTE_PATTERN_RE = re.compile(r"^/[a-zA-Z0-9/_.-]{0,96}$")
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,120}$")
SYSCTL_KEY_RE = re.compile(r"^(?:kernel|net|fs|vm|user)\.[a-z0-9_.-]{1,120}$")
SYSCTL_VAL_RE = re.compile(r"^[0-9a-zA-Z_ .-]{1,64}$")
TABLE_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")

_LAST_APT_UPDATE_TS: float = 0.0
_APT_UPDATE_COOLDOWN_SEC: float = 600.0
_RECENT_PKG_UPGRADE_TS: dict[tuple[str, str], float] = {}
_PKG_UPGRADE_COOLDOWN_SEC: float = 900.0
_PKG_VERSION_CACHE: dict[tuple[str, str], tuple[float, str | None]] = {}
_PKG_VERSION_CACHE_TTL_SEC: float = 600.0
_LAST_APK_UPDATE_TS: float = 0.0
_APK_UPDATE_COOLDOWN_SEC: float = 600.0
_LAST_DNF_META_TS: float = 0.0
_DNF_META_COOLDOWN_SEC: float = 600.0
_EOL_DEAD_REPO_FAMILIES: dict[str, tuple[float, str]] = {}
_EOL_DEAD_REPO_TTL_SEC: float = 900.0
_SSHD_SUPPORTS_INCLUDE_CACHE: bool | None = None

ALLOWED_DROPIN_PREFIXES = (
    "/etc/ssh/sshd_config.d/",
    "/etc/sysctl.d/",
    "/etc/php.d/",
    "/etc/mysql/conf.d/",
    "/etc/mysql/mariadb.conf.d/",
    "/etc/my.cnf.d/",
    "/etc/nginx/conf.d/",
    "/etc/nginx/exultia-guards/",
    "/etc/apache2/conf-enabled/",
    "/etc/httpd/conf.d/",
    "/etc/sudoers.d/",
    "/etc/modprobe.d/",
    "/etc/redis/redis.conf.d/",
    "/etc/valkey/valkey.conf.d/",
    "/etc/rsyslog.d/",
    "/etc/exultia/blocklists/",
)
_PHP_SAPI_CONF_D_RE = re.compile(
    r"^/etc/php/[0-9]+(?:\.[0-9]+)?/(?:fpm|cli|apache2|cgi|embed|phpdbg|mods-available)/conf\.d/[^/]+$"
)


def is_eol_dead_repo_output(text: str) -> bool:
    """Detects fatal EOL / retired upstream OS package repository errors."""
    low = str(text or "").lower()
    if not low:
        return False
    return any(
        sig in low
        for sig in (
            "cannot find a valid baseurl for repo",
            "could not resolve host: mirrorlist.centos.org",
            "cannot prepare internal mirrorlist: no urls in mirrorlist",
            "does not have a release file",
            "failed to download metadata for repo",
        )
    )

ALLOWED_INCLUDE_TARGETS = (
    "/etc/ssh/sshd_config",
    "/etc/redis/redis.conf",
    "/etc/valkey/valkey.conf",
)

ALLOWED_SERVICES = frozenset({
    "sshd",
    "ssh",
    "postgresql",
    "mariadb",
    "mysql",
    "mysqld",
    "nginx",
    "apache2",
    "httpd",
    "php-fpm",
    "php8.2-fpm",
    "php8.3-fpm",
    "tomcat",
    "tomcat9",
    "tomcat10",
    "docker",
    "containerd",
    "redis",
    "redis-server",
    "valkey",
    "cups-browsed",
    "cups",
    "nftables",
    "dnsmasq",
    "named",
    "bind9",
    "exim",
    "exim4",
    "postfix",
    "dovecot",
    "haproxy",
    "squid",
    "memcached",
    "netatalk",
    "nmbd",
    "privoxy",
    "rsyslog",
    "samba",
    "smbd",
    "unbound",
    "polkit",
    "systemd-journald",
    "dbus",
    "avahi-daemon",
    "avahi-daemon.socket",
    "inetd",
    "inetutils-inetd",
    "inetutils-telnetd",
    "openbsd-inetd",
    "proftpd",
    "rpcbind",
    "rpcbind.socket",
    "snmpd",
    "telnet.socket",
    "telnetd-ssl",
    "telnetd-ssl.socket",
    "tftpd-hpa",
    "vsftpd",
    "xinetd",
})

NON_STOPPABLE_SERVICES = frozenset({
    "sshd",
    "ssh",
    "nftables",
    "dbus",
    "systemd-journald",
    "polkit",
    "docker",
    "containerd",
})

ALLOWED_DISABLE_ENTRY_FILES = frozenset({
    "/etc/inetd.conf",
    "/etc/xinetd.d/telnet",
    "/etc/xinetd.d/telnetd",
    "/etc/xinetd.d/telnet-ssl",
    "/etc/cups/cups-browsed.conf",
})
INETD_ENTRY_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")

ALLOWED_REGISTRY_PREFIXES = (
    "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters",
    "SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters",
    "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL",
    "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
    "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
)


@dataclass
class PrimitiveExecutionResult:
    ok: bool
    primitive_type: str
    summary: str
    verified: bool = False
    rollback_records: list[dict[str, Any]] = field(default_factory=list)
    state_hint: str | None = None
    error: str | None = None
    min_version_verified: bool = False


def _run_argv(
    argv: list[str],
    timeout: int = 90,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = clean_host_env()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_allowed_path(
    raw_path: str,
    allowed_prefixes: tuple[str, ...],
    *,
    exact_allowed: tuple[str, ...] = (),
) -> tuple[bool, str, str]:
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
        return False, "", "Invalid empty or null-byte path"
    if "\\" in raw_path:
        return False, "", f"Backslashes rejected in POSIX primitive path: {raw_path}"
    if not raw_path.startswith("/"):
        return False, "", f"Primitive path must be absolute: {raw_path}"
    segments = [s for s in raw_path.split("/") if s]
    if ".." in segments or "." in segments:
        return False, "", f"Path traversal segment rejected: {raw_path}"
    norm = posixpath.normpath(raw_path)
    if norm in exact_allowed:
        return True, norm, ""
    if allowed_prefixes is ALLOWED_DROPIN_PREFIXES and _PHP_SAPI_CONF_D_RE.match(norm):
        return True, norm, ""
    if any(norm.startswith(prefix) and len(norm) > len(prefix) for prefix in allowed_prefixes):
        return True, norm, ""
    return False, norm, f"Path outside allowed remediation directories: {norm}"


def _resolve_host_path(logical_posix_path: str, root_override: Path | None) -> Path:
    rel = logical_posix_path.lstrip("/")
    if root_override is not None:
        return root_override.resolve() / Path(rel)
    return Path("/") / Path(rel)


def _check_no_symlink_escape(host_path: Path, anchor_root: Path) -> bool:
    anchor_resolved = anchor_root.resolve()
    try:
        rel_parts = host_path.relative_to(anchor_resolved).parts
    except Exception:
        try:
            rel_parts = host_path.resolve().relative_to(anchor_resolved).parts
        except Exception:
            return False
    cur = anchor_resolved
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            return False
        if cur.exists():
            try:
                cur.resolve().relative_to(anchor_resolved)
            except Exception:
                return False
    return True


def _atomic_write_with_backup(
    host_path: Path,
    logical_path: str,
    content: str,
    mode: int,
    backup_dir: Path,
    *,
    preserve_existing_attrs: bool = False,
    dir_mode: int | None = None,
) -> dict[str, Any]:
    missing_parents: list[Path] = []
    if dir_mode is not None:
        cur = host_path.parent
        while cur != cur.parent and not cur.exists():
            missing_parents.append(cur)
            cur = cur.parent
    host_path.parent.mkdir(parents=True, exist_ok=True)
    if dir_mode is not None:
        for created_dir in reversed(missing_parents):
            try:
                os.chmod(created_dir, dir_mode)
            except OSError:
                pass
    backup_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(backup_dir, 0o700)
    except OSError:
        pass

    existed = host_path.exists()
    backup_file: Path | None = None
    pre_sha = ""
    orig_mode: int | None = None
    orig_uid: int | None = None
    orig_gid: int | None = None
    if existed:
        try:
            st = host_path.stat()
            orig_mode = stat.S_IMODE(st.st_mode)
            orig_uid = st.st_uid
            orig_gid = st.st_gid
        except OSError:
            pass
        raw_bytes = host_path.read_bytes()
        pre_sha = _sha256_bytes(raw_bytes)
        safe_name = hashlib.sha256(logical_path.encode("utf-8")).hexdigest()[:16]
        backup_file = backup_dir / f"{safe_name}.bak"
        if not backup_file.exists():
            backup_file.write_bytes(raw_bytes)

    eff_mode = orig_mode if (preserve_existing_attrs and existed and orig_mode is not None) else mode
    fd, tmp_name = tempfile.mkstemp(prefix=".exultia-", dir=str(host_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        if existed and hasattr(os, "chown") and orig_uid is not None and orig_gid is not None:
            try:
                os.chown(tmp_name, int(orig_uid), int(orig_gid))
            except OSError:
                pass
        try:
            os.chmod(tmp_name, eff_mode)
        except OSError:
            pass
        os.replace(tmp_name, host_path)
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise

    return {
        "kind": "file",
        "path": str(host_path),
        "logical_path": logical_path,
        "existed": existed,
        "backup_path": str(backup_file) if backup_file else None,
        "pre_sha256": pre_sha,
        "orig_mode": orig_mode,
        "orig_uid": orig_uid,
        "orig_gid": orig_gid,
    }


def _detect_distro_family() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "windows"
    if sys_name == "freebsd":
        return "freebsd"
    if sys_name == "openbsd":
        return "openbsd"
    os_release = Path("/etc/os-release")
    if os_release.exists():
        try:
            txt = os_release.read_text(encoding="utf-8", errors="ignore").lower()
            for line in txt.splitlines():
                if line.startswith("id="):
                    val = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if val in ("ubuntu",):
                        return "ubuntu"
                    if val in ("debian", "kali"):
                        return "debian"
                    if val in ("rhel", "rocky", "almalinux", "centos", "fedora", "ol", "amzn"):
                        return "rhel"
                    if val in ("sles", "opensuse", "opensuse-leap", "opensuse-tumbleweed"):
                        return "suse"
                    if val == "alpine":
                        return "alpine"
                    if val in ("arch", "manjaro"):
                        return "arch"
        except Exception:
            pass
    if shutil.which("dpkg-query"):
        return "ubuntu"
    if shutil.which("dnf") or shutil.which("yum"):
        return "rhel"
    if shutil.which("apk"):
        return "alpine"
    if shutil.which("zypper"):
        return "suse"
    if shutil.which("pacman"):
        return "arch"
    return "linux"


def _detect_distro_codename() -> str:
    sys_name = platform.system().lower()
    if sys_name in ("windows", "freebsd", "openbsd"):
        return ""
    os_release = Path("/etc/os-release")
    if not os_release.exists():
        return ""
    codename = ""
    version_id = ""
    distro_id = ""
    try:
        for line in os_release.read_text(encoding="utf-8", errors="ignore").lower().splitlines():
            if line.startswith("version_codename="):
                codename = line.split("=", 1)[1].strip().strip('"').strip("'")
            elif line.startswith("ubuntu_codename=") and not codename:
                codename = line.split("=", 1)[1].strip().strip('"').strip("'")
            elif line.startswith("version_id="):
                version_id = line.split("=", 1)[1].strip().strip('"').strip("'")
            elif line.startswith("id="):
                distro_id = line.split("=", 1)[1].strip().strip('"').strip("'")
    except Exception:
        return ""
    if codename:
        return codename
    ver_map = {
        "20.04": "focal",
        "22.04": "jammy",
        "24.04": "noble",
        "24.10": "oracular",
        "25.04": "plucky",
        "25.10": "questing",
        "26.04": "resolute",
        "11": "bullseye",
        "12": "bookworm",
        "13": "trixie",
    }
    if version_id in ver_map:
        return ver_map[version_id]
    if distro_id == "alpine" and version_id:
        parts = version_id.split(".")
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            return f"{parts[0]}.{parts[1]}"
        return version_id
    if distro_id in ("rhel", "rocky", "almalinux", "centos", "ol", "fedora", "sles", "opensuse-leap") and version_id:
        return version_id.split(".", 1)[0]
    return ""


def _resolve_min_version_for_host(
    params: dict[str, Any],
    family: str,
    codename: str | None = None,
) -> tuple[str, list[str] | None]:
    """Resolves codename-specific min_version (never mixing jammy/focal pins with noble) and optional package filter."""
    eff_codename = codename if codename is not None else _detect_distro_codename()
    min_versions_map = params.get("min_versions") if isinstance(params.get("min_versions"), dict) else {}
    min_pkgs_map = params.get("min_version_packages") if isinstance(params.get("min_version_packages"), dict) else {}
    if eff_codename:
        scoped_key = f"{family}:{eff_codename}"
        if min_versions_map.get(scoped_key):
            raw_pkgs = min_pkgs_map.get(scoped_key)
            pkg_filter = [str(p).strip() for p in raw_pkgs if str(p).strip()] if isinstance(raw_pkgs, list) else None
            return str(min_versions_map[scoped_key]).strip(), (pkg_filter or None)

    has_codename_keys = any(str(k).startswith(f"{family}:") for k in min_versions_map.keys())
    if not has_codename_keys and min_versions_map.get(family):
        raw_pkgs = min_pkgs_map.get(family)
        pkg_filter = [str(p).strip() for p in raw_pkgs if str(p).strip()] if isinstance(raw_pkgs, list) else None
        return str(min_versions_map[family]).strip(), (pkg_filter or None)

    raw_explicit = params.get("min_version") or params.get("version") or ""
    return str(raw_explicit).strip(), None


_NOT_AFFECTED_CHANGELOG_RE = re.compile(
    r"\b(?:not[- ]affected|does\s+not\s+affect|reverted|ignored|postponed|end[- ]of[- ]life)\b",
    re.I,
)


def _verify_cve_in_distro_changelog(
    family: str,
    pkgs: list[str],
    cve_ids: list[str],
    *,
    root_override: Path | None = None,
) -> tuple[str, str] | None:
    """Checks signed local distro package changelogs to verify whether a CVE patch is already backported."""
    clean_cves = []
    for raw in cve_ids:
        c = str(raw or "").strip().upper()
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", c) and c not in clean_cves:
            clean_cves.append(c)
    if not clean_cves or not pkgs:
        return None

    cve_re = re.compile(r"\b(" + "|".join(re.escape(c) for c in clean_cves) + r")\b", re.I)

    if family in ("ubuntu", "debian"):
        for pkg in pkgs:
            if not PKG_NAME_RE.match(pkg):
                continue
            logical = f"/usr/share/doc/{pkg}/changelog.Debian.gz"
            chg_path = (root_override.resolve() / logical.lstrip("/")) if root_override else Path(logical)
            try:
                if not chg_path.is_file() or chg_path.is_symlink():
                    continue
                with gzip.open(chg_path, "rt", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read(2 * 1024 * 1024)
            except Exception:
                continue
            for ln in text.splitlines():
                m = cve_re.search(ln)
                if m and not _NOT_AFFECTED_CHANGELOG_RE.search(ln):
                    return pkg, m.group(1).upper()
    elif family in ("rhel", "suse") and shutil.which("rpm"):
        for pkg in pkgs:
            if not PKG_NAME_RE.match(pkg):
                continue
            try:
                r = _run_argv(["rpm", "-q", "--changelog", pkg], timeout=10)
            except Exception:
                continue
            if r.returncode != 0 or not r.stdout:
                continue
            for ln in r.stdout[: 2 * 1024 * 1024].splitlines():
                m = cve_re.search(ln)
                if m and not _NOT_AFFECTED_CHANGELOG_RE.search(ln):
                    return pkg, m.group(1).upper()
    return None


def _is_pkg_installed(family: str, pkg_name: str) -> bool:
    if not PKG_NAME_RE.match(pkg_name):
        return False
    now_m = time.monotonic()
    key = (family, pkg_name)
    hit = _PKG_VERSION_CACHE.get(key)
    if hit is not None and (now_m - hit[0]) < _PKG_VERSION_CACHE_TTL_SEC:
        return bool(hit[1])
    ver = _get_pkg_installed_version(family, pkg_name)
    if ver:
        _PKG_VERSION_CACHE[key] = (now_m, ver)
        return True
    try:
        if family in ("ubuntu", "debian"):
            r = _run_argv(["dpkg-query", "-W", "-f=${Status}", pkg_name], timeout=15)
            present = r.returncode == 0 and "install ok installed" in r.stdout
        elif family in ("rhel", "suse"):
            present = _run_argv(["rpm", "-q", pkg_name], timeout=15).returncode == 0
        elif family == "alpine":
            present = _run_argv(["apk", "info", "-e", pkg_name], timeout=15).returncode == 0
        elif family == "arch":
            present = _run_argv(["pacman", "-Q", pkg_name], timeout=15).returncode == 0
        elif family == "freebsd":
            present = _run_argv(["pkg", "info", "-e", pkg_name], timeout=15).returncode == 0
        else:
            present = False
    except Exception:
        present = False
    if not present:
        _PKG_VERSION_CACHE[key] = (now_m, "")
    return present


def _get_pkg_installed_version(family: str, pkg_name: str) -> str:
    if not PKG_NAME_RE.match(pkg_name):
        return ""
    try:
        if family in ("ubuntu", "debian"):
            r = _run_argv(["dpkg-query", "-W", "-f=${Version}\n", pkg_name], timeout=15)
            if r.returncode != 0:
                return ""
            lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            if not lines:
                return ""
            best = lines[0]
            for cand in lines[1:]:
                if _pkg_version_ge(family, cand, best):
                    best = cand
            return best
        if family in ("rhel", "suse"):
            r = _run_argv(["rpm", "-q", "--qf", "%{EPOCH}:%{VERSION}-%{RELEASE}\n", pkg_name], timeout=15)
            if r.returncode != 0:
                return ""
            cleaned: list[str] = []
            for raw_ln in r.stdout.splitlines():
                evr = raw_ln.strip()
                if not evr:
                    continue
                if evr.startswith("(none):") or evr.startswith("0:"):
                    evr = evr.split(":", 1)[1]
                cleaned.append(evr)
            if not cleaned:
                return ""
            best = cleaned[0]
            for cand in cleaned[1:]:
                if _rpm_evr_ge(cand, best):
                    best = cand
            return best
        if family == "alpine":
            r = _run_argv(["apk", "info", "-e", "-v", pkg_name], timeout=15)
            out = r.stdout.strip()
            if r.returncode == 0 and out:
                first = out.splitlines()[0].strip()
                return first[len(pkg_name) + 1:] if first.startswith(f"{pkg_name}-") else first
            return ""
        if family == "arch":
            r = _run_argv(["pacman", "-Q", pkg_name], timeout=15)
            parts = r.stdout.strip().split()
            return parts[1] if r.returncode == 0 and len(parts) >= 2 else ""
        if family == "freebsd":
            r = _run_argv(["pkg", "query", "%v", pkg_name], timeout=15)
            return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""
    return ""


def _split_rpm_evr(evr: str) -> tuple[int, str, str]:
    raw = str(evr or "").strip()
    if not raw:
        return (0, "", "")
    epoch = 0
    if ":" in raw:
        ep_s, rest = raw.split(":", 1)
        if ep_s.isdigit():
            epoch = int(ep_s)
            raw = rest
        elif ep_s == "(none)":
            raw = rest
    if "-" in raw:
        ver, rel = raw.rsplit("-", 1)
    else:
        ver, rel = raw, ""
    return (epoch, ver, rel)


def _rpm_vercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = 0
    j = 0
    la = len(a)
    lb = len(b)
    while i < la or j < lb:
        while i < la and not a[i].isalnum() and a[i] not in ("~", "^"):
            i += 1
        while j < lb and not b[j].isalnum() and b[j] not in ("~", "^"):
            j += 1
        if (i < la and a[i] == "~") or (j < lb and b[j] == "~"):
            if not (i < la and a[i] == "~"):
                return 1
            if not (j < lb and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue
        if (i < la and a[i] == "^") or (j < lb and b[j] == "^"):
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if i >= la or j >= lb:
            break
        is_num = a[i].isdigit()
        if is_num != b[j].isdigit():
            return 1 if is_num else -1
        si = i
        sj = j
        if is_num:
            while i < la and a[i].isdigit():
                i += 1
            while j < lb and b[j].isdigit():
                j += 1
            na = a[si:i].lstrip("0") or "0"
            nb = b[sj:j].lstrip("0") or "0"
            if len(na) != len(nb):
                return 1 if len(na) > len(nb) else -1
            if na != nb:
                return 1 if na > nb else -1
        else:
            while i < la and a[i].isalpha():
                i += 1
            while j < lb and b[j].isalpha():
                j += 1
            sa = a[si:i]
            sb = b[sj:j]
            if sa != sb:
                return 1 if sa > sb else -1
    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


def _rpm_evr_ge(installed: str, minimum: str) -> bool:
    if not installed or not minimum:
        return False
    i_ep, i_v, i_r = _split_rpm_evr(installed)
    m_ep, m_v, m_r = _split_rpm_evr(minimum)
    if i_ep != m_ep:
        return i_ep > m_ep
    vcmp = _rpm_vercmp(i_v, m_v)
    if vcmp != 0:
        return vcmp > 0
    if not m_r:
        return True
    return _rpm_vercmp(i_r, m_r) >= 0


def _pkg_version_ge(family: str, installed: str, minimum: str) -> bool:
    if not installed or not minimum:
        return False
    # Upstream advisories frequently omit packaging epochs (e.g. "3.0.7-27.el9_4.2" for RHEL "1:3.0.7-27.el9_4.2"
    # or "8.9p1-3ubuntu0.11" for Ubuntu "1:8.9p1-3ubuntu0.11"). Align missing epoch to the installed epoch so
    # an installed epoch > 0 never falsely satisfies an epoch-less minimum version (fail closed).
    if family in ("ubuntu", "debian", "rhel", "suse", "arch") and ":" in installed and ":" not in minimum:
        inst_ep = installed.split(":", 1)[0].strip()
        if inst_ep.isdigit() and int(inst_ep) > 0:
            minimum = f"{inst_ep}:{minimum}"
    try:
        if family in ("ubuntu", "debian") and shutil.which("dpkg"):
            return _run_argv(["dpkg", "--compare-versions", installed, "ge", minimum], timeout=10).returncode == 0
        if family in ("rhel", "suse"):
            if shutil.which("rpmdev-vercmp"):
                r = _run_argv(["rpmdev-vercmp", installed, minimum], timeout=10)
                if r.returncode in (0, 11, 12):
                    return r.returncode in (0, 12)
            return _rpm_evr_ge(installed, minimum)
        if family == "arch" and shutil.which("vercmp"):
            r = _run_argv(["vercmp", installed, minimum], timeout=10)
            if r.returncode == 0:
                return int(r.stdout.strip()) >= 0
        if family == "freebsd" and shutil.which("pkg"):
            r = _run_argv(["pkg", "version", "-t", installed, minimum], timeout=10)
            return r.returncode == 0 and r.stdout.strip() in (">", "=")
        if family == "alpine" and shutil.which("apk"):
            r = _run_argv(["apk", "version", "-t", installed, minimum], timeout=10)
            return r.returncode == 0 and r.stdout.strip() in (">", "=")
    except Exception:
        pass
    return _version_ge(installed, minimum)


def _exec_package_ensure_version(params: dict[str, Any], *, dry_run: bool) -> PrimitiveExecutionResult:
    raw_pkgs = params.get("packages")
    family = _detect_distro_family()
    pkg_list: list[str] = []
    if isinstance(raw_pkgs, dict):
        if family in raw_pkgs:
            chosen = raw_pkgs.get(family) or []
            if not chosen and any(isinstance(v, list) and len(v) > 0 for k, v in raw_pkgs.items() if k != family):
                return PrimitiveExecutionResult(
                    ok=True,
                    primitive_type="package.ensure_version",
                    summary=f"NOT_APPLICABLE: no mapped packages for distro family={family}",
                    verified=True,
                    state_hint="NOT_APPLICABLE",
                )
        else:
            chosen = raw_pkgs.get("ubuntu") or raw_pkgs.get("debian") or []
        if isinstance(chosen, list):
            pkg_list = [str(p).strip() for p in chosen if str(p).strip()]
    elif isinstance(raw_pkgs, list):
        pkg_list = [str(p).strip() for p in raw_pkgs if str(p).strip()]
    elif isinstance(params.get("package"), str):
        pkg_list = [params["package"].strip()]

    if not pkg_list:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="package.ensure_version",
            summary="No packages specified",
            error="EMPTY_PACKAGE_LIST",
        )

    for pkg in pkg_list:
        if not PKG_NAME_RE.match(pkg):
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="package.ensure_version",
                summary=f"Rejected invalid package name: {pkg}",
                error=f"INVALID_PACKAGE_NAME:{pkg}",
            )

    codename = _detect_distro_codename()
    min_version, min_ver_pkgs = _resolve_min_version_for_host(params, family, codename)
    if min_version and not VERSION_RE.match(min_version):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="package.ensure_version",
            summary=f"Rejected invalid min_version: {min_version}",
            error="INVALID_MIN_VERSION",
        )
    raw_cves: list[str] = []
    if isinstance(params.get("cve_ids"), list):
        raw_cves.extend(str(c) for c in params["cve_ids"])
    if isinstance(params.get("cve_id"), str):
        raw_cves.append(params["cve_id"])

    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="package.ensure_version",
            summary=f"[DRY-RUN] Validated package.ensure_version for {pkg_list}",
            verified=True,
        )

    only_upgrade = bool(params.get("only_upgrade", True))
    installed = [p for p in pkg_list if _is_pkg_installed(family, p)]
    targets = installed if (only_upgrade and installed) else pkg_list
    if only_upgrade and not installed and family not in ("windows", "openbsd"):
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="package.ensure_version",
            summary=f"Package(s) {pkg_list} not installed on {family}; NOT_APPLICABLE",
            verified=True,
            state_hint="NOT_APPLICABLE",
        )

    def _needs_dpkg_repair(res_proc: subprocess.CompletedProcess[str]) -> bool:
        combined = f"{res_proc.stdout or ''}\n{res_proc.stderr or ''}".lower()
        return (
            "dpkg was interrupted" in combined
            or "dpkg --configure -a" in combined
            or "sub-process /usr/bin/dpkg returned an error code" in combined
        )

    global _LAST_APT_UPDATE_TS, _LAST_APK_UPDATE_TS, _LAST_DNF_META_TS

    def _cached_pkg_ver(fam: str, pkg_name: str, *, force_refresh: bool = False) -> str | None:
        now_m = time.monotonic()
        key = (fam, pkg_name)
        if not force_refresh:
            hit = _PKG_VERSION_CACHE.get(key)
            if hit is not None and (now_m - hit[0]) < _PKG_VERSION_CACHE_TTL_SEC:
                return hit[1]
        v = _get_pkg_installed_version(fam, pkg_name)
        _PKG_VERSION_CACHE[key] = (now_m, v)
        return v

    try:
        pre_versions = {p: _cached_pkg_ver(family, p, force_refresh=True) for p in targets}
        codep_added: list[str] = []
        pre_eval_pkgs = (
            [p for p in targets if p in set(min_ver_pkgs)]
            if (min_version and min_ver_pkgs)
            else (list(targets) if min_version else [])
        )
        min_pre_satisfied = bool(
            min_version
            and pre_eval_pkgs
            and all(pre_versions.get(p) and _pkg_version_ge(family, pre_versions[p], min_version) for p in pre_eval_pkgs)
        )
        if min_pre_satisfied:
            ver_desc = ", ".join(f"{p}={pre_versions[p]}" for p in pre_eval_pkgs)
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="package.ensure_version",
                summary=f"Verified {ver_desc} already >= {min_version} on {family} -> REMEDIATION_VERIFIED",
                verified=True,
                state_hint="REMEDIATION_VERIFIED",
                min_version_verified=True,
            )

        now_mono = time.monotonic()
        pending_upgrade = (
            list(targets)
            if (min_version and pre_eval_pkgs and not min_pre_satisfied)
            else [
                p for p in targets
                if (family, p) not in _RECENT_PKG_UPGRADE_TS
                or (now_mono - _RECENT_PKG_UPGRADE_TS[(family, p)]) >= _PKG_UPGRADE_COOLDOWN_SEC
            ]
        )

        if pending_upgrade:
            eol_hit = _EOL_DEAD_REPO_FAMILIES.get(family)
            if eol_hit is not None and (now_mono - eol_hit[0]) < _EOL_DEAD_REPO_TTL_SEC:
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="package.ensure_version",
                    summary=f"UNSUPPORTED: Upstream OS package repository is EOL/unreachable on {family} (circuit-breaker active)",
                    state_hint="UNSUPPORTED",
                    error="EOL_UPSTREAM_REPO_UNAVAILABLE",
                )
            extra_env: dict[str, str] | None = None
            if family in ("ubuntu", "debian"):
                extra_env = {
                    "DEBIAN_FRONTEND": "noninteractive",
                    "NEEDRESTART_MODE": "l",
                    "NEEDRESTART_SUSPEND": "1",
                }
                if _LAST_APT_UPDATE_TS <= 0.0 or (now_mono - _LAST_APT_UPDATE_TS) >= _APT_UPDATE_COOLDOWN_SEC:
                    upd_argv = [
                        "apt-get",
                        "-o", "DPkg::Lock::Timeout=30",
                        "-o", "APT::Update::Post-Invoke-Success::=",
                        "-o", "Acquire::Languages=none",
                        "update", "-qq",
                    ]
                    upd = _run_argv(upd_argv, timeout=120, extra_env=extra_env)
                    if upd.returncode != 0 and _needs_dpkg_repair(upd):
                        _run_argv(
                            ["dpkg", "--configure", "-a", "--force-confdef", "--force-confold"],
                            timeout=180,
                            extra_env=extra_env,
                        )
                        upd = _run_argv(upd_argv, timeout=120, extra_env=extra_env)
                    if upd.returncode != 0:
                        upd_err = (upd.stderr or upd.stdout or f"rc={upd.returncode}")[-500:]
                        if is_eol_dead_repo_output(upd_err):
                            _EOL_DEAD_REPO_FAMILIES[family] = (time.monotonic(), upd_err[:200])
                            return PrimitiveExecutionResult(
                                ok=False,
                                primitive_type="package.ensure_version",
                                summary=f"UNSUPPORTED: Upstream apt repository is EOL/unreachable on {family}",
                                state_hint="UNSUPPORTED",
                                error="EOL_UPSTREAM_REPO_UNAVAILABLE",
                            )
                        return PrimitiveExecutionResult(
                            ok=False,
                            primitive_type="package.ensure_version",
                            summary="apt-get update failed before package upgrade",
                            error=upd_err,
                        )
                    _LAST_APT_UPDATE_TS = time.monotonic()
                argv = ["apt-get", "-o", "DPkg::Lock::Timeout=30", "install", "--only-upgrade", "-y", *pending_upgrade]
            elif family == "rhel":
                mgr = shutil.which("dnf") or "yum"
                # Co-upgrade OpenSSL ABI consumers (openssh/curl) atomically so sshd never breaks with OpenSSL version mismatch
                if any(str(p).strip().lower() in ("openssl", "openssl-libs", "openssl11-libs") for p in pending_upgrade):
                    for codep in ("openssh", "openssh-server", "openssh-clients", "curl", "libcurl"):
                        if codep not in pending_upgrade:
                            chk_cd = _run_argv(["rpm", "-q", codep], timeout=10)
                            if chk_cd.returncode == 0:
                                if codep not in pre_versions:
                                    pre_versions[codep] = _cached_pkg_ver(family, codep, force_refresh=True)
                                pending_upgrade.append(codep)
                                codep_added.append(codep)
                if _LAST_DNF_META_TS > 0.0 and (now_mono - _LAST_DNF_META_TS) < _DNF_META_COOLDOWN_SEC:
                    argv = [mgr, "--setopt=metadata_expire=3600", "upgrade", "-y", *pending_upgrade]
                else:
                    argv = [mgr, "upgrade", "-y", *pending_upgrade]
            elif family == "suse":
                argv = ["zypper", "--non-interactive", "update", *pending_upgrade]
            elif family == "alpine":
                if _LAST_APK_UPDATE_TS <= 0.0 or (now_mono - _LAST_APK_UPDATE_TS) >= _APK_UPDATE_COOLDOWN_SEC:
                    upd = _run_argv(["apk", "update", "-q"], timeout=120)
                    if upd.returncode != 0:
                        upd_err = (upd.stderr or upd.stdout or f"rc={upd.returncode}")[-500:]
                        if is_eol_dead_repo_output(upd_err):
                            _EOL_DEAD_REPO_FAMILIES[family] = (time.monotonic(), upd_err[:200])
                            return PrimitiveExecutionResult(
                                ok=False,
                                primitive_type="package.ensure_version",
                                summary=f"UNSUPPORTED: Upstream apk repository is EOL/unreachable on {family}",
                                state_hint="UNSUPPORTED",
                                error="EOL_UPSTREAM_REPO_UNAVAILABLE",
                            )
                        return PrimitiveExecutionResult(
                            ok=False,
                            primitive_type="package.ensure_version",
                            summary="apk update failed before package upgrade",
                            error=upd_err,
                        )
                    _LAST_APK_UPDATE_TS = time.monotonic()
                argv = ["apk", "upgrade", "--no-cache", *pending_upgrade]
            elif family == "arch":
                argv = ["pacman", "-S", "--noconfirm", *pending_upgrade]
            elif family == "freebsd":
                argv = ["pkg", "upgrade", "-y", *pending_upgrade]
            else:
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="package.ensure_version",
                    summary=f"Unsupported package manager on family={family}",
                    error="UNSUPPORTED_PKG_MANAGER",
                )
            proc = _run_argv(argv, timeout=300, extra_env=extra_env)
            if proc.returncode != 0 and family in ("ubuntu", "debian") and _needs_dpkg_repair(proc):
                _run_argv(
                    ["dpkg", "--configure", "-a", "--force-confdef", "--force-confold"],
                    timeout=180,
                    extra_env=extra_env,
                )
                proc = _run_argv(argv, timeout=300, extra_env=extra_env)
            if proc.returncode != 0:
                proc_err = (proc.stderr or proc.stdout or f"rc={proc.returncode}")[-500:]
                if is_eol_dead_repo_output(proc_err):
                    _EOL_DEAD_REPO_FAMILIES[family] = (time.monotonic(), proc_err[:200])
                    return PrimitiveExecutionResult(
                        ok=False,
                        primitive_type="package.ensure_version",
                        summary=f"UNSUPPORTED: Upstream OS package repository is EOL/unreachable on {family}",
                        state_hint="UNSUPPORTED",
                        error="EOL_UPSTREAM_REPO_UNAVAILABLE",
                    )
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="package.ensure_version",
                    summary=f"Package command failed: {' '.join(argv[:4])}",
                    error=proc_err,
                )
            done_ts = time.monotonic()
            if family == "rhel":
                _LAST_DNF_META_TS = done_ts
            for _up in pending_upgrade:
                _RECENT_PKG_UPGRADE_TS[(family, _up)] = done_ts
                _PKG_VERSION_CACHE.pop((family, _up), None)

        post_versions: dict[str, str | None] = {}
        verified_pkgs: list[str] = []
        for p in targets:
            pv = _cached_pkg_ver(family, p, force_refresh=True)
            if pv:
                verified_pkgs.append(p)
                post_versions[p] = pv
            elif _is_pkg_installed(family, p):
                verified_pkgs.append(p)
                post_versions[p] = ""
        for cp in codep_added:
            if cp not in post_versions:
                cp_pv = _cached_pkg_ver(family, cp, force_refresh=True)
                if cp_pv:
                    post_versions[cp] = cp_pv
        if not verified_pkgs:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="package.ensure_version",
                summary=f"Packages {targets} not installed after upgrade on {family}",
                verified=False,
                error="PACKAGE_NOT_INSTALLED_AFTER_UPGRADE",
            )
        eval_pkgs = (
            [p for p in verified_pkgs if p in set(min_ver_pkgs)]
            if (min_version and min_ver_pkgs)
            else (verified_pkgs if min_version else [])
        )
        rb_candidates = list(verified_pkgs) + [cp for cp in codep_added if cp not in verified_pkgs]
        changed = [p for p in verified_pkgs if post_versions.get(p) and post_versions.get(p) != pre_versions.get(p, "")]
        rb_changed = [p for p in rb_candidates if post_versions.get(p) and post_versions.get(p) != pre_versions.get(p, "")]
        os_pkg_rollbacks: list[dict[str, Any]] = []
        if rb_changed:
            pre_map = {p: str(pre_versions[p]) for p in rb_changed if pre_versions.get(p)}
            if pre_map:
                os_pkg_rollbacks.append({"kind": "os_package", "family": family, "packages": pre_map})
        if min_version and eval_pkgs:
            below = []
            for p in eval_pkgs:
                cur_v = post_versions.get(p) or ""
                if not _pkg_version_ge(family, cur_v, min_version):
                    below.append(f"{p}={cur_v or 'unknown'}<{min_version}")
            if below:
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="package.ensure_version",
                    summary=f"Installed package version(s) below min_version {min_version}: {', '.join(below)}",
                    verified=False,
                    rollback_records=os_pkg_rollbacks,
                    state_hint="FAILED",
                    error="PACKAGE_VERSION_BELOW_MIN",
                )
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="package.ensure_version",
                summary=f"Upgraded and verified packages {eval_pkgs} >= {min_version} on {family}",
                verified=True,
                rollback_records=os_pkg_rollbacks,
                state_hint="REMEDIATION_VERIFIED",
                min_version_verified=True,
            )
        chg_match = _verify_cve_in_distro_changelog(family, verified_pkgs, raw_cves)
        if chg_match:
            matched_pkg, matched_cve = chg_match
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="package.ensure_version",
                summary=(
                    f"Verified {matched_pkg}={post_versions.get(matched_pkg) or 'installed'} "
                    f"via distro security changelog ({matched_cve}) on {family} -> REMEDIATION_VERIFIED"
                ),
                verified=True,
                rollback_records=os_pkg_rollbacks,
                state_hint="REMEDIATION_VERIFIED",
                min_version_verified=True,
            )
        if changed:
            detail = ", ".join(f"{p}={pre_versions.get(p) or 'none'}->{post_versions[p]}" for p in changed)
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="package.ensure_version",
                summary=f"Upgraded packages on {family} ({detail}) without pinned min_version -> REMEDIATION_APPLIED",
                verified=True,
                rollback_records=os_pkg_rollbacks,
                state_hint="REMEDIATION_APPLIED",
                min_version_verified=False,
            )
        detail = ", ".join(f"{p}={post_versions.get(p) or 'unknown'}" for p in verified_pkgs)
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="package.ensure_version",
            summary=f"Packages already at latest repo candidate on {family} ({detail}) with no pinned min_version -> REMEDIATION_ATTEMPTED",
            verified=True,
            state_hint="REMEDIATION_ATTEMPTED",
            min_version_verified=False,
        )
    except Exception as exc:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="package.ensure_version",
            summary=f"Package upgrade exception: {exc}",
            error=str(exc),
        )


def _sshd_supports_include() -> bool:
    """Returns True if installed OpenSSH sshd supports `Include` (>= 8.2), False on legacy OpenSSH 7.x / 8.0-8.1."""
    global _SSHD_SUPPORTS_INCLUDE_CACHE
    if _SSHD_SUPPORTS_INCLUDE_CACHE is not None:
        return _SSHD_SUPPORTS_INCLUDE_CACHE
    sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None)
    if not sshd_bin:
        return True
    try:
        res = _run_argv([sshd_bin, "-V"], timeout=5)
        combined = f"{res.stdout or ''}\n{res.stderr or ''}"
        m = re.search(r"OpenSSH_(\d+)\.(\d+)", combined)
        if m:
            _SSHD_SUPPORTS_INCLUDE_CACHE = (int(m.group(1)), int(m.group(2))) >= (8, 2)
            return _SSHD_SUPPORTS_INCLUDE_CACHE
    except Exception:
        pass
    _SSHD_SUPPORTS_INCLUDE_CACHE = True
    return True


def _strip_fenced_block(text: str, fence_begin: str, fence_end: str) -> str:
    pat = re.compile(
        rf"^[ \t]*{re.escape(fence_begin)}[ \t]*\r?\n.*?^[ \t]*{re.escape(fence_end)}[ \t]*\r?\n?(?:\r?\n)?",
        re.MULTILINE | re.DOTALL,
    )
    return pat.sub("", text)


def _exec_file_install_dropin(
    params: dict[str, Any],
    *,
    dry_run: bool,
    backup_dir: Path,
    root_override: Path | None,
) -> PrimitiveExecutionResult:
    raw_path = str(params.get("path") or "")
    ok_path, norm_path, err = validate_allowed_path(raw_path, ALLOWED_DROPIN_PREFIXES)
    if not ok_path:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.install_dropin",
            summary=err,
            error=err,
        )

    content = str(params.get("content") or "")
    if not content.strip():
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.install_dropin",
            summary="Drop-in content cannot be empty",
            error="EMPTY_DROPIN_CONTENT",
        )

    mode_str = str(params.get("mode") or "0644")
    try:
        mode_int = int(mode_str, 8)
    except ValueError:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.install_dropin",
            summary=f"Invalid file mode: {mode_str}",
            error="INVALID_MODE",
        )

    anchor_root = root_override.resolve() if root_override is not None else Path("/")
    host_dropin = _resolve_host_path(norm_path, root_override)
    if not _check_no_symlink_escape(host_dropin, anchor_root):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.install_dropin",
            summary=f"Symlink escape detected for {norm_path}",
            error="SYMLINK_ESCAPE",
        )

    ensure_inc = params.get("ensure_include")
    if ensure_inc is not None and not isinstance(ensure_inc, dict):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.install_dropin",
            summary="Invalid ensure_include schema",
            error="INVALID_ENSURE_INCLUDE",
        )
    inc_target_logical = ""
    inc_line = ""
    if isinstance(ensure_inc, dict):
        inc_target_logical = str(ensure_inc.get("target") or "")
        inc_line = str(ensure_inc.get("line") or "").strip()
        ok_inc, norm_inc, err_inc = validate_allowed_path(
            inc_target_logical,
            (),
            exact_allowed=ALLOWED_INCLUDE_TARGETS,
        )
        if not ok_inc:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="file.install_dropin",
                summary=err_inc,
                error=err_inc,
            )
        inc_target_logical = norm_inc
        if not inc_line or "\n" in inc_line or "\r" in inc_line:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="file.install_dropin",
                summary="Invalid Include line",
                error="INVALID_INCLUDE_LINE",
            )

    only_if_exists = str(params.get("only_if_exists") or "").strip()
    if only_if_exists:
        ok_ex, norm_ex, err_ex = validate_allowed_path(
            only_if_exists,
            ALLOWED_DROPIN_PREFIXES,
            exact_allowed=ALLOWED_INCLUDE_TARGETS,
        )
        if not ok_ex:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="file.install_dropin",
                summary=err_ex,
                error=err_ex,
            )
        if not _resolve_host_path(norm_ex, root_override).exists():
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="file.install_dropin",
                summary=f"NOT_APPLICABLE: Target config {norm_ex} absent for {norm_path}",
                verified=True,
                state_hint="NOT_APPLICABLE",
            )

    if bool(params.get("only_if_parent_exists")):
        inc_exists = bool(
            inc_target_logical and _resolve_host_path(inc_target_logical, root_override).exists()
        )
        if not host_dropin.parent.is_dir() and not inc_exists:
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="file.install_dropin",
                summary=f"NOT_APPLICABLE: Parent directory missing for {norm_path}",
                verified=True,
                state_hint="NOT_APPLICABLE",
            )

    if norm_path.startswith("/etc/sudoers.d/") and ("." in Path(norm_path).name or "~" in Path(norm_path).name):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.install_dropin",
            summary=f"Rejected invalid sudoers.d drop-in filename containing '.' or '~': {norm_path}",
            error="INVALID_SUDOERS_DROPIN_FILENAME",
        )

    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="file.install_dropin",
            summary=f"[DRY-RUN] Validated file.install_dropin -> {norm_path}",
            verified=True,
        )

    rollback_records: list[dict[str, Any]] = []
    try:
        is_legacy_sshd = (
            norm_path.startswith("/etc/ssh/sshd_config.d/")
            and root_override is None
            and not _sshd_supports_include()
        )
        if is_legacy_sshd:
            # Legacy OpenSSH < 8.2 (e.g. CentOS/RHEL 7 OpenSSH 7.4, Ubuntu 18.04 OpenSSH 7.6, Debian 9/10)
            # does not support `Include /etc/ssh/sshd_config.d/*.conf`. Splice a deterministic fenced block
            # directly at the top of /etc/ssh/sshd_config (before any Match blocks) while preserving orig_mode.
            host_sshd_cfg = _resolve_host_path("/etc/ssh/sshd_config", root_override)
            if not _check_no_symlink_escape(host_sshd_cfg, anchor_root):
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="file.install_dropin",
                    summary="Symlink escape detected for /etc/ssh/sshd_config",
                    error="SYMLINK_ESCAPE",
                )
            if host_sshd_cfg.exists():
                try:
                    cfg_mode = stat.S_IMODE(host_sshd_cfg.stat().st_mode)
                except OSError:
                    cfg_mode = 0o600
                existing = host_sshd_cfg.read_text(encoding="utf-8", errors="ignore")
                fence_begin = f"# BEGIN EXULTIA DROPIN {norm_path}"
                fence_end = f"# END EXULTIA DROPIN {norm_path}"
                cleaned = _strip_fenced_block(existing, fence_begin, fence_end)
                # Strip any stray Include sshd_config.d line that is invalid on OpenSSH < 8.2
                cleaned_lines = [
                    ln for ln in cleaned.splitlines()
                    if not (
                        not ln.lstrip().startswith("#")
                        and re.match(r"^[ \t]*include[ \t]+/etc/ssh/sshd_config\.d/", ln, re.IGNORECASE)
                    )
                ]
                cleaned_body = "\n".join(cleaned_lines).lstrip("\n")
                fenced_text = f"{fence_begin}\n{content.rstrip()}\n{fence_end}\n\n{cleaned_body}\n"
                fd, tmp_cfg = tempfile.mkstemp(prefix=".exultia-sshd-", dir=str(host_sshd_cfg.parent))
                try:
                    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(fenced_text)
                    try:
                        os.chmod(tmp_cfg, cfg_mode)
                    except OSError:
                        pass
                    os.replace(tmp_cfg, host_sshd_cfg)
                except Exception:
                    if os.path.exists(tmp_cfg):
                        try:
                            os.unlink(tmp_cfg)
                        except OSError:
                            pass
                    raise
                rollback_records.append({
                    "kind": "fenced_block",
                    "path": str(host_sshd_cfg),
                    "fence_begin": fence_begin,
                    "fence_end": fence_end,
                    "orig_mode": cfg_mode,
                })
        elif inc_target_logical:
            host_inc = _resolve_host_path(inc_target_logical, root_override)
            if not _check_no_symlink_escape(host_inc, anchor_root):
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="file.install_dropin",
                    summary=f"Symlink escape detected for {inc_target_logical}",
                    error="SYMLINK_ESCAPE",
                )
            if host_inc.exists():
                try:
                    inc_mode = stat.S_IMODE(host_inc.stat().st_mode)
                except OSError:
                    inc_mode = 0o644
                existing = host_inc.read_text(encoding="utf-8", errors="ignore")
                has_inc = any(
                    ln.strip().lower() == inc_line.lower()
                    for ln in existing.splitlines()
                    if not ln.lstrip().startswith("#")
                )
                if not has_inc:
                    new_text = (
                        f"{existing.rstrip()}\n{inc_line}\n"
                        if inc_target_logical in ("/etc/redis/redis.conf", "/etc/valkey/valkey.conf")
                        else f"{inc_line}\n\n{existing}"
                    )
                    rec_inc = _atomic_write_with_backup(
                        host_inc,
                        inc_target_logical,
                        new_text,
                        inc_mode,
                        backup_dir,
                        preserve_existing_attrs=True,
                        dir_mode=0o755,
                    )
                    rollback_records.append(rec_inc)

        effective_content = content
        if norm_path.startswith("/etc/nginx/conf.d/") and root_override is None:
            # Deduplicate nginx http-context singleton directives against nginx.conf & sibling conf.d files
            # so installing a drop-in never causes `nginx: [emerg] "<directive>" directive is duplicate`.
            existing_nginx_directives: set[str] = set()
            scan_files: list[Path] = []
            main_ng = Path("/etc/nginx/nginx.conf")
            if main_ng.is_file():
                scan_files.append(main_ng)
            ng_conf_d = Path("/etc/nginx/conf.d")
            if ng_conf_d.is_dir():
                for sib in ng_conf_d.glob("*.conf"):
                    try:
                        if sib.resolve() != host_dropin.resolve():
                            scan_files.append(sib)
                    except OSError:
                        pass
            for sf in scan_files:
                try:
                    for raw_ln in sf.read_text(encoding="utf-8", errors="ignore").splitlines():
                        s_ln = raw_ln.strip()
                        if not s_ln or s_ln.startswith("#"):
                            continue
                        m_dir = re.match(
                            r"^(server_tokens|client_max_body_size|client_body_buffer_size|large_client_header_buffers|client_body_timeout|client_header_timeout)\b",
                            s_ln,
                        )
                        if m_dir:
                            existing_nginx_directives.add(m_dir.group(1))
                except OSError:
                    pass
            if existing_nginx_directives:
                filtered_lines: list[str] = []
                for ln in content.splitlines():
                    s_ln = ln.strip()
                    m_dir = re.match(
                        r"^(server_tokens|client_max_body_size|client_body_buffer_size|large_client_header_buffers|client_body_timeout|client_header_timeout)\b",
                        s_ln,
                    )
                    if m_dir and m_dir.group(1) in existing_nginx_directives:
                        filtered_lines.append(f"# {s_ln}  # already set in active nginx config")
                    else:
                        filtered_lines.append(ln)
                effective_content = "\n".join(filtered_lines) + "\n"

        if norm_path.startswith("/etc/sudoers.d/") and root_override is None:
            visudo_bin = shutil.which("visudo") or ("/usr/sbin/visudo" if Path("/usr/sbin/visudo").exists() else None)
            if not visudo_bin:
                if rollback_records:
                    rollback_primitives(rollback_records)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="file.install_dropin",
                    summary=f"Refused writing sudoers drop-in without visudo validator present: {norm_path}",
                    error="VISUDO_NOT_FOUND",
                )
            tmp_su_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    newline="\n",
                    prefix="exultia-visudo-",
                    suffix=".tmp",
                    delete=False,
                ) as tf_su:
                    tmp_su_path = Path(tf_su.name)
                    tf_su.write(effective_content)
                try:
                    os.chmod(tmp_su_path, mode_int)
                except OSError:
                    pass
                chk_su = _run_argv([visudo_bin, "-cf", str(tmp_su_path)], timeout=15)
                if chk_su.returncode != 0:
                    if rollback_records:
                        rollback_primitives(rollback_records)
                    return PrimitiveExecutionResult(
                        ok=False,
                        primitive_type="file.install_dropin",
                        summary=f"visudo -cf pre-install check rejected {norm_path}; no live file written",
                        error=(chk_su.stderr or chk_su.stdout or "visudo -cf failed")[-400:],
                    )
            finally:
                if tmp_su_path is not None and tmp_su_path.exists():
                    try:
                        tmp_su_path.unlink()
                    except OSError:
                        pass

        dropin_dir_mode = 0o750 if norm_path.startswith("/etc/sudoers.d/") else 0o755
        rec_drop = _atomic_write_with_backup(
            host_dropin,
            norm_path,
            effective_content,
            mode_int,
            backup_dir,
            dir_mode=dropin_dir_mode,
        )
        rollback_records.append(rec_drop)

        if norm_path.startswith("/etc/nginx/conf.d/") and root_override is None:
            nginx_bin = shutil.which("nginx") or ("/usr/sbin/nginx" if Path("/usr/sbin/nginx").exists() else None)
            if nginx_bin and Path("/etc/nginx/nginx.conf").is_file():
                chk_ng = _run_argv([nginx_bin, "-t"], timeout=15)
                if chk_ng.returncode != 0:
                    rollback_primitives(rollback_records)
                    return PrimitiveExecutionResult(
                        ok=False,
                        primitive_type="file.install_dropin",
                        summary=f"nginx -t rejected configuration; rolled back {norm_path}",
                        error=(chk_ng.stderr or chk_ng.stdout or "nginx -t failed")[-400:],
                    )

        if norm_path.startswith("/etc/sudoers.d/") and root_override is None:
            visudo_bin = shutil.which("visudo") or ("/usr/sbin/visudo" if Path("/usr/sbin/visudo").exists() else None)
            if visudo_bin:
                chk_su_live = _run_argv([visudo_bin, "-cf", str(host_dropin)], timeout=15)
                if chk_su_live.returncode != 0:
                    rollback_primitives(rollback_records)
                    return PrimitiveExecutionResult(
                        ok=False,
                        primitive_type="file.install_dropin",
                        summary=f"visudo -cf rejected configuration; rolled back {norm_path}",
                        error=(chk_su_live.stderr or chk_su_live.stdout or "visudo -cf failed")[-400:],
                    )

        if norm_path.startswith("/etc/ssh/sshd_config.d/") and root_override is None:
            sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None)
            if sshd_bin:
                try:
                    Path("/run/sshd").mkdir(mode=0o755, parents=True, exist_ok=True)
                except OSError:
                    pass
                chk = _run_argv([sshd_bin, "-t"], timeout=15)
                if chk.returncode != 0:
                    rollback_primitives(rollback_records)
                    return PrimitiveExecutionResult(
                        ok=False,
                        primitive_type="file.install_dropin",
                        summary=f"sshd -t rejected configuration; rolled back {norm_path}",
                        error=(chk.stderr or chk.stdout or "sshd -t failed")[-400:],
                    )
                if "LoginGraceTime 0" in content:
                    eff = _run_argv([sshd_bin, "-T"], timeout=15)
                    if eff.returncode == 0 and "logingracetime 0" not in eff.stdout.lower():
                        rollback_primitives(rollback_records)
                        return PrimitiveExecutionResult(
                            ok=False,
                            primitive_type="file.install_dropin",
                            summary="sshd -T did not reflect logingracetime 0; rolled back",
                            error="SSHD_EFFECTIVE_CONFIG_MISMATCH",
                        )

        verified = host_dropin.exists() and host_dropin.stat().st_size > 0
        return PrimitiveExecutionResult(
            ok=verified,
            primitive_type="file.install_dropin",
            summary=f"Atomically installed drop-in {norm_path}",
            verified=verified,
            rollback_records=rollback_records,
        )
    except Exception as exc:
        if rollback_records:
            rollback_primitives(rollback_records)
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.install_dropin",
            summary=f"Drop-in installation failed: {exc}",
            error=str(exc),
        )


def _exec_service_reload(params: dict[str, Any], *, dry_run: bool) -> PrimitiveExecutionResult:
    action = str(params.get("action") or "reload").strip().lower()
    if action not in ("reload", "stop_disable"):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="service.reload",
            summary=f"Unsupported service action: {action}",
            error=f"UNSUPPORTED_SERVICE_ACTION:{action}",
        )
    services = params.get("services") or []
    if isinstance(services, str):
        services = [services]
    if not isinstance(services, list) or not services:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="service.reload",
            summary="No services specified",
            error="EMPTY_SERVICES",
        )
    clean_services = [str(s).strip() for s in services if str(s).strip()]
    for svc in clean_services:
        if svc not in ALLOWED_SERVICES:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="service.reload",
                summary=f"Service not in allowlist: {svc}",
                error=f"DISALLOWED_SERVICE:{svc}",
            )
        if action == "stop_disable" and svc in NON_STOPPABLE_SERVICES:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="service.reload",
                summary=f"Refusing to stop/disable protected core service: {svc}",
                error=f"PROTECTED_SERVICE:{svc}",
            )
    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="service.reload",
            summary=f"[DRY-RUN] Validated service.reload ({action}) for {clean_services}",
            verified=True,
        )

    if action == "stop_disable":
        stopped: list[str] = []
        disabled: list[str] = []
        rb_records: list[dict[str, Any]] = []
        stop_errors: list[str] = []
        has_init = False
        if shutil.which("systemctl"):
            has_init = True
            for svc in clean_services:
                was_active = _run_argv(["systemctl", "is-active", "--quiet", svc], timeout=10).returncode == 0
                was_enabled = _run_argv(["systemctl", "is-enabled", "--quiet", svc], timeout=10).returncode == 0
                if was_active:
                    r_stop = _run_argv(["systemctl", "stop", svc], timeout=20)
                    if r_stop.returncode == 0:
                        stopped.append(svc)
                    else:
                        stop_errors.append(f"{svc}: {(r_stop.stderr or r_stop.stdout or f'rc={r_stop.returncode}').strip()[:160]}")
                if was_enabled:
                    r_dis = _run_argv(["systemctl", "disable", svc], timeout=20)
                    if r_dis.returncode == 0:
                        disabled.append(svc)
                if was_active or was_enabled:
                    rb_records.append({
                        "kind": "service_state",
                        "manager": "systemctl",
                        "service": svc,
                        "was_active": was_active,
                        "was_enabled": was_enabled,
                    })
        elif shutil.which("rc-service"):
            has_init = True
            rc_update_bin = shutil.which("rc-update")
            for svc in clean_services:
                was_active = _run_argv(["rc-service", svc, "status"], timeout=10).returncode == 0
                was_enabled = False
                if rc_update_bin:
                    chk_en = _run_argv([rc_update_bin, "show", "default"], timeout=10)
                    was_enabled = chk_en.returncode == 0 and any(ln.strip().startswith(f"{svc} ") or ln.strip() == svc for ln in chk_en.stdout.splitlines())
                if was_active:
                    r_stop = _run_argv(["rc-service", svc, "stop"], timeout=20)
                    if r_stop.returncode == 0:
                        stopped.append(svc)
                    else:
                        stop_errors.append(f"{svc}: {(r_stop.stderr or r_stop.stdout or f'rc={r_stop.returncode}').strip()[:160]}")
                if was_enabled and rc_update_bin:
                    r_dis = _run_argv([rc_update_bin, "del", svc, "default"], timeout=20)
                    if r_dis.returncode == 0:
                        disabled.append(svc)
                    else:
                        stop_errors.append(f"{svc}: rc-update del failed rc={r_dis.returncode}")
                if was_active or was_enabled:
                    rb_records.append({
                        "kind": "service_state",
                        "manager": "rc-service",
                        "service": svc,
                        "was_active": was_active,
                        "was_enabled": was_enabled,
                    })
        elif shutil.which("service"):
            has_init = True
            for svc in clean_services:
                was_active = _run_argv(["service", svc, "status"], timeout=10).returncode == 0
                if was_active:
                    r_stop = _run_argv(["service", svc, "stop"], timeout=20)
                    if r_stop.returncode == 0:
                        stopped.append(svc)
                        rb_records.append({
                            "kind": "service_state",
                            "manager": "service",
                            "service": svc,
                            "was_active": True,
                            "was_enabled": False,
                        })
                    else:
                        stop_errors.append(f"{svc}: {(r_stop.stderr or r_stop.stdout or f'rc={r_stop.returncode}').strip()[:160]}")
        if not has_init:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="service.reload",
                summary=f"No supported init system available to stop/disable {clean_services}",
                verified=False,
                error="NO_INIT_SYSTEM",
            )
        if stop_errors:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="service.reload",
                summary=f"Failed stopping exposed service(s): {'; '.join(stop_errors)}",
                verified=False,
                rollback_records=rb_records,
                error="SERVICE_STOP_FAILED",
            )
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="service.reload",
            summary=f"Stopped {stopped or ['none']} and disabled {disabled or ['none']} exposed service(s)",
            verified=True,
            rollback_records=rb_records,
            state_hint="MITIGATED" if (stopped or disabled) else None,
        )

    reloaded: list[str] = []
    skipped_inactive: list[str] = []
    errors: list[str] = []
    has_init = False
    if shutil.which("systemctl"):
        has_init = True
        for svc in clean_services:
            chk = _run_argv(["systemctl", "is-active", "--quiet", svc], timeout=10)
            if chk.returncode != 0:
                skipped_inactive.append(svc)
                continue
            res = _run_argv(["systemctl", "reload-or-restart", svc], timeout=20)
            if res.returncode == 0:
                reloaded.append(svc)
            else:
                errors.append(f"{svc}: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:160]}")
    elif shutil.which("rc-service"):
        has_init = True
        for svc in clean_services:
            chk = _run_argv(["rc-service", svc, "status"], timeout=10)
            if chk.returncode != 0:
                skipped_inactive.append(svc)
                continue
            res = _run_argv(["rc-service", svc, "reload"], timeout=20)
            if res.returncode == 0:
                reloaded.append(svc)
            else:
                errors.append(f"{svc}: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:160]}")
    elif shutil.which("service"):
        has_init = True
        for svc in clean_services:
            chk = _run_argv(["service", svc, "status"], timeout=10)
            if chk.returncode != 0:
                skipped_inactive.append(svc)
                continue
            res = _run_argv(["service", svc, "reload"], timeout=20)
            if res.returncode == 0:
                reloaded.append(svc)
            else:
                errors.append(f"{svc}: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:160]}")

    if errors:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="service.reload",
            summary=f"Service reload failed for active unit(s): {'; '.join(errors)}",
            verified=False,
            error="SERVICE_RELOAD_FAILED",
        )

    if not has_init:
        running_matches: list[str] = []
        target_names: set[str] = set()
        for svc in clean_services:
            base = svc.lower().removesuffix(".service").strip()
            if not base:
                continue
            target_names.add(base)
            if base == "ssh":
                target_names.add("sshd")
            elif base == "sshd":
                target_names.add("ssh")
        proc_dir = Path("/proc")
        if proc_dir.is_dir() and target_names:
            for entry in proc_dir.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
                except OSError:
                    continue
                if comm in target_names and comm not in running_matches:
                    running_matches.append(comm)
        if not running_matches:
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="service.reload",
                summary=f"No supported init system and no running process matched {clean_services}; reload not needed",
                verified=True,
                state_hint=None,
            )
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="service.reload",
            summary=f"No supported init system available; matching process(es) still running: {running_matches}",
            verified=False,
            state_hint=None,
        )

    return PrimitiveExecutionResult(
        ok=True,
        primitive_type="service.reload",
        summary=f"Service reload executed (reloaded={reloaded or 'none-active'}, skipped={skipped_inactive or 'none'})",
        verified=True,
    )


def _exec_sysctl_ensure(
    params: dict[str, Any],
    *,
    dry_run: bool,
    backup_dir: Path,
    root_override: Path | None,
) -> PrimitiveExecutionResult:
    kv_map: dict[str, str] = {}
    if isinstance(params.get("params"), dict):
        kv_map = {str(k): str(v) for k, v in params["params"].items()}
    elif isinstance(params.get("settings"), dict):
        kv_map = {str(k): str(v) for k, v in params["settings"].items()}
    elif params.get("key") is not None:
        kv_map = {str(params["key"]): str(params.get("value", ""))}

    if not kv_map:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="sysctl.ensure",
            summary="No sysctl parameters provided",
            error="EMPTY_SYSCTL_PARAMS",
        )

    for key, val in kv_map.items():
        if not SYSCTL_KEY_RE.match(key):
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="sysctl.ensure",
                summary=f"Disallowed sysctl key: {key}",
                error=f"INVALID_SYSCTL_KEY:{key}",
            )
        if not SYSCTL_VAL_RE.match(val):
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="sysctl.ensure",
                summary=f"Disallowed sysctl value for {key}",
                error=f"INVALID_SYSCTL_VAL:{key}",
            )

    dropin_logical = str(
        params.get("dropin_path") or params.get("persist_file") or "/etc/sysctl.d/99-exultia-primitive.conf"
    )
    ok_p, norm_p, err_p = validate_allowed_path(dropin_logical, ("/etc/sysctl.d/",))
    if not ok_p:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="sysctl.ensure",
            summary=err_p,
            error=err_p,
        )

    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="sysctl.ensure",
            summary=f"[DRY-RUN] Validated sysctl.ensure for {list(kv_map.keys())}",
            verified=True,
        )

    rollback_records: list[dict[str, Any]] = []
    anchor_root = root_override.resolve() if root_override is not None else Path("/")
    host_dropin = _resolve_host_path(norm_p, root_override)
    if not _check_no_symlink_escape(host_dropin, anchor_root):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="sysctl.ensure",
            summary=f"Symlink escape detected for {norm_p}",
            error="SYMLINK_ESCAPE",
        )
    lines = ["# Exultia Typed Sysctl Control"] + [f"{k} = {v}" for k, v in kv_map.items()]
    rollback_records.append(
        _atomic_write_with_backup(host_dropin, norm_p, "\n".join(lines) + "\n", 0o644, backup_dir)
    )

    if root_override is None and shutil.which("sysctl"):
        for k, v in kv_map.items():
            prev_proc = _run_argv(["sysctl", "-n", k], timeout=10)
            prev_val = prev_proc.stdout.strip() if prev_proc.returncode == 0 else None
            set_proc = _run_argv(["sysctl", "-w", f"{k}={v}"], timeout=10)
            if set_proc.returncode != 0:
                rollback_primitives(rollback_records)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="sysctl.ensure",
                    summary=f"sysctl -w failed for {k}",
                    error=(set_proc.stderr or set_proc.stdout)[-300:],
                )
            if prev_val is not None:
                rollback_records.append({"kind": "sysctl", "key": k, "prev_val": prev_val})
            chk_proc = _run_argv(["sysctl", "-n", k], timeout=10)
            if chk_proc.returncode != 0 or chk_proc.stdout.strip() != v:
                rollback_primitives(rollback_records)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="sysctl.ensure",
                    summary=f"sysctl read-back mismatch for {k}",
                    error="SYSCTL_VERIFY_MISMATCH",
                )

    return PrimitiveExecutionResult(
        ok=True,
        primitive_type="sysctl.ensure",
        summary=f"Enforced and verified sysctl keys {list(kv_map.keys())}",
        verified=True,
        rollback_records=rollback_records,
    )


def _parse_firewall_rule_spec(params: dict[str, Any]) -> tuple[str, dict[str, Any] | None, str]:
    """
    Strictly validates firewall.ensure_rule parameters.
    Returns (rule_kind, spec_dict, error_code).
    Fail-closed: NEVER silently falls back to an unrelated rule template.
    """
    raw_rule = str(params.get("rule") or params.get("rule_kind") or "").strip()
    raw_args = params.get("rule_args")
    if isinstance(raw_args, list):
        tokens = [str(t).strip().strip('"').strip("'") for t in raw_args if str(t).strip()]
    elif isinstance(raw_args, str) and raw_args.strip():
        tokens = [t.strip().strip('"').strip("'") for t in raw_args.split() if t.strip()]
    else:
        tokens = []

    # 1. Explicit IPv4 TCP SYN options raw prerouting drop
    if raw_rule == "ipv4_syn_options_drop" or (not raw_rule and any(t == "hdrlength" for t in tokens)):
        return ("ipv4_syn_options_drop", {"family": "ip", "non_loopback": False}, "")

    # 2. Legacy named template for CUPS UDP 631
    if raw_rule == "udp_631_drop":
        return ("udp_631_drop", {"family": "inet", "proto": "udp", "port": 631, "non_loopback": False}, "")

    # 3. Strict structured port-drop grammar:
    #    [proto, "dport", port, "drop"]
    #    ["iifname", "!=", "lo", proto, "dport", port, "drop"]
    if not raw_rule or raw_rule == "port_drop":
        non_loopback = False
        body = tokens
        if len(tokens) == 7 and tokens[0] == "iifname" and tokens[1] == "!=" and tokens[2] == "lo":
            non_loopback = True
            body = tokens[3:]
        if len(body) == 4 and body[0] in ("tcp", "udp") and body[1] == "dport" and body[3] == "drop" and body[2].isdigit():
            port = int(body[2])
            if 1 <= port <= 65535:
                if port == 22:
                    return ("", None, "SSH_PORT_22_LOCKOUT_BLOCKED")
                proto = body[0]
                label = "udp_631_drop" if (proto == "udp" and port == 631 and not non_loopback) else f"{'ext_' if non_loopback else ''}{proto}_{port}_drop"
                return (label, {"family": "inet", "proto": proto, "port": port, "non_loopback": non_loopback}, "")

    return ("", None, "UNSUPPORTED_FIREWALL_RULE")


def _exec_firewall_ensure_rule(params: dict[str, Any], *, dry_run: bool) -> PrimitiveExecutionResult:
    if platform.system().lower() != "linux":
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="firewall.ensure_rule",
            summary=f"Linux netfilter primitive skipped on {platform.system()}",
            verified=True,
            state_hint="NOT_APPLICABLE",
        )
    table = str(params.get("table") or "exultia_tcp_guard").strip()
    chain = str(params.get("chain") or "prerouting").strip()
    if not TABLE_NAME_RE.match(table) or not TABLE_NAME_RE.match(chain):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="firewall.ensure_rule",
            summary="Invalid firewall table or chain identifier",
            error="INVALID_FIREWALL_IDENTIFIER",
        )

    rule_kind, spec, parse_err = _parse_firewall_rule_spec(params)
    if parse_err or not spec:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="firewall.ensure_rule",
            summary=f"Unsupported or unsafe firewall rule parameters ({parse_err})",
            error=parse_err or "UNSUPPORTED_FIREWALL_RULE",
        )

    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="firewall.ensure_rule",
            summary=f"[DRY-RUN] Validated firewall.ensure_rule {rule_kind} ({table})",
            verified=True,
        )

    nft_bin = shutil.which("nft")
    if nft_bin:
        if rule_kind == "ipv4_syn_options_drop":
            family = "ip"
            hook_type = "filter hook prerouting priority -300"
            expr_argv = ["ip", "hdrlength", ">", "5", "tcp", "flags", "&", "(syn|ack)", "==", "syn", "drop"]
            def _rule_present(text: str) -> bool:
                return "hdrlength > 5" in text
        else:
            family = "inet"
            proto = str(spec["proto"])
            port = int(spec["port"])
            non_loopback = bool(spec["non_loopback"])
            hook_type = "filter hook input priority 0"
            if non_loopback:
                expr_argv = ["iifname", "!=", "lo", proto, "dport", str(port), "drop"]
                def _rule_present(text: str) -> bool:
                    return any(
                        (f"{proto} dport {port} drop" in line and ('iifname != "lo"' in line or "iifname != lo" in line))
                        for line in text.splitlines()
                    )
            else:
                expr_argv = [proto, "dport", str(port), "drop"]
                def _rule_present(text: str) -> bool:
                    return f"{proto} dport {port} drop" in text

        tbl_existed = _run_argv([nft_bin, "-n", "list", "table", family, table], timeout=10).returncode == 0
        r1 = _run_argv([nft_bin, "add", "table", family, table], timeout=15)
        r2 = _run_argv([nft_bin, "add", "chain", family, table, chain, f"{{ type {hook_type}; policy accept; }}"], timeout=15)
        if r1.returncode != 0 or r2.returncode != 0:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="firewall.ensure_rule",
                summary="Failed to create nftables table/chain",
                error=(r2.stderr or r1.stderr)[-300:],
            )
        cur = _run_argv([nft_bin, "-n", "list", "chain", family, table, chain], timeout=15)
        added_rule_now = False
        if not _rule_present(cur.stdout):
            r3 = _run_argv([nft_bin, "add", "rule", family, table, chain, *expr_argv], timeout=15)
            if r3.returncode != 0:
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="firewall.ensure_rule",
                    summary="Failed to add nftables rule",
                    error=r3.stderr[-300:],
                )
            added_rule_now = True
        added_handle: str | None = None
        if added_rule_now:
            handled = _run_argv([nft_bin, "-a", "-n", "list", "chain", family, table, chain], timeout=15)
            if handled.returncode == 0:
                for hline in handled.stdout.splitlines():
                    if _rule_present(hline):
                        m_h = re.search(r"#\s*handle\s+(\d+)\b", hline)
                        if m_h:
                            added_handle = m_h.group(1)
        chk = _run_argv([nft_bin, "-n", "list", "table", family, table], timeout=15)
        verified = chk.returncode == 0 and _rule_present(chk.stdout)
        return PrimitiveExecutionResult(
            ok=verified,
            primitive_type="firewall.ensure_rule",
            summary=f"Enforced nftables rule {rule_kind} in {family} {table}",
            verified=verified,
            rollback_records=[{
                "kind": "nft_rule",
                "family": family,
                "table": table,
                "chain": chain,
                "handle": added_handle,
                "added_rule": added_rule_now,
                "table_created": not tbl_existed,
            }],
            state_hint="MITIGATED" if verified else None,
        )

    ipt_bin = shutil.which("iptables")
    if ipt_bin:
        if rule_kind == "ipv4_syn_options_drop":
            chk_args = [
                "-t", "raw", "-C", "PREROUTING",
                "-p", "tcp", "--tcp-flags", "SYN,ACK", "SYN",
                "-m", "u32", "--u32", "0>>24&0x0f=6:15", "-j", "DROP",
            ]
            add_args = [
                "-t", "raw", "-A", "PREROUTING",
                "-p", "tcp", "--tcp-flags", "SYN,ACK", "SYN",
                "-m", "u32", "--u32", "0>>24&0x0f=6:15", "-j", "DROP",
            ]
            del_args = [
                "-t", "raw", "-D", "PREROUTING",
                "-p", "tcp", "--tcp-flags", "SYN,ACK", "SYN",
                "-m", "u32", "--u32", "0>>24&0x0f=6:15", "-j", "DROP",
            ]
            kind_tag = "iptables_raw"
        else:
            proto = str(spec["proto"])
            port = int(spec["port"])
            lo_args = ["!", "-i", "lo"] if spec.get("non_loopback") else []
            chk_args = ["-t", "filter", "-C", "INPUT", *lo_args, "-p", proto, "--dport", str(port), "-j", "DROP"]
            add_args = ["-t", "filter", "-I", "INPUT", *lo_args, "-p", proto, "--dport", str(port), "-j", "DROP"]
            del_args = ["-t", "filter", "-D", "INPUT", *lo_args, "-p", proto, "--dport", str(port), "-j", "DROP"]
            kind_tag = "iptables_filter"
        already = _run_argv([ipt_bin, *chk_args], timeout=15).returncode == 0
        if not already:
            r_add = _run_argv([ipt_bin, *add_args], timeout=15)
            if r_add.returncode != 0:
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="firewall.ensure_rule",
                    summary="Failed to add iptables rule",
                    error=(r_add.stderr or r_add.stdout)[-300:],
                )
        chk_post = _run_argv([ipt_bin, *chk_args], timeout=15)
        verified = chk_post.returncode == 0
        return PrimitiveExecutionResult(
            ok=verified,
            primitive_type="firewall.ensure_rule",
            summary=f"Enforced iptables rule {rule_kind} ({kind_tag})",
            verified=verified,
            rollback_records=[] if already else [{"kind": kind_tag, "del_args": del_args}],
            state_hint="MITIGATED" if verified else None,
        )

    return PrimitiveExecutionResult(
        ok=False,
        primitive_type="firewall.ensure_rule",
        summary="Neither nft nor iptables binary available for typed firewall primitive",
        error="FIREWALL_BINARY_NOT_FOUND",
    )


def _exec_file_disable_service_entries(
    params: dict[str, Any],
    *,
    dry_run: bool,
    backup_dir: Path,
    root_override: Path | None,
) -> PrimitiveExecutionResult:
    """
    Strictly allowlisted zero-shell config neutralizer for legacy inetd/xinetd/cups-browsed
    service exposure (atomic backup + full rollback via rollback_primitives).
    """
    raw_path = str(params.get("path") or "").strip()
    mode = str(params.get("mode") or "").strip().lower()
    if raw_path not in ALLOWED_DISABLE_ENTRY_FILES:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.disable_service_entries",
            summary=f"Path not in disable-entries allowlist: {raw_path}",
            error="DISALLOWED_PATH",
        )
    if mode not in ("inetd_comment", "xinetd_disable", "cups_disable_browse"):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="file.disable_service_entries",
            summary=f"Unsupported disable-entries mode: {mode}",
            error=f"UNSUPPORTED_DISABLE_MODE:{mode}",
        )

    clean_entries: list[str] = []
    if mode == "inetd_comment":
        raw_entries = params.get("entries") or []
        if isinstance(raw_entries, str):
            raw_entries = [raw_entries]
        if not isinstance(raw_entries, list) or not raw_entries:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="file.disable_service_entries",
                summary="inetd_comment requires non-empty entries list",
                error="EMPTY_ENTRIES",
            )
        for ent in raw_entries:
            s = str(ent).strip().lower()
            if not INETD_ENTRY_RE.match(s):
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="file.disable_service_entries",
                    summary=f"Invalid inetd service entry identifier: {ent}",
                    error="INVALID_ENTRY_IDENTIFIER",
                )
            clean_entries.append(s)

    target = _resolve_host_path(raw_path, root_override)
    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="file.disable_service_entries",
            summary=f"[DRY-RUN] Validated file.disable_service_entries ({mode}) on {raw_path}",
            verified=True,
        )

    if not target.is_file():
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="file.disable_service_entries",
            summary=f"Target {raw_path} not present on host (no exposed entries)",
            verified=True,
        )

    orig_bytes = target.read_bytes()
    orig_text = orig_bytes.decode("utf-8", errors="replace")
    lines = orig_text.splitlines(keepends=True)
    changed = False
    out_lines: list[str] = []

    if mode == "inetd_comment":
        entry_set = set(clean_entries)
        for ln in lines:
            stripped = ln.lstrip()
            if stripped and not stripped.startswith("#"):
                tok = stripped.split(None, 1)[0].lower()
                if tok in entry_set:
                    out_lines.append(f"# exultia-disabled: {ln}")
                    changed = True
                    continue
            out_lines.append(ln)
    elif mode == "xinetd_disable":
        found_disable = False
        for ln in lines:
            if re.match(r"^[ \t]*disable[ \t]*=", ln):
                found_disable = True
                if not re.match(r"^[ \t]*disable[ \t]*=[ \t]*yes\b", ln, flags=re.IGNORECASE):
                    out_lines.append("\tdisable = yes\n")
                    changed = True
                    continue
            out_lines.append(ln)
        if not found_disable:
            patched_insert: list[str] = []
            inserted = False
            for ln in out_lines:
                patched_insert.append(ln)
                if not inserted and "{" in ln:
                    patched_insert.append("\tdisable = yes\n")
                    inserted = True
                    changed = True
            out_lines = patched_insert
    elif mode == "cups_disable_browse":
        found_browse = False
        for ln in lines:
            if re.match(r"^[ \t]*BrowseRemoteProtocols\b", ln):
                found_browse = True
                if ln.strip() != "BrowseRemoteProtocols none":
                    out_lines.append("BrowseRemoteProtocols none\n")
                    changed = True
                    continue
            out_lines.append(ln)
        if not found_browse:
            if out_lines and not out_lines[-1].endswith("\n"):
                out_lines[-1] = out_lines[-1] + "\n"
            out_lines.append("BrowseRemoteProtocols none\n")
            changed = True

    if not changed:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="file.disable_service_entries",
            summary=f"No active exposed entries found in {raw_path} (already hardened)",
            verified=True,
        )

    new_text = "".join(out_lines)
    st = target.stat()
    backup_dir.mkdir(parents=True, exist_ok=True)
    bak_name = f"bak_{hashlib.sha256(str(target).encode('utf-8')).hexdigest()[:12]}_{int(time.time() * 1000)}.orig"
    bak_path = backup_dir / bak_name
    bak_path.write_bytes(orig_bytes)

    fd, tmp_name = tempfile.mkstemp(prefix=".exultia-dis-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(new_text.encode("utf-8"))
        try:
            os.chmod(tmp_name, st.st_mode & 0o7777)
        except OSError:
            pass
        if hasattr(os, "chown"):
            try:
                os.chown(tmp_name, st.st_uid, st.st_gid)
            except OSError:
                pass
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise

    # Post-write verification
    after_text = target.read_text(encoding="utf-8", errors="replace")
    verified = True
    if mode == "inetd_comment":
        entry_set = set(clean_entries)
        for ln in after_text.splitlines():
            s = ln.lstrip()
            if s and not s.startswith("#") and s.split(None, 1)[0].lower() in entry_set:
                verified = False
                break
    elif mode == "xinetd_disable":
        verified = bool(re.search(r"^[ \t]*disable[ \t]*=[ \t]*yes\b", after_text, flags=re.MULTILINE | re.IGNORECASE))
    elif mode == "cups_disable_browse":
        verified = bool(re.search(r"^[ \t]*BrowseRemoteProtocols[ \t]+none\b", after_text, flags=re.MULTILINE))

    rb = [{
        "kind": "file",
        "path": str(target),
        "existed": True,
        "backup_path": str(bak_path),
        "orig_mode": st.st_mode & 0o7777,
        "orig_uid": st.st_uid,
        "orig_gid": st.st_gid,
    }]
    return PrimitiveExecutionResult(
        ok=verified,
        primitive_type="file.disable_service_entries",
        summary=f"Neutralized exposed service entries ({mode}) in {raw_path}",
        verified=verified,
        rollback_records=rb,
        state_hint="MITIGATED" if verified else None,
        error="" if verified else "POST_WRITE_VERIFY_FAILED",
    )

def _exec_registry_ensure_value(params: dict[str, Any], *, dry_run: bool) -> PrimitiveExecutionResult:
    if platform.system().lower() != "windows":
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="registry.ensure_value",
            summary=f"Windows registry primitive skipped on {platform.system()}",
            verified=True,
            state_hint="NOT_APPLICABLE",
        )
    raw_subkey = str(params.get("subkey") or params.get("path") or "").strip()
    hive_name = "HKLM"
    up_raw = raw_subkey.upper()
    if up_raw.startswith("HKLM:\\"):
        subkey = raw_subkey[6:].lstrip("\\")
    elif up_raw.startswith("HKLM\\"):
        subkey = raw_subkey[5:].lstrip("\\")
    elif up_raw.startswith("HKCU:\\"):
        hive_name = "HKCU"
        subkey = raw_subkey[6:].lstrip("\\")
    elif up_raw.startswith("HKCU\\"):
        hive_name = "HKCU"
        subkey = raw_subkey[5:].lstrip("\\")
    else:
        subkey = raw_subkey.lstrip("\\")

    name = str(params.get("name") or "").strip()
    val_type_raw = str(params.get("value_type") or "REG_DWORD").strip().upper()
    val_type_map = {
        "DWORD": "REG_DWORD",
        "REG_DWORD": "REG_DWORD",
        "QWORD": "REG_QWORD",
        "REG_QWORD": "REG_QWORD",
        "STRING": "REG_SZ",
        "SZ": "REG_SZ",
        "REG_SZ": "REG_SZ",
        "EXPANDSTRING": "REG_EXPAND_SZ",
        "REG_EXPAND_SZ": "REG_EXPAND_SZ",
    }
    val_type = val_type_map.get(val_type_raw, val_type_raw)
    value = params.get("value")
    if not any(subkey.upper().startswith(p.upper()) for p in ALLOWED_REGISTRY_PREFIXES):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="registry.ensure_value",
            summary=f"Disallowed registry path: {subkey}",
            error="DISALLOWED_REGISTRY_PATH",
        )
    if not name or not re.match(r"^[A-Za-z0-9_.-]{1,64}$", name):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="registry.ensure_value",
            summary="Invalid registry value name",
            error="INVALID_REGISTRY_NAME",
        )
    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="registry.ensure_value",
            summary=f"[DRY-RUN] Validated {hive_name}\\{subkey}\\{name}={value}",
            verified=True,
        )

    try:
        import winreg
    except ImportError:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="registry.ensure_value",
            summary="winreg unavailable",
            error="WINREG_UNAVAILABLE",
        )

    hive_const = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    if val_type == "REG_DWORD":
        reg_type = winreg.REG_DWORD
    elif val_type == "REG_QWORD":
        reg_type = getattr(winreg, "REG_QWORD", winreg.REG_DWORD)
    elif val_type == "REG_EXPAND_SZ":
        reg_type = winreg.REG_EXPAND_SZ
    else:
        reg_type = winreg.REG_SZ

    prev_exists = False
    prev_val = None
    prev_type = None
    try:
        with winreg.CreateKeyEx(hive_const, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            try:
                prev_val, prev_type = winreg.QueryValueEx(key, name)
                prev_exists = True
            except FileNotFoundError:
                prev_exists = False
            typed_val = int(value) if val_type in ("REG_DWORD", "REG_QWORD") else str(value)
            winreg.SetValueEx(key, name, 0, reg_type, typed_val)
            actual, _ = winreg.QueryValueEx(key, name)
            verified = actual == typed_val
            return PrimitiveExecutionResult(
                ok=verified,
                primitive_type="registry.ensure_value",
                summary=f"Set and verified {hive_name}\\{subkey}\\{name}",
                verified=verified,
                rollback_records=[{
                    "kind": "registry",
                    "hive": hive_name,
                    "subkey": subkey,
                    "name": name,
                    "prev_exists": prev_exists,
                    "prev_val": prev_val,
                    "prev_type": prev_type,
                }],
            )
    except Exception as exc:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="registry.ensure_value",
            summary=f"Registry write failed: {exc}",
            error=str(exc),
        )


def _exec_kernel_verify_running_version(params: dict[str, Any] | None = None) -> PrimitiveExecutionResult:
    if platform.system().lower() != "linux":
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="kernel.verify_running_version",
            summary=f"Non-Linux host ({platform.system()})",
            verified=True,
            state_hint="NOT_APPLICABLE",
        )
    running = platform.release().strip()
    family = _detect_distro_family()
    codename = _detect_distro_codename()
    p_dict = params if isinstance(params, dict) else {}
    min_version, min_ver_pkgs = _resolve_min_version_for_host(p_dict, family, codename)
    if min_ver_pkgs and running:
        flavor_tags = (
            "azure", "aws", "gcp", "gke", "oem", "raspi", "oracle", "kvm",
            "lowlatency", "generic", "xilinx", "nvidia", "intel", "iotg",
            "ibm", "bluefield", "starfive", "tegra", "mtk", "qcom",
            "realtime", "hwe", "virtual", "cloud", "fips",
        )
        pkg_flavors = {tag for pkg in min_ver_pkgs for tag in flavor_tags if f"-{tag}" in pkg.lower()}
        if pkg_flavors and not any(f"-{tag}" in running.lower() for tag in pkg_flavors):
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="kernel.verify_running_version",
                summary=f"NOT_APPLICABLE: advisory targets kernel flavors {sorted(pkg_flavors)}, host running {running}",
                verified=True,
                state_hint="NOT_APPLICABLE",
            )
    if min_version and not VERSION_RE.match(min_version):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="kernel.verify_running_version",
            summary=f"Rejected invalid min_version: {min_version}",
            verified=False,
            state_hint="FAILED",
            error="INVALID_MIN_VERSION",
        )
    installed_versions: list[str] = []
    if family in ("ubuntu", "debian") and shutil.which("dpkg-query"):
        p = _run_argv(["dpkg-query", "-W", "-f=${Status}\t${Package}\n", "linux-image-*"], timeout=15)
        for ln in p.stdout.splitlines():
            if "install ok installed\tlinux-image-" in ln:
                pkg = ln.split("\t", 1)[1].strip()
                ver = pkg.replace("linux-image-", "", 1).strip()
                if ver and ver not in ("generic", "amd64", "arm64", "virtual", "cloud-amd64"):
                    installed_versions.append(ver)
    elif family in ("rhel", "suse") and shutil.which("rpm"):
        pkg_q = "kernel-default" if family == "suse" else "kernel-core"
        p = _run_argv(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}.%{ARCH}\n", pkg_q], timeout=15)
        if p.returncode != 0 and family == "rhel":
            p = _run_argv(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}.%{ARCH}\n", "kernel"], timeout=15)
        for ln in p.stdout.splitlines():
            v = ln.strip()
            if v and "not installed" not in v.lower():
                installed_versions.append(v)
    elif family == "alpine" and shutil.which("apk"):
        p = _run_argv(["apk", "info", "-e", "-v", "linux-lts"], timeout=15)
        for ln in p.stdout.splitlines():
            v = ln.strip()
            if v.startswith("linux-lts-"):
                installed_versions.append(v[len("linux-lts-"):])
    elif family == "arch" and shutil.which("pacman"):
        p = _run_argv(["pacman", "-Q", "linux"], timeout=15)
        parts = p.stdout.strip().split()
        if p.returncode == 0 and len(parts) >= 2:
            installed_versions.append(parts[1])
    else:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="kernel.verify_running_version",
            summary=f"UNSUPPORTED: Cannot query installed kernel version on distro family={family}",
            verified=False,
            state_hint="UNSUPPORTED",
            error="UNSUPPORTED_KERNEL_VERIFY_DISTRO",
        )

    if not installed_versions:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="kernel.verify_running_version",
            summary=f"INSUFFICIENT_EVIDENCE: No installed kernel package found on family={family} (running={running})",
            verified=False,
            state_hint="INSUFFICIENT_EVIDENCE",
            error="NO_INSTALLED_KERNEL_FOUND",
        )

    installed_latest = installed_versions[0]
    for cand in installed_versions[1:]:
        if _pkg_version_ge(family, cand, installed_latest) and not _pkg_version_ge(family, installed_latest, cand):
            installed_latest = cand

    up_to_date = (running == installed_latest) or _pkg_version_ge(family, running, installed_latest)
    if not up_to_date:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="kernel.verify_running_version",
            summary=f"Running kernel={running}, latest installed={installed_latest} -> PENDING_REBOOT",
            verified=True,
            state_hint="PENDING_REBOOT",
            min_version_verified=False,
        )
    if min_version:
        if family in ("ubuntu", "debian"):
            running_pkg_ver = _get_pkg_installed_version(family, f"linux-image-{running}")
            if running_pkg_ver:
                meets_min = _pkg_version_ge(family, running_pkg_ver, min_version)
            else:
                # Strip distro kernel flavor suffix (e.g. '6.8.0-1-generic' -> '6.8.0-1')
                # so dpkg --compare-versions never treats '-generic' as Debian revision over '-1'.
                stripped_running = re.sub(
                    r"-(?:generic|lowlatency|aws|azure|gcp|gke|oem|raspi|oracle|kvm|cloud|amd64|arm64|virtual|hwe|fips|realtime|xilinx|nvidia|intel|iotg|ibm|bluefield|starfive|tegra|mtk|qcom).*$",
                    "",
                    running,
                    flags=re.IGNORECASE,
                )
                # Also guard 4-part kernel release (6.8.0-45) against 5-part upload rev (6.8.0-45.46)
                if re.fullmatch(r"\d+\.\d+\.\d+-\d+", stripped_running) and re.fullmatch(r"\d+\.\d+\.\d+-\d+\.\d+.*", min_version):
                    base_min = min_version.split(".", 3)
                    base_run_parts = [int(x) for x in re.split(r"[.-]", stripped_running)]
                    base_min_parts = [int(x) for x in re.split(r"[.-]", ".".join(min_version.split(".")[:3]))[:4]]
                    meets_min = base_run_parts > base_min_parts
                else:
                    meets_min = _pkg_version_ge(family, stripped_running, min_version)
        else:
            running_pkg_ver = ""
            meets_min = _pkg_version_ge(family, running, min_version)
        if not meets_min:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="kernel.verify_running_version",
                summary=f"Running kernel={running} below min_version {min_version}",
                verified=False,
                state_hint="FAILED",
                error="KERNEL_VERSION_BELOW_MIN",
            )
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="kernel.verify_running_version",
            summary=f"Running kernel={running} verified >= {min_version} -> REMEDIATION_VERIFIED",
            verified=True,
            state_hint="REMEDIATION_VERIFIED",
            min_version_verified=True,
        )
    return PrimitiveExecutionResult(
        ok=True,
        primitive_type="kernel.verify_running_version",
        summary=f"Running kernel={running} matches installed={installed_latest}, no pinned min_version -> REMEDIATION_ATTEMPTED",
        verified=True,
        state_hint="REMEDIATION_ATTEMPTED",
        min_version_verified=False,
    )


_DEFAULT_APP_SEARCH_ROOTS = ("/opt", "/srv", "/var/www", "/home")
_APP_PRUNE_DIRS = frozenset({".git", "__pycache__", ".cache", "node_modules", "vendor", "proc", "sys", "dev", "run"})
_APP_TREE_SCAN_TTL_SECONDS = 60.0
_APP_TREE_SCAN_CACHE: dict[tuple[str, ...], tuple[float, dict[str, list[Path]]]] = {}
_APP_TREE_SCAN_CACHE_LOCK = threading.Lock()


def _invalidate_app_discovery_cache() -> None:
    with _APP_TREE_SCAN_CACHE_LOCK:
        _APP_TREE_SCAN_CACHE.clear()


def _is_trusted_root_owned_binary(bin_path: Path) -> bool:
    try:
        if not bin_path.is_file():
            return False
        if not hasattr(os, "geteuid"):
            return True
        if bin_path.is_symlink():
            lst = bin_path.lstat()
            if lst.st_uid != 0:
                return False
        st = bin_path.stat()
        if st.st_uid != 0:
            return False
        if (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) != 0:
            return False
        return True
    except OSError:
        return False


def _validate_app_pkg_name(name: str) -> bool:
    if not isinstance(name, str):
        return False
    s = name.strip()
    if not s or s.startswith("-") or ".." in s or "://" in s or any(ch.isspace() for ch in s):
        return False
    return bool(APP_PKG_NAME_RE.match(s))


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    if not isinstance(ver, str):
        return ()
    s = ver.strip()
    m_ep = re.match(r"^[0-9]+:(.+)$", s)
    if m_ep:
        s = m_ep.group(1)
    m = re.match(r"^[vV]?([0-9]+(?:\.[0-9]+)*)", s)
    if not m:
        return ()
    try:
        return tuple(int(part) for part in m.group(1).split("."))
    except ValueError:
        return ()


def _split_epoch_version(ver: str) -> tuple[int, tuple[int, ...]]:
    if not isinstance(ver, str):
        return 0, ()
    s = ver.strip()
    epoch = 0
    m_ep = re.match(r"^([0-9]+):(.+)$", s)
    if m_ep:
        epoch = int(m_ep.group(1))
        s = m_ep.group(2)
    return epoch, _parse_version_tuple(s)


def _split_semver_prerelease(ver: str) -> tuple[int, tuple[int, ...], str]:
    if not isinstance(ver, str):
        return 0, (), ""
    s = ver.strip().split("+", 1)[0]
    epoch = 0
    m_ep = re.match(r"^([0-9]+):(.+)$", s)
    if m_ep:
        epoch = int(m_ep.group(1))
        s = m_ep.group(2)
    m = re.match(r"^[vV]?([0-9]+(?:\.[0-9]+)*)(?:-([0-9A-Za-z._-]+))?", s)
    if not m:
        return epoch, (), ""
    try:
        core = tuple(int(part) for part in m.group(1).split("."))
    except ValueError:
        return epoch, (), ""
    return epoch, core, (m.group(2) or "")


def _version_ge(installed: str, minimum: str) -> bool:
    ins_ep, ins_t, ins_pre = _split_semver_prerelease(installed)
    min_ep, min_t, min_pre = _split_semver_prerelease(minimum)
    if not ins_t or not min_t:
        return False
    if ins_ep != min_ep:
        return ins_ep > min_ep
    max_len = max(len(ins_t), len(min_t))
    ins_pad = ins_t + (0,) * (max_len - len(ins_t))
    min_pad = min_t + (0,) * (max_len - len(min_t))
    if ins_pad != min_pad:
        return ins_pad > min_pad
    if ins_pre == min_pre:
        return True
    # Release (no pre-release) is strictly greater than any pre-release of the same core version
    if not ins_pre and min_pre:
        return True
    if ins_pre and not min_pre:
        return False
    for ia, ib in zip(ins_pre.split("."), min_pre.split(".")):
        if ia == ib:
            continue
        if ia.isdigit() and ib.isdigit():
            return int(ia) > int(ib)
        if ia.isdigit() != ib.isdigit():
            return not ia.isdigit()
        return ia > ib
    return len(ins_pre.split(".")) >= len(min_pre.split("."))


def _norm_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name or "").strip().lower())


def _find_venv_pip_for_site_packages(sp_dir: Path) -> str | None:
    for parent in list(sp_dir.parents)[:4]:
        for rel_pip in (("bin", "pip3"), ("bin", "pip"), ("Scripts", "pip.exe"), ("Scripts", "pip3.exe")):
            cand = parent.joinpath(*rel_pip)
            if cand.is_file():
                return str(cand)
    return None


def _get_cached_app_tree_index(search_roots: list[Path]) -> dict[str, list[Path]]:
    roots_key = tuple(str(r.resolve() if r.exists() else r) for r in search_roots)
    now = time.monotonic()
    with _APP_TREE_SCAN_CACHE_LOCK:
        cached = _APP_TREE_SCAN_CACHE.get(roots_key)
        if cached is not None and (now - cached[0]) < _APP_TREE_SCAN_TTL_SECONDS:
            return cached[1]

    sp_dirs: list[Path] = []
    npm_dirs: list[Path] = []
    composer_dirs: list[Path] = []
    for root in search_roots:
        if not root.is_dir():
            continue
        for dirpath_str, dirnames, filenames in os.walk(str(root), followlinks=False):
            dp = Path(dirpath_str)
            try:
                rel_depth = len(dp.relative_to(root).parts)
            except Exception:
                rel_depth = 0

            if dp.name in ("site-packages", "dist-packages"):
                sp_dirs.append(dp)
                dirnames[:] = []
                continue

            if "package.json" in filenames:
                npm_dirs.append(dp)
            if "composer.json" in filenames:
                composer_dirs.append(dp)

            # Prune heavy, package-internal, or system trees
            dirnames[:] = [
                d
                for d in dirnames
                if d not in _APP_PRUNE_DIRS and not (dp / d).is_symlink() and rel_depth < 6
            ]

    index = {
        "sp_dirs": sp_dirs,
        "npm_dirs": npm_dirs,
        "composer_dirs": composer_dirs,
    }
    with _APP_TREE_SCAN_CACHE_LOCK:
        if len(_APP_TREE_SCAN_CACHE) > 256:
            _APP_TREE_SCAN_CACHE.clear()
        _APP_TREE_SCAN_CACHE[roots_key] = (time.monotonic(), index)
    return index


def _discover_app_installations(
    ecosystem: str,
    pkg: str,
    search_roots: list[Path],
) -> list[dict[str, Any]]:
    installs: list[dict[str, Any]] = []
    seen_envs: set[str] = set()
    norm_pkg = _norm_pypi_name(pkg)
    tree_index = _get_cached_app_tree_index(search_roots)

    if ecosystem == "pypi":
        for dp in tree_index["sp_dirs"]:
            if not dp.is_dir():
                continue
            for item in dp.iterdir():
                if item.is_dir() and item.name.endswith(".dist-info"):
                    meta = item / "METADATA"
                    if not meta.is_file():
                        continue
                    dist_base = item.name[: -len(".dist-info")]
                    m_split = re.match(r"^(.+?)-([0-9].*)$", dist_base)
                    dist_name = _norm_pypi_name(m_split.group(1) if m_split else dist_base)
                    if dist_name != norm_pkg:
                        continue
                    ver = m_split.group(2) if m_split else ""
                    try:
                        for line in meta.read_text(encoding="utf-8", errors="ignore").splitlines()[:25]:
                            if line.lower().startswith("version:"):
                                ver = line.split(":", 1)[1].strip()
                                break
                    except Exception:
                        pass
                    pip_bin = _find_venv_pip_for_site_packages(dp)
                    env_dir = str(dp.parent.parent.parent if dp.parent.name.startswith("python") else dp.parent)
                    dedup = f"pypi:{env_dir}:{pkg}"
                    if dedup not in seen_envs:
                        seen_envs.add(dedup)
                        installs.append({
                            "ecosystem": "pypi",
                            "pkg": pkg,
                            "env_dir": env_dir,
                            "pip_bin": pip_bin,
                            "installed_version": ver,
                            "lockfile": str(Path(env_dir).parent / "requirements.txt") if (Path(env_dir).parent / "requirements.txt").is_file() else (str(Path(env_dir) / "requirements.txt") if (Path(env_dir) / "requirements.txt").is_file() else ""),
                        })

    elif ecosystem == "npm":
        pkg_parts = [p for p in pkg.split("/") if p]
        for dp in tree_index["npm_dirs"]:
            mod_pkg_json = dp.joinpath("node_modules", *pkg_parts, "package.json")
            if mod_pkg_json.is_file():
                ver = ""
                try:
                    parsed = json.loads(mod_pkg_json.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(parsed, dict):
                        ver = str(parsed.get("version") or "")
                except Exception:
                    pass
                dedup = f"npm:{dp}:{pkg}"
                if dedup not in seen_envs:
                    seen_envs.add(dedup)
                    lockf = dp / "package-lock.json"
                    installs.append({
                        "ecosystem": "npm",
                        "pkg": pkg,
                        "project_dir": str(dp),
                        "installed_version": ver,
                        "lockfile": str(lockf) if lockf.is_file() else "",
                    })

    elif ecosystem == "composer":
        pkg_parts = [p for p in pkg.split("/") if p]
        for dp in tree_index["composer_dirs"]:
            installed_json = dp / "vendor" / "composer" / "installed.json"
            pkg_dir = dp.joinpath("vendor", *pkg_parts)
            ver = ""
            found_in_composer = False
            if installed_json.is_file():
                try:
                    cdata = json.loads(installed_json.read_text(encoding="utf-8", errors="ignore"))
                    plist = cdata.get("packages", []) if isinstance(cdata, dict) else (cdata if isinstance(cdata, list) else [])
                    for entry in plist:
                        if isinstance(entry, dict) and str(entry.get("name") or "").lower() == pkg.lower():
                            ver = str(entry.get("version") or "")
                            found_in_composer = True
                            break
                except Exception:
                    pass
            if found_in_composer or pkg_dir.is_dir():
                dedup = f"composer:{dp}:{pkg}"
                if dedup not in seen_envs:
                    seen_envs.add(dedup)
                    lockf = dp / "composer.lock"
                    installs.append({
                        "ecosystem": "composer",
                        "pkg": pkg,
                        "project_dir": str(dp),
                        "installed_version": ver,
                        "lockfile": str(lockf) if lockf.is_file() else "",
                    })
    return installs


def _detect_running_app_process(pkg: str, *, process_probe: list[str] | None = None) -> bool:
    variants = {
        pkg.lower(),
        pkg.lower().replace("-", "_"),
        pkg.lower().replace("_", "-"),
    }
    if "/" in pkg:
        variants.add(pkg.split("/")[-1].lower())

    def _matches(cmdline: str) -> bool:
        cl = cmdline.lower()
        if "exultia" in cl or "xul " in cl or cl.endswith("xul"):
            return False
        for v in variants:
            if v and re.search(rf"(?<![a-z0-9]){re.escape(v)}(?![a-z0-9])", cl):
                return True
        return False

    if process_probe is not None:
        return any(_matches(str(entry or "")) for entry in process_probe)

    proc_dir = Path("/proc")
    if not proc_dir.is_dir():
        return False
    own_pid = str(os.getpid())
    try:
        for entry in proc_dir.iterdir():
            if not entry.name.isdigit() or entry.name == own_pid:
                continue
            cmdline_file = entry / "cmdline"
            try:
                raw = cmdline_file.read_bytes()
                if not raw:
                    continue
                cmd = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                if cmd and _matches(cmd):
                    return True
            except Exception:
                continue
    except Exception:
        return False
    return False


def _backup_existing_file_to_dir(src_path: Path, backup_dir: Path) -> str | None:
    if not src_path.is_file():
        return None
    backup_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(str(src_path).encode("utf-8")).hexdigest()[:16]
    dst = backup_dir / f"{digest}-{src_path.name}.bak"
    if not dst.exists():
        dst.write_bytes(src_path.read_bytes())
    return str(dst)


def _exec_app_package_ensure_version(
    params: dict[str, Any],
    *,
    dry_run: bool,
    backup_dir: Path,
    root_override: Path | None,
) -> PrimitiveExecutionResult:
    ecosystem = str(params.get("ecosystem") or "").strip().lower()
    if ecosystem not in ("pypi", "npm", "composer"):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="app_package.ensure_version",
            summary=f"Unsupported app ecosystem: {ecosystem}",
            error=f"INVALID_APP_ECOSYSTEM:{ecosystem}",
        )

    raw_pkgs = params.get("packages")
    if not isinstance(raw_pkgs, list) or not raw_pkgs:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="app_package.ensure_version",
            summary="No application packages supplied",
            error="INVALID_APP_PACKAGES",
        )
    packages = [str(p).strip() for p in raw_pkgs if str(p).strip()]
    if not packages or any(not _validate_app_pkg_name(p) for p in packages):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="app_package.ensure_version",
            summary=f"Invalid application package name in {packages!r}",
            error="INVALID_APP_PACKAGE_NAME",
        )

    min_version = str(params.get("min_version") or "").strip()
    if min_version and re.fullmatch(r"[0-9a-fA-F]{40}", min_version):
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="app_package.ensure_version",
            summary=f"UNSUPPORTED: advisory pins raw git commit SHA ({min_version[:12]}) rather than an installable package version",
            verified=False,
            state_hint="UNSUPPORTED",
            error="GIT_SHA_MIN_VERSION_UNSUPPORTED",
        )
    if min_version and not VERSION_RE.match(min_version):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="app_package.ensure_version",
            summary=f"Invalid minimum version specifier: {min_version}",
            error="INVALID_APP_VERSION",
        )

    raw_roots = params.get("search_roots")
    search_roots: list[Path] = []
    if isinstance(raw_roots, list) and raw_roots:
        for rr in raw_roots:
            rs = str(rr or "").strip()
            if not rs or not rs.startswith("/") or "\\" in rs or ".." in rs.split("/"):
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"Invalid search root: {rs}",
                    error="INVALID_SEARCH_ROOT",
                )
            search_roots.append(_resolve_host_path(rs, root_override))
    else:
        for dr in _DEFAULT_APP_SEARCH_ROOTS:
            search_roots.append(_resolve_host_path(dr, root_override))

    discovered: list[dict[str, Any]] = []
    for pkg in packages:
        discovered.extend(_discover_app_installations(ecosystem, pkg, search_roots))

    test_procs = params.get("_test_processes")
    proc_probe = list(test_procs) if isinstance(test_procs, list) else None

    if not discovered:
        if any(_detect_running_app_process(p, process_probe=proc_probe) for p in packages):
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="app_package.ensure_version",
                summary=f"Active unmanaged runtime detected for {', '.join(packages)}; deferring to interim proxy guard",
                verified=False,
                state_hint="APP_ACTIVE_UNMANAGED",
            )
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="app_package.ensure_version",
            summary=f"NOT_APPLICABLE: {ecosystem} package(s) {', '.join(packages)} not installed or running",
            verified=True,
            state_hint="NOT_APPLICABLE",
        )

    if not min_version:
        if dry_run:
            return PrimitiveExecutionResult(
                ok=True,
                primitive_type="app_package.ensure_version",
                summary=f"[DRY-RUN] Discovered {len(discovered)} {ecosystem} installation(s) of {', '.join(packages)} without pinned min_version",
                verified=False,
                state_hint="INSUFFICIENT_EVIDENCE",
            )
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="app_package.ensure_version",
            summary=f"Discovered {len(discovered)} {ecosystem} installation(s) of {', '.join(packages)} without a pinned upstream min_version; deferring to interim proxy guard or operator verification",
            verified=False,
            state_hint="APP_UNPINNED_MIN_VERSION",
        )

    outdated = [
        inst
        for inst in discovered
        if not inst.get("installed_version") or not _version_ge(str(inst["installed_version"]), min_version)
    ]
    if not outdated:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="app_package.ensure_version",
            summary=f"Verified all {len(discovered)} {ecosystem} installation(s) of {', '.join(packages)} already >= {min_version}",
            verified=True,
            state_hint="REMEDIATION_VERIFIED",
        )

    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="app_package.ensure_version",
            summary=f"[DRY-RUN] Would upgrade {len(outdated)} {ecosystem} installation(s) of {', '.join(packages)}",
            verified=True,
            state_hint="REMEDIATION_ATTEMPTED",
        )

    rollbacks: list[dict[str, Any]] = []
    upgraded_notes: list[str] = []

    for inst in outdated:
        pkg = str(inst["pkg"])
        prev_ver = str(inst.get("installed_version") or "")
        lockfile = str(inst.get("lockfile") or "")
        lock_bak = _backup_existing_file_to_dir(Path(lockfile), backup_dir) if lockfile else None
        rb_rec: dict[str, Any] = {
            "kind": "app_package",
            "ecosystem": ecosystem,
            "pkg": pkg,
            "prev_version": prev_ver,
            "env_dir": inst.get("env_dir", ""),
            "project_dir": inst.get("project_dir", ""),
            "pip_bin": inst.get("pip_bin", ""),
            "lockfile": lockfile,
            "lockfile_backup": lock_bak,
        }

        is_posix_root = root_override is None and hasattr(os, "geteuid") and os.geteuid() == 0
        if ecosystem == "pypi":
            pip_bin = str(inst.get("pip_bin") or shutil.which("pip3") or shutil.which("pip") or "")
            if not pip_bin:
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"No pip binary available to upgrade {pkg} in {inst.get('env_dir')}",
                    state_hint="UNSUPPORTED",
                    error="PACKAGE_MANAGER_NOT_FOUND",
                )
            if is_posix_root and not _is_trusted_root_owned_binary(Path(pip_bin)):
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"Refusing untrusted non-root pip binary when running as root: {pip_bin}",
                    state_hint="UNSUPPORTED",
                    error="UNTRUSTED_PIP_BINARY",
                )
            spec = f"{pkg}>={min_version}" if min_version else pkg
            proc = _run_argv([pip_bin, "install", "--upgrade", spec], timeout=180)
            if proc.returncode != 0:
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"pip upgrade failed for {pkg}: {(proc.stderr or proc.stdout).strip()[:200]}",
                    error="APP_UPGRADE_FAILED",
                )
        elif ecosystem == "npm":
            npm_bin = shutil.which("npm")
            if not npm_bin:
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary="npm binary not found",
                    state_hint="UNSUPPORTED",
                    error="PACKAGE_MANAGER_NOT_FOUND",
                )
            proj_dir_p = Path(str(inst["project_dir"]))
            if is_posix_root and (
                not _is_trusted_root_owned_binary(Path(npm_bin))
                or not _check_no_symlink_escape(proj_dir_p, Path("/"))
                or proj_dir_p.stat().st_uid != 0
            ):
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"Refusing untrusted npm binary, symlinked tree, or non-root-owned project dir as root: {proj_dir_p}",
                    state_hint="UNSUPPORTED",
                    error="UNTRUSTED_APP_MANAGER_OR_SYMLINK",
                )
            spec = f"{pkg}@{min_version}" if min_version else f"{pkg}@latest"
            proc = subprocess.run(
                [npm_bin, "install", "--ignore-scripts", "--no-audit", "--no-fund", spec],
                cwd=str(inst["project_dir"]),
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
                env=clean_host_env(),
            )
            if proc.returncode != 0:
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"npm upgrade failed for {pkg}: {(proc.stderr or proc.stdout).strip()[:200]}",
                    error="APP_UPGRADE_FAILED",
                )
        else:
            comp_bin = shutil.which("composer")
            if not comp_bin:
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary="composer binary not found",
                    state_hint="UNSUPPORTED",
                    error="PACKAGE_MANAGER_NOT_FOUND",
                )
            proj_dir_p = Path(str(inst["project_dir"]))
            if is_posix_root and (
                not _is_trusted_root_owned_binary(Path(comp_bin))
                or not _check_no_symlink_escape(proj_dir_p, Path("/"))
                or proj_dir_p.stat().st_uid != 0
            ):
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"Refusing untrusted composer binary, symlinked tree, or non-root-owned project dir as root: {proj_dir_p}",
                    state_hint="UNSUPPORTED",
                    error="UNTRUSTED_APP_MANAGER_OR_SYMLINK",
                )
            proc = subprocess.run(
                [comp_bin, "update", "--no-interaction", "--no-scripts", "--with-dependencies", pkg],
                cwd=str(inst["project_dir"]),
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
                env=clean_host_env(),
            )
            if proc.returncode != 0:
                if rollbacks:
                    rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="app_package.ensure_version",
                    summary=f"composer update failed for {pkg}: {(proc.stderr or proc.stdout).strip()[:200]}",
                    error="APP_UPGRADE_FAILED",
                )

        rollbacks.append(rb_rec)

        # Verify post-upgrade version on disk inside the exact installation root
        _invalidate_app_discovery_cache()
        target_root = Path(str(inst.get("project_dir") or inst.get("env_dir") or search_roots[0]))
        recheck = _discover_app_installations(ecosystem, pkg, [target_root])
        matched_recheck = [
            r
            for r in recheck
            if (inst.get("project_dir") and r.get("project_dir") == inst.get("project_dir"))
            or (inst.get("env_dir") and r.get("env_dir") == inst.get("env_dir"))
        ] or recheck
        post_ver = matched_recheck[0].get("installed_version", "") if matched_recheck else ""
        if min_version and (not post_ver or not _version_ge(post_ver, min_version)):
            rollback_primitives(rollbacks)
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="app_package.ensure_version",
                summary=f"Post-upgrade verification failed for {pkg}: installed '{post_ver}' < required '{min_version}'",
                error="APP_VERSION_VERIFICATION_FAILED",
            )
        upgraded_notes.append(f"{pkg} ({prev_ver or 'unknown'} -> {post_ver or 'upgraded'})")

    return PrimitiveExecutionResult(
        ok=True,
        primitive_type="app_package.ensure_version",
        summary=f"Upgraded & verified {ecosystem} dependencies: {', '.join(upgraded_notes)}",
        verified=True,
        rollback_records=rollbacks,
        state_hint="REMEDIATION_VERIFIED",
    )


def _exec_proxy_install_guard(
    params: dict[str, Any],
    *,
    dry_run: bool,
    backup_dir: Path,
    root_override: Path | None,
) -> PrimitiveExecutionResult:
    guard_type = str(params.get("guard_type") or "").strip().lower()
    if guard_type not in ("oauth_open_redirect", "path_traversal", "ssrf_metadata_block", "header_injection"):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="proxy.install_guard",
            summary=f"Unsupported HTTP proxy guard type: {guard_type}",
            error=f"INVALID_PROXY_GUARD_TYPE:{guard_type}",
        )

    raw_cve = str(params.get("cve_id") or "advisory").strip()
    slug = re.sub(r"[^a-z0-9-]+", "-", raw_cve.lower()).strip("-")[:48] or "advisory"
    var_slug = slug.replace("-", "_")

    default_route = "/oauth" if guard_type == "oauth_open_redirect" else "/"
    route_pattern = str(params.get("route_pattern") or default_route).strip()
    if not ROUTE_PATTERN_RE.match(route_pattern) or ".." in route_pattern:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="proxy.install_guard",
            summary=f"Invalid route_pattern for proxy guard: {route_pattern}",
            error="INVALID_ROUTE_PATTERN",
        )

    raw_hosts = params.get("allowed_hosts") or []
    if not isinstance(raw_hosts, list) or any(not HOSTNAME_RE.match(str(h or "")) for h in raw_hosts):
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="proxy.install_guard",
            summary="Invalid allowed_hosts entry for proxy guard",
            error="INVALID_ALLOWED_HOSTS",
        )
    allowed_hosts = [str(h).strip() for h in raw_hosts if str(h).strip()]

    nginx_dir = _resolve_host_path("/etc/nginx", root_override)
    apache2_dir = _resolve_host_path("/etc/apache2/conf-enabled", root_override)
    httpd_dir = _resolve_host_path("/etc/httpd/conf.d", root_override)

    proxy_kind = ""
    files_to_write: list[tuple[str, str]] = []
    proxy_service = ""

    if nginx_dir.is_dir():
        proxy_kind = "nginx"
        proxy_service = "nginx"
        conf_path = f"/etc/nginx/conf.d/99-exultia-guard-{slug}.conf"
        inc_path = f"/etc/nginx/exultia-guards/99-exultia-guard-{slug}.inc"

        if guard_type == "oauth_open_redirect":
            host_allow_rules = "\n".join(
                f'    "~*^https?://{re.escape(h)}(?::[0-9]+)?(?:/|$)" 0;' for h in allowed_hosts
            )
            per_param_maps: list[str] = []
            for arg_name, p_suffix in (
                ("$arg_redirect_uri", "uri"),
                ("$arg_next", "next"),
                ("$arg_return_to", "ret"),
            ):
                per_param_maps.append(
                    f"map {arg_name} $exultia_redir_{p_suffix}_{var_slug} {{\n"
                    f"    default 0;\n"
                    + (f"{host_allow_rules}\n" if host_allow_rules else "")
                    + '    "~*^https?(?::|%3a)(?://|%2f%2f)" 1;\n'
                    + '    "~*^(?://|%2f%2f)" 1;\n'
                    f"}}\n"
                )
            map_block = (
                f"# Exultia Reverse-Proxy OAuth Open-Redirect Guard ({raw_cve})\n"
                f"# Target Route Hint: {route_pattern}\n"
                + "".join(per_param_maps)
                + f"map $exultia_redir_uri_{var_slug}:$exultia_redir_next_{var_slug}:$exultia_redir_ret_{var_slug} $exultia_block_redirect_{var_slug} {{\n"
                f"    default 0;\n"
                f'    "~1" 1;\n'
                f"}}\n"
            )
            inc_block = (
                f"# Include inside affected NGINX server/location ({route_pattern}):\n"
                f"if ($exultia_block_redirect_{var_slug}) {{\n"
                f"    return 403;\n"
                f"}}\n"
            )
        elif guard_type == "path_traversal":
            map_block = (
                f"# Exultia Reverse-Proxy Path Traversal Guard ({raw_cve})\n"
                f"map $request_uri $exultia_block_traversal_{var_slug} {{\n"
                f"    default 0;\n"
                '    "~*(?:\\.\\./|%2e%2e|%5c)" 1;\n'
                f"}}\n"
            )
            inc_block = (
                f"# Include inside NGINX server block:\n"
                f"if ($exultia_block_traversal_{var_slug}) {{\n"
                f"    return 403;\n"
                f"}}\n"
            )
        elif guard_type == "ssrf_metadata_block":
            map_block = (
                f"# Exultia Reverse-Proxy SSRF Metadata Guard ({raw_cve})\n"
                f"map $request_uri $exultia_block_ssrf_{var_slug} {{\n"
                f"    default 0;\n"
                '    "~*(?:169\\.254\\.169\\.254|metadata\\.google\\.internal)" 1;\n'
                f"}}\n"
            )
            inc_block = (
                f"# Include inside NGINX server block:\n"
                f"if ($exultia_block_ssrf_{var_slug}) {{\n"
                f"    return 403;\n"
                f"}}\n"
            )
        else:
            existing_nginx_txt = ""
            ng_main = _resolve_host_path("/etc/nginx/nginx.conf", root_override)
            ng_conf_d = _resolve_host_path("/etc/nginx/conf.d", root_override)
            scan_paths = [ng_main] if ng_main.is_file() else []
            if ng_conf_d.is_dir():
                scan_paths.extend(
                    p for p in sorted(ng_conf_d.iterdir())
                    if p.is_file() and p.name.endswith(".conf") and p.name != f"99-exultia-guard-{slug}.conf"
                )
            for sp in scan_paths:
                try:
                    existing_nginx_txt += "\n" + sp.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    pass
            hdr_lines: list[str] = []
            if not re.search(r"(?m)^\s*ignore_invalid_headers\b", existing_nginx_txt):
                hdr_lines.append("ignore_invalid_headers on;")
            if not re.search(r"(?m)^\s*underscores_in_headers\b", existing_nginx_txt):
                hdr_lines.append("underscores_in_headers off;")
            hdr_prefix = ("\n".join(hdr_lines) + "\n") if hdr_lines else ""
            map_block = (
                f"# Exultia Reverse-Proxy HTTP Header/Smuggling Guard ({raw_cve})\n"
                f"{hdr_prefix}"
                f"map $http_transfer_encoding $exultia_block_hdr_{var_slug} {{\n"
                f"    default 0;\n"
                '    "~*chunked.*,.*chunked" 1;\n'
                f"}}\n"
            )
            inc_block = (
                f"# Include inside NGINX server block:\n"
                f"if ($exultia_block_hdr_{var_slug}) {{\n"
                f"    return 400;\n"
                f"}}\n"
            )
        files_to_write = [(conf_path, map_block), (inc_path, inc_block)]
    elif apache2_dir.is_dir() or httpd_dir.is_dir():
        if apache2_dir.is_dir():
            proxy_kind = "apache2"
            proxy_service = "apache2"
            conf_path = f"/etc/apache2/conf-enabled/99-exultia-guard-{slug}.conf"
        else:
            proxy_kind = "httpd"
            proxy_service = "httpd"
            conf_path = f"/etc/httpd/conf.d/99-exultia-guard-{slug}.conf"

        if guard_type == "oauth_open_redirect":
            host_excl_conds = "".join(
                f'    RewriteCond %{{QUERY_STRING}} !(?:^|&)(?:redirect_uri|next|return_to)=https?://{re.escape(h)}(?::[0-9]+)?(?:/|&|$) [NC]\n'
                for h in allowed_hosts
            )
            apache_conf = (
                f"# Exultia Apache OAuth Open-Redirect Guard ({raw_cve})\n"
                f"<IfModule mod_rewrite.c>\n"
                f"    RewriteEngine On\n"
                f"    RewriteOptions InheritDownBefore\n"
                f'    RewriteCond %{{REQUEST_URI}} ^{re.escape(route_pattern)}\n'
                f"{host_excl_conds}"
                f'    RewriteCond %{{QUERY_STRING}} (?:^|&)(?:redirect_uri|next|return_to)=https?:// [NC]\n'
                f"    RewriteRule ^ - [F,L]\n"
                f"</IfModule>\n"
            )
        elif guard_type == "path_traversal":
            apache_conf = (
                f"# Exultia Apache Path Traversal Guard ({raw_cve})\n"
                f"<IfModule mod_rewrite.c>\n"
                f"    RewriteEngine On\n"
                f"    RewriteOptions InheritDownBefore\n"
                f'    RewriteCond %{{THE_REQUEST}} (?:\\.\\./|%2e%2e|%5c) [NC]\n'
                f"    RewriteRule ^ - [F,L]\n"
                f"</IfModule>\n"
            )
        elif guard_type == "ssrf_metadata_block":
            apache_conf = (
                f"# Exultia Apache SSRF Metadata Guard ({raw_cve})\n"
                f"<IfModule mod_rewrite.c>\n"
                f"    RewriteEngine On\n"
                f"    RewriteOptions InheritDownBefore\n"
                f'    RewriteCond %{{THE_REQUEST}} (?:169\\.254\\.169\\.254|metadata\\.google\\.internal) [NC]\n'
                f"    RewriteRule ^ - [F,L]\n"
                f"</IfModule>\n"
            )
        else:
            apache_conf = (
                f"# Exultia Apache HTTP Header/Smuggling Guard ({raw_cve})\n"
                f"<IfModule mod_rewrite.c>\n"
                f"    RewriteEngine On\n"
                f"    RewriteOptions InheritDownBefore\n"
                f'    RewriteCond %{{HTTP:Transfer-Encoding}} chunked.*,.*chunked [NC]\n'
                f"    RewriteRule ^ - [R=400,L]\n"
                f"</IfModule>\n"
            )
        files_to_write = [(conf_path, apache_conf)]
    else:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="proxy.install_guard",
            summary=f"UNSUPPORTED: No NGINX or Apache reverse proxy found under {(root_override or Path('/'))} to install {guard_type} guard for {raw_cve}",
            verified=False,
            state_hint="UNSUPPORTED",
            error="NO_SUPPORTED_PROXY_DETECTED",
        )

    anchor_root = root_override or Path("/")
    for logical_path, _ in files_to_write:
        ok_p, norm_p, err_p = validate_allowed_path(logical_path, ALLOWED_DROPIN_PREFIXES)
        if not ok_p:
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="proxy.install_guard",
                summary=err_p,
                error="INVALID_PROXY_PATH",
            )
        host_p = _resolve_host_path(norm_p, root_override)
        if not _check_no_symlink_escape(host_p, anchor_root):
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="proxy.install_guard",
                summary=f"Symlink escape rejected for {norm_p}",
                error="SYMLINK_ESCAPE_REJECTED",
            )

    if dry_run:
        return PrimitiveExecutionResult(
            ok=True,
            primitive_type="proxy.install_guard",
            summary=f"[DRY-RUN] Would install {proxy_kind} {guard_type} guard at {files_to_write[0][0]}",
            verified=True,
            state_hint="REMEDIATION_ATTEMPTED",
        )

    rollbacks: list[dict[str, Any]] = []
    written_paths: list[str] = []
    for logical_path, body in files_to_write:
        host_p = _resolve_host_path(logical_path, root_override)
        rollbacks.append(
            _atomic_write_with_backup(host_p, logical_path, body, 0o644, backup_dir, dir_mode=0o755)
        )
        written_paths.append(logical_path)

    inc_wired_count = 0
    if proxy_kind == "nginx":
        inc_directive = f"include {files_to_write[1][0]};"
        search_cfgs: list[tuple[str, Path]] = []
        seen_cfg_targets: set[str] = set()
        resolved_anchor = anchor_root.resolve()
        sites_avail_root = _resolve_host_path("/etc/nginx/sites-available", root_override).resolve()
        for ldir in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
            hdir = _resolve_host_path(ldir, root_override)
            if hdir.is_dir():
                for child in sorted(hdir.iterdir()):
                    if child.name.startswith("99-exultia-guard-"):
                        continue
                    if child.is_symlink():
                        if ldir != "/etc/nginx/sites-enabled":
                            continue
                        try:
                            resolved_child = child.resolve()
                            rel_avail = resolved_child.relative_to(sites_avail_root)
                        except Exception:
                            continue
                        if not resolved_child.is_file() or not _check_no_symlink_escape(resolved_child, resolved_anchor):
                            continue
                        lcfg = f"/etc/nginx/sites-available/{rel_avail.as_posix()}"
                        hcfg = resolved_child
                    else:
                        if not child.is_file():
                            continue
                        if ldir.endswith("conf.d") and not child.name.endswith(".conf"):
                            continue
                        lcfg = f"{ldir}/{child.name}"
                        hcfg = child
                    key_cfg = str(hcfg)
                    if key_cfg not in seen_cfg_targets:
                        seen_cfg_targets.add(key_cfg)
                        search_cfgs.append((lcfg, hcfg))
        main_ng = _resolve_host_path("/etc/nginx/nginx.conf", root_override)
        if main_ng.is_file() and not main_ng.is_symlink():
            key_main = str(main_ng)
            if key_main not in seen_cfg_targets:
                seen_cfg_targets.add(key_main)
                search_cfgs.append(("/etc/nginx/nginx.conf", main_ng))
        for lcfg, hcfg in search_cfgs:
            if not _check_no_symlink_escape(hcfg, resolved_anchor):
                continue
            try:
                cfg_txt = hcfg.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if inc_directive in cfg_txt:
                written_paths.append(lcfg)
                inc_wired_count += 1
                continue
            if re.search(r"^\s*server\s*\{", cfg_txt, flags=re.MULTILINE):
                new_cfg_txt = re.sub(
                    r"(^\s*server\s*\{)",
                    lambda m: f"{m.group(1)}\n    {inc_directive}",
                    cfg_txt,
                    flags=re.MULTILINE,
                )
                if new_cfg_txt != cfg_txt:
                    rollbacks.append(
                        _atomic_write_with_backup(
                            hcfg,
                            lcfg,
                            new_cfg_txt,
                            0o644,
                            backup_dir,
                            preserve_existing_attrs=True,
                        )
                    )
                    written_paths.append(lcfg)
                    inc_wired_count += 1

    if proxy_kind == "nginx" and inc_wired_count == 0:
        rollback_primitives(rollbacks)
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="proxy.install_guard",
            summary="No active nginx vhost/http include wired; refusing orphan guard",
            verified=False,
            error="NGINX_NO_INCLUDE_WIRED",
        )

    # Validate proxy configuration and reload only when operating against the live host
    if root_override is None:
        if proxy_kind == "nginx" and shutil.which("nginx"):
            chk = _run_argv(["nginx", "-t"], timeout=15)
            if chk.returncode != 0:
                rollback_primitives(rollbacks)
                return PrimitiveExecutionResult(
                    ok=False,
                    primitive_type="proxy.install_guard",
                    summary=f"nginx -t rejected guard configuration: {(chk.stderr or chk.stdout).strip()[:200]}",
                    error="NGINX_CONFIG_TEST_FAILED",
                )
        elif proxy_kind in ("apache2", "httpd"):
            ctl = shutil.which("apache2ctl") or shutil.which("httpd")
            if ctl:
                chk = _run_argv([ctl, "-t"], timeout=15)
                if chk.returncode != 0:
                    rollback_primitives(rollbacks)
                    return PrimitiveExecutionResult(
                        ok=False,
                        primitive_type="proxy.install_guard",
                        summary=f"{proxy_kind} config test rejected guard: {(chk.stderr or chk.stdout).strip()[:200]}",
                        error="APACHE_CONFIG_TEST_FAILED",
                    )
        rel = _exec_service_reload({"services": [proxy_service]}, dry_run=False)
        if not rel.ok:
            rollback_primitives(rollbacks)
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="proxy.install_guard",
                summary=f"Proxy reload failed for {proxy_service}: {rel.summary}",
                verified=False,
                error=rel.error or "PROXY_RELOAD_FAILED",
            )

    return PrimitiveExecutionResult(
        ok=True,
        primitive_type="proxy.install_guard",
        summary=f"Installed {proxy_kind} {guard_type} guard ({', '.join(written_paths)})",
        verified=True,
        rollback_records=rollbacks,
        state_hint="MITIGATED",
    )


def rollback_primitives(rollback_records: list[dict[str, Any]]) -> tuple[bool, str]:
    errors: list[str] = []
    services_to_reload: list[str] = []

    def _queue_reload_for_path(posix_path: str) -> None:
        if "/etc/ssh/sshd_config" in posix_path:
            for s in ("sshd", "ssh"):
                if s not in services_to_reload:
                    services_to_reload.append(s)
        elif "/etc/nginx/" in posix_path:
            if "nginx" not in services_to_reload:
                services_to_reload.append("nginx")
        elif "/etc/apache2/" in posix_path or "/etc/httpd/" in posix_path:
            for s in ("apache2", "httpd"):
                if s not in services_to_reload:
                    services_to_reload.append(s)
        elif "/etc/php" in posix_path:
            for s in ("php8.3-fpm", "php8.2-fpm", "php8.1-fpm", "php-fpm"):
                if s not in services_to_reload:
                    services_to_reload.append(s)

    for rec in reversed(rollback_records or []):
        kind = rec.get("kind")
        try:
            if kind == "file":
                target = Path(str(rec["path"]))
                existed = bool(rec.get("existed"))
                backup = rec.get("backup_path")
                if existed and (not backup or not Path(backup).exists()):
                    errors.append(f"file:missing_backup:{target}")
                elif existed and backup and Path(backup).exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    data = Path(backup).read_bytes()
                    fd, tmp = tempfile.mkstemp(prefix=".exultia-rb-", dir=str(target.parent))
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(data)
                        orig_mode = rec.get("orig_mode")
                        if orig_mode is not None:
                            try:
                                os.chmod(tmp, int(orig_mode))
                            except OSError:
                                pass
                        orig_uid = rec.get("orig_uid")
                        orig_gid = rec.get("orig_gid")
                        if hasattr(os, "chown") and orig_uid is not None and orig_gid is not None:
                            try:
                                os.chown(tmp, int(orig_uid), int(orig_gid))
                            except OSError:
                                pass
                        os.replace(tmp, target)
                    except Exception:
                        if os.path.exists(tmp):
                            try:
                                os.unlink(tmp)
                            except OSError:
                                pass
                        raise
                elif not existed and target.exists():
                    target.unlink()
                _queue_reload_for_path(target.as_posix())
            elif kind == "fenced_block":
                target = Path(str(rec["path"]))
                f_beg = str(rec.get("fence_begin") or "")
                f_end = str(rec.get("fence_end") or "")
                if target.is_file() and f_beg and f_end:
                    cur_txt = target.read_text(encoding="utf-8", errors="ignore")
                    restored_txt = _strip_fenced_block(cur_txt, f_beg, f_end)
                    if restored_txt != cur_txt:
                        fd, tmp = tempfile.mkstemp(prefix=".exultia-fencerb-", dir=str(target.parent))
                        try:
                            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                                fh.write(restored_txt)
                            orig_mode = rec.get("orig_mode")
                            if orig_mode is not None:
                                try:
                                    os.chmod(tmp, int(orig_mode))
                                except OSError:
                                    pass
                            os.replace(tmp, target)
                        except Exception:
                            if os.path.exists(tmp):
                                try:
                                    os.unlink(tmp)
                                except OSError:
                                    pass
                            raise
                        _queue_reload_for_path(target.as_posix())
            elif kind == "app_package":
                lockfile = str(rec.get("lockfile") or "")
                lock_bak = str(rec.get("lockfile_backup") or "")
                if lockfile and lock_bak and Path(lock_bak).is_file():
                    lf_path = Path(lockfile)
                    lf_path.parent.mkdir(parents=True, exist_ok=True)
                    fd, tmp = tempfile.mkstemp(prefix=".exultia-lockrb-", dir=str(lf_path.parent))
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(Path(lock_bak).read_bytes())
                        os.replace(tmp, lf_path)
                    except Exception:
                        if os.path.exists(tmp):
                            try:
                                os.unlink(tmp)
                            except OSError:
                                pass
                        raise
                eco = str(rec.get("ecosystem") or "")
                pkg = str(rec.get("pkg") or "")
                prev_ver = str(rec.get("prev_version") or "")
                if _validate_app_pkg_name(pkg) and prev_ver and VERSION_RE.match(prev_ver):
                    if eco == "pypi":
                        pip_bin = str(rec.get("pip_bin") or shutil.which("pip3") or shutil.which("pip") or "")
                        if pip_bin:
                            if hasattr(os, "geteuid") and os.geteuid() == 0 and not _is_trusted_root_owned_binary(Path(pip_bin)):
                                errors.append(f"app_package:UNTRUSTED_PIP_BINARY:{pip_bin}")
                                continue
                            _rb_p = _run_argv([pip_bin, "install", "--force-reinstall", f"{pkg}=={prev_ver}"], timeout=120)
                            if _rb_p.returncode != 0:
                                errors.append(f"app_package:pip_rollback_failed:{pkg}:rc={_rb_p.returncode}")
                    elif eco == "npm":
                        npm_bin = shutil.which("npm")
                        proj_dir = str(rec.get("project_dir") or "")
                        if npm_bin and proj_dir and Path(proj_dir).is_dir():
                            _pdir = Path(proj_dir)
                            if hasattr(os, "geteuid") and os.geteuid() == 0 and (
                                not _is_trusted_root_owned_binary(Path(npm_bin))
                                or _pdir.is_symlink()
                                or _pdir.stat().st_uid != 0
                            ):
                                errors.append(f"app_package:UNTRUSTED_NPM_BINARY_OR_DIR:{npm_bin}:{proj_dir}")
                                continue
                            _rb_p = subprocess.run(
                                [npm_bin, "install", "--ignore-scripts", "--no-audit", "--no-fund", f"{pkg}@{prev_ver}"],
                                cwd=proj_dir,
                                shell=False,
                                capture_output=True,
                                text=True,
                                timeout=180,
                                env=clean_host_env(),
                            )
                            if _rb_p.returncode != 0:
                                errors.append(f"app_package:npm_rollback_failed:{pkg}:rc={_rb_p.returncode}")
                    elif eco == "composer":
                        comp_bin = shutil.which("composer")
                        proj_dir = str(rec.get("project_dir") or "")
                        if comp_bin and proj_dir and Path(proj_dir).is_dir():
                            _pdir = Path(proj_dir)
                            if hasattr(os, "geteuid") and os.geteuid() == 0 and (
                                not _is_trusted_root_owned_binary(Path(comp_bin))
                                or _pdir.is_symlink()
                                or _pdir.stat().st_uid != 0
                            ):
                                errors.append(f"app_package:UNTRUSTED_COMPOSER_BINARY_OR_DIR:{comp_bin}:{proj_dir}")
                                continue
                            _rb_p = subprocess.run(
                                [comp_bin, "install", "--no-interaction", "--no-scripts"],
                                cwd=proj_dir,
                                shell=False,
                                capture_output=True,
                                text=True,
                                timeout=180,
                                env=clean_host_env(),
                            )
                            if _rb_p.returncode != 0:
                                errors.append(f"app_package:composer_rollback_failed:{pkg}:rc={_rb_p.returncode}")
                _invalidate_app_discovery_cache()
            elif kind == "os_package":
                family = str(rec.get("family") or "").strip().lower()
                pkg_map = rec.get("packages") or {}
                if not isinstance(pkg_map, dict) or not pkg_map:
                    errors.append("os_package:missing_packages_map")
                    continue
                extra_env = {"DEBIAN_FRONTEND": "noninteractive"} if family in ("ubuntu", "debian") else None
                for pkg, prev_ver in pkg_map.items():
                    p_str = str(pkg or "").strip()
                    v_str = str(prev_ver or "").strip()
                    if not p_str or not v_str:
                        errors.append(f"os_package:invalid_target:{p_str}:{v_str}")
                        continue
                    if family in ("ubuntu", "debian"):
                        apt_bin = shutil.which("apt-get")
                        if not apt_bin:
                            errors.append(f"os_package:rollback_unavailable:apt-get_missing:{p_str}")
                            continue
                        _rb_p = _run_argv(
                            [apt_bin, "install", "-y", "--allow-downgrades", f"{p_str}={v_str}"],
                            timeout=180,
                            extra_env=extra_env,
                        )
                    elif family == "rhel":
                        pm_bin = shutil.which("dnf") or shutil.which("yum")
                        if not pm_bin:
                            errors.append(f"os_package:rollback_unavailable:dnf_missing:{p_str}")
                            continue
                        _rb_p = _run_argv([pm_bin, "downgrade", "-y", f"{p_str}-{v_str}"], timeout=180)
                    elif family == "suse":
                        zyp_bin = shutil.which("zypper")
                        if not zyp_bin:
                            errors.append(f"os_package:rollback_unavailable:zypper_missing:{p_str}")
                            continue
                        _rb_p = _run_argv([zyp_bin, "--non-interactive", "install", "--oldpackage", f"{p_str}={v_str}"], timeout=180)
                    elif family == "alpine":
                        apk_bin = shutil.which("apk")
                        if not apk_bin:
                            errors.append(f"os_package:rollback_unavailable:apk_missing:{p_str}")
                            continue
                        _rb_p = _run_argv([apk_bin, "add", "--no-cache", f"{p_str}={v_str}"], timeout=180)
                    else:
                        errors.append(f"os_package:downgrade_unsupported_family:{family}:{p_str}")
                        continue
                    if _rb_p.returncode != 0:
                        errors.append(f"os_package:downgrade_failed:{p_str}:{v_str}:rc={_rb_p.returncode}")
                        continue
                    _PKG_VERSION_CACHE.pop((family, p_str), None)
                    post_v = _get_pkg_installed_version(family, p_str)
                    if post_v != v_str:
                        errors.append(f"os_package:downgrade_verify_mismatch:{p_str}:got={post_v}:expected={v_str}")
            elif kind == "sysctl":
                key = str(rec.get("key") or "").strip()
                val = str(rec.get("prev_val") if rec.get("prev_val") is not None else "").strip()
                sysctl_bin = shutil.which("sysctl")
                if not key or not val or not SYSCTL_KEY_RE.match(key) or not SYSCTL_VAL_RE.match(val):
                    errors.append(f"sysctl:rollback_invalid_spec:{key}")
                elif platform.system() == "Linux" and not (Path("/proc/sys") / key.replace(".", "/")).exists():
                    errors.append(f"sysctl:rollback_nonexistent_key:{key}")
                elif not sysctl_bin:
                    errors.append(f"sysctl:rollback_unavailable:sysctl_missing:{key}")
                else:
                    sysctl_argv = (
                        [sysctl_bin, f"{key}={val}"]
                        if platform.system() == "FreeBSD"
                        else [sysctl_bin, "-w", f"{key}={val}"]
                    )
                    _rb_p = _run_argv(sysctl_argv, timeout=10)
                    _out_low = ((_rb_p.stdout or "") + " " + (_rb_p.stderr or "")).lower()
                    if _rb_p.returncode != 0 or "cannot stat" in _out_low or "no such file" in _out_low or "unknown key" in _out_low:
                        errors.append(f"sysctl:rollback_failed:{key}:rc={_rb_p.returncode}")
            elif kind == "nft_rule":
                nft_bin = shutil.which("nft")
                tbl = str(rec.get("table", ""))
                chn = str(rec.get("chain", ""))
                fam = str(rec.get("family", "inet"))
                handle = str(rec.get("handle") or "").strip()
                if not (TABLE_NAME_RE.match(tbl) and TABLE_NAME_RE.match(chn) and fam in ("ip", "ip6", "inet")):
                    errors.append(f"nft_rule:rollback_invalid_spec:{fam}/{tbl}/{chn}")
                elif not nft_bin:
                    errors.append(f"nft_rule:rollback_unavailable:nft_missing:{fam}/{tbl}/{chn}")
                else:
                    if rec.get("added_rule") and handle.isdigit():
                        _rb_p = _run_argv([nft_bin, "delete", "rule", fam, tbl, chn, "handle", handle], timeout=15)
                        if _rb_p.returncode != 0:
                            errors.append(f"nft_rule:delete_failed:{fam}/{tbl}/{chn}:{handle}:rc={_rb_p.returncode}")
                    if rec.get("table_created") or tbl.startswith("exultia_"):
                        rem = _run_argv([nft_bin, "-a", "-n", "list", "table", fam, tbl], timeout=10)
                        if rem.returncode == 0:
                            has_remaining_rules = any(
                                re.search(r"#\s*handle\s+\d+\b", ln)
                                and not re.search(r"\{\s*#\s*handle\s+\d+\s*$", ln.strip())
                                for ln in rem.stdout.splitlines()
                            )
                            if not has_remaining_rules:
                                _rb_t = _run_argv([nft_bin, "delete", "table", fam, tbl], timeout=15)
                                if _rb_t.returncode != 0:
                                    errors.append(f"nft_rule:delete_table_failed:{fam}/{tbl}:rc={_rb_t.returncode}")
            elif kind == "nft_table":
                nft_bin = shutil.which("nft")
                tbl = str(rec.get("table", ""))
                fam = str(rec.get("family", "inet"))
                if not (TABLE_NAME_RE.match(tbl) and fam in ("ip", "ip6", "inet")):
                    errors.append(f"nft_table:rollback_invalid_spec:{fam}/{tbl}")
                elif not nft_bin:
                    errors.append(f"nft_table:rollback_unavailable:nft_missing:{fam}/{tbl}")
                elif _run_argv([nft_bin, "-n", "list", "table", fam, tbl], timeout=10).returncode == 0:
                    _rb_t = _run_argv([nft_bin, "delete", "table", fam, tbl], timeout=15)
                    if _rb_t.returncode != 0:
                        errors.append(f"nft_table:delete_failed:{fam}/{tbl}:rc={_rb_t.returncode}")
            elif kind == "service_state":
                svc = str(rec.get("service") or "").strip()
                mgr = str(rec.get("manager") or "systemctl").strip()
                if svc not in ALLOWED_SERVICES:
                    errors.append(f"service_state:rollback_invalid_service:{svc}")
                elif mgr == "systemctl":
                    sc_bin = shutil.which("systemctl")
                    if not sc_bin:
                        errors.append(f"service_state:rollback_unavailable:systemctl_missing:{svc}")
                    else:
                        if rec.get("was_enabled"):
                            _rb_e = _run_argv([sc_bin, "enable", svc], timeout=15)
                            if _rb_e.returncode != 0:
                                errors.append(f"service_state:enable_failed:{svc}:rc={_rb_e.returncode}")
                        if rec.get("was_active"):
                            _rb_s = _run_argv([sc_bin, "start", svc], timeout=15)
                            if _rb_s.returncode != 0:
                                errors.append(f"service_state:start_failed:{svc}:rc={_rb_s.returncode}")
                elif mgr == "rc-service":
                    rc_bin = shutil.which("rc-service")
                    rc_update_bin = shutil.which("rc-update")
                    if not rc_bin:
                        errors.append(f"service_state:rollback_unavailable:rc-service_missing:{svc}")
                    else:
                        if rec.get("was_enabled") and rc_update_bin:
                            _rb_e = _run_argv([rc_update_bin, "add", svc, "default"], timeout=15)
                            if _rb_e.returncode != 0:
                                errors.append(f"service_state:rc_enable_failed:{svc}:rc={_rb_e.returncode}")
                        if rec.get("was_active"):
                            _rb_s = _run_argv([rc_bin, svc, "start"], timeout=15)
                            if _rb_s.returncode != 0:
                                errors.append(f"service_state:rc_start_failed:{svc}:rc={_rb_s.returncode}")
                elif mgr == "service":
                    svc_bin = shutil.which("service")
                    if not svc_bin:
                        errors.append(f"service_state:rollback_unavailable:service_missing:{svc}")
                    elif rec.get("was_active"):
                        _rb_s = _run_argv([svc_bin, svc, "start"], timeout=15)
                        if _rb_s.returncode != 0:
                            errors.append(f"service_state:start_failed:{svc}:rc={_rb_s.returncode}")
            elif kind in ("iptables_raw", "iptables_filter"):
                ipt_bin = shutil.which("iptables")
                del_args = rec.get("del_args")
                if not (isinstance(del_args, list) and del_args):
                    errors.append(f"{kind}:rollback_invalid_spec")
                elif not ipt_bin:
                    errors.append(f"{kind}:rollback_unavailable:iptables_missing")
                else:
                    _rb_i = _run_argv([ipt_bin, *[str(a) for a in del_args]], timeout=15)
                    if _rb_i.returncode != 0:
                        errors.append(f"{kind}:delete_failed:rc={_rb_i.returncode}")
            elif kind == "registry" and platform.system().lower() == "windows":
                import winreg
                hive_const = (
                    winreg.HKEY_CURRENT_USER
                    if str(rec.get("hive") or "HKLM").upper() == "HKCU"
                    else winreg.HKEY_LOCAL_MACHINE
                )
                with winreg.CreateKeyEx(hive_const, str(rec["subkey"]), 0, winreg.KEY_WRITE) as key:
                    if rec.get("prev_exists"):
                        winreg.SetValueEx(key, str(rec["name"]), 0, int(rec["prev_type"]), rec["prev_val"])
                    else:
                        try:
                            winreg.DeleteValue(key, str(rec["name"]))
                        except FileNotFoundError:
                            pass
        except Exception as exc:
            errors.append(f"{kind}:{exc}")
    if services_to_reload:
        allowed_rb_svcs = [s for s in services_to_reload if s in ALLOWED_SERVICES]
        if allowed_rb_svcs:
            rel_res = _exec_service_reload({"services": allowed_rb_svcs}, dry_run=False)
            if not rel_res.ok:
                errors.append(f"service_reload:{rel_res.error or rel_res.summary}")
    if errors:
        return False, "; ".join(errors)
    return True, f"Rolled back {len(rollback_records)} primitive action(s)"


def execute_primitives(
    primitives: list[dict[str, Any]],
    *,
    dry_run: bool = False,
    state_dir: Path | None = None,
    root_override: Path | None = None,
) -> PrimitiveExecutionResult:
    if not isinstance(primitives, list) or not primitives:
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="none",
            summary="No typed primitives supplied",
            error="EMPTY_PRIMITIVES",
        )

    backup_dir = (state_dir or Path(tempfile.gettempdir()) / "exultia-primitive-backups")
    all_rollbacks: list[dict[str, Any]] = []
    summaries: list[str] = []
    state_hint: str | None = None
    pkg_state: str | None = None
    kernel_state: str | None = None
    has_runtime_guard = False
    other_state_hint: str | None = None
    min_version_verified_any = False
    app_state: str | None = None
    all_verified = True

    has_any_runtime_guard_spec = any(
        isinstance(it, dict)
        and str(it.get("type") or "").strip() in (
            "file.install_dropin",
            "file.disable_service_entries",
            "sysctl.ensure",
            "firewall.ensure_rule",
            "proxy.install_guard",
            "registry.ensure_value",
        )
        for it in primitives
    )

    for item in primitives:
        if not isinstance(item, dict):
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type="invalid",
                summary="Malformed primitive object",
                error="MALFORMED_PRIMITIVE",
            )
        p_type = str(item.get("type") or "").strip()
        params = item.get("params") if isinstance(item.get("params"), dict) else {}

        if p_type == "package.ensure_version":
            res = _exec_package_ensure_version(params, dry_run=dry_run)
            if res.ok and res.state_hint == "NOT_APPLICABLE":
                if all_rollbacks:
                    rollback_primitives(all_rollbacks)
                summaries.append(res.summary)
                return PrimitiveExecutionResult(
                    ok=True,
                    primitive_type="composite",
                    summary="; ".join(summaries),
                    verified=bool(all_verified and res.verified),
                    rollback_records=[],
                    state_hint="NOT_APPLICABLE",
                )
            if not res.ok and res.error == "EOL_UPSTREAM_REPO_UNAVAILABLE" and has_any_runtime_guard_spec:
                # EOL Kinetic Shield Mode: upstream vendor repo is retired, so skip package upgrade
                # and enforce the accompanying runtime Tier-1 hot-mitigation (drop-in/sysctl/firewall) as MITIGATED.
                summaries.append(f"{res.summary} -> falling back to Tier-1 runtime hot-mitigation")
                continue
            if res.ok and res.state_hint:
                pkg_state = res.state_hint
            if res.min_version_verified:
                min_version_verified_any = True
        elif p_type == "app_package.ensure_version":
            res = _exec_app_package_ensure_version(
                params,
                dry_run=dry_run,
                backup_dir=backup_dir,
                root_override=root_override,
            )
            if res.ok and res.state_hint == "NOT_APPLICABLE":
                if all_rollbacks:
                    rollback_primitives(all_rollbacks)
                summaries.append(res.summary)
                return PrimitiveExecutionResult(
                    ok=True,
                    primitive_type="composite",
                    summary="; ".join(summaries),
                    verified=bool(all_verified and res.verified),
                    rollback_records=[],
                    state_hint="NOT_APPLICABLE",
                )
            app_state = res.state_hint
            if res.state_hint == "REMEDIATION_VERIFIED" and res.ok:
                min_version_verified_any = True
        elif p_type == "proxy.install_guard":
            if params.get("only_when_app_active") and app_state == "REMEDIATION_VERIFIED":
                summaries.append("Skipped interim proxy guard (application package already verified upgraded)")
                continue
            res = _exec_proxy_install_guard(
                params,
                dry_run=dry_run,
                backup_dir=backup_dir,
                root_override=root_override,
            )
            if res.ok and res.state_hint == "MITIGATED":
                has_runtime_guard = True
            if res.ok and res.state_hint and res.state_hint != "NOT_APPLICABLE":
                other_state_hint = res.state_hint
        elif p_type == "file.install_dropin":
            res = _exec_file_install_dropin(params, dry_run=dry_run, backup_dir=backup_dir, root_override=root_override)
            if res.ok and not dry_run and res.state_hint not in ("NOT_APPLICABLE", "UNSUPPORTED", "INSUFFICIENT_EVIDENCE"):
                has_runtime_guard = True
            if res.ok and res.state_hint and res.state_hint != "NOT_APPLICABLE":
                other_state_hint = res.state_hint
        elif p_type == "file.disable_service_entries":
            res = _exec_file_disable_service_entries(params, dry_run=dry_run, backup_dir=backup_dir, root_override=root_override)
            if res.ok and not dry_run and res.state_hint not in ("NOT_APPLICABLE", "UNSUPPORTED", "INSUFFICIENT_EVIDENCE"):
                has_runtime_guard = True
            if res.ok and res.state_hint and res.state_hint != "NOT_APPLICABLE":
                other_state_hint = res.state_hint
        elif p_type == "service.reload":
            res = _exec_service_reload(params, dry_run=dry_run)
            if res.ok and res.state_hint and res.state_hint != "NOT_APPLICABLE":
                other_state_hint = res.state_hint
        elif p_type == "sysctl.ensure":
            res = _exec_sysctl_ensure(params, dry_run=dry_run, backup_dir=backup_dir, root_override=root_override)
            if res.ok and not dry_run and res.state_hint not in ("NOT_APPLICABLE", "UNSUPPORTED", "INSUFFICIENT_EVIDENCE"):
                has_runtime_guard = True
            if res.ok and res.state_hint and res.state_hint != "NOT_APPLICABLE":
                other_state_hint = res.state_hint
        elif p_type == "firewall.ensure_rule":
            res = _exec_firewall_ensure_rule(params, dry_run=dry_run)
            if res.ok and not dry_run and res.state_hint not in ("NOT_APPLICABLE", "UNSUPPORTED", "INSUFFICIENT_EVIDENCE"):
                has_runtime_guard = True
            if res.ok and res.state_hint and res.state_hint != "NOT_APPLICABLE":
                other_state_hint = res.state_hint
        elif p_type == "registry.ensure_value":
            res = _exec_registry_ensure_value(params, dry_run=dry_run)
            if res.ok and not dry_run and res.state_hint not in ("NOT_APPLICABLE", "UNSUPPORTED", "INSUFFICIENT_EVIDENCE"):
                has_runtime_guard = True
            if res.ok and res.state_hint and res.state_hint != "NOT_APPLICABLE":
                other_state_hint = res.state_hint
        elif p_type == "kernel.verify_running_version":
            res = _exec_kernel_verify_running_version(params)
            if res.ok and res.state_hint:
                kernel_state = res.state_hint
            if res.min_version_verified:
                min_version_verified_any = True
        else:
            if all_rollbacks:
                rollback_primitives(all_rollbacks)
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type=p_type or "unknown",
                summary=f"Unsupported typed primitive: {p_type}",
                error=f"UNKNOWN_PRIMITIVE:{p_type}",
            )

        all_rollbacks.extend(res.rollback_records)
        summaries.append(res.summary)
        all_verified = all_verified and bool(res.verified)
        if res.state_hint:
            state_hint = res.state_hint
        if not res.ok:
            if all_rollbacks:
                rollback_primitives(all_rollbacks)
            return PrimitiveExecutionResult(
                ok=False,
                primitive_type=p_type,
                summary=res.summary,
                verified=False,
                rollback_records=[],
                state_hint=res.state_hint,
                error=res.error,
            )

    if state_hint == "APP_ACTIVE_UNMANAGED":
        if all_rollbacks:
            rollback_primitives(all_rollbacks)
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="app_package.ensure_version",
            summary="; ".join(summaries),
            verified=False,
            rollback_records=[],
            state_hint="UNSUPPORTED",
            error="APP_ACTIVE_UNMANAGED_NO_GUARD",
        )

    if state_hint == "APP_UNPINNED_MIN_VERSION":
        if all_rollbacks:
            rollback_primitives(all_rollbacks)
        return PrimitiveExecutionResult(
            ok=False,
            primitive_type="app_package.ensure_version",
            summary="; ".join(summaries),
            verified=False,
            rollback_records=[],
            state_hint="INSUFFICIENT_EVIDENCE",
            error="MISSING_MIN_VERSION",
        )

    if kernel_state:
        final_state_hint = kernel_state
    elif pkg_state == "REMEDIATION_VERIFIED" or app_state == "REMEDIATION_VERIFIED" or other_state_hint == "REMEDIATION_VERIFIED":
        final_state_hint = "REMEDIATION_VERIFIED"
    elif has_runtime_guard:
        final_state_hint = "MITIGATED"
    elif pkg_state:
        final_state_hint = pkg_state
    elif app_state:
        final_state_hint = app_state
    else:
        final_state_hint = other_state_hint or state_hint

    return PrimitiveExecutionResult(
        ok=True,
        primitive_type="composite",
        summary="; ".join(summaries),
        verified=all_verified,
        rollback_records=all_rollbacks,
        state_hint=final_state_hint,
        min_version_verified=bool(final_state_hint == "REMEDIATION_VERIFIED" and min_version_verified_any),
    )
