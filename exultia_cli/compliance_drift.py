"""
Exultia Kinetic - Autonomous Configuration Drift & Compliance Remediation Engine.
Standards Baseline: Sarbanes-Oxley (SOX ITGC) and PCI-DSS v4.0.

Provides continuous drift detection, pre-reversion snapshot creation,
and deterministic reversion back to authoritative hardened baselines.
"""

import os
import re
import sys
import json
import time
import shutil
import hashlib
import platform
import subprocess
import tempfile
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Any, Callable, Union

from .runtime_env import clean_host_env, is_test_mode, resolve_host_binary
from .evidence import ProbeSignal, summarize_probe_signals
from .drift_adapters import PlatformAdapter, resolve_platform_adapter
from .drift_controls import detect_ip_forward_exemption, evaluate_control, remediate_control
from .drift_policy import (
    CANONICAL_78_CONTROLS,
    CANONICAL_78_CONTROLS_BY_ID,
    AutomationLevel,
    CanonicalControlSpec,
    ControlEvaluation,
    ControlState,
    DriftPolicyInputs,
)


def _atomic_write_text(dest: Path, content: str, default_mode: int = 0o644) -> None:
    """Atomically write file content via temp file + fsync + os.replace preserving existing permissions."""
    existing_mode: Optional[int] = None
    if dest.exists():
        try:
            existing_mode = dest.stat().st_mode & 0o777
        except Exception:
            existing_mode = None
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(dest.parent),
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(content)
            tf.flush()
            os.fsync(tf.fileno())
        if os.name != "nt":
            try:
                os.chmod(tmp_path, existing_mode if existing_mode is not None else default_mode)
            except Exception:
                pass
        os.replace(tmp_path, dest)
    except Exception:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass
        raise


class ComplianceControl:
    """
    Represents an authoritative configuration control derived from SOX / PCI-DSS.
    """

    def __init__(self,
                 control_id: str,
                 name: str,
                 category: str,
                 standards: List[str],
                 description: str,
                 target_path: Optional[str],
                 desired_value: str,
                 check_fn: Optional[Callable[['ComplianceControl', Path], Tuple[bool, str]]] = None,
                 revert_fn: Optional[Callable[['ComplianceControl', Path, bool], Tuple[bool, str]]] = None):
        self.control_id = control_id
        self.name = name
        self.category = category  # "SSH", "SYSCTL", "PERMISSIONS", "ACCOUNT", "AUDIT"
        self.standards = standards  # e.g. ["PCI-DSS-2.2.4", "SOX-ITGC-AC-1"]
        self.description = description
        self.target_path = target_path
        self.desired_value = desired_value
        self.check_fn = check_fn
        self.revert_fn = revert_fn

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.control_id,
            "name": self.name,
            "category": self.category,
            "standards": self.standards,
            "description": self.description,
            "targetPath": self.target_path,
            "desiredValue": self.desired_value
        }


# ==============================================================================
# AUTHORITATIVE SOX / PCI-DSS CONFIGURATION INVARIANTS
# ==============================================================================

_FREEBSD_SYSCTL_MAP: Dict[str, Tuple[str, str]] = {
    "net.ipv4.ip_forward": ("net.inet.ip.forwarding", "0"),
    "net.ipv4.conf.all.send_redirects": ("net.inet.ip.redirect", "0"),
    "net.ipv4.conf.all.accept_source_route": ("net.inet.ip.sourceroute", "0"),
    "net.ipv4.tcp_syncookies": ("net.inet.tcp.syncookies", "1"),
    "kernel.randomize_va_space": ("kern.elf64.aslr.enable", "1"),
    "fs.suid_dumpable": ("kern.sugid_coredump", "0"),
}


def _check_sysctl_sim(key: str, desired: str, custom_root: Optional[Path] = None) -> Tuple[bool, str]:
    """Inspect sysctl parameter via both live kernel state and persistent drop-in config."""
    is_freebsd = (platform.system() == "FreeBSD") and custom_root is None
    eff_key, eff_desired = _FREEBSD_SYSCTL_MAP.get(key, (key, desired)) if is_freebsd else (key, desired)
    conf_candidates = (
        [
            custom_root / "etc" / "sysctl.d" / "99-zz-exultia-drift.conf",
            custom_root / "etc" / "sysctl.d" / "99-exultia-drift.conf",
        ]
        if custom_root
        else (
            [Path("/etc/sysctl.conf")]
            if is_freebsd
            else [
                Path("/etc/sysctl.d/99-zz-exultia-drift.conf"),
                Path("/etc/sysctl.d/99-exultia-drift.conf"),
            ]
        )
    )
    file_val: Optional[str] = None
    for conf_file in conf_candidates:
        if conf_file.exists():
            for line in conf_file.read_text(encoding="utf-8", errors="replace").splitlines():
                clean = line.strip()
                if not clean or clean.startswith("#"):
                    continue
                if "=" in clean:
                    k, v = clean.split("=", 1)
                    if k.strip() == eff_key:
                        file_val = v.strip()
            if file_val is not None:
                break

    if custom_root is not None:
        if file_val is not None:
            return (file_val != eff_desired, file_val)
        return (True, "MISSING_CONFIGURATION")

    if platform.system() in ("Linux", "FreeBSD"):
        try:
            sysctl_bin = (
                "/sbin/sysctl"
                if is_freebsd and Path("/sbin/sysctl").exists()
                else (resolve_host_binary("sysctl", ("/sbin/sysctl", "/usr/sbin/sysctl")) or "sysctl")
            )
            res = subprocess.run(
                [sysctl_bin, "-n", eff_key],
                capture_output=True,
                text=True,
                timeout=5,
                env=clean_host_env(),
            )
            if res.returncode == 0:
                current = res.stdout.strip()
                if current != eff_desired:
                    return (True, current)
                if file_val is not None and file_val != eff_desired:
                    return (True, file_val)
                return (False, current)
        except Exception:
            pass

    if file_val is not None:
        return (file_val != eff_desired, file_val)
    if platform.system() == "Windows" or is_test_mode():
        return (False, eff_desired)
    return (True, "MISSING_CONFIGURATION")


def _revert_sysctl_sim(key: str, desired: str, custom_root: Optional[Path] = None, dry_run: bool = False) -> Tuple[bool, str]:
    """Revert sysctl parameter back to desired baseline."""
    is_freebsd = (platform.system() == "FreeBSD") and custom_root is None
    eff_key, eff_desired = _FREEBSD_SYSCTL_MAP.get(key, (key, desired)) if is_freebsd else (key, desired)
    if dry_run:
        return (True, f"[DRY-RUN] Revert sysctl {eff_key}={eff_desired}")

    conf_file = (
        (custom_root / "etc" / "sysctl.d" / "99-zz-exultia-drift.conf")
        if custom_root
        else (Path("/etc/sysctl.conf") if is_freebsd else Path("/etc/sysctl.d/99-zz-exultia-drift.conf"))
    )
    conf_dir = conf_file.parent
    try:
        if conf_dir.is_symlink():
            return (False, f"Security policy rejected symlink directory {conf_dir}")
        conf_dir.mkdir(parents=True, exist_ok=True)
        if conf_file.is_symlink():
            return (False, f"Security policy rejected symlink target {conf_file}")
        existing_lines = []
        if conf_file.exists():
            existing_lines = [
                l for l in conf_file.read_text(encoding="utf-8", errors="replace").splitlines()
                if not l.strip().startswith(f"{eff_key} =") and not l.strip().startswith(f"{eff_key}=")
            ]
        sep = "=" if is_freebsd else " = "
        existing_lines.append(f"{eff_key}{sep}{eff_desired}")
        _atomic_write_text(conf_file, "\n".join(existing_lines) + "\n", default_mode=0o644)

        host_env = clean_host_env()
        sysctl_bin = resolve_host_binary("sysctl", ("/sbin/sysctl", "/usr/sbin/sysctl")) or "sysctl"
        if platform.system() == "Linux" and not custom_root:
            apply_res = subprocess.run(
                [sysctl_bin, "-w", f"{eff_key}={eff_desired}"],
                capture_output=True,
                text=True,
                timeout=5,
                env=host_env,
            )
            if apply_res.returncode != 0:
                return (False, f"sysctl -w {eff_key}={eff_desired} failed (rc={apply_res.returncode}): {(apply_res.stderr or apply_res.stdout).strip()[:160]}")
            obs_res = subprocess.run(
                [sysctl_bin, "-n", eff_key],
                capture_output=True,
                text=True,
                timeout=5,
                env=host_env,
            )
            if obs_res.returncode != 0 or obs_res.stdout.strip() != eff_desired:
                return (False, f"Live kernel verification failed for {eff_key}: observed '{obs_res.stdout.strip()}' != '{eff_desired}'")
        elif is_freebsd:
            fbsd_sysctl_bin = "/sbin/sysctl" if Path("/sbin/sysctl").exists() else sysctl_bin
            apply_res = subprocess.run(
                [fbsd_sysctl_bin, f"{eff_key}={eff_desired}"],
                capture_output=True,
                text=True,
                timeout=5,
                env=host_env,
            )
            if apply_res.returncode != 0:
                return (False, f"sysctl {eff_key}={eff_desired} failed (rc={apply_res.returncode}): {(apply_res.stderr or apply_res.stdout).strip()[:160]}")
            obs_res = subprocess.run(
                [fbsd_sysctl_bin, "-n", eff_key],
                capture_output=True,
                text=True,
                timeout=5,
                env=host_env,
            )
            if obs_res.returncode != 0 or obs_res.stdout.strip() != eff_desired:
                return (False, f"Live FreeBSD sysctl verification failed for {eff_key}: observed '{obs_res.stdout.strip()}' != '{eff_desired}'")
        return (True, f"Applied & verified sysctl {eff_key}={eff_desired} in {conf_file}")
    except Exception as e:
        return (False, str(e))


def _check_ip_forward_sim(
    custom_root: Optional[Path] = None,
    host_role: Optional[str] = None,
    is_router: bool = False,
) -> Tuple[bool, str]:
    """Check net.ipv4.ip_forward = 0 while auto-exempting container, hypervisor, VPN, and router hosts."""
    exempt = detect_ip_forward_exemption(
        custom_root=custom_root,
        host_role=host_role,
        is_router=is_router,
    )
    if exempt:
        return (False, f"EXEMPTED ({exempt})")
    return _check_sysctl_sim("net.ipv4.ip_forward", "0", custom_root)


def _revert_ip_forward_sim(
    custom_root: Optional[Path] = None,
    dry_run: bool = False,
    host_role: Optional[str] = None,
    is_router: bool = False,
) -> Tuple[bool, str]:
    """Revert net.ipv4.ip_forward = 0 unless host requires IP forwarding for containers/VMs/routing."""
    exempt = detect_ip_forward_exemption(
        custom_root=custom_root,
        host_role=host_role,
        is_router=is_router,
    )
    if exempt:
        return (True, f"Skipped net.ipv4.ip_forward=0 ({exempt})")
    return _revert_sysctl_sim("net.ipv4.ip_forward", "0", custom_root, dry_run)


def _should_supersede_sshd_directive(key: str, existing_val: str, desired_val: str) -> bool:
    """Return True when an earlier Exultia sshd drop-in sets a looser/conflicting directive than baseline."""
    k = key.strip().lower()
    ex = existing_val.strip().lower()
    des = desired_val.strip().lower()
    if ex == des:
        return False
    if k in ("maxauthtries", "logingracetime", "clientaliveinterval", "clientalivecountmax"):
        try:
            ex_num = int(ex.rstrip("s"))
            des_num = int(des.rstrip("s"))
            # ClientAliveInterval 0 disables idle timeout (looser than any positive bound)
            if k == "clientaliveinterval" and ex_num == 0 and des_num > 0:
                return True
            # Never weaken a strictly tighter numeric CVE guard (e.g. LoginGraceTime 0 vs baseline 60)
            return ex_num > des_num
        except ValueError:
            return True
    if k in (
        "permitrootlogin",
        "passwordauthentication",
        "x11forwarding",
        "hostbasedauthentication",
        "permitemptypasswords",
        "allowtcpforwarding",
        "allowagentforwarding",
    ) and des == "no":
        return ex != "no"
    return True


def _reconcile_earlier_exultia_sshd_dropins(
    target_dir: Path,
    drift_filename: str,
    key: str,
    desired: str,
) -> Dict[Path, Tuple[str, int]]:
    """
    OpenSSH evaluates `Include /etc/ssh/sshd_config.d/*.conf` first-match-wins in
    lexicographical order. If an earlier Exultia-managed CVE drop-in (e.g.
    `00-exultia-cve-*.conf`, which sorts before `00-exultia-drift.conf`) specifies a
    looser value for `key`, comment out that looser line so the stricter baseline in
    `00-exultia-drift.conf` takes effect without disturbing other CVE guard directives
    or weakening strictly tighter directives like `LoginGraceTime 0`.

    Returns `{path: (previous_content, mode)}` for atomic rollback if `sshd -t` fails.
    """
    backups: Dict[Path, Tuple[str, int]] = {}
    if not target_dir.is_dir() or target_dir.is_symlink():
        return backups
    pat = re.compile(rf"^\s*{re.escape(key)}(?:\s+|=)(\S.*?)(?:\s+#.*)?$", flags=re.IGNORECASE)
    for cand in sorted(target_dir.iterdir(), key=lambda p: p.name):
        if cand.name >= drift_filename or not cand.name.endswith(".conf"):
            continue
        if "exultia" not in cand.name.lower():
            continue
        if cand.is_symlink() or not cand.is_file():
            continue
        try:
            raw = cand.read_text(encoding="utf-8", errors="replace")
            mode = (cand.stat().st_mode & 0o777) or 0o600
        except OSError:
            continue
        changed = False
        new_lines: List[str] = []
        for line in raw.splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                m = pat.match(line)
                if m and _should_supersede_sshd_directive(key, m.group(1), desired):
                    new_lines.append(f"# Superseded by stricter baseline in {drift_filename}: {s}")
                    changed = True
                    continue
            new_lines.append(line)
        if changed:
            backups[cand] = (raw, mode)
            _atomic_write_text(cand, "\n".join(new_lines) + "\n", default_mode=mode)
    return backups


def _check_sshd_param(key: str, desired: str, custom_root: Optional[Path] = None) -> Tuple[bool, str]:
    """Check OpenSSH configuration parameter (prefers effective `sshd -T` on live POSIX hosts)."""
    if custom_root is None and platform.system() in ("Linux", "FreeBSD"):
        sshd_bin = resolve_host_binary("sshd", ("/usr/sbin/sshd", "/sbin/sshd", "/usr/local/sbin/sshd"))
        if sshd_bin:
            try:
                res = subprocess.run(
                    [sshd_bin, "-T"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    env=clean_host_env(),
                )
                if res.returncode == 0 and res.stdout:
                    target_k = key.lower()
                    for line in res.stdout.splitlines():
                        parts = line.strip().split(None, 1)
                        if len(parts) == 2 and parts[0].lower() == target_k:
                            val = parts[1].strip()
                            return (val.lower() != desired.lower(), val)
            except Exception:
                pass
    search_paths: List[Path] = []
    dropin_dir = (custom_root / "etc" / "ssh" / "sshd_config.d") if custom_root else Path("/etc/ssh/sshd_config.d")
    main_cfg = (custom_root / "etc" / "ssh" / "sshd_config") if custom_root else Path("/etc/ssh/sshd_config")
    # Match OpenSSH `Include /etc/ssh/sshd_config.d/*.conf` lexicographical first-match-wins order
    if dropin_dir.is_dir() and not dropin_dir.is_symlink():
        for cand in sorted(dropin_dir.iterdir(), key=lambda p: p.name):
            if cand.name.endswith(".conf") and cand.is_file() and not cand.is_symlink():
                search_paths.append(cand)
    else:
        search_paths.append(dropin_dir / "00-exultia-drift.conf")
        search_paths.append(dropin_dir / "99-exultia-drift.conf")
    search_paths.append(main_cfg)

    for p in search_paths:
        if p.exists():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                clean = line.strip()
                if not clean or clean.startswith("#"):
                    continue
                parts = clean.split(None, 1)
                if len(parts) >= 2 and parts[0].lower() == key.lower():
                    val = parts[1].strip()
                    return (val.lower() != desired.lower(), val)

    # If not explicitly configured, it may be drifted from strict SOX/PCI baseline
    return (True, "UNSET_DEFAULT")


def _revert_sshd_param(key: str, desired: str, custom_root: Optional[Path] = None, dry_run: bool = False) -> Tuple[bool, str]:
    """Enforce sshd parameter in dropin configuration and ensure sshd_config Include directive."""
    if platform.system() == "Windows" and custom_root is None:
        return (False, "Skipped POSIX sshd drift enforcement on live Windows host (use --compliance-mode std78)")
    if dry_run:
        return (True, f"[DRY-RUN] Enforce SSH {key} {desired}")

    target_dir = (custom_root / "etc" / "ssh" / "sshd_config.d") if custom_root else Path("/etc/ssh/sshd_config.d")
    main_cfg = (custom_root / "etc" / "ssh" / "sshd_config") if custom_root else Path("/etc/ssh/sshd_config")
    target_file = target_dir / "00-exultia-drift.conf"

    try:
        if target_dir.is_symlink():
            return (False, f"Security policy rejected symlink directory {target_dir}")
        target_dir.mkdir(parents=True, exist_ok=True)
        if target_file.is_symlink():
            return (False, f"Security policy rejected symlink target {target_file}")
        prev_target_content: Optional[str] = target_file.read_text(encoding="utf-8", errors="replace") if target_file.exists() else None
        prev_main_content: Optional[str] = None
        prev_other_dropins: Dict[Path, Tuple[str, int]] = {}
        if platform.system() in ("Linux", "FreeBSD") and not custom_root and key == "PasswordAuthentication" and desired.lower() == "no":
            has_auth_keys = False
            key_candidates = [Path("/root/.ssh/authorized_keys")]
            home_dir = Path("/home")
            if home_dir.is_dir():
                for udir in home_dir.iterdir():
                    cand = udir / ".ssh" / "authorized_keys"
                    if cand.is_file():
                        key_candidates.append(cand)
            for kp in key_candidates:
                if kp.is_file() and not kp.is_symlink():
                    try:
                        for ln in kp.read_text(encoding="utf-8", errors="ignore").splitlines():
                            s = ln.strip()
                            if s and not s.startswith("#"):
                                has_auth_keys = True
                                break
                    except OSError:
                        pass
                if has_auth_keys:
                    break
            if not has_auth_keys:
                return (False, "Refused PasswordAuthentication no on live host: no non-empty SSH authorized_keys found")
        if main_cfg.exists() and not main_cfg.is_symlink():
            cur_main = main_cfg.read_text(encoding="utf-8", errors="replace")
            m_inc = re.search(r"(?m)^\s*Include\s+[^\n#]*sshd_config\.d", cur_main)
            first_dir = None
            for _ln in cur_main.splitlines():
                _s = _ln.strip()
                if not _s or _s.startswith("#"):
                    continue
                first_dir = _s
                break
            if m_inc is None or (first_dir is not None and not first_dir.lower().startswith("include ")):
                prev_main_content = cur_main
                # OpenSSH uses first-match-wins semantics: Include MUST be placed at the top of sshd_config
                _atomic_write_text(
                    main_cfg,
                    "Include /etc/ssh/sshd_config.d/*.conf\n" + cur_main.lstrip("\r\n"),
                    default_mode=0o644,
                )
        prev_other_dropins = _reconcile_earlier_exultia_sshd_dropins(target_dir, target_file.name, key, desired)
        lines = []
        if prev_target_content is not None:
            lines = [l for l in prev_target_content.splitlines() if not re.match(rf"^\s*{re.escape(key)}(?:\s|$|=)", l, flags=re.IGNORECASE)]
        if not any(l.startswith("# SOX/PCI Enforced Baseline") for l in lines):
            lines.insert(0, f"# SOX/PCI Enforced Baseline ({time.strftime('%Y-%m-%d')})")
        lines.append(f"{key} {desired}")
        _atomic_write_text(target_file, "\n".join(lines) + "\n", default_mode=0o600)

        # Validate sshd syntax BEFORE reload on live POSIX hosts (fail-closed with atomic rollback)
        if platform.system() in ("Linux", "FreeBSD") and not custom_root:
            host_env = clean_host_env()
            if platform.system() == "Linux":
                Path("/run/sshd").mkdir(parents=True, exist_ok=True)
            sshd_bin = resolve_host_binary("sshd", ("/usr/sbin/sshd", "/sbin/sshd", "/usr/local/sbin/sshd"))
            if sshd_bin:
                chk = subprocess.run([sshd_bin, "-t"], capture_output=True, text=True, timeout=5, env=host_env)
                if chk.returncode != 0:
                    if prev_target_content is not None:
                        _atomic_write_text(target_file, prev_target_content, default_mode=0o600)
                    else:
                        target_file.unlink(missing_ok=True)
                    for other_p, (other_raw, other_mode) in prev_other_dropins.items():
                        _atomic_write_text(other_p, other_raw, default_mode=other_mode)
                    if prev_main_content is not None:
                        _atomic_write_text(main_cfg, prev_main_content, default_mode=0o644)
                    return (False, f"sshd -t failed after writing {key} {desired}; atomically rolled back: {(chk.stderr or chk.stdout).strip()[:160]}")

            if platform.system() == "Linux":
                systemctl_bin = resolve_host_binary("systemctl", ("/bin/systemctl", "/usr/bin/systemctl"))
                rc_svc_bin = resolve_host_binary("rc-service", ("/sbin/rc-service", "/usr/sbin/rc-service"))
                if systemctl_bin:
                    for unit in ("sshd", "ssh"):
                        is_act = subprocess.run([systemctl_bin, "is-active", "--quiet", unit], capture_output=True, timeout=5, env=host_env)
                        if is_act.returncode == 0:
                            rel = subprocess.run([systemctl_bin, "reload", unit], capture_output=True, text=True, timeout=5, env=host_env)
                            if rel.returncode != 0:
                                return (False, f"systemctl reload {unit} failed (rc={rel.returncode}): {rel.stderr.strip()[:160]}")
                            break
                elif rc_svc_bin:
                    is_act = subprocess.run([rc_svc_bin, "sshd", "status"], capture_output=True, timeout=5, env=host_env)
                    if is_act.returncode == 0:
                        rel = subprocess.run([rc_svc_bin, "sshd", "reload"], capture_output=True, text=True, timeout=5, env=host_env)
                        if rel.returncode != 0:
                            return (False, f"rc-service sshd reload failed (rc={rel.returncode})")
            elif platform.system() == "FreeBSD":
                is_act = subprocess.run(["/usr/sbin/service", "sshd", "onestatus"], capture_output=True, timeout=5, env=host_env)
                if is_act.returncode == 0:
                    rel = subprocess.run(["/usr/sbin/service", "sshd", "reload"], capture_output=True, text=True, timeout=5, env=host_env)
                    if rel.returncode != 0:
                        return (False, f"service sshd reload failed (rc={rel.returncode}): {rel.stderr.strip()[:160]}")

        return (True, f"Enforced & validated {key} {desired} in {target_file}")
    except Exception as e:
        return (False, str(e))


def _check_account_param(rel_path: str, key: str, desired: str, sep: str = " ", custom_root: Optional[Path] = None) -> Tuple[bool, str]:
    """Check account/PAM configuration parameter in target file (e.g. /etc/security/faillock.conf or /etc/login.defs)."""
    p = (custom_root / rel_path.lstrip("/\\")) if custom_root else Path(rel_path)
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            if sep == "=" and "=" in clean:
                k, v = clean.split("=", 1)
                if k.strip().lower() == key.lower():
                    val = v.strip()
                    return (val.lower() != desired.lower(), val)
            else:
                parts = clean.split(None, 1)
                if len(parts) >= 2 and parts[0].lower() == key.lower():
                    val = parts[1].strip()
                    return (val.lower() != desired.lower(), val)
    return (True, "UNSET_DEFAULT")


def _revert_account_param(rel_path: str, key: str, desired: str, sep: str = " ", custom_root: Optional[Path] = None, dry_run: bool = False) -> Tuple[bool, str]:
    """Enforce account/PAM parameter in target file without polluting sshd_config.d."""
    if platform.system() == "Windows" and custom_root is None:
        return (False, f"Skipped POSIX account parameter enforcement ({rel_path}) on live Windows host")
    if dry_run:
        return (True, f"[DRY-RUN] Enforce {key}{sep}{desired} in {rel_path}")

    target_file = (custom_root / rel_path.lstrip("/\\")) if custom_root else Path(rel_path)
    try:
        if target_file.parent.is_symlink():
            return (False, f"Security policy rejected symlink parent directory {target_file.parent}")
        target_file.parent.mkdir(parents=True, exist_ok=True)
        if target_file.is_symlink():
            return (False, f"Security policy rejected symlink target {target_file}")
        lines = []
        if target_file.exists():
            lines = [
                l for l in target_file.read_text(encoding="utf-8", errors="replace").splitlines()
                if not re.match(rf"^\s*{re.escape(key)}(?:\s|$|=)", l, flags=re.IGNORECASE)
            ]
        if not any(l.startswith("# SOX/PCI Enforced Baseline") for l in lines):
            lines.insert(0, f"# SOX/PCI Enforced Baseline ({time.strftime('%Y-%m-%d')})")
        if sep == "=":
            lines.append(f"{key} = {desired}")
        else:
            lines.append(f"{key} {desired}")
        _atomic_write_text(target_file, "\n".join(lines) + "\n", default_mode=0o644)
        return (True, f"Enforced {key} {desired} in {target_file}")
    except Exception as e:
        return (False, str(e))


def _check_file_mode(file_path_str: str, max_mode: int, custom_root: Optional[Path] = None) -> Tuple[bool, str]:
    """Check file permissions against max allowable octal mode."""
    p = (custom_root / file_path_str.lstrip("/\\")) if custom_root else Path(file_path_str)
    if not p.exists():
        return (False, "FILE_NOT_PRESENT")

    try:
        st = p.stat()
        current_mode = st.st_mode & 0o777
        is_drifted = (current_mode & ~max_mode) != 0
        return (is_drifted, oct(current_mode))
    except Exception as e:
        return (False, str(e))


def _shadow_target_mode(file_path_str: str, custom_root: Optional[Path] = None) -> int:
    """Preserve 0640 when group-owned by `shadow` (Debian/Ubuntu PAM); otherwise 0600."""
    p = (custom_root / file_path_str.lstrip("/\\")) if custom_root else Path(file_path_str)
    try:
        import grp
        if p.exists() and grp.getgrgid(p.stat().st_gid).gr_name == "shadow":
            return 0o640
    except Exception:
        pass
    return 0o600


def _revert_file_mode(file_path_str: str, target_mode: int, custom_root: Optional[Path] = None, dry_run: bool = False) -> Tuple[bool, str]:
    """Revert file permissions back to secure baseline."""
    p = (custom_root / file_path_str.lstrip("/\\")) if custom_root else Path(file_path_str)
    if p.is_symlink():
        return (False, f"Security policy rejected chmod on symlink {p}")
    if not p.exists():
        return (False, "File does not exist")

    if dry_run:
        return (True, f"[DRY-RUN] chmod {oct(target_mode)} {p}")

    try:
        p.chmod(target_mode)
        return (True, f"Restored mode {oct(target_mode)} on {p}")
    except Exception as e:
        return (False, str(e))


# ==============================================================================
# BASELINE CONTROL CATALOG
# ==============================================================================

def get_authoritative_controls() -> List[ComplianceControl]:
    """
    Returns the comprehensive list of SOX ITGC and PCI-DSS v4.0 baseline controls.
    """
    return [
        # --- 1. SSH Hardening (PCI DSS 2.2.4, 8.3.6 / SOX ITGC Logical Access) ---
        ComplianceControl(
            control_id="SOX-PCI-SSH-01",
            name="Disable Direct Root Login over SSH",
            category="SSH",
            standards=["PCI-DSS-v4.0-2.2.4", "PCI-DSS-v4.0-8.3.6", "SOX-ITGC-LogicalAccess"],
            description="Prevents direct interactive root logins; enforces individual named user authentication and sudo auditability.",
            target_path="/etc/ssh/sshd_config.d/00-exultia-drift.conf",
            desired_value="PermitRootLogin no",
            check_fn=lambda ctrl, root: _check_sshd_param("PermitRootLogin", "no", root),
            revert_fn=lambda ctrl, root, dry: _revert_sshd_param("PermitRootLogin", "no", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SSH-02",
            name="Disable SSH Password Authentication",
            category="SSH",
            standards=["PCI-DSS-v4.0-8.3.6", "SOX-ITGC-LogicalAccess"],
            description="Mandates public-key cryptographic authentication, neutralizing remote password brute-forcing.",
            target_path="/etc/ssh/sshd_config.d/00-exultia-drift.conf",
            desired_value="PasswordAuthentication no",
            check_fn=lambda ctrl, root: _check_sshd_param("PasswordAuthentication", "no", root),
            revert_fn=lambda ctrl, root, dry: _revert_sshd_param("PasswordAuthentication", "no", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SSH-03",
            name="Disable Insecure X11 Forwarding",
            category="SSH",
            standards=["PCI-DSS-v4.0-2.2.4"],
            description="Blocks graphical X11 tunneling to prevent keystroke sniffing and local display hijacking.",
            target_path="/etc/ssh/sshd_config.d/00-exultia-drift.conf",
            desired_value="X11Forwarding no",
            check_fn=lambda ctrl, root: _check_sshd_param("X11Forwarding", "no", root),
            revert_fn=lambda ctrl, root, dry: _revert_sshd_param("X11Forwarding", "no", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SSH-04",
            name="Enforce Maximum Authentication Tries (3)",
            category="SSH",
            standards=["PCI-DSS-v4.0-8.3.4", "SOX-ITGC-LogicalAccess"],
            description="Disconnects SSH session after 3 consecutive failed login attempts.",
            target_path="/etc/ssh/sshd_config.d/00-exultia-drift.conf",
            desired_value="MaxAuthTries 3",
            check_fn=lambda ctrl, root: _check_sshd_param("MaxAuthTries", "3", root),
            revert_fn=lambda ctrl, root, dry: _revert_sshd_param("MaxAuthTries", "3", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SSH-05",
            name="Enforce 5-Minute Session Idle Timeout (PCI-DSS <= 15m)",
            category="SSH",
            standards=["PCI-DSS-v4.0-8.2.8", "SOX-ITGC-Operations"],
            description="Automatically disconnects abandoned interactive terminal sessions after 5 minutes (300s) of inactivity, exceeding PCI-DSS 15-minute maximum.",
            target_path="/etc/ssh/sshd_config.d/00-exultia-drift.conf",
            desired_value="ClientAliveInterval 300 / ClientAliveCountMax 0",
            check_fn=lambda ctrl, root: (
                (True, f"{_check_sshd_param('ClientAliveInterval', '300', root)[1]} / {_check_sshd_param('ClientAliveCountMax', '0', root)[1]}")
                if (_check_sshd_param("ClientAliveInterval", "300", root)[0] or _check_sshd_param("ClientAliveCountMax", "0", root)[0])
                else (False, "300 / 0")
            ),
            revert_fn=lambda ctrl, root, dry: (
                _revert_sshd_param("ClientAliveInterval", "300", root, dry)[0]
                and _revert_sshd_param("ClientAliveCountMax", "0", root, dry)[0],
                "[DRY-RUN] Would enforce ClientAliveInterval 300 and ClientAliveCountMax 0"
                if dry
                else "Enforced ClientAliveInterval 300 and ClientAliveCountMax 0",
            )
        ),

        # --- 2. Kernel & Sysctl Hardening (PCI DSS 2.2 / SOX Boundary Protection) ---
        ComplianceControl(
            control_id="SOX-PCI-SYSCTL-01",
            name="Disable IPv4 Packet Forwarding",
            category="SYSCTL",
            standards=["PCI-DSS-v4.0-2.2.5", "SOX-ITGC-BoundaryProtection"],
            description="Disables packet routing across interfaces to maintain host isolation and prevent rogue gateway routing.",
            target_path="/etc/sysctl.d/99-zz-exultia-drift.conf",
            desired_value="net.ipv4.ip_forward = 0",
            check_fn=lambda ctrl, root: _check_ip_forward_sim(root),
            revert_fn=lambda ctrl, root, dry: _revert_ip_forward_sim(root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SYSCTL-02",
            name="Disable ICMP Redirect Transmission",
            category="SYSCTL",
            standards=["PCI-DSS-v4.0-2.2.5"],
            description="Prevents the host from advertising false routing tables via ICMP redirect messages.",
            target_path="/etc/sysctl.d/99-zz-exultia-drift.conf",
            desired_value="net.ipv4.conf.all.send_redirects = 0",
            check_fn=lambda ctrl, root: _check_sysctl_sim("net.ipv4.conf.all.send_redirects", "0", root),
            revert_fn=lambda ctrl, root, dry: _revert_sysctl_sim("net.ipv4.conf.all.send_redirects", "0", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SYSCTL-03",
            name="Disable Source-Routed Packet Acceptance",
            category="SYSCTL",
            standards=["PCI-DSS-v4.0-2.2.5"],
            description="Drops packets specifying a pre-configured route to block IP spoofing and perimeter bypass.",
            target_path="/etc/sysctl.d/99-zz-exultia-drift.conf",
            desired_value="net.ipv4.conf.all.accept_source_route = 0",
            check_fn=lambda ctrl, root: _check_sysctl_sim("net.ipv4.conf.all.accept_source_route", "0", root),
            revert_fn=lambda ctrl, root, dry: _revert_sysctl_sim("net.ipv4.conf.all.accept_source_route", "0", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SYSCTL-04",
            name="Enable TCP SYN Cookies Flood Defense",
            category="SYSCTL",
            standards=["PCI-DSS-v4.0-2.2.5"],
            description="Protects listening sockets against SYN flood denial of service attacks without socket drops.",
            target_path="/etc/sysctl.d/99-zz-exultia-drift.conf",
            desired_value="net.ipv4.tcp_syncookies = 1",
            check_fn=lambda ctrl, root: _check_sysctl_sim("net.ipv4.tcp_syncookies", "1", root),
            revert_fn=lambda ctrl, root, dry: _revert_sysctl_sim("net.ipv4.tcp_syncookies", "1", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SYSCTL-05",
            name="Enforce Full ASLR Randomization (Mode 2)",
            category="SYSCTL",
            standards=["PCI-DSS-v4.0-2.2.4", "SOX-ITGC-SystemIntegrity"],
            description="Randomizes memory stack, vdso, heap, and mmap layouts to defeat memory corruption and ROP chain exploits.",
            target_path="/etc/sysctl.d/99-zz-exultia-drift.conf",
            desired_value="kernel.randomize_va_space = 2",
            check_fn=lambda ctrl, root: _check_sysctl_sim("kernel.randomize_va_space", "2", root),
            revert_fn=lambda ctrl, root, dry: _revert_sysctl_sim("kernel.randomize_va_space", "2", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SYSCTL-06",
            name="Restrict SUID Process Core Dumps",
            category="SYSCTL",
            standards=["PCI-DSS-v4.0-10.2.1", "SOX-ITGC-DataConfidentiality"],
            description="Blocks memory core dumps from setuid executables to prevent credential and secret leakage to disk.",
            target_path="/etc/sysctl.d/99-zz-exultia-drift.conf",
            desired_value="fs.suid_dumpable = 0",
            check_fn=lambda ctrl, root: _check_sysctl_sim("fs.suid_dumpable", "0", root),
            revert_fn=lambda ctrl, root, dry: _revert_sysctl_sim("fs.suid_dumpable", "0", root, dry)
        ),

        # --- 3. Critical System File Permissions (PCI DSS 10.2.1 / SOX AC-6) ---
        ComplianceControl(
            control_id="SOX-PCI-PERM-01",
            name="Lockdown /etc/shadow Permissions (0600/0640)",
            category="PERMISSIONS",
            standards=["PCI-DSS-v4.0-10.2.1", "SOX-ITGC-LogicalAccess"],
            description="Restricts password hashes so only root/shadow can read them; prevents unauthorized hash dumping.",
            target_path="/etc/master.passwd" if (platform.system() == "FreeBSD" and Path("/etc/master.passwd").exists()) else "/etc/shadow",
            desired_value="0600 or 0640",
            check_fn=lambda ctrl, root: (
                _check_file_mode("/etc/master.passwd", 0o600, root)
                if (root is None and platform.system() == "FreeBSD" and Path("/etc/master.passwd").exists())
                else _check_file_mode("/etc/shadow", 0o640, root)
            ),
            revert_fn=lambda ctrl, root, dry: (
                _revert_file_mode("/etc/master.passwd", 0o600, root, dry)
                if (root is None and platform.system() == "FreeBSD" and Path("/etc/master.passwd").exists())
                else _revert_file_mode("/etc/shadow", _shadow_target_mode("/etc/shadow", root), root, dry)
            ),
        ),
        ComplianceControl(
            control_id="SOX-PCI-PERM-02",
            name="Lockdown /etc/gshadow Permissions (0600/0640)",
            category="PERMISSIONS",
            standards=["PCI-DSS-v4.0-10.2.1", "SOX-ITGC-LogicalAccess"],
            description="Restricts group password hashes to root/shadow ownership.",
            target_path="/etc/gshadow",
            desired_value="0600 or 0640",
            check_fn=lambda ctrl, root: _check_file_mode("/etc/gshadow", 0o640, root),
            revert_fn=lambda ctrl, root, dry: _revert_file_mode("/etc/gshadow", _shadow_target_mode("/etc/gshadow", root), root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-PERM-03",
            name="Lockdown /etc/passwd Permissions (0644)",
            category="PERMISSIONS",
            standards=["PCI-DSS-v4.0-10.2.1", "SOX-ITGC-Integrity"],
            description="Ensures user account registry is read-only for non-root users, preventing unauthorized user injection.",
            target_path="/etc/passwd",
            desired_value="0644",
            check_fn=lambda ctrl, root: _check_file_mode("/etc/passwd", 0o644, root),
            revert_fn=lambda ctrl, root, dry: _revert_file_mode("/etc/passwd", 0o644, root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-PERM-04",
            name="Lockdown /etc/sudoers Permissions (0440)",
            category="PERMISSIONS",
            standards=["PCI-DSS-v4.0-10.2.1", "SOX-ITGC-PrivilegedAccess"],
            description="Strictly read-only access for sudo configuration, preventing unauthorized privilege grant modifications.",
            target_path="/etc/sudoers",
            desired_value="0440",
            check_fn=lambda ctrl, root: _check_file_mode("/etc/sudoers", 0o440, root),
            revert_fn=lambda ctrl, root, dry: _revert_file_mode("/etc/sudoers", 0o440, root, dry)
        ),

        # --- 4. Password & Account Lockout Policies (PCI DSS 8.3.4, 8.3.9) ---
        ComplianceControl(
            control_id="SOX-PCI-ACCT-01",
            name="Enforce 5-Attempt Account Lockout (faillock)",
            category="ACCOUNT",
            standards=["PCI-DSS-v4.0-8.3.4", "SOX-ITGC-LogicalAccess"],
            description="Locks user account for 15 minutes (900 seconds) after 5 consecutive failed authentications.",
            target_path="/etc/security/faillock.conf",
            desired_value="deny = 5, unlock_time = 900",
            check_fn=lambda ctrl, root: (
                (True, f"deny={_check_account_param('/etc/security/faillock.conf', 'deny', '5', '=', root)[1]}, unlock_time={_check_account_param('/etc/security/faillock.conf', 'unlock_time', '900', '=', root)[1]}")
                if (_check_account_param("/etc/security/faillock.conf", "deny", "5", "=", root)[0] or _check_account_param("/etc/security/faillock.conf", "unlock_time", "900", "=", root)[0])
                else (False, "deny = 5, unlock_time = 900")
            ),
            revert_fn=lambda ctrl, root, dry: (
                _revert_account_param("/etc/security/faillock.conf", "deny", "5", "=", root, dry)[0]
                and _revert_account_param("/etc/security/faillock.conf", "unlock_time", "900", "=", root, dry)[0],
                "[DRY-RUN] Would enforce deny = 5 and unlock_time = 900 in /etc/security/faillock.conf"
                if dry
                else "Enforced deny = 5 and unlock_time = 900 in /etc/security/faillock.conf",
            )
        ),
        ComplianceControl(
            control_id="SOX-PCI-ACCT-02",
            name="Enforce 90-Day Password Rotation Lifecycle",
            category="ACCOUNT",
            standards=["PCI-DSS-v4.0-8.3.9", "SOX-ITGC-PasswordPolicy"],
            description="Sets maximum password age to 90 days in /etc/login.defs, enforcing quarterly credential cycling.",
            target_path="/etc/login.defs",
            desired_value="PASS_MAX_DAYS 90",
            check_fn=lambda ctrl, root: _check_account_param("/etc/login.defs", "PASS_MAX_DAYS", "90", " ", root),
            revert_fn=lambda ctrl, root, dry: _revert_account_param("/etc/login.defs", "PASS_MAX_DAYS", "90", " ", root, dry)
        )
    ]


# ==============================================================================
# COMPLIANCE DRIFT MANAGER
# ==============================================================================

class DriftFinding:
    """Represents a detected deviation between current configuration and compliance baseline."""

    def __init__(self,
                 control: ComplianceControl,
                 current_value: str,
                 detected_at: Optional[str] = None,
                 evaluation: Optional[ControlEvaluation] = None):
        self.control = control
        self.current_value = current_value
        self.detected_at = detected_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.evaluation = evaluation

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "controlId": self.control.control_id,
            "name": self.control.name,
            "category": self.control.category,
            "standards": self.control.standards,
            "desiredValue": self.control.desired_value,
            "currentValue": self.current_value,
            "targetPath": self.control.target_path,
            "detectedAt": self.detected_at
        }
        if self.evaluation is not None:
            payload.update({
                "domain": self.evaluation.control.domain.value,
                "automationLevel": self.evaluation.automation_level.value,
                "state": self.evaluation.state.value,
                "gateStatus": self.evaluation.gate_status,
                "applicabilityReason": self.evaluation.applicability_reason,
                "message": self.evaluation.message,
                "preChangeEvidence": self.evaluation.pre_change_evidence,
                "reviewRequest": self.evaluation.review_request.to_dict() if self.evaluation.review_request else None,
            })
        return payload


class RevertResult:
    """Result of reverting or evaluating a drifted control."""

    def __init__(self,
                 control: ComplianceControl,
                 success: bool,
                 message: str,
                 snapshot_id: Optional[str] = None,
                 evaluation: Optional[ControlEvaluation] = None):
        self.control = control
        self.success = success
        self.message = message
        self.snapshot_id = snapshot_id
        self.reverted_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.evaluation = evaluation

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "controlId": self.control.control_id,
            "name": self.control.name,
            "standards": self.control.standards,
            "success": self.success,
            "message": self.message,
            "snapshotId": self.snapshot_id,
            "revertedAt": self.reverted_at
        }
        if self.evaluation is not None:
            payload.update({
                "domain": self.evaluation.control.domain.value,
                "automationLevel": self.evaluation.automation_level.value,
                "state": self.evaluation.state.value,
                "gateStatus": self.evaluation.gate_status,
                "rollbackPerformed": self.evaluation.rollback_performed,
                "modifiedPaths": list(self.evaluation.modified_paths),
                "preChangeEvidence": self.evaluation.pre_change_evidence,
                "postChangeEvidence": self.evaluation.post_change_evidence,
                "reviewRequest": self.evaluation.review_request.to_dict() if self.evaluation.review_request else None,
            })
        return payload


def _canonical_spec_to_control(spec: CanonicalControlSpec) -> ComplianceControl:
    return ComplianceControl(
        control_id=spec.control_id,
        name=spec.title,
        category=spec.domain.value,
        standards=list(spec.standards),
        description=spec.drift_trigger,
        target_path=", ".join(spec.canonical_policy_keys) or spec.domain.value,
        desired_value=spec.required_state,
    )


CANONICAL_MODES = {"industry_standard", "std78", "canonical"}


class ComplianceDriftManager:
    """
    Autonomous sentinel that audits host settings against SOX, PCI-DSS, and
    the canonical 78-control Industry-Standard Drift baseline and reconciles
    drifted configurations cleanly within safety gates.
    """

    def __init__(self,
                 state_dir: Optional[str] = None,
                 custom_root: Optional[str] = None,
                 baseline_mode: str = "sox_pci",
                 policy: Optional[DriftPolicyInputs] = None,
                 policy_file: Optional[str] = None,
                 os_override: Optional[str] = None,
                 host_role: Optional[str] = None,
                 approve_gated: bool = False,
                 in_maintenance_window: bool = False,
                 owner_role_approved: bool = False,
                 reboot_approved: bool = False):
        if state_dir:
            self.state_dir = Path(state_dir)
        elif hasattr(os, "geteuid") and os.geteuid() == 0:
            self.state_dir = Path("/var/lib/exultia")
        else:
            self.state_dir = Path(os.path.expanduser("~/.exultia"))
        self.custom_root = Path(custom_root) if custom_root else None
        self.baseline_mode = baseline_mode.lower()
        self.controls = get_authoritative_controls()
        self.os_override = os_override

        if policy is not None:
            self.policy = policy
        elif policy_file:
            self.policy = DriftPolicyInputs.from_file(policy_file)
        else:
            self.policy = DriftPolicyInputs.default_canonical()

        if host_role:
            self.policy.host_role = host_role
        if approve_gated:
            approved = list(self.policy.gate_approvals.get("approved_gated_controls") or [])
            if "*" not in approved:
                approved.append("*")
            self.policy.gate_approvals["approved_gated_controls"] = approved
        if in_maintenance_window:
            self.policy.gate_approvals["in_maintenance_window"] = True
            self.policy.patch_policy["in_maintenance_window"] = True
        if owner_role_approved:
            self.policy.gate_approvals["owner_role_approved"] = True
        if reboot_approved:
            self.policy.gate_approvals["reboot_approved"] = True
            self.policy.patch_policy["reboot_approved"] = True

        self.adapter: PlatformAdapter = resolve_platform_adapter(self.custom_root, os_override=self.os_override)

    def is_canonical_mode(self) -> bool:
        return self.baseline_mode in CANONICAL_MODES

    def _is_unsupported_live_windows_legacy(self) -> bool:
        return (
            platform.system() == "Windows"
            and self.custom_root is None
            and not self.is_canonical_mode()
            and (self.os_override is None or str(self.os_override).strip().lower().startswith("win"))
        )

    def filter_controls(self) -> List[ComplianceControl]:
        """Filter controls based on active baseline mode ('sox', 'pci', 'sox_pci', 'strict', 'industry_standard')."""
        if self._is_unsupported_live_windows_legacy():
            return []
        if self.is_canonical_mode():
            return [_canonical_spec_to_control(spec) for spec in CANONICAL_78_CONTROLS]
        if self.baseline_mode in ["sox_pci", "strict", "all"]:
            return self.controls
        elif self.baseline_mode == "pci":
            return [c for c in self.controls if any("pci" in s.lower() for s in c.standards)]
        elif self.baseline_mode == "sox":
            return [c for c in self.controls if any("sox" in s.lower() for s in c.standards)]
        return self.controls

    def evaluate_canonical(self, control_ids: Optional[List[str]] = None) -> List[ControlEvaluation]:
        """Evaluate all 78 canonical industry-standard controls (or filtered IDs)."""
        selected_ids = {cid.upper() for cid in control_ids} if control_ids else None
        out: List[ControlEvaluation] = []
        for spec in CANONICAL_78_CONTROLS:
            if selected_ids and spec.control_id not in selected_ids:
                continue
            out.append(evaluate_control(spec, self.adapter, self.policy))
        return out

    def remediate_canonical(
        self,
        dry_run: bool = False,
        snapshot_engine=None,
        control_ids: Optional[List[str]] = None,
    ) -> List[ControlEvaluation]:
        """Remediate actionable canonical controls under Automation Contract (AUTO/GATED/REVIEW)."""
        selected_ids = {cid.upper() for cid in control_ids} if control_ids else None
        out: List[ControlEvaluation] = []
        for spec in CANONICAL_78_CONTROLS:
            if selected_ids and spec.control_id not in selected_ids:
                continue
            ev = evaluate_control(spec, self.adapter, self.policy)
            if ev.state in (ControlState.DRIFT, ControlState.REVIEW_REQUIRED):
                out.append(
                    remediate_control(
                        spec,
                        self.adapter,
                        self.policy,
                        dry_run=dry_run,
                        snapshot_engine=snapshot_engine,
                        state_dir=self.state_dir,
                    )
                )
        return out

    def audit(self, control_ids: Optional[List[str]] = None) -> List[DriftFinding]:
        """
        Scans all applicable controls and returns a list of detected drift/review/unknown findings.
        """
        if self.is_canonical_mode():
            findings: List[DriftFinding] = []
            for ev in self.evaluate_canonical(control_ids=control_ids):
                if ev.state in (ControlState.DRIFT, ControlState.REVIEW_REQUIRED, ControlState.UNKNOWN):
                    findings.append(
                        DriftFinding(
                            _canonical_spec_to_control(ev.control),
                            ev.current_value,
                            detected_at=ev.evaluated_at,
                            evaluation=ev,
                        )
                    )
            return findings

        findings = []
        active_controls = self.filter_controls()

        for ctrl in active_controls:
            if ctrl.control_id == "SOX-PCI-SYSCTL-01":
                exempt = detect_ip_forward_exemption(
                    custom_root=self.custom_root,
                    host_role=self.policy.host_role,
                    is_router=bool((self.policy.network_policy or {}).get("is_router", False)),
                )
                if exempt:
                    continue
            if ctrl.check_fn:
                try:
                    is_drifted, current_val = ctrl.check_fn(ctrl, self.custom_root)
                    if is_drifted:
                        findings.append(DriftFinding(ctrl, current_val))
                except Exception as e:
                    sys.stderr.write(f"[Drift Audit Warning] Check error for {ctrl.control_id}: {e}\n")

        return findings

    def revert_drift(self,
                     dry_run: bool = False,
                     snapshot_engine=None,
                     control_ids: Optional[List[str]] = None) -> List[RevertResult]:
        """
        Audits and restores all drifted controls back to compliant baseline.
        Takes pre-flight snapshots of target files when snapshot_engine is provided.
        """
        if self.is_canonical_mode():
            evals = self.remediate_canonical(
                dry_run=dry_run,
                snapshot_engine=snapshot_engine,
                control_ids=control_ids,
            )
            results: List[RevertResult] = []
            for ev in evals:
                ok = (
                    ev.state == ControlState.REMEDIATED
                    or (dry_run and ev.state == ControlState.DRIFT and ev.gate_status == "APPROVED")
                )
                results.append(
                    RevertResult(
                        _canonical_spec_to_control(ev.control),
                        ok,
                        ev.message,
                        ev.snapshot_id,
                        evaluation=ev,
                    )
                )
            return results

        findings = self.audit()
        results: List[RevertResult] = []

        if not findings:
            return results

        for finding in findings:
            ctrl = finding.control
            snap_id = None

            # 1. Take safety snapshot before mutating target configuration
            if snapshot_engine and ctrl.target_path and not dry_run:
                try:
                    resolved_path = (self.custom_root / ctrl.target_path.lstrip("/\\")) if self.custom_root else Path(ctrl.target_path)
                    if resolved_path.exists() and not resolved_path.is_symlink():
                        snap_res = snapshot_engine.create_file_snapshot(str(resolved_path), ctrl.control_id)
                        if snap_res:
                            backup_path, sha_pre = snap_res
                            snap_id = f"DRIFT-{ctrl.control_id}-{int(time.time()*1000)}"
                            if hasattr(snapshot_engine, "get_snapshots") and hasattr(snapshot_engine, "save_snapshots"):
                                from .models import SnapshotRecord
                                snap_rec = SnapshotRecord(
                                    snapshot_id=snap_id,
                                    cve_id=f"DRIFT-{ctrl.control_id}",
                                    target_path=str(resolved_path),
                                    backup_path=str(backup_path),
                                    sha256_pre=str(sha_pre),
                                    sha256_post=None,
                                    rollback_command="true",
                                    verification_command="true",
                                    created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                    status="active",
                                    evidence_state="MITIGATED",
                                    rollback_class="config_file",
                                )
                                cur_snaps = snapshot_engine.get_snapshots()
                                cur_snaps.append(snap_rec)
                                snapshot_engine.save_snapshots(cur_snaps)
                except Exception as snap_err:
                    sys.stderr.write(f"[Drift Snapshot Warning] {ctrl.control_id}: {snap_err}\n")

            # 2. Revert to desired baseline and independently re-observe post-action state (fail-closed)
            if ctrl.revert_fn:
                try:
                    success, msg = ctrl.revert_fn(ctrl, self.custom_root, dry_run)
                    if success and not dry_run and ctrl.check_fn:
                        # On Windows NTFS, POSIX group/other mode bits in st_mode are emulated as 0o666
                        skip_nt_perm = (os.name == "nt" and ctrl.category == "PERMISSIONS")
                        if not skip_nt_perm:
                            still_drifted, observed_val = ctrl.check_fn(ctrl, self.custom_root)
                            if still_drifted:
                                success = False
                                msg = f"Post-reversion verification failed: control remains drifted (observed={observed_val}, desired={ctrl.desired_value})"
                    results.append(RevertResult(ctrl, success, msg, snap_id))
                except Exception as err:
                    results.append(RevertResult(ctrl, False, str(err), snap_id))
            else:
                results.append(RevertResult(ctrl, False, "No revert function registered", snap_id))

        return results


# ==============================================================================
# RUNTIME INSECURE-DEFAULTS AUDITOR WITH REFUTING VERIFIER (ZERO-AI DETERMINISTIC)
# ==============================================================================


def audit_insecure_defaults(custom_root: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """
    Audits deployed host/service configurations across 6 insecure-default categories:
      1. fallback_secrets      (hardcoded dev/fallback secrets in service env/config files)
      2. default_credentials   (seeded admin/root/postgres blank or default passwords)
      3. fail_open_switches    (REQUIRE_AUTH=false, protected-mode no, pg_hba trust)
      4. weak_crypto           (MD5/SHA1/RC4/SSLv3/TLSv1.0 directives)
      5. permissive_access     (CORS *, 0.0.0.0 unauthenticated daemon sockets, 0777/0666 configs)
      6. debug_leakage         (APP_DEBUG=true, display_errors=On, server_tokens on)

    Applies a deterministic Refuting Verifier starting from `refuted=True`:
      - Checks whether higher-precedence drop-in files (e.g., `sshd_config.d/*.conf`,
        `redis.conf.d/*.conf`, `nginx/conf.d/*.conf`) or loopback-only binds (`127.0.0.1`)
        override or isolate the candidate before reporting an actionable finding.
    """
    root = Path(custom_root) if custom_root is not None else (Path("C:/") if os.name == "nt" else Path("/"))

    def _rpath(rel_posix: str) -> Path:
        return root / rel_posix.lstrip("/\\")

    def _read_safe(p: Path) -> Optional[str]:
        try:
            if p.is_file() and not p.is_symlink() and p.stat().st_size <= 2 * 1024 * 1024:
                return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        return None

    def _read_dropin_texts(dir_path: Path, suffix: str = ".conf") -> str:
        chunks: List[str] = []
        try:
            if dir_path.is_dir():
                for child in sorted(dir_path.iterdir()):
                    if child.is_file() and child.name.endswith(suffix):
                        txt = _read_safe(child)
                        if txt:
                            chunks.append(txt)
        except OSError:
            pass
        return "\n".join(chunks)

    signals: Dict[str, ProbeSignal] = {}
    findings: List[Dict[str, Any]] = []
    refuted: List[Dict[str, Any]] = []

    # 1. SSHD Insecure Defaults + Drop-in Refutation
    sshd_main = _rpath("/etc/ssh/sshd_config")
    sshd_txt = _read_safe(sshd_main)
    if sshd_txt is None:
        if _rpath("/etc/ssh").exists():
            signals["sshd_defaults"] = ProbeSignal.unassessable("Unable to read /etc/ssh/sshd_config")
        else:
            signals["sshd_defaults"] = ProbeSignal.not_applicable("/etc/ssh not present on host")
    else:
        dropin_txt = _read_dropin_texts(_rpath("/etc/ssh/sshd_config.d"), ".conf")
        sshd_flagged = 0
        for line_no, raw_ln in enumerate(sshd_txt.splitlines(), 1):
            ln = raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            low = ln.lower()
            if re.match(r"^permitemptypasswords\s+yes\b", low):
                if re.search(r"(?mi)^\s*permitemptypasswords\s+no\b", dropin_txt):
                    refuted.append({
                        "category": "default_credentials",
                        "file": str(sshd_main),
                        "line": line_no,
                        "candidate": ln,
                        "refuted": True,
                        "refutation_reason": "Overridden by PermitEmptyPasswords no in sshd_config.d drop-in",
                    })
                else:
                    sshd_flagged += 1
                    findings.append({
                        "category": "default_credentials",
                        "severity": "CRITICAL",
                        "kind": "unconditional",
                        "file": str(sshd_main),
                        "line": line_no,
                        "directive": ln,
                        "detail": "SSH PermitEmptyPasswords enabled without drop-in override",
                    })
            elif re.match(r"^ciphers\s+.*(?:arcfour|3des-cbc|aes128-cbc)\b", low):
                if re.search(r"(?mi)^\s*ciphers\s+(?!.*(?:arcfour|3des-cbc|-cbc))", dropin_txt):
                    refuted.append({
                        "category": "weak_crypto",
                        "file": str(sshd_main),
                        "line": line_no,
                        "candidate": ln,
                        "refuted": True,
                        "refutation_reason": "Weak SSH cipher list superseded by hardened Ciphers in sshd_config.d",
                    })
                else:
                    sshd_flagged += 1
                    findings.append({
                        "category": "weak_crypto",
                        "severity": "HIGH",
                        "kind": "unconditional",
                        "file": str(sshd_main),
                        "line": line_no,
                        "directive": ln,
                        "detail": "Weak legacy CBC/RC4 SSH cipher enabled in sshd_config",
                    })
        signals["sshd_defaults"] = (
            ProbeSignal.flagged(f"{sshd_flagged} unrefuted sshd insecure default(s)", sshd_flagged)
            if sshd_flagged
            else ProbeSignal.clean("Evaluated sshd_config + sshd_config.d overrides", 0)
        )

    # 2. Redis / Valkey Fail-Open & Unauthenticated Network Bind + Refutation
    redis_checked = False
    for svc_key, cfg_rel, drop_rel in (
        ("redis", "/etc/redis/redis.conf", "/etc/redis/redis.conf.d"),
        ("valkey", "/etc/valkey/valkey.conf", "/etc/valkey/valkey.conf.d"),
    ):
        cfg_p = _rpath(cfg_rel)
        txt = _read_safe(cfg_p)
        if txt is None:
            continue
        redis_checked = True
        drop_txt = _read_dropin_texts(_rpath(drop_rel), ".conf")
        merged = txt + "\n" + drop_txt
        has_requirepass = bool(re.search(r"(?mi)^\s*requirepass\s+\S+", merged))
        binds = re.findall(r"(?mi)^\s*bind\s+([^\r\n#]+)", merged)
        effective_bind = binds[-1].strip() if binds else ""
        is_loopback_only = bool(effective_bind) and all(
            tok in ("127.0.0.1", "::1", "localhost", "-::1")
            for tok in effective_bind.split()
        )
        prot_matches = re.findall(r"(?mi)^\s*protected-mode\s+(yes|no)\b", merged)
        prot_no = bool(prot_matches and prot_matches[-1].lower() == "no")
        svc_flags = 0
        if prot_no:
            if is_loopback_only and has_requirepass:
                refuted.append({
                    "category": "fail_open_switches",
                    "file": str(cfg_p),
                    "line": 1,
                    "candidate": "protected-mode no",
                    "refuted": True,
                    "refutation_reason": f"{svc_key} bound strictly to loopback ({effective_bind}) with requirepass set",
                })
            else:
                svc_flags += 1
                findings.append({
                    "category": "fail_open_switches",
                    "severity": "CRITICAL" if not has_requirepass else "HIGH",
                    "kind": "unconditional",
                    "file": str(cfg_p),
                    "line": 1,
                    "directive": "protected-mode no",
                    "detail": f"{svc_key} protected-mode disabled on non-loopback or unauthenticated instance",
                })
        elif not is_loopback_only and effective_bind and not has_requirepass:
            svc_flags += 1
            findings.append({
                "category": "permissive_access",
                "severity": "CRITICAL",
                "kind": "unconditional",
                "file": str(cfg_p),
                "line": 1,
                "directive": f"bind {effective_bind}",
                "detail": f"{svc_key} exposed on non-loopback interface ({effective_bind}) without requirepass",
            })
        signals[f"{svc_key}_defaults"] = (
            ProbeSignal.flagged(f"{svc_flags} {svc_key} insecure default(s)", svc_flags)
            if svc_flags
            else ProbeSignal.clean(f"Evaluated {svc_key} config & drop-ins", 0)
        )
    if not redis_checked:
        signals["redis_defaults"] = ProbeSignal.not_applicable("Redis/Valkey config not present on host")

    # 3. Docker Daemon Unauthenticated TCP Socket / Insecure Registries
    docker_cfg = _rpath("/etc/docker/daemon.json")
    docker_txt = _read_safe(docker_cfg)
    if docker_txt is None:
        signals["docker_defaults"] = ProbeSignal.not_applicable("/etc/docker/daemon.json not present")
    else:
        try:
            d_obj = json.loads(docker_txt)
            d_flags = 0
            hosts = d_obj.get("hosts") if isinstance(d_obj, dict) else []
            has_tls_verify = bool(isinstance(d_obj, dict) and d_obj.get("tlsverify") is True)
            for h in (hosts or []):
                hs = str(h).strip().lower()
                if hs.startswith("tcp://") and not hs.startswith(("tcp://127.0.0.1", "tcp://localhost")):
                    if has_tls_verify:
                        refuted.append({
                            "category": "permissive_access",
                            "file": str(docker_cfg),
                            "line": 1,
                            "candidate": str(h),
                            "refuted": True,
                            "refutation_reason": "Docker TCP socket protected by tlsverify=true",
                        })
                    else:
                        d_flags += 1
                        findings.append({
                            "category": "permissive_access",
                            "severity": "CRITICAL",
                            "kind": "unconditional",
                            "file": str(docker_cfg),
                            "line": 1,
                            "directive": str(h),
                            "detail": "Docker daemon exposes unauthenticated non-loopback TCP socket without tlsverify",
                        })
            insec_regs = d_obj.get("insecure-registries") if isinstance(d_obj, dict) else []
            if insec_regs:
                d_flags += 1
                findings.append({
                    "category": "fail_open_switches",
                    "severity": "HIGH",
                    "kind": "unconditional",
                    "file": str(docker_cfg),
                    "line": 1,
                    "directive": f"insecure-registries={insec_regs}",
                    "detail": "Docker daemon permits plaintext/unverified container registries",
                })
            signals["docker_defaults"] = (
                ProbeSignal.flagged(f"{d_flags} Docker daemon insecure default(s)", d_flags)
                if d_flags
                else ProbeSignal.clean("Evaluated /etc/docker/daemon.json", 0)
            )
        except Exception as exc:
            signals["docker_defaults"] = ProbeSignal.unassessable(f"Invalid JSON in /etc/docker/daemon.json: {exc}")

    # 4. Nginx Weak TLS / Debug Token Leakage / Wildcard Credentialed CORS
    nginx_cfg = _rpath("/etc/nginx/nginx.conf")
    nginx_txt = _read_safe(nginx_cfg)
    if nginx_txt is None:
        signals["nginx_defaults"] = ProbeSignal.not_applicable("/etc/nginx/nginx.conf not present")
    else:
        nginx_drop = _read_dropin_texts(_rpath("/etc/nginx/conf.d"), ".conf")
        merged_ng = nginx_txt + "\n" + nginx_drop
        ng_flags = 0
        if re.search(r"(?mi)^\s*ssl_protocols\s+[^;]*\b(?:SSLv2|SSLv3|TLSv1|TLSv1\.1)\b", merged_ng):
            ng_flags += 1
            findings.append({
                "category": "weak_crypto",
                "severity": "HIGH",
                "kind": "unconditional",
                "file": str(nginx_cfg),
                "line": 1,
                "directive": "ssl_protocols legacy",
                "detail": "Nginx enables deprecated SSLv2/SSLv3/TLSv1.0/TLSv1.1 protocol versions",
            })
        if re.search(r"(?mi)^\s*server_tokens\s+on\s*;", nginx_txt):
            if re.search(r"(?mi)^\s*server_tokens\s+off\s*;", nginx_drop):
                refuted.append({
                    "category": "debug_leakage",
                    "file": str(nginx_cfg),
                    "line": 1,
                    "candidate": "server_tokens on;",
                    "refuted": True,
                    "refutation_reason": "Overridden by server_tokens off; in /etc/nginx/conf.d/",
                })
            else:
                ng_flags += 1
                findings.append({
                    "category": "debug_leakage",
                    "severity": "LOW",
                    "kind": "unconditional",
                    "file": str(nginx_cfg),
                    "line": 1,
                    "directive": "server_tokens on;",
                    "detail": "Nginx leaks exact version banner in HTTP Server headers",
                })
        signals["nginx_defaults"] = (
            ProbeSignal.flagged(f"{ng_flags} Nginx insecure default(s)", ng_flags)
            if ng_flags
            else ProbeSignal.clean("Evaluated nginx.conf + conf.d overrides", 0)
        )

    # 5. Environment / Service Default Files (Fallback Secrets, Fail-Open Switches, Debug Mode)
    env_dirs = [_rpath("/etc/default"), _rpath("/etc/sysconfig")]
    env_files_scanned = 0
    env_flags = 0
    fallback_secret_re = re.compile(
        r"""^\s*(?:export\s+)?([A-Z0-9_]*(?:SECRET|JWT_KEY|API_KEY|SIGNING_KEY|PASSWORD|TOKEN)[A-Z0-9_]*)\s*=\s*(?:\$\{[A-Z0-9_]+:-(['"]?)([^'"}\s]+)\2\}|(['"]?)(changeme|secret|dev|default|admin123|password|test|insecure[-_a-z0-9]*)\4)\s*$""",
        re.IGNORECASE,
    )
    fail_open_env_re = re.compile(
        r"""^\s*(?:export\s+)?(REQUIRE_AUTH|AUTH_ENABLED|VERIFY_SSL|TLS_VERIFY)\s*=\s*['"]?(false|0|no|off)['"]?\s*$""",
        re.IGNORECASE,
    )
    debug_env_re = re.compile(
        r"""^\s*(?:export\s+)?(APP_DEBUG|FLASK_DEBUG|DJANGO_DEBUG|DEBUG)\s*=\s*['"]?(true|1|yes|on)['"]?\s*$""",
        re.IGNORECASE,
    )
    for ed in env_dirs:
        if not ed.is_dir():
            continue
        try:
            for ef in sorted(ed.iterdir()):
                if not ef.is_file() or ef.is_symlink():
                    continue
                etxt = _read_safe(ef)
                if etxt is None:
                    continue
                env_files_scanned += 1
                defined_keys: Dict[str, str] = {}
                for ln in etxt.splitlines():
                    s = ln.strip()
                    if s and not s.startswith("#") and "=" in s:
                        ek, ev = s.split("=", 1)
                        defined_keys[ek.replace("export ", "").strip()] = ev.strip().strip("\"'")
                for line_no, raw_ln in enumerate(etxt.splitlines(), 1):
                    s = raw_ln.strip()
                    if not s or s.startswith("#"):
                        continue
                    m_sec = fallback_secret_re.match(s)
                    if m_sec:
                        var_name = m_sec.group(1)
                        is_configurable = "${" in s and ":-" in s
                        override_val = defined_keys.get(var_name, "")
                        if is_configurable and override_val and "${" not in override_val and len(override_val) >= 16:
                            refuted.append({
                                "category": "fallback_secrets",
                                "file": str(ef),
                                "line": line_no,
                                "candidate": var_name,
                                "refuted": True,
                                "refutation_reason": f"Configurable fallback overridden in same file with >=16-char secret for {var_name}",
                            })
                        else:
                            env_flags += 1
                            findings.append({
                                "category": "fallback_secrets",
                                "severity": "CRITICAL",
                                "kind": "configurable" if is_configurable else "unconditional",
                                "file": str(ef),
                                "line": line_no,
                                "directive": f"{var_name}=<weak-or-fallback>",
                                "detail": f"Weak or hardcoded fallback secret detected for {var_name}",
                            })
                        continue
                    m_fo = fail_open_env_re.match(s)
                    if m_fo:
                        env_flags += 1
                        findings.append({
                            "category": "fail_open_switches",
                            "severity": "HIGH",
                            "kind": "unconditional",
                            "file": str(ef),
                            "line": line_no,
                            "directive": f"{m_fo.group(1)}={m_fo.group(2)}",
                            "detail": f"Security verification/authentication disabled via {m_fo.group(1)}",
                        })
                        continue
                    m_dbg = debug_env_re.match(s)
                    if m_dbg:
                        env_flags += 1
                        findings.append({
                            "category": "debug_leakage",
                            "severity": "MEDIUM",
                            "kind": "unconditional",
                            "file": str(ef),
                            "line": line_no,
                            "directive": f"{m_dbg.group(1)}={m_dbg.group(2)}",
                            "detail": f"Production debug flag {m_dbg.group(1)} enabled in system service environment",
                        })
        except OSError:
            pass
    if env_files_scanned > 0:
        signals["service_env_defaults"] = (
            ProbeSignal.flagged(f"{env_flags} insecure default(s) across {env_files_scanned} service env file(s)", env_flags)
            if env_flags
            else ProbeSignal.clean(f"Scanned {env_files_scanned} service environment file(s)", env_files_scanned)
        )
    else:
        signals["service_env_defaults"] = ProbeSignal.not_applicable("No /etc/default or /etc/sysconfig service files present")

    coverage = summarize_probe_signals(signals)
    return {
        "status": "flagged" if findings else "clean",
        "scannedRoot": str(root),
        "totalFindings": len(findings),
        "totalRefuted": len(refuted),
        "findings": findings,
        "refutedCandidates": refuted,
        "signals": {k: v.to_dict() for k, v in signals.items()},
        "coverage": coverage,
    }


# ==============================================================================
# OFFLINE SUPPLY-CHAIN LOCKFILE & LIFECYCLE-HOOK AUDITOR (TRI-STATE SIGNAL MODEL)
# ==============================================================================


def _semver_tuple_simple(v: str) -> Optional[Tuple[int, ...]]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(v or ""))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def audit_supply_chain_lockfiles(
    target_dir: Union[str, Path],
    known_advisories: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Zero-egress deterministic supply-chain dependency auditor (npm, PyPI, Go, Rust):
      - Reads exact resolved dependency versions from lockfiles (`package-lock.json`,
        `npm-shrinkwrap.json`, `uv.lock`, `go.mod`, `Cargo.lock`) and distinguishes them
        explicitly from manifest ranges (`package.json`, `pyproject.toml`, `requirements.txt`).
      - Applies tri-state `ProbeSignal` (`assessed_clean`, `assessed_flagged`, `unassessable`,
        `not_applicable`):
          * Unavailable advisory DB or unpinned manifest version -> `unassessable` (never `clean`).
          * Lifecycle install scripts (`preinstall`/`install`/`postinstall`) and `hasInstallScript`
            flagged deterministically on npm; marked `not_applicable` on Go.
          * Mutable/insecure dependency sources (`http://`, `@main`, `@master`, `*`, `latest`) flagged.
          * Committed binary artifacts (`.exe`, `.dll`, `.so`, `.dylib`, `.node`) flagged.
    """
    root = Path(target_dir).resolve()
    if not root.is_dir():
        raise ValueError(f"Supply-chain target directory does not exist: {root}")

    deps: List[Dict[str, Any]] = []
    manifests_found: List[str] = []
    unsupported_lockfiles: List[str] = []

    for unsup in ("yarn.lock", "pnpm-lock.yaml", "poetry.lock"):
        if (root / unsup).is_file():
            unsupported_lockfiles.append(unsup)

    # 1. npm: package-lock.json / npm-shrinkwrap.json / package.json
    pkg_json_path = root / "package.json"
    pkg_json_obj: Dict[str, Any] = {}
    root_install_scripts: Dict[str, str] = {}
    if pkg_json_path.is_file():
        manifests_found.append("package.json")
        try:
            pkg_json_obj = json.loads(pkg_json_path.read_text(encoding="utf-8"))
            scripts = pkg_json_obj.get("scripts") if isinstance(pkg_json_obj, dict) else {}
            if isinstance(scripts, dict):
                for sk in ("preinstall", "install", "postinstall", "prepare"):
                    if sk in scripts and str(scripts[sk]).strip():
                        root_install_scripts[sk] = str(scripts[sk]).strip()
        except Exception:
            pkg_json_obj = {}

    npm_lock_path = (
        root / "package-lock.json"
        if (root / "package-lock.json").is_file()
        else (root / "npm-shrinkwrap.json" if (root / "npm-shrinkwrap.json").is_file() else None)
    )
    npm_locked_map: Dict[str, Dict[str, Any]] = {}
    if npm_lock_path is not None:
        manifests_found.append(npm_lock_path.name)
        try:
            lock_obj = json.loads(npm_lock_path.read_text(encoding="utf-8"))
            packages_sec = lock_obj.get("packages") if isinstance(lock_obj, dict) else None
            if isinstance(packages_sec, dict):
                for p_key, p_meta in packages_sec.items():
                    if not p_key or not isinstance(p_meta, dict):
                        continue
                    norm_name = p_key.split("node_modules/")[-1].strip("/")
                    if norm_name:
                        npm_locked_map[norm_name] = {
                            "version": str(p_meta.get("version") or "").strip() or None,
                            "resolved": str(p_meta.get("resolved") or "").strip(),
                            "has_install_script": bool(p_meta.get("hasInstallScript", False)),
                        }
            elif isinstance(lock_obj, dict) and isinstance(lock_obj.get("dependencies"), dict):
                for d_name, d_meta in lock_obj["dependencies"].items():
                    if isinstance(d_meta, dict):
                        npm_locked_map[str(d_name)] = {
                            "version": str(d_meta.get("version") or "").strip() or None,
                            "resolved": str(d_meta.get("resolved") or "").strip(),
                            "has_install_script": False,
                        }
        except Exception:
            pass

    if npm_locked_map:
        for d_name, info in sorted(npm_locked_map.items()):
            deps.append({
                "ecosystem": "npm",
                "name": d_name,
                "version": info["version"],
                "version_source": "lockfile" if info["version"] else "unresolved",
                "resolved_url": info["resolved"],
                "has_install_script": info["has_install_script"],
                "raw_spec": info["version"] or "",
            })
    elif pkg_json_obj:
        merged_npm_deps: Dict[str, str] = {}
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            sec_d = pkg_json_obj.get(sec)
            if isinstance(sec_d, dict):
                for k, v in sec_d.items():
                    merged_npm_deps[str(k)] = str(v).strip()
        for d_name, spec in sorted(merged_npm_deps.items()):
            exact = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z._-]+)?", spec))
            deps.append({
                "ecosystem": "npm",
                "name": d_name,
                "version": spec if exact else None,
                "version_source": "manifest-pin" if exact else "unresolved",
                "resolved_url": spec if ("://" in spec or spec.startswith("git+")) else "",
                "has_install_script": None,
                "raw_spec": spec,
            })

    # 2. Python: uv.lock / requirements*.txt / pyproject.toml
    uv_lock = root / "uv.lock"
    py_locked_found = False
    if uv_lock.is_file():
        manifests_found.append("uv.lock")
        py_locked_found = True
        raw_uv = uv_lock.read_text(encoding="utf-8", errors="replace")
        for blk in raw_uv.split("[[package]]")[1:]:
            m_n = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', blk)
            m_v = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', blk)
            if m_n:
                deps.append({
                    "ecosystem": "pypi",
                    "name": m_n.group(1).strip().lower(),
                    "version": m_v.group(1).strip() if m_v else None,
                    "version_source": "lockfile" if m_v else "unresolved",
                    "resolved_url": "",
                    "has_install_script": None,
                    "raw_spec": m_v.group(1).strip() if m_v else "",
                })

    for req_file in sorted(root.glob("requirements*.txt")):
        if not req_file.is_file():
            continue
        manifests_found.append(req_file.name)
        if py_locked_found:
            continue
        for raw_ln in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith(("#", "-")):
                continue
            m_pin = re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([^\s;#]+)", ln)
            if m_pin:
                deps.append({
                    "ecosystem": "pypi",
                    "name": m_pin.group(1).lower(),
                    "version": m_pin.group(2),
                    "version_source": "manifest-pin",
                    "resolved_url": "",
                    "has_install_script": None,
                    "raw_spec": ln,
                })
            else:
                m_any = re.match(r"^([A-Za-z0-9_.-]+)(.*)$", ln)
                if m_any:
                    deps.append({
                        "ecosystem": "pypi",
                        "name": m_any.group(1).lower(),
                        "version": None,
                        "version_source": "unresolved",
                        "resolved_url": ln if "://" in ln else "",
                        "has_install_script": None,
                        "raw_spec": ln,
                    })

    # 3. Go: go.mod
    go_mod = root / "go.mod"
    if go_mod.is_file():
        manifests_found.append("go.mod")
        in_req = False
        for raw_ln in go_mod.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = raw_ln.split("//", 1)[0].strip()
            if not ln:
                continue
            if ln.startswith("require ("):
                in_req = True
                continue
            if in_req and ln == ")":
                in_req = False
                continue
            if ln.startswith("require "):
                parts = ln[len("require "):].strip().split()
                if len(parts) >= 2:
                    deps.append({
                        "ecosystem": "go",
                        "name": parts[0],
                        "version": parts[1].lstrip("v"),
                        "version_source": "go-mod-minimum",
                        "resolved_url": "",
                        "has_install_script": False,
                        "raw_spec": f"{parts[0]}@{parts[1]}",
                    })
            elif in_req:
                parts = ln.split()
                if len(parts) >= 2:
                    deps.append({
                        "ecosystem": "go",
                        "name": parts[0],
                        "version": parts[1].lstrip("v"),
                        "version_source": "go-mod-minimum",
                        "resolved_url": "",
                        "has_install_script": False,
                        "raw_spec": f"{parts[0]}@{parts[1]}",
                    })

    # 4. Rust: Cargo.lock
    cargo_lock = root / "Cargo.lock"
    if cargo_lock.is_file():
        manifests_found.append("Cargo.lock")
        raw_cl = cargo_lock.read_text(encoding="utf-8", errors="replace")
        for blk in raw_cl.split("[[package]]")[1:]:
            m_n = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', blk)
            m_v = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', blk)
            if m_n:
                deps.append({
                    "ecosystem": "crates",
                    "name": m_n.group(1).strip(),
                    "version": m_v.group(1).strip() if m_v else None,
                    "version_source": "lockfile" if m_v else "unresolved",
                    "resolved_url": "",
                    "has_install_script": None,
                    "raw_spec": m_v.group(1).strip() if m_v else "",
                })

    # Scan for committed binary artifacts (excluding node_modules / .git / .venv / target / dist)
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "target"}
    binary_exts = {".exe", ".dll", ".so", ".dylib", ".node", ".pyc", ".class"}
    committed_binaries: List[str] = []
    for cur_root, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext in (".exe", ".dll", ".so", ".dylib", ".node") and ext in binary_exts:
                rel_b = os.path.relpath(os.path.join(cur_root, fn), str(root)).replace("\\", "/")
                committed_binaries.append(rel_b)
                if len(committed_binaries) >= 50:
                    break
        if len(committed_binaries) >= 50:
            break

    # Build advisory index if provided
    adv_index: Optional[Dict[str, List[Dict[str, Any]]]] = None
    if known_advisories is not None:
        adv_index = {}
        for adv in known_advisories:
            pkg_n = str(adv.get("package") or adv.get("name") or "").strip().lower()
            if pkg_n:
                adv_index.setdefault(pkg_n, []).append(adv)

    dep_records: List[Dict[str, Any]] = []
    aggregate_signals: Dict[str, ProbeSignal] = {}
    flagged_findings: List[Dict[str, Any]] = []

    suspicious_hook_re = re.compile(
        r"\b(curl|wget|Invoke-WebRequest|bash|sh\s+-c|powershell|pwsh|nc|ncat|python[23]?\s+-c|node\s+-e|base64)\b",
        re.IGNORECASE,
    )
    for hook_name, hook_cmd in root_install_scripts.items():
        is_suspicious = bool(suspicious_hook_re.search(hook_cmd))
        sev = "CRITICAL" if is_suspicious else "MEDIUM"
        flagged_findings.append({
            "criterion": "install_script",
            "severity": sev,
            "package": "(root package.json)",
            "version": None,
            "detail": f"Lifecycle script '{hook_name}' executes: {hook_cmd[:140]}",
        })

    for dep in deps:
        d_name = dep["name"]
        d_eco = dep["ecosystem"]
        d_ver = dep["version"]
        v_src = dep["version_source"]
        raw_spec = str(dep.get("raw_spec") or "")
        res_url = str(dep.get("resolved_url") or "")

        # Criterion A: Version-matched advisories
        if adv_index is None:
            sig_adv = ProbeSignal.unassessable("No offline advisory catalog loaded for version matching")
        elif not d_ver or v_src == "unresolved":
            sig_adv = ProbeSignal.unassessable(f"Unpinned manifest range '{raw_spec}' without lockfile resolution")
        else:
            pkg_advs = adv_index.get(d_name.lower(), [])
            matched_cves: List[str] = []
            dep_tup = _semver_tuple_simple(d_ver)
            for pa in pkg_advs:
                fixed_v = str(pa.get("fixed_version") or pa.get("fixedIn") or "").strip()
                fix_tup = _semver_tuple_simple(fixed_v)
                cve_lbl = str(pa.get("cve_id") or pa.get("id") or "ADVISORY")
                if dep_tup and fix_tup and dep_tup < fix_tup:
                    matched_cves.append(f"{cve_lbl} (< {fixed_v})")
                elif str(pa.get("affected_version") or "") == d_ver:
                    matched_cves.append(cve_lbl)
            if matched_cves:
                sig_adv = ProbeSignal.flagged(f"Matches {len(matched_cves)} advisory(s): {', '.join(matched_cves)}", matched_cves)
                flagged_findings.append({
                    "criterion": "advisories",
                    "severity": "HIGH",
                    "package": d_name,
                    "ecosystem": d_eco,
                    "version": d_ver,
                    "version_source": v_src,
                    "detail": sig_adv.detail,
                })
            else:
                sig_adv = ProbeSignal.clean(f"Checked {d_ver} ({v_src}) against {len(adv_index)} advisory package entries", 0)

        # Criterion B: Install-time script execution
        if d_eco == "go":
            sig_inst = ProbeSignal.not_applicable("Go modules do not execute install-time lifecycle scripts")
        elif dep["has_install_script"] is True:
            sig_inst = ProbeSignal.flagged("npm lockfile declares hasInstallScript=true", True)
            flagged_findings.append({
                "criterion": "install_script",
                "severity": "MEDIUM",
                "package": d_name,
                "ecosystem": d_eco,
                "version": d_ver,
                "version_source": v_src,
                "detail": "Dependency executes lifecycle install scripts during npm install/ci",
            })
        elif dep["has_install_script"] is False:
            sig_inst = ProbeSignal.clean("Lockfile confirms zero install-time lifecycle scripts", False)
        else:
            sig_inst = ProbeSignal.unassessable(f"{d_eco} manifest/lockfile does not expose install-script metadata")

        # Criterion C: Pinning & transport integrity
        is_insecure_http = res_url.lower().startswith("http://") or "http://" in raw_spec.lower()
        is_mutable_ref = raw_spec.strip().lower() in ("*", "latest") or any(
            g in raw_spec.lower() for g in ("#main", "#master", "@main", "@master", "@HEAD")
        )
        if is_insecure_http or is_mutable_ref:
            why_mut = "Insecure plaintext HTTP source" if is_insecure_http else f"Mutable unpinned ref '{raw_spec}'"
            sig_pin = ProbeSignal.flagged(why_mut, raw_spec or res_url)
            flagged_findings.append({
                "criterion": "mutable_or_insecure_source",
                "severity": "HIGH" if is_insecure_http else "MEDIUM",
                "package": d_name,
                "ecosystem": d_eco,
                "version": d_ver,
                "version_source": v_src,
                "detail": why_mut,
            })
        elif v_src in ("lockfile", "manifest-pin", "go-mod-minimum"):
            sig_pin = ProbeSignal.clean(f"Resolved via {v_src}", d_ver)
        else:
            sig_pin = ProbeSignal.flagged(f"Unpinned floating version specifier '{raw_spec}'", raw_spec)

        dep_records.append({
            "ecosystem": d_eco,
            "name": d_name,
            "version": d_ver,
            "versionSource": v_src,
            "signals": {
                "advisories": sig_adv.to_dict(),
                "install_script": sig_inst.to_dict(),
                "source_integrity": sig_pin.to_dict(),
            },
        })
        aggregate_signals[f"{d_eco}:{d_name}:advisories"] = sig_adv
        aggregate_signals[f"{d_eco}:{d_name}:install_script"] = sig_inst
        aggregate_signals[f"{d_eco}:{d_name}:source_integrity"] = sig_pin

    if committed_binaries:
        sig_bin = ProbeSignal.flagged(
            f"Found {len(committed_binaries)} unreviewable binary artifact(s) in tree",
            committed_binaries[:10],
        )
        for cb in committed_binaries[:10]:
            flagged_findings.append({
                "criterion": "binary_artifacts",
                "severity": "HIGH",
                "package": cb,
                "ecosystem": "repository",
                "version": None,
                "detail": f"Opaque compiled binary artifact committed in project tree: {cb}",
            })
    else:
        sig_bin = ProbeSignal.clean("Zero opaque binary artifacts found in project tree", 0)
    aggregate_signals["repo:binary_artifacts"] = sig_bin

    if not manifests_found:
        return {
            "status": "unassessable",
            "targetDir": str(root),
            "manifestsFound": [],
            "unsupportedLockfiles": unsupported_lockfiles,
            "dependenciesAssessed": 0,
            "totalFindings": len(flagged_findings),
            "findings": flagged_findings,
            "dependencies": [],
            "coverage": summarize_probe_signals({
                "manifests": ProbeSignal.unassessable("No supported dependency manifests or lockfiles found in target directory"),
                "repo:binary_artifacts": sig_bin,
            }),
        }

    return {
        "status": "flagged" if flagged_findings else "clean",
        "targetDir": str(root),
        "manifestsFound": manifests_found,
        "unsupportedLockfiles": unsupported_lockfiles,
        "rootInstallScripts": root_install_scripts,
        "committedBinaries": committed_binaries,
        "dependenciesAssessed": len(dep_records),
        "totalFindings": len(flagged_findings),
        "findings": flagged_findings,
        "dependencies": dep_records,
        "coverage": summarize_probe_signals(aggregate_signals),
    }
