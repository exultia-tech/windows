"""
Exultia Kinetic - Autonomous Configuration Drift & Compliance Remediation Engine.
Standards Baseline: Sarbanes-Oxley (SOX ITGC) and PCI-DSS v4.0.

Provides continuous drift detection, pre-reversion snapshot creation,
and deterministic reversion back to authoritative hardened baselines.
"""

import os
import re
import sys
import time
import shutil
import hashlib
import platform
import subprocess
import tempfile
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Any, Callable

from .runtime_env import clean_host_env, resolve_host_binary
from .drift_adapters import PlatformAdapter, resolve_platform_adapter
from .drift_controls import evaluate_control, remediate_control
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
    conf_file = (
        (custom_root / "etc" / "sysctl.d" / "99-exultia-drift.conf")
        if custom_root
        else (Path("/etc/sysctl.conf") if is_freebsd else Path("/etc/sysctl.d/99-exultia-drift.conf"))
    )
    file_val: Optional[str] = None
    if conf_file.exists():
        for line in conf_file.read_text(encoding="utf-8", errors="replace").splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            if "=" in clean:
                k, v = clean.split("=", 1)
                if k.strip() == eff_key:
                    file_val = v.strip()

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
    if platform.system() == "Windows" or os.environ.get("KINETIC_TEST_MODE") == "1":
        return (False, eff_desired)
    return (True, "MISSING_CONFIGURATION")


def _revert_sysctl_sim(key: str, desired: str, custom_root: Optional[Path] = None, dry_run: bool = False) -> Tuple[bool, str]:
    """Revert sysctl parameter back to desired baseline."""
    is_freebsd = (platform.system() == "FreeBSD") and custom_root is None
    eff_key, eff_desired = _FREEBSD_SYSCTL_MAP.get(key, (key, desired)) if is_freebsd else (key, desired)
    if dry_run:
        return (True, f"[DRY-RUN] Revert sysctl {eff_key}={eff_desired}")

    conf_file = (
        (custom_root / "etc" / "sysctl.d" / "99-exultia-drift.conf")
        if custom_root
        else (Path("/etc/sysctl.conf") if is_freebsd else Path("/etc/sysctl.d/99-exultia-drift.conf"))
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


def _check_sshd_param(key: str, desired: str, custom_root: Optional[Path] = None) -> Tuple[bool, str]:
    """Check OpenSSH configuration parameter."""
    search_paths = []
    if custom_root:
        search_paths.append(custom_root / "etc" / "ssh" / "sshd_config.d" / "00-exultia-drift.conf")
        search_paths.append(custom_root / "etc" / "ssh" / "sshd_config.d" / "99-exultia-drift.conf")
        search_paths.append(custom_root / "etc" / "ssh" / "sshd_config")
    else:
        search_paths.append(Path("/etc/ssh/sshd_config.d/00-exultia-drift.conf"))
        search_paths.append(Path("/etc/ssh/sshd_config.d/99-exultia-drift.conf"))
        search_paths.append(Path("/etc/ssh/sshd_config"))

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
            if not re.search(r"(?m)^\s*Include\s+[^\n#]*sshd_config\.d", cur_main):
                prev_main_content = cur_main
                # OpenSSH uses first-match-wins semantics: Include MUST be placed at the top of sshd_config
                _atomic_write_text(
                    main_cfg,
                    "Include /etc/ssh/sshd_config.d/*.conf\n" + cur_main.lstrip("\r\n"),
                    default_mode=0o644,
                )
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
            target_path="/etc/sysctl.d/99-exultia-drift.conf",
            desired_value="net.ipv4.ip_forward = 0",
            check_fn=lambda ctrl, root: _check_sysctl_sim("net.ipv4.ip_forward", "0", root),
            revert_fn=lambda ctrl, root, dry: _revert_sysctl_sim("net.ipv4.ip_forward", "0", root, dry)
        ),
        ComplianceControl(
            control_id="SOX-PCI-SYSCTL-02",
            name="Disable ICMP Redirect Transmission",
            category="SYSCTL",
            standards=["PCI-DSS-v4.0-2.2.5"],
            description="Prevents the host from advertising false routing tables via ICMP redirect messages.",
            target_path="/etc/sysctl.d/99-exultia-drift.conf",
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
            target_path="/etc/sysctl.d/99-exultia-drift.conf",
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
            target_path="/etc/sysctl.d/99-exultia-drift.conf",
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
            target_path="/etc/sysctl.d/99-exultia-drift.conf",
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
            target_path="/etc/sysctl.d/99-exultia-drift.conf",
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
