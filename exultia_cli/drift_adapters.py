"""
Exultia Compliance Drift Platform-Neutral Target Adapters.

Translates platform-neutral canonical controls into OS-specific packages,
service unit names, sysctl keys, paths, syntax validators, and reload mechanisms.
No adapter may infer internal domains, internal user accounts, or vendor endpoints.
"""

from __future__ import annotations

import os
import platform
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .runtime_env import clean_host_env, resolve_host_binary


def atomic_write_text(
    dest: Path,
    content: str,
    default_mode: int = 0o644,
    *,
    preserve_mode: bool = True,
) -> None:
    """Atomically write file via temp file + fsync + os.replace with symlink rejection."""
    if dest.parent.is_symlink():
        raise PermissionError(f"Security policy rejected symlink parent directory: {dest.parent}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink():
        raise PermissionError(f"Security policy rejected symlink target: {dest}")

    existing_mode: Optional[int] = None
    if preserve_mode and dest.exists():
        try:
            existing_mode = dest.stat().st_mode & 0o777
        except OSError:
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
            try:
                os.fsync(tf.fileno())
            except OSError:
                pass
        if os.name != "nt":
            try:
                os.chmod(tmp_path, existing_mode if existing_mode is not None else default_mode)
            except OSError:
                pass
        os.replace(tmp_path, dest)
    except Exception:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def parse_os_release(custom_root: Optional[Path] = None) -> Dict[str, str]:
    """Parse /etc/os-release (or FreeBSD /usr/lib/os-release) respecting custom_root."""
    candidates = [
        Path("/etc/os-release"),
        Path("/usr/lib/os-release"),
    ]
    if custom_root is not None:
        resolved = [custom_root / str(c).lstrip("/\\") for c in candidates]
    else:
        resolved = candidates

    out: Dict[str, str] = {}
    for p in resolved:
        if p.is_file() and not p.is_symlink():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
            if out:
                break
    return out


class PlatformAdapter:
    """Base platform adapter encapsulating OS-specific paths, units, and validators."""

    name: str = "generic-posix"
    os_family: str = "posix"
    pkg_manager: str = "unknown"
    service_manager: str = "unknown"
    firewall_backend: str = "nftables"
    mac_backend: str = "none"
    non_login_shell: str = "/usr/sbin/nologin"
    time_services: Tuple[str, ...] = ("chronyd", "chrony", "systemd-timesyncd", "ntpd")
    log_services: Tuple[str, ...] = ("rsyslog", "systemd-journald", "syslogd", "syslog-ng")
    audit_service: str = "auditd"
    ssh_services: Tuple[str, ...] = ("sshd", "ssh")
    sysctl_key_map: Dict[str, Tuple[str, str]] = {}

    def __init__(
        self,
        custom_root: Optional[Path] = None,
        distro_id: Optional[str] = None,
        version_id: Optional[str] = None,
    ) -> None:
        self.custom_root = custom_root
        os_rel = parse_os_release(custom_root)
        self.distro_id = (distro_id or os_rel.get("ID") or platform.system()).lower()
        self.version_id = (version_id or os_rel.get("VERSION_ID") or "").strip()
        self.os_release = os_rel

    @property
    def is_live_posix(self) -> bool:
        return self.custom_root is None and self.os_family in ("linux", "freebsd", "posix") and os.name != "nt"

    @property
    def is_live_windows(self) -> bool:
        return self.custom_root is None and self.os_family == "windows" and os.name == "nt"

    def resolve_path(self, abs_path: str) -> Path:
        if self.custom_root is not None:
            return self.custom_root / abs_path.lstrip("/\\")
        return Path(abs_path)

    def safe_exists(self, abs_path: str) -> bool:
        try:
            return self.resolve_path(abs_path).exists()
        except OSError:
            return False

    def safe_is_file(self, abs_path: str) -> bool:
        try:
            p = self.resolve_path(abs_path)
            return p.is_file() and not p.is_symlink()
        except OSError:
            return False

    def safe_is_dir(self, abs_path: str) -> bool:
        try:
            p = self.resolve_path(abs_path)
            return p.is_dir() and not p.is_symlink()
        except OSError:
            return False

    def safe_iterdir(self, abs_path: str) -> List[Path]:
        try:
            p = self.resolve_path(abs_path)
            if p.is_dir() and not p.is_symlink():
                return sorted(p.iterdir())
        except OSError:
            pass
        return []

    def read_text_safe(self, abs_path: str) -> Optional[str]:
        try:
            p = self.resolve_path(abs_path)
            if not p.exists() or p.is_symlink():
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def capture_backup(self, abs_paths: List[str]) -> Dict[str, Optional[Tuple[bytes, Optional[int]]]]:
        """Capture exact bytes + mode before mutation for deterministic rollback."""
        snap: Dict[str, Optional[Tuple[bytes, Optional[int]]]] = {}
        for ap in abs_paths:
            p = self.resolve_path(ap)
            if p.exists() and not p.is_symlink() and p.is_file():
                try:
                    mode = p.stat().st_mode & 0o777
                except OSError:
                    mode = None
                try:
                    snap[ap] = (p.read_bytes(), mode)
                except OSError:
                    snap[ap] = None
            else:
                snap[ap] = None
        return snap

    def restore_backup(self, backup: Dict[str, Optional[Tuple[bytes, Optional[int]]]]) -> bool:
        ok = True
        for ap, rec in backup.items():
            p = self.resolve_path(ap)
            try:
                if rec is None:
                    if p.exists() and p.is_file() and not p.is_symlink():
                        p.unlink(missing_ok=True)
                else:
                    data, mode = rec
                    if p.parent.is_symlink() or p.is_symlink():
                        ok = False
                        continue
                    p.parent.mkdir(parents=True, exist_ok=True)
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=str(p.parent),
                        prefix=f".{p.name}.rb.",
                        suffix=".tmp",
                        delete=False,
                    ) as tf:
                        tmp_p = Path(tf.name)
                        tf.write(data)
                        tf.flush()
                    if os.name != "nt" and mode is not None:
                        try:
                            os.chmod(tmp_p, mode)
                        except OSError:
                            pass
                    os.replace(tmp_p, p)
            except Exception:
                ok = False
        return ok

    def run_cmd(self, argv: List[str], timeout: int = 15) -> Optional[Tuple[int, str, str]]:
        """Execute a live host command only when not operating in an isolated custom_root."""
        if not (self.is_live_posix or self.is_live_windows) or not argv:
            return None
        if self.is_live_windows:
            sysroot = os.environ.get("SystemRoot") or r"C:\Windows"
            exe = resolve_host_binary(
                argv[0],
                (
                    os.path.join(sysroot, "System32", f"{argv[0]}.exe"),
                    os.path.join(sysroot, "System32", argv[0]),
                ),
            )
        else:
            exe = resolve_host_binary(
                argv[0],
                (
                    f"/usr/sbin/{argv[0]}",
                    f"/sbin/{argv[0]}",
                    f"/usr/bin/{argv[0]}",
                    f"/bin/{argv[0]}",
                    f"/usr/local/sbin/{argv[0]}",
                    f"/usr/local/bin/{argv[0]}",
                ),
            )
        if not exe:
            return None
        try:
            res = subprocess.run(
                [exe] + argv[1:],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=clean_host_env(),
            )
            return (res.returncode, res.stdout, res.stderr)
        except Exception:
            return None

    # ── Platform Path Properties ──────────────────────────────────────────────
    @property
    def sysctl_conf_path(self) -> str:
        return "/etc/sysctl.conf" if self.os_family == "freebsd" else "/etc/sysctl.d/99-zz-exultia-drift.conf"

    @property
    def sshd_main_path(self) -> str:
        return "/etc/ssh/sshd_config"

    @property
    def sshd_dropin_path(self) -> str:
        return "/etc/ssh/sshd_config.d/00-exultia-drift.conf"

    @property
    def sudoers_path(self) -> str:
        return "/usr/local/etc/sudoers" if self.os_family == "freebsd" else "/etc/sudoers"

    @property
    def sudoers_dropin_path(self) -> str:
        base = "/usr/local/etc/sudoers.d" if self.os_family == "freebsd" else "/etc/sudoers.d"
        return f"{base}/99-exultia-drift"

    @property
    def shadow_paths(self) -> List[str]:
        if self.os_family == "freebsd":
            return ["/etc/master.passwd"]
        return ["/etc/shadow", "/etc/gshadow"]

    @property
    def account_db_paths(self) -> List[str]:
        if self.os_family == "freebsd":
            return ["/etc/passwd", "/etc/group", "/etc/master.passwd"]
        return ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"]

    @property
    def time_conf_paths(self) -> List[str]:
        return [
            "/etc/chrony/chrony.conf",
            "/etc/chrony.conf",
            "/etc/systemd/timesyncd.conf",
            "/etc/ntp.conf",
        ]

    @property
    def cron_paths(self) -> List[str]:
        return [
            "/etc/crontab",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/etc/cron.d",
            "/etc/cron.allow",
            "/etc/cron.deny",
            "/etc/at.allow",
            "/etc/at.deny",
        ]

    @property
    def profile_paths(self) -> List[str]:
        return [
            "/etc/profile",
            "/etc/bashrc",
            "/etc/bash.bashrc",
            "/etc/profile.d",
        ]

    @property
    def bootloader_paths(self) -> List[str]:
        return [
            "/boot/grub/grub.cfg",
            "/boot/grub2/grub.cfg",
            "/boot/efi/EFI",
            "/boot/loader.conf",
        ]

    @property
    def container_socket_paths(self) -> List[str]:
        return [
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/run/containerd/containerd.sock",
            "/run/podman/podman.sock",
        ]

    # ── Sysctl Helpers ────────────────────────────────────────────────────────
    def translate_sysctl(self, key: str, value: str) -> Tuple[str, str]:
        if key in self.sysctl_key_map:
            return self.sysctl_key_map[key]
        return (key, value)

    def read_sysctl(self, key: str) -> Tuple[Optional[str], Optional[str], str]:
        """Returns (live_val, persistent_val, eff_key)."""
        eff_key, _ = self.translate_sysctl(key, "")
        persistent_val: Optional[str] = None
        conf_paths = [
            self.sysctl_conf_path,
            "/etc/sysctl.d/99-zz-exultia-drift.conf",
            "/etc/sysctl.conf",
            "/etc/sysctl.d/99-exultia-drift.conf",
        ]
        seen_paths: List[str] = []
        for cp in conf_paths:
            if cp not in seen_paths:
                seen_paths.append(cp)
        # Prefer dedicated dropin first
        for cp in seen_paths:
            text = self.read_text_safe(cp)
            if not text:
                continue
            for line in text.splitlines():
                clean = line.strip()
                if not clean or clean.startswith("#") or "=" not in clean:
                    continue
                k, v = clean.split("=", 1)
                if k.strip() == eff_key:
                    persistent_val = v.strip()
            if persistent_val is not None:
                break

        live_val: Optional[str] = None
        if self.is_live_posix:
            res = self.run_cmd(["sysctl", "-n", eff_key], timeout=5)
            if res and res[0] == 0:
                live_val = res[1].strip()
        return (live_val, persistent_val, eff_key)

    def write_sysctl(self, key: str, desired: str, dry_run: bool = False) -> Tuple[bool, str]:
        if self.os_family == "windows":
            return (False, f"UNSUPPORTED_ON_WINDOWS: sysctl {key} is not supported on Windows")
        eff_key, eff_val = self.translate_sysctl(key, desired)
        if dry_run:
            return (True, f"[DRY-RUN] Enforce sysctl {eff_key}={eff_val}")

        conf_path = self.resolve_path(self.sysctl_conf_path)
        existing_lines: List[str] = []
        if conf_path.exists() and not conf_path.is_symlink():
            for line in conf_path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s.startswith(f"{eff_key} =") or s.startswith(f"{eff_key}="):
                    continue
                existing_lines.append(line)
        sep = "=" if self.os_family == "freebsd" else " = "
        existing_lines.append(f"{eff_key}{sep}{eff_val}")
        atomic_write_text(conf_path, "\n".join(existing_lines) + "\n", default_mode=0o644)

        if self.is_live_posix:
            arg = f"{eff_key}={eff_val}"
            cmd = ["sysctl", arg] if self.os_family == "freebsd" else ["sysctl", "-w", arg]
            res = self.run_cmd(cmd, timeout=5)
            if not res or res[0] != 0:
                detail = (res[2] or res[1]).strip() if res else "sysctl binary unavailable"
                return (False, f"Live sysctl write failed for {arg}: {detail[:160]}")
        return (True, f"Enforced sysctl {eff_key}={eff_val} in {self.sysctl_conf_path}")

    # ── Service & Syntax Validators ───────────────────────────────────────────
    def is_service_active(self, candidates: Tuple[str, ...] | List[str]) -> Optional[str]:
        if not self.is_live_posix:
            return None
        for svc in candidates:
            if self.service_manager == "systemd":
                res = self.run_cmd(["systemctl", "is-active", "--quiet", svc], timeout=5)
                if res and res[0] == 0:
                    return svc
            elif self.service_manager == "openrc":
                res = self.run_cmd(["rc-service", svc, "status"], timeout=5)
                if res and res[0] == 0:
                    return svc
            elif self.service_manager == "rc":
                res = self.run_cmd(["service", svc, "onestatus"], timeout=5)
                if res and res[0] == 0:
                    return svc
        return None

    def reload_service(self, candidates: Tuple[str, ...] | List[str]) -> Tuple[bool, str]:
        if self.os_family == "windows":
            return (False, f"UNSUPPORTED_ON_WINDOWS: POSIX service reload is not supported on Windows ({list(candidates)})")
        if not self.is_live_posix:
            return (True, "Skipped service reload in custom_root/offline mode")
        active = self.is_service_active(candidates)
        if not active:
            return (True, "Service not currently active; persisted config will apply on start")
        if self.service_manager == "systemd":
            res = self.run_cmd(["systemctl", "reload-or-restart", active], timeout=10)
        elif self.service_manager == "openrc":
            res = self.run_cmd(["rc-service", active, "reload"], timeout=10)
        elif self.service_manager == "rc":
            res = self.run_cmd(["service", active, "reload"], timeout=10)
        else:
            return (True, f"No service manager reload handler for {self.service_manager}")
        if res and res[0] == 0:
            return (True, f"Reloaded active service {active}")
        err = (res[2] or res[1]).strip()[:160] if res else "reload failed"
        return (False, f"Service reload failed for {active}: {err}")

    def start_and_enable_service(self, candidates: Tuple[str, ...] | List[str]) -> Tuple[bool, str]:
        if self.os_family == "windows":
            return (False, f"UNSUPPORTED_ON_WINDOWS: manual service start required for {list(candidates)}")
        if not self.is_live_posix:
            return (True, "Skipped service enable in custom_root/offline mode")
        for svc in candidates:
            if self.service_manager == "systemd":
                res = self.run_cmd(["systemctl", "enable", "--now", svc], timeout=15)
                if res and res[0] == 0:
                    return (True, f"Enabled and started {svc}")
            elif self.service_manager == "openrc":
                self.run_cmd(["rc-update", "add", svc, "default"], timeout=10)
                res = self.run_cmd(["rc-service", svc, "start"], timeout=15)
                if res and res[0] == 0:
                    return (True, f"Started {svc} (OpenRC)")
            elif self.service_manager == "rc":
                self.run_cmd(["sysrc", f"{svc}_enable=YES"], timeout=10)
                res = self.run_cmd(["service", svc, "start"], timeout=15)
                if res and res[0] == 0:
                    return (True, f"Started {svc} (FreeBSD rc)")
        return (False, f"Unable to enable/start any of {list(candidates)}")

    def disable_and_stop_service(self, svc: str) -> Tuple[bool, str]:
        if self.os_family == "windows":
            return (False, f"UNSUPPORTED_ON_WINDOWS: POSIX service disable is not supported on Windows ({svc})")
        if not self.is_live_posix:
            return (True, f"Skipped service disable for {svc} in custom_root/offline mode")
        if self.service_manager == "systemd":
            res = self.run_cmd(["systemctl", "disable", "--now", svc], timeout=15)
            self.run_cmd(["systemctl", "mask", svc], timeout=10)
            if res and res[0] == 0:
                return (True, f"Disabled and masked {svc}")
        elif self.service_manager == "openrc":
            self.run_cmd(["rc-service", svc, "stop"], timeout=10)
            self.run_cmd(["rc-update", "del", svc, "default"], timeout=10)
            return (True, f"Stopped and disabled {svc} (OpenRC)")
        elif self.service_manager == "rc":
            self.run_cmd(["service", svc, "stop"], timeout=10)
            self.run_cmd(["sysrc", f"{svc}_enable=NO"], timeout=10)
            return (True, f"Stopped and disabled {svc} (FreeBSD rc)")
        return (False, f"Failed to disable {svc}")

    def validate_sshd(self) -> Tuple[bool, str]:
        if self.os_family == "windows":
            return (False, "UNSUPPORTED_ON_WINDOWS: sshd -t validation is not supported on Windows")
        if not self.is_live_posix:
            return (True, "sshd syntax assumed valid in custom_root")
        self.resolve_path("/run/sshd").mkdir(parents=True, exist_ok=True)
        res = self.run_cmd(["sshd", "-t"], timeout=5)
        if res is None:
            return (True, "sshd binary not installed")
        if res[0] == 0:
            return (True, "sshd -t passed")
        return (False, f"sshd -t failed: {(res[2] or res[1]).strip()[:180]}")

    def validate_sudoers(self, target_file: str) -> Tuple[bool, str]:
        if self.os_family == "windows":
            return (False, "UNSUPPORTED_ON_WINDOWS: sudoers validation is not supported on Windows")
        resolved = self.resolve_path(target_file)
        if not self.is_live_posix:
            return (True, "Offline structural sudoers check skipped (visudo unavailable in custom_root)")
        res = self.run_cmd(["visudo", "-cf", str(resolved)], timeout=5)
        if res is None:
            return (True, "visudo binary not installed")
        if res[0] == 0:
            return (True, f"visudo -cf {resolved} passed")
        return (False, f"visudo validation failed: {(res[2] or res[1]).strip()[:180]}")

    def verify_protected_services_healthy(
        self,
        services: List[str],
        previously_active: Optional[str] = None,
    ) -> Tuple[bool, str]:
        if self.os_family == "windows":
            return (False, f"UNSUPPORTED_ON_WINDOWS: POSIX service health check is not supported on Windows ({services})")
        if not services or not self.is_live_posix:
            return (True, "No protected services impacted")
        active = self.is_service_active(services)
        # Only fail if at least one protected service unit was active prior to
        # remediation and became unavailable afterwards (or entered systemd failed state).
        if self.service_manager == "systemd":
            for svc in services:
                chk = self.run_cmd(["systemctl", "is-failed", "--quiet", svc], timeout=5)
                if chk and chk[0] == 0:
                    return (False, f"Protected service {svc} entered failed state")
            if previously_active is not None and self.is_service_active([previously_active]) is None:
                return (False, f"Protected service {previously_active} became unavailable after reload")
        elif self.service_manager in ("openrc", "rc"):
            if previously_active is not None and active is None:
                return (False, f"Protected services {services} unavailable after reload")
        return (True, "Protected services healthy")


class DebianUbuntuAdapter(PlatformAdapter):
    name = "debian-ubuntu"
    os_family = "linux"
    pkg_manager = "apt"
    service_manager = "systemd"
    firewall_backend = "ufw"
    mac_backend = "apparmor"
    non_login_shell = "/usr/sbin/nologin"
    time_services = ("chrony", "systemd-timesyncd", "ntp")
    log_services = ("rsyslog", "systemd-journald")
    ssh_services = ("ssh", "sshd")


class RhelRockyAdapter(PlatformAdapter):
    name = "rhel-rocky"
    os_family = "linux"
    pkg_manager = "dnf"
    service_manager = "systemd"
    firewall_backend = "firewalld"
    mac_backend = "selinux"
    non_login_shell = "/sbin/nologin"
    time_services = ("chronyd", "systemd-timesyncd")
    log_services = ("rsyslog", "systemd-journald")
    ssh_services = ("sshd", "ssh")


class SuseAdapter(PlatformAdapter):
    name = "suse"
    os_family = "linux"
    pkg_manager = "zypper"
    service_manager = "systemd"
    firewall_backend = "firewalld"
    mac_backend = "apparmor"
    non_login_shell = "/sbin/nologin"
    time_services = ("chronyd", "systemd-timesyncd")
    log_services = ("rsyslog", "systemd-journald")
    ssh_services = ("sshd", "ssh")


class AlpineAdapter(PlatformAdapter):
    name = "alpine"
    os_family = "linux"
    pkg_manager = "apk"
    service_manager = "openrc"
    firewall_backend = "nftables"
    mac_backend = "none"
    non_login_shell = "/sbin/nologin"
    time_services = ("chronyd", "ntpd")
    log_services = ("syslog", "rsyslog")
    ssh_services = ("sshd", "ssh")


class ArchAdapter(PlatformAdapter):
    name = "arch"
    os_family = "linux"
    pkg_manager = "pacman"
    service_manager = "systemd"
    firewall_backend = "nftables"
    mac_backend = "apparmor"
    non_login_shell = "/usr/bin/nologin"
    time_services = ("systemd-timesyncd", "chronyd")
    log_services = ("systemd-journald", "rsyslog")
    ssh_services = ("sshd", "ssh")


class FreeBsdAdapter(PlatformAdapter):
    name = "freebsd"
    os_family = "freebsd"
    pkg_manager = "pkg"
    service_manager = "rc"
    firewall_backend = "pf"
    mac_backend = "mac_bsd"
    non_login_shell = "/usr/sbin/nologin"
    time_services = ("ntpd", "chronyd")
    log_services = ("syslogd",)
    audit_service = "auditd"
    ssh_services = ("sshd",)
    sysctl_key_map = {
        "net.ipv4.ip_forward": ("net.inet.ip.forwarding", "0"),
        "net.ipv4.conf.all.send_redirects": ("net.inet.ip.redirect", "0"),
        "net.ipv4.conf.all.accept_source_route": ("net.inet.ip.sourceroute", "0"),
        "net.ipv4.tcp_syncookies": ("net.inet.tcp.syncookies", "1"),
        "kernel.randomize_va_space": ("kern.elf64.aslr.enable", "1"),
        "fs.suid_dumpable": ("kern.sugid_coredump", "0"),
    }


class GenericPosixAdapter(PlatformAdapter):
    name = "generic-posix"
    os_family = "posix"
    pkg_manager = "posix"
    service_manager = "systemd"


class WindowsAdapter(PlatformAdapter):
    name = "windows"
    os_family = "windows"
    pkg_manager = "wua"
    service_manager = "scm"
    firewall_backend = "windows-firewall"
    mac_backend = "defender"
    non_login_shell = "N/A"


def resolve_platform_adapter(
    custom_root: Optional[Path] = None,
    os_override: Optional[str] = None,
) -> PlatformAdapter:
    """Resolve the correct PlatformAdapter from os_override, os-release, or host OS."""
    os_rel = parse_os_release(custom_root)
    token = (os_override or os_rel.get("ID") or "").strip().lower()
    like = (os_rel.get("ID_LIKE") or "").strip().lower()
    sys_name = platform.system().lower()

    if not token and custom_root is None:
        if sys_name == "windows":
            return WindowsAdapter(custom_root=custom_root, distro_id="windows")
        if sys_name == "freebsd":
            return FreeBsdAdapter(custom_root=custom_root, distro_id="freebsd")

    if "windows" in token:
        return WindowsAdapter(custom_root=custom_root, distro_id="windows")
    if "freebsd" in token:
        return FreeBsdAdapter(custom_root=custom_root, distro_id=token or "freebsd")
    if any(x in token for x in ("ubuntu", "debian")) or any(x in like for x in ("ubuntu", "debian")):
        return DebianUbuntuAdapter(custom_root=custom_root, distro_id=token or "ubuntu")
    if any(x in token for x in ("rocky", "rhel", "centos", "almalinux", "fedora", "ol")) or any(
        x in like for x in ("rhel", "fedora", "centos")
    ):
        return RhelRockyAdapter(custom_root=custom_root, distro_id=token or "rocky")
    if any(x in token for x in ("sles", "opensuse", "suse")) or "suse" in like:
        return SuseAdapter(custom_root=custom_root, distro_id=token or "opensuse")
    if "alpine" in token:
        return AlpineAdapter(custom_root=custom_root, distro_id="alpine")
    if "arch" in token or "manjaro" in token:
        return ArchAdapter(custom_root=custom_root, distro_id=token or "arch")

    if custom_root is None and sys_name == "linux":
        return DebianUbuntuAdapter(custom_root=custom_root, distro_id="linux")

    return GenericPosixAdapter(custom_root=custom_root, distro_id=token or "posix")
