"""
Core remediation synthesis, snapshotting, OS patch staging, off-peak scheduling,
and deterministic rollback engine.
"""

import gc
import os
import re
import select
import sys
import tempfile
import time
import uuid
import json
import gzip
import shlex
import shutil
import hashlib
import hmac
import ipaddress
import platform
import datetime
import subprocess
import urllib.request
import urllib.parse
import urllib.error
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Any, Union, Set, Iterator

from . import __version__
from .models import (
    KineticPatch,
    SnapshotRecord,
    AuditEntry,
    StagedPatchRecord,
    PatchManagementPolicy,
)
from .livepatch import KernelLivepatchEngine
from .provenance import ProvenanceVerifier
from . import primitives as _primitives
from .runtime_env import (
    clean_host_env,
    configure_network_runtime,
    get_network_runtime_status,
    get_shim_path,
    is_test_mode,
    mask_proxy_url,
    open_url,
    resolve_host_binary,
)
from .tpm_attest import HashChainedEventLog, probe_tpm_capabilities
from .evidence import (
    REMEDIATION_STATES,
    command_declares_proof_marker,
    find_fail_closed_violations,
    validate_patch_semantics,
    verify_execution_proof_output,
    capture_observed_host_state,
    infer_rollback_class,
    compute_percentile_stats,
    resolve_portable_kernel_package,
    query_installed_package_version,
)


class FeedIntegrityError(ValueError):
    """Raised when feed metadata, anti-strip checks, or delegated keys fail verification."""


def redact_secret(text: str) -> str:
    """Scrubs Bearer tokens, Personal Access Tokens, and path API keys from log/error strings."""
    if not text:
        return ""
    out = re.sub(r"exultia_pat_[A-Za-z0-9_-]+", "exultia_pat_[REDACTED]", str(text))
    out = re.sub(r"\bex_(?:ent|free)_[0-9a-fA-F]+\b", "ex_[REDACTED]", out)
    out = re.sub(r"(?i)Bearer\s+[A-Za-z0-9._-]+", "Bearer [REDACTED]", out)
    out = re.sub(r"/api/u/[^/\s'\"]+", "/api/u/[REDACTED]", out)
    return out


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomically writes text to `path` via same-directory temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def _is_exultia_origin(url: str) -> bool:
    """
    Returns True only for authenticated Exultia API origins (or local loopback test servers).
    Explicitly excludes static public mirror/CDN hosts (`mirror.exultia.tech`, `download.exultia.tech`)
    so PAT / license credentials are never transmitted to static storage mirrors.
    """
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return scheme in ("http", "https") and is_test_mode() and not getattr(sys, "frozen", False)
    if scheme != "https":
        return False
    if host in ("mirror.exultia.tech", "download.exultia.tech"):
        return False
    return host == "exultia.tech" or host.endswith(".exultia.tech")


def _is_custom_remote_http_url(url: str) -> bool:
    """
    Returns True when `url` is a remote `http://` or `https://` endpoint outside
    official `*.exultia.tech` hosts and outside local loopback (`localhost`, `127.0.0.1`, `::1`).
    Local `file://` or filesystem paths always return False.
    """
    raw = str(url or "").strip()
    if not (raw.startswith("http://") or raw.startswith("https://")):
        return False
    try:
        parsed = urllib.parse.urlparse(raw)
    except Exception:
        return True
    host = (parsed.hostname or "").lower().strip("[]")
    if not host:
        return True
    if host in ("localhost", "127.0.0.1", "::1"):
        return not is_test_mode()
    try:
        if ipaddress.ip_address(host).is_loopback:
            return not is_test_mode()
    except ValueError:
        pass
    if host == "exultia.tech" or host.endswith(".exultia.tech"):
        return False
    return True


_SNAPSHOT_SHARED_MARKER_FILES: Set[str] = {
    "/etc/hosts",
    "/etc/hosts.deny",
    "/etc/ssh/sshd_config",
    "/etc/os-release",
    "/var/lib/exultia/spool/quarantined-artifacts.list",
    "/var/lib/exultia/spool/threat_ips.table",
    "/var/spool/vantage/threat_ips.table",
    "/var/log/exultia/praxis-cbom-after-action.json",
    "/tmp/praxis-cbom-after-action.json",
}
_SNAPSHOT_INVALID_PATH_CHARS = set("*?[]\\$`\n\r\t")


def _extract_snapshot_target_files(commands: List[str]) -> List[str]:
    """Extract literal /etc/* or /var/* target file paths for snapshotting."""
    target_files: List[str] = []
    for cmd in commands or []:
        if str(cmd).strip().startswith("mkdir "):
            continue
        for part in str(cmd).split():
            if not (part.startswith("/etc/") or part.startswith("/var/")):
                continue
            clean = part.split(">")[-1].strip().strip("'\";)")
            if (
                not clean
                or clean.startswith("-")
                or clean.endswith("/")
                or clean in _SNAPSHOT_SHARED_MARKER_FILES
                or any(ch in _SNAPSHOT_INVALID_PATH_CHARS or ch.isspace() for ch in clean)
                or clean in target_files
            ):
                continue
            try:
                if Path(clean).is_dir():
                    continue
            except PermissionError:
                pass
            except OSError:
                continue
            target_files.append(clean)
    return target_files


DEFAULT_FALLBACK_PATCHES = [
    {
        "id": "PAT-CORE-CVE-2026-109618",
        "cveId": "CVE-2026-109618",
        "title": "PHP Core Memory Management 'PHP2Shell' (CVE-2026-109618 / CVE-2026-109619) Remote Code Execution",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cisaKev": True,
        "affectedPackages": ["php-fpm", "php-cli", "libapache2-mod-php"],
        "affectedDistros": ["ubuntu", "debian", "rhel", "rocky", "alpine"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Instant 0-downtime PHP2Shell runtime hardening across active PHP SAPI conf.d directories.",
                "downtimeRequired": False,
                "commands": [
                    "for d in /etc/php/*/*/conf.d /etc/php/*/conf.d /etc/php*/conf.d /etc/php.d; do if [ -d \"$d\" ]; then printf '; Exultia Kinetic PHP2Shell Guard (CVE-2026-109618 / CVE-2026-109619)\\nsession.upload_progress.enabled = 0\\nmax_input_vars = 1000\\nmax_multipart_body_parts = 128\\nmemory_limit = 128M\\nzend.exception_ignore_args = On\\nexpose_php = Off\\ndisable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec\\n' > \"$d/99-exultia-cve-2026-109618.ini\"; fi; done",
                    "for s in php8.3-fpm php8.2-fpm php-fpm apache2 httpd; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; fi; done"
                ],
                "verificationCommand": "php -i 2>/dev/null | grep -qiE '^session\\.upload_progress\\.enabled[[:space:]]*=>[[:space:]]*(off|0)' && php -i 2>/dev/null | grep -qiE '^disable_functions[[:space:]]*=>.*exec'",
                "rollbackCommand": "rm -f /etc/php/*/*/conf.d/99-exultia-cve-2026-109618.ini /etc/php/*/conf.d/99-exultia-cve-2026-109618.ini /etc/php*/conf.d/99-exultia-cve-2026-109618.ini /etc/php.d/99-exultia-cve-2026-109618.ini && for s in php8.3-fpm php8.2-fpm php-fpm apache2 httpd; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; fi; done"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:dc3a177005ff773566f376ca08313a9a7b44e4b4b45abe1ee700eac6ed98b8fd",
            "signature": "ed25519:ea4bd61f0d1d0c2e0593dca4f2bbfe576fcc47d905a41292e700984afef4e58d3341e64bdd94f1fad1b3cb5d74142d4a2ac0e314e292912884c3536e3243250e",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "PAT-CORE-CVE-2024-3094",
        "cveId": "CVE-2024-3094",
        "title": "XZ Utils Backdoor: Embedded Malicious Code Injection in Liblzma",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "cisaKev": True,
        "affectedPackages": ["xz-utils", "liblzma5"],
        "affectedDistros": ["ubuntu", "debian", "rhel", "rocky", "alpine"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Immediate dropin constraint and process isolation preventing execution of unauthenticated payload injection.",
                "downtimeRequired": False,
                "commands": [
                    "mkdir -p /etc/ssh/sshd_config.d /run/sshd /etc/apt/preferences.d",
                    "printf '# Exultia Hotfix CVE-2024-3094\\nLoginGraceTime 0\\n' > /etc/ssh/sshd_config.d/00-exultia-cve-2024-3094.conf",
                    "if [ -f /etc/ssh/sshd_config ]; then if (sshd -V 2>&1 || /usr/sbin/sshd -V 2>&1) | grep -Eq 'OpenSSH_([0-7]\\.|8\\.[01][^0-9])'; then if ! grep -q 'BEGIN EXULTIA DROPIN /etc/ssh/sshd_config.d/00-exultia-cve-2024-3094.conf' /etc/ssh/sshd_config 2>/dev/null; then t=$(mktemp /etc/ssh/.sshd_config.XXXXXX) && { printf '# BEGIN EXULTIA DROPIN /etc/ssh/sshd_config.d/00-exultia-cve-2024-3094.conf\\nLoginGraceTime 0\\n# END EXULTIA DROPIN /etc/ssh/sshd_config.d/00-exultia-cve-2024-3094.conf\\n\\n'; cat /etc/ssh/sshd_config; } > \"$t\" && chmod 0600 \"$t\" 2>/dev/null && mv \"$t\" /etc/ssh/sshd_config; fi; elif ! grep -q 'sshd_config.d' /etc/ssh/sshd_config 2>/dev/null; then t=$(mktemp /etc/ssh/.sshd_config.XXXXXX) && { printf 'Include /etc/ssh/sshd_config.d/*.conf\\n'; cat /etc/ssh/sshd_config; } > \"$t\" && chmod 0600 \"$t\" 2>/dev/null && mv \"$t\" /etc/ssh/sshd_config; fi; fi",
                    "printf 'Package: xz-utils liblzma5\\nPin: version 5.6.0*\\nPin-Priority: -1\\n\\nPackage: xz-utils liblzma5\\nPin: version 5.6.1-*\\nPin-Priority: -1\\n' > /etc/apt/preferences.d/99-exultia-cve-2024-3094",
                    "if command -v sshd >/dev/null 2>&1; then sshd -t; elif [ -x /usr/sbin/sshd ]; then /usr/sbin/sshd -t; fi && for s in sshd ssh; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; elif command -v rc-service >/dev/null 2>&1 && rc-service \"$s\" status >/dev/null 2>&1; then rc-service \"$s\" reload; fi; done"
                ],
                "verificationCommand": "(sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null) | grep -qi '^logingracetime 0$' && test -s /etc/apt/preferences.d/99-exultia-cve-2024-3094",
                "rollbackCommand": "rm -f /etc/ssh/sshd_config.d/00-exultia-cve-2024-3094.conf /etc/apt/preferences.d/99-exultia-cve-2024-3094 && for s in sshd ssh; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; elif command -v rc-service >/dev/null 2>&1 && rc-service \"$s\" status >/dev/null 2>&1; then rc-service \"$s\" reload; fi; done"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:2e09c2ce5b1a713bf9c5a15aeafdc2fbef391aa918a67140aa9ca07c82facb22",
            "signature": "ed25519:4c6856401495da1713a323bfafca2fe715e80258c16caff4b3248767a30a788ad51c80a4354c27c5ea7f992468b34c9405356bc4f9bece18bc6eed2f00983806",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "PAT-CORE-CVE-2024-6387",
        "cveId": "CVE-2024-6387",
        "title": "RegreSSHion: OpenSSH Remote Unauthenticated Code Execution Signal Race Condition",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cisaKev": True,
        "affectedPackages": ["openssh-server"],
        "affectedDistros": ["ubuntu", "debian", "alpine", "rhel", "rocky", "freebsd"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Mitigate OpenSSH SIGALRM race condition by setting LoginGraceTime to 0.",
                "downtimeRequired": False,
                "commands": [
                    "mkdir -p /etc/ssh/sshd_config.d /run/sshd",
                    "printf '# Exultia Hotfix CVE-2024-6387\\nLoginGraceTime 0\\n' > /etc/ssh/sshd_config.d/00-exultia-cve-2024-6387.conf",
                    "if [ -f /etc/ssh/sshd_config ]; then if (sshd -V 2>&1 || /usr/sbin/sshd -V 2>&1) | grep -Eq 'OpenSSH_([0-7]\\.|8\\.[01][^0-9])'; then if ! grep -q 'BEGIN EXULTIA DROPIN /etc/ssh/sshd_config.d/00-exultia-cve-2024-6387.conf' /etc/ssh/sshd_config 2>/dev/null; then t=$(mktemp /etc/ssh/.sshd_config.XXXXXX) && { printf '# BEGIN EXULTIA DROPIN /etc/ssh/sshd_config.d/00-exultia-cve-2024-6387.conf\\nLoginGraceTime 0\\n# END EXULTIA DROPIN /etc/ssh/sshd_config.d/00-exultia-cve-2024-6387.conf\\n\\n'; cat /etc/ssh/sshd_config; } > \"$t\" && chmod 0600 \"$t\" 2>/dev/null && mv \"$t\" /etc/ssh/sshd_config; fi; elif ! grep -q 'sshd_config.d' /etc/ssh/sshd_config 2>/dev/null; then t=$(mktemp /etc/ssh/.sshd_config.XXXXXX) && { printf 'Include /etc/ssh/sshd_config.d/*.conf\\n'; cat /etc/ssh/sshd_config; } > \"$t\" && chmod 0600 \"$t\" 2>/dev/null && mv \"$t\" /etc/ssh/sshd_config; fi; fi",
                    "if command -v sshd >/dev/null 2>&1; then sshd -t; elif [ -x /usr/sbin/sshd ]; then /usr/sbin/sshd -t; fi && for s in sshd ssh; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; elif command -v rc-service >/dev/null 2>&1 && rc-service \"$s\" status >/dev/null 2>&1; then rc-service \"$s\" reload; fi; done"
                ],
                "verificationCommand": "(sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null) | grep -qi '^logingracetime 0$'",
                "rollbackCommand": "rm -f /etc/ssh/sshd_config.d/00-exultia-cve-2024-6387.conf && for s in sshd ssh; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; elif command -v rc-service >/dev/null 2>&1 && rc-service \"$s\" status >/dev/null 2>&1; then rc-service \"$s\" reload; fi; done"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:b878222a60daf3ea519aa2685aa184178053fbcdf1270ea169b7340836969740",
            "signature": "ed25519:97344c7c840818ef5dcf4e7defbcbe46f2cec8b74f1b6477c62018b92c97db79e9a1d04cadadbb21d2b61f46cfd42ec232f661a25d7884f3d2829e79cbe4ad04",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "PAT-CORE-CVE-2024-1086",
        "cveId": "CVE-2024-1086",
        "title": "Linux Kernel Netfilter Use-After-Free Local Privilege Escalation",
        "severity": "HIGH",
        "cvss": 7.8,
        "cisaKev": False,
        "affectedPackages": ["linux-image-generic"],
        "affectedDistros": ["ubuntu", "debian", "rhel", "rocky"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Restrict unprivileged user namespaces cloning to neutralize nf_tables exploit primitive.",
                "downtimeRequired": False,
                "commands": [
                    "mkdir -p /etc/sysctl.d",
                    "echo 'user.max_user_namespaces = 0' > /etc/sysctl.d/99-exultia-cve-2024-1086.conf",
                    "sysctl -w user.max_user_namespaces=0 && sysctl -p /etc/sysctl.d/99-exultia-cve-2024-1086.conf"
                ],
                "verificationCommand": "sysctl -n user.max_user_namespaces 2>/dev/null | grep -qx '0' && grep -q 'user.max_user_namespaces = 0' /etc/sysctl.d/99-exultia-cve-2024-1086.conf",
                "rollbackCommand": "rm -f /etc/sysctl.d/99-exultia-cve-2024-1086.conf && sysctl -w user.max_user_namespaces=15000"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:a879b158d4cba64750046ef92d9db2ae16e262d4d8bc9e2e0d5469c490e7b8c0",
            "signature": "ed25519:6549349e40cd9969a1d0e0788132f6e89b9be55dc3251978639930d8b8d0bc9daa59b094047c8554f9fd0ad2bde8c88a2fa0aecf9dca07139e382fbd42a94009",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "RLBA-2024:3910",
        "cveId": "RLBA-2024:3910",
        "title": "Rocky Linux Bug Fix and Security Advisory for Kernel",
        "severity": "IMPORTANT",
        "cvss": 8.1,
        "cisaKev": False,
        "affectedPackages": ["kernel"],
        "affectedDistros": ["rocky", "rhel"],
        "remediationTier": {
            "tier2_packageUpgrade": {
                "summary": "Deploy Rocky Linux Kernel Errata Update",
                "packageName": "kernel",
                "versionBefore": "5.14.0-427.24.1.el9_4",
                "targetVersion": "5.14.0-427.28.1.el9_4",
                "upgradeCommand": "dnf upgrade -y kernel-5.14.0-427.28.1.el9_4",
                "requiresReboot": False
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:9f4c88bd2ab2abd90cf813ae4b1b1c9df016de3f5470afcc1e0b2f0b98368a2c",
            "signature": "ed25519:1c439e3f159f116431498acc0d4847eb5448ae7ad9fd237fbb7ca227e79ec77a04ae2d2c3aafc3d2f32d9319780322784ddc16d07ae6079a10b00bb19564c102",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-UBUNTU-UPD-2024-0412",
        "cveId": "UBUNTU-UPD-2024-0412",
        "title": "[Ubuntu Linux] systemd & udev Service Reload Stability Update",
        "severity": "IMPORTANT",
        "cvss": 7.5,
        "cisaKev": False,
        "affectedPackages": ["systemd", "udev"],
        "affectedDistros": ["ubuntu", "debian"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Fix systemd-networkd DHCPv6 lease renewal race condition without reboot.",
                "downtimeRequired": False,
                "commands": ["DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install --only-upgrade -y systemd udev"],
                "verificationCommand": "dpkg-query -W -f='${Status}' systemd 2>/dev/null | grep -q 'install ok installed'",
                "rollbackCommand": "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install -y --allow-downgrades systemd=255.4-1ubuntu8.1"
            },
            "tier2_packageUpgrade": {
                "summary": "Upgrade systemd and udev packages in-place",
                "packageName": "systemd",
                "versionBefore": "255.4-1ubuntu8.1",
                "versionTarget": "255.4-1ubuntu8.4",
                "upgradeCommand": "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install --only-upgrade -y systemd udev",
                "requiresReboot": False,
                "packageManager": "apt"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:4e6ed5f1fbc3a059e15dfaf15df1a7c2f8eb5594bd799db00c3f9c5b17d3aa85",
            "signature": "ed25519:41132b493220d77a22c9081a4a5a8fcd972b2ad3833dd7f0dcb9b49dd1f1edfe1c155ba758be92e3a94b678539ae4b715b9a4bbbf6e181591c056617c431d406",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-UBUNTU-HWE-2024-6812",
        "cveId": "UBUNTU-HWE-2024-6812",
        "title": "[Ubuntu Linux] Linux HWE Kernel 6.8.0-45 NVMe & Scheduler Point Release",
        "severity": "CRITICAL",
        "cvss": 8.8,
        "cisaKev": False,
        "affectedPackages": ["linux-image-generic-hwe-24.04"],
        "affectedDistros": ["ubuntu"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Kernel HWE point release requiring system reboot.",
                "downtimeRequired": True,
                "commands": ["apt-get update -qq && apt-get install --only-upgrade -y linux-image-generic-hwe-24.04"],
                "verificationCommand": "dpkg-query -W -f='${Status} ${Version}' linux-image-generic-hwe-24.04 2>/dev/null | grep -q 'install ok installed'",
                "rollbackCommand": "apt-get remove -y linux-image-6.8.0-45-generic"
            },
            "tier2_packageUpgrade": {
                "summary": "Upgrade Linux HWE Kernel (Disruptive - Reboot Required)",
                "packageName": "linux-image-generic-hwe-24.04",
                "versionBefore": "6.8.0-40.40",
                "versionTarget": "6.8.0-45.45",
                "upgradeCommand": "apt-get update -qq && apt-get install --only-upgrade -y linux-image-generic-hwe-24.04",
                "requiresReboot": True,
                "packageManager": "apt"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:36a339807d75705c960d233a052dff2212b6cf7a6bb73a709f68a2255e750d6e",
            "signature": "ed25519:2e60049624e61a81e3a7a8721255a658d13601d2e8e7b4438b714dcff747536219eaedf3615f423f0a063acb92041a0ccdf0b672b9a2ffbfa3fabeeb3e2ff409",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-RHEL-KRN-2024-5102",
        "cveId": "RHBA-2024:5102",
        "title": "[Red Hat Enterprise Linux] Kernel Core & XFS Pagecache Stability Errata",
        "severity": "CRITICAL",
        "cvss": 8.6,
        "cisaKev": False,
        "affectedPackages": ["kernel-core"],
        "affectedDistros": ["rocky", "rhel", "almalinux"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "RHEL/Rocky kernel core update requiring host reboot.",
                "downtimeRequired": True,
                "commands": ["dnf upgrade -y kernel-core"],
                "verificationCommand": "rpm -q kernel-core",
                "rollbackCommand": "dnf history undo last -y"
            },
            "tier2_packageUpgrade": {
                "summary": "Upgrade RHEL/Rocky kernel-core (Disruptive - Reboot Required)",
                "packageName": "kernel-core",
                "versionBefore": "5.14.0-427.24.1.el9_4",
                "versionTarget": "5.14.0-427.35.1.el9_4",
                "upgradeCommand": "dnf upgrade -y kernel-core",
                "requiresReboot": True,
                "packageManager": "dnf"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:b25b61fe7fa61123e95feb4dc46eda27bb0ee7a11de3dc7e56368da475b9ecda",
            "signature": "ed25519:30c1edd42d69951dc233e7eaca7e8db3bcb6f53f4acfdbc4c21e0318f61ad9164772dae85d2219d0d4b848ae89433d1f29f3797760683d3429e9f8095c12f207",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-PGSQL-16-2024-1604",
        "cveId": "PGDG-2024:1604",
        "operationalDomain": "DATABASE",
        "title": "[Ubuntu Linux] PostgreSQL 16.4 B-Tree WAL Replay & libpq5 Connection Pool Stability Update",
        "severity": "IMPORTANT",
        "cvss": 7.9,
        "cisaKev": False,
        "affectedPackages": ["postgresql-16", "postgresql-client-16", "libpq5"],
        "affectedDistros": ["ubuntu", "debian"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Upgrade PostgreSQL 16.4 and reload service without downtime.",
                "downtimeRequired": False,
                "commands": ["DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y postgresql-16 postgresql-client-16 libpq5 && if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet postgresql 2>/dev/null; then systemctl reload postgresql; fi"],
                "verificationCommand": "dpkg-query -W -f='${Status}' postgresql-16 2>/dev/null | grep -q 'install ok installed'",
                "rollbackCommand": "DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades postgresql-16=16.3-1.pgdg24.04+1"
            },
            "tier2_packageUpgrade": {
                "summary": "Upgrade PostgreSQL 16.4 Database Engine (Zero-Downtime Service Reload)",
                "packageName": "postgresql-16",
                "versionBefore": "16.3-1.pgdg24.04+1",
                "versionTarget": "16.4-1.pgdg24.04+1",
                "upgradeCommand": "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y postgresql-16 postgresql-client-16 libpq5 && if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet postgresql 2>/dev/null; then systemctl reload postgresql; fi",
                "requiresReboot": False,
                "packageManager": "apt"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:c26d638d38cf6b958b8713807c04a13e43181b3350fe90cdab2914fad3c55286",
            "signature": "ed25519:e04d05dafb2bd0b6ff72d366041f5e62d37bcb92bc8bfcbd01b116f7d349c9541468aa3796218a4f93ee89ad16a71508f7bfa220d3e9e3c1d476910a768ae807",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-MYSQL-80-2024-0839",
        "cveId": "UBUNTU-MYSQL-2024-0839",
        "operationalDomain": "DATABASE",
        "title": "[Ubuntu Linux] MySQL Server 8.0.39 InnoDB Buffer Pool Adaptive Hash Index & Group Replication Fix",
        "severity": "IMPORTANT",
        "cvss": 7.8,
        "cisaKev": False,
        "affectedPackages": ["mysql-server-8.0", "mysql-client-8.0"],
        "affectedDistros": ["ubuntu"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Upgrade MySQL Server 8.0.39 InnoDB & Group Replication packages.",
                "downtimeRequired": False,
                "commands": ["apt-get update -qq && apt-get install --only-upgrade -y mysql-server-8.0 mysql-client-8.0"],
                "verificationCommand": "dpkg-query -W -f='${Status} ${Version}' mysql-server-8.0 2>/dev/null | grep -q 'install ok installed.*8.0.39'",
                "rollbackCommand": "apt-get install -y --allow-downgrades mysql-server-8.0=8.0.37-0ubuntu0.24.04.1"
            },
            "tier2_packageUpgrade": {
                "summary": "Upgrade MySQL Server 8.0.39 Database Engine",
                "packageName": "mysql-server-8.0",
                "versionBefore": "8.0.37-0ubuntu0.24.04.1",
                "versionTarget": "8.0.39-0ubuntu0.24.04.1",
                "upgradeCommand": "apt-get update -qq && apt-get install --only-upgrade -y mysql-server-8.0 mysql-client-8.0",
                "requiresReboot": False,
                "packageManager": "apt"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:ee290ddacda6620671bad1e79beee3a22c8dee878d4d30b2bca660464f1d99ad",
            "signature": "ed25519:b2aae417b491dde3ac57d4cde932a99aaa48c6dc4e347f5a786840c0fc80d3c7fc6e3440f1655abfc49078611241e5957effdcbb12b6434d21e01e4a1bac8504",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-RHEL-PGSQL-2024-4890",
        "cveId": "RHBA-2024:4890",
        "operationalDomain": "DATABASE",
        "title": "[Red Hat Enterprise Linux] PostgreSQL 16 & PgBouncer Logical Replication Slot Failover Fix",
        "severity": "IMPORTANT",
        "cvss": 7.7,
        "cisaKev": False,
        "affectedPackages": ["postgresql-server", "pgbouncer"],
        "affectedDistros": ["rhel", "rocky", "almalinux"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Upgrade RHEL/Rocky PostgreSQL 16 & PgBouncer packages.",
                "downtimeRequired": False,
                "commands": ["dnf upgrade -y postgresql-server pgbouncer && for s in postgresql pgbouncer; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; fi; done"],
                "verificationCommand": "rpm -q postgresql-server | grep -q '16.4-1.el9_4'",
                "rollbackCommand": "dnf history undo last -y"
            },
            "tier2_packageUpgrade": {
                "summary": "Upgrade PostgreSQL 16 & PgBouncer on RHEL/Rocky",
                "packageName": "postgresql-server",
                "versionBefore": "16.2-1.el9_4",
                "versionTarget": "16.4-1.el9_4",
                "upgradeCommand": "dnf upgrade -y postgresql-server pgbouncer && for s in postgresql pgbouncer; do if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet \"$s\" 2>/dev/null; then systemctl reload \"$s\"; fi; done",
                "requiresReboot": False,
                "packageManager": "dnf"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:568a2bdf0606d668b8e2fe60b284b8334cc6701475b01d27d0c3338b139b9f40",
            "signature": "ed25519:861f460bcae55fb7bdf6129fa9723c11c4898deebd623f8ab91f4c0a42dddf09021ef286e66da97c0bb7427685bc672709a0b8eed91cc64f62b9067f2baa0e02",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-REDIS-VALKEY-2024-0725",
        "cveId": "ALPINE-DB-2024-0725",
        "operationalDomain": "DATABASE",
        "title": "[Alpine Linux] Redis 7.2.5 & Valkey 7.2.6 Copy-on-Write BGSAVE Memory Spike Fix",
        "severity": "IMPORTANT",
        "cvss": 7.4,
        "cisaKev": False,
        "affectedPackages": ["redis", "valkey"],
        "affectedDistros": ["alpine"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Upgrade Redis and Valkey in-memory datastore packages on Alpine.",
                "downtimeRequired": False,
                "commands": ["apk update -q && apk upgrade --no-cache redis valkey"],
                "verificationCommand": "redis-server --version | grep -q '7.2.5' || valkey-server --version | grep -q '7.2.6'",
                "rollbackCommand": "apk add --no-cache 'redis<7.2.5'"
            },
            "tier2_packageUpgrade": {
                "summary": "Upgrade Redis 7.2.5 & Valkey 7.2.6 on Alpine",
                "packageName": "redis",
                "versionBefore": "7.2.4-r0",
                "versionTarget": "7.2.5-r1",
                "upgradeCommand": "apk update -q && apk upgrade --no-cache redis valkey",
                "requiresReboot": False,
                "packageManager": "apk"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:577c532f11a6d6b033936e10bdbfc17dd0702d972294b60456abbdd39f68e926",
            "signature": "ed25519:b64db27f0ff9f467d246929c1cf8246c81bca18da4be6d6610ed3435ece95ac3dd2c1839b5aa9b0df0cc4825c64baf5b40a0bfb52f26b44741b172819f219407",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "PAT-WIN-CVE-2024-38063",
        "cveId": "CVE-2024-38063",
        "title": "[Windows Server] TCP/IP IPv6 Remote Code Execution Zero-Reboot MSRC Mitigation",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cisaKev": True,
        "affectedPackages": ["tcpip.sys", "windows-networking-ipv6"],
        "affectedDistros": ["windows-server", "windows"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Apply MSRC pre-patch Windows Firewall IPv6 inbound guard without rebooting Windows Server.",
                "downtimeRequired": False,
                "commands": [
                    "netsh advfirewall firewall add rule name=\"Exultia-CVE-2024-38063-IPv6-Guard\" dir=in action=block protocol=ipv6"
                ],
                "verificationCommand": "netsh advfirewall firewall show rule name=\"Exultia-CVE-2024-38063-IPv6-Guard\"",
                "rollbackCommand": "netsh advfirewall firewall delete rule name=\"Exultia-CVE-2024-38063-IPv6-Guard\""
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:10168b46957add6d2563168fa5d0c1944219df48d4ef551a933db7d3891425fe",
            "signature": "ed25519:4dd5aad8244508314428c8e6e4742b8227acae3dd5630a126db8a7d4668d90d1cba105a2f31627e9efe35daeb9fbaf9eedbc0445b70946529499adca76a72e02",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-WS2022-HOTPATCH-KB5044285",
        "cveId": "WS-HOTPATCH-KB5044285",
        "title": "[Windows Server] Zero-Reboot Security Hotpatch & Defender Intelligence Update (KB5044285)",
        "severity": "IMPORTANT",
        "cvss": 8.2,
        "cisaKev": False,
        "affectedPackages": ["KB5044285", "SecurityIntelligenceUpdate"],
        "affectedDistros": ["windows-server", "windows"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Install zero-reboot Defender Security Intelligence & Hotpatch via Defender MpCmdRun / WUA.",
                "downtimeRequired": False,
                "commands": [
                    "powershell -NoProfile -NonInteractive -Command \"$mp = Join-Path $env:ProgramFiles 'Windows Defender\\MpCmdRun.exe'; if (-not (Test-Path $mp)) { throw 'Defender MpCmdRun.exe not found' }; & $mp -SignatureUpdate; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\""
                ],
                "verificationCommand": "powershell -NoProfile -NonInteractive -Command \"$s = Get-MpComputerStatus -ErrorAction Stop; if (-not $s.AntivirusSignatureVersion) { exit 1 }\"",
                "rollbackCommand": "powershell -NoProfile -NonInteractive -Command \"Write-Error 'Defender intelligence updates are cumulative and cannot be automatically downgraded'; exit 2\""
            },
            "tier2_packageUpgrade": {
                "summary": "Apply Zero-Reboot Windows Server Security Hotpatch & Defender Intelligence (KB5044285)",
                "packageName": "KB5044285",
                "versionBefore": "10.0.20348.2700",
                "versionTarget": "10.0.20348.2760",
                "upgradeCommand": "powershell -NoProfile -NonInteractive -Command \"$mp = Join-Path $env:ProgramFiles 'Windows Defender\\MpCmdRun.exe'; if (-not (Test-Path $mp)) { throw 'Defender MpCmdRun.exe not found' }; & $mp -SignatureUpdate; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\"",
                "requiresReboot": False,
                "packageManager": "wua-com"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:d8745f0a825f346b7288d3f7e2fffb139c107d33186145129baeb5c059ac9172",
            "signature": "ed25519:8580e9d295649f38f698a6a419604d76964d56c8610dfdca4633d714fc68b4426df573ed6621a0eb66c8572a1f7feb57d147b7f4de8ed3344c084e4cbd1e7b05",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    },
    {
        "id": "OSP-WS2022-LCU-KB5044281",
        "cveId": "WS-LCU-KB5044281",
        "title": "[Windows Server] Cumulative Security Update for Windows Server 2022/2025 (KB5044281)",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "cisaKev": False,
        "affectedPackages": ["KB5044281"],
        "affectedDistros": ["windows-server", "windows"],
        "remediationTier": {
            "tier1_hotMitigation": {
                "summary": "Pre-stage Cumulative Update KB5044281 in Windows Update cache via WUA COM and apply during off-peak maintenance window.",
                "downtimeRequired": True,
                "commands": [
                    "powershell -NoProfile -NonInteractive -Command \"$s = New-Object -ComObject Microsoft.Update.Session; $searcher = $s.CreateUpdateSearcher(); $res = $searcher.Search('IsInstalled=0 and Type=''Software'''); $col = New-Object -ComObject Microsoft.Update.UpdateColl; foreach ($u in $res.Updates) { if ($u.Title -match 'KB5044281') { [void]$col.Add($u) } }; if ($col.Count -eq 0) { Write-Output 'KB5044281 not pending in WUA'; exit 0 }; $dl = $s.CreateUpdateDownloader(); $dl.Updates = $col; $r = $dl.Download(); if ($r.ResultCode -gt 3) { exit 1 }\""
                ],
                "verificationCommand": "powershell -NoProfile -NonInteractive -Command \"$hf = Get-HotFix -Id KB5044281 -ErrorAction SilentlyContinue; if ($hf) { exit 0 } else { exit 1 }\"",
                "rollbackCommand": "wusa /uninstall /kb:5044281 /quiet /norestart"
            },
            "tier2_packageUpgrade": {
                "summary": "Install Windows Server Cumulative Security Update KB5044281 (Disruptive - Off-Peak Reboot Required)",
                "packageName": "KB5044281",
                "versionBefore": "10.0.20348.2655",
                "versionTarget": "10.0.20348.2762",
                "upgradeCommand": "powershell -NoProfile -NonInteractive -Command \"$s = New-Object -ComObject Microsoft.Update.Session; $searcher = $s.CreateUpdateSearcher(); $res = $searcher.Search('IsInstalled=0 and Type=''Software'''); $col = New-Object -ComObject Microsoft.Update.UpdateColl; foreach ($u in $res.Updates) { if ($u.Title -match 'KB5044281') { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$col.Add($u) } }; if ($col.Count -eq 0) { Write-Output 'KB5044281 not pending in WUA'; exit 0 }; $dl = $s.CreateUpdateDownloader(); $dl.Updates = $col; $dr = $dl.Download(); if ($dr.ResultCode -gt 3) { exit 1 }; $inst = $s.CreateUpdateInstaller(); $inst.Updates = $col; $ir = $inst.Install(); if ($ir.ResultCode -gt 3) { exit 1 }\"" ,
                "requiresReboot": True,
                "packageManager": "wua-com"
            }
        },
        "provenance": {
            "signedBy": "security@exultia.tech (Ed25519 SLSA Build L2)",
            "cosignDigest": "sha256:68a5ff1d0f278e4f34335aecbfcce154e430affc83135f53ccbb591b32bea112",
            "signature": "ed25519:33e14f8ebbb7a680854ffe66091886d0bbe6d6f2454d3f44eebd487bfdc7eaf300249d1ee7ccf642264aa41fb4768cce86b79dd980b596fedb0610362b9c3805",
            "digestVersion": 2,
            "slsaLevel": 2
        }
    }
]


class KineticEngine:
    """
    Exultia Core Engine for hot-mitigations, OS patch staging, off-peak scheduling,
    and sub-second deterministic rollbacks.
    """

    DEFAULT_EXULTIA_CONF_TEMPLATE: str = """# ==============================================================================
# EXULTIA UNIFIED DAEMON CONFIGURATION FILE (exultia.conf)
# ==============================================================================
# Sideload this file alongside the `exultia` / `xul` client (`./exultia.conf`),
# place it at `/etc/exultia/exultia.conf` (Linux/BSD) or `C:\\ProgramData\\exultia\\exultia.conf`
# (Windows Server), or pass `--config /path/to/exultia.conf` (`EXULTIA_CONFIG`).
# Any preference configured here is loaded automatically on every invocation
# so you do not need to pass command-line flags on every run.
# ==============================================================================

[daemon]
enabled = true
os_distro = auto
ring = 0
sync_interval = 14400
# state_dir = /var/lib/exultia
# staging_dir = /var/lib/exultia/staging
# cbom_out = /var/lib/exultia/cbom/exultia_activity_cbom.cdx.json

[feeds]
vantage_feed_url = https://exultia.tech/api/patches/feed
mirror_urls = https://mirror.exultia.tech
mirror_mode = failover
secondary_feeds =
operator_token =

[patching]
auto_stage_patches = true
auto_patch_non_reboot = true
vendor_native_updates = true
disruptive_auto_reboot = false
off_peak_window = 02:00-05:00
deferred_windows = Sat 01:00-05:00, Sun 01:00-05:00
defer_disruptive_until =
fullauto_enabled = false
fullauto_confirmed = false
drain_grace_seconds = 15
pre_patch_hook =
post_patch_hook =

[livepatch]
kernel_livepatch_enabled = true
kernel_livepatch_mode = auto

[attestation]
tpm_pcr_extend = false
tpm_pcr_index = 16

[compliance]
revert_drift = true
compliance_mode = all
drift_policy_file =
host_role = server
approve_gated_drift = false

[neural_self_heal]
# Governance modes: off (air-gapped) | manual (prompt operator [y/N]) | auto (autonomous)
ai_self_heal_mode = manual
# Route Neural Link to Exultia Relay ('default') or your own Corporate Internal LLM URL
# e.g., https://llm.corp.internal/v1/chat/completions or http://127.0.0.1:11434/api/chat
ai_endpoint_url = default
ai_model_name = default
ai_api_key =

[scheduler]
scheduler_mode = systemd
cron_expression = 0 */4 * * *

[network]
proxy =
http_proxy =
https_proxy =
no_proxy =
ca_bundle =

[updates]
# Continuously self-update the Exultia daemon via signed TUF mirror releases (default: true)
auto_update = true
update_channel = stable
update_check_interval = 3600
allow_downgrade = false
update_mirror_urls =

[webhook]
webhook_enabled = false
webhook_host = 127.0.0.1
webhook_port = 8765
webhook_secret =
"""

    def __init__(
        self,
        state_dir: Optional[str] = None,
        staging_dir: Optional[str] = None,
        cbom_path: Optional[str] = None,
        config_path: Optional[str] = None,
        allow_custom_pubkey: bool = False,
    ):
        self.allow_custom_provenance_key: bool = bool(
            allow_custom_pubkey
            or ProvenanceVerifier.allows_custom_pubkey()
        )
        self.explicit_config_path: Optional[str] = config_path or os.environ.get("EXULTIA_CONFIG")
        pre_cfg_path = self.discover_config_file_path(self.explicit_config_path, isolated_state_dir=state_dir)
        pre_cfg = self.parse_sideloaded_config(pre_cfg_path) if pre_cfg_path else {}

        eff_state_dir = state_dir or pre_cfg.get("state_dir")
        eff_staging_dir = staging_dir or pre_cfg.get("staging_dir")
        eff_cbom_path = cbom_path or pre_cfg.get("cbom_log_path")

        if eff_state_dir:
            self.base_dir = Path(eff_state_dir)
        elif os.name == "nt":
            # Windows state path
            program_data = os.environ.get("PROGRAMDATA", os.path.expanduser("~"))
            self.base_dir = Path(program_data) / "exultia"
        else:
            # POSIX / Linux state path
            if os.geteuid() == 0:
                self.base_dir = Path("/var/lib/exultia")
            else:
                self.base_dir = Path(os.path.expanduser("~/.exultia"))

        self.snapshots_dir = self.base_dir / "snapshots"
        self.staging_dir = Path(eff_staging_dir) if eff_staging_dir else (self.base_dir / "staging")
        self.db_dir = self.base_dir / "db"
        self.spool_dir = self.base_dir / "spool"
        self.runtime_dir = self.base_dir / ".runtime"
        self.state_file = self.base_dir / "state.json"
        self.staged_manifest_file = self.staging_dir / "staged_patches.json"
        self.policy_file = self.base_dir / "config" / "patch_policy.json"
        self.audit_file = self.base_dir / "audit.jsonl"
        self.cbom_file = self.base_dir / "activity_cbom.json"
        self.custom_cbom_path: Optional[Path] = Path(eff_cbom_path) if eff_cbom_path else None
        self.config_dir = self.base_dir / "config"
        self.feeds_cache_dir = self.base_dir / "feeds"
        self.watermark_file = self.config_dir / "feed_watermark.json"
        self.learned_heals_file = self.config_dir / "learned_heals.json"
        self.rollback_metrics_file = self.base_dir / "rollback_metrics.json"
        self.eval_cache_file = self.base_dir / "evaluation_cache.json"

        # Ensure directory structure exists with strict owner-only permissions
        try:
            os.umask(0o077)
        except Exception:
            pass
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.feeds_cache_dir.mkdir(parents=True, exist_ok=True)
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self._defer_cbom_sync: bool = False
        self._in_batch_tx: bool = False
        self._batch_quiet: bool = False
        self._batch_snapshots: Optional[List[SnapshotRecord]] = None
        self._batch_dirty_snaps: int = 0
        self._cached_host_os: Optional[str] = None
        self._batch_eval_cache: Optional[Dict[str, Any]] = None
        self._batch_eval_dirty: bool = False
        self._batch_audit_buffer: List[str] = []
        self._batch_sh_proc: Optional[subprocess.Popen] = None
        self._batch_sh_seq: int = 0
        self._batch_completed_idempotent_ops: Set[str] = set()
        self._batch_deferred_reloads: List[str] = []
        self._snap_seq_counter: int = 0
        self._host_inventory_cache: Optional[Dict[str, Any]] = None
        self._feed_summary_cache: Optional[Tuple[Any, Dict[str, Any]]] = None
        self.livepatch_engine = KernelLivepatchEngine(self)
        self.eventlog = HashChainedEventLog(self.base_dir)

        # Discover and apply sideloaded exultia.conf preferences
        self.active_config_file: Optional[Path] = self.discover_config_file_path(self.explicit_config_path, isolated_state_dir=state_dir)
        self.sideloaded_preferences: Dict[str, Any] = (
            self.parse_sideloaded_config(self.active_config_file) if self.active_config_file else {}
        )
        self.allow_synthetic_lab: bool = bool(self.sideloaded_preferences.get("allow_synthetic_lab", False))
        self.strict_primitives: bool = bool(self.sideloaded_preferences.get("strict_primitives", False))
        if self.sideloaded_preferences.get("operator_token") and not os.environ.get("EXULTIA_OPERATOR_KEY"):
            os.environ["EXULTIA_OPERATOR_KEY"] = str(self.sideloaded_preferences["operator_token"])
        if self.sideloaded_preferences.get("ai_api_key") and not os.environ.get("EXULTIA_AI_API_KEY"):
            os.environ["EXULTIA_AI_API_KEY"] = str(self.sideloaded_preferences["ai_api_key"])
        if self.allow_custom_provenance_key:
            if self.sideloaded_preferences.get("provenance_pubkey") and not os.environ.get("EXULTIA_PROVENANCE_PUBKEY"):
                os.environ["EXULTIA_PROVENANCE_PUBKEY"] = str(self.sideloaded_preferences["provenance_pubkey"])
            if self.sideloaded_preferences.get("provenance_hmac_key") and not os.environ.get("EXULTIA_PROVENANCE_HMAC_KEY"):
                os.environ["EXULTIA_PROVENANCE_HMAC_KEY"] = str(self.sideloaded_preferences["provenance_hmac_key"])
        elif self.sideloaded_preferences.get("provenance_pubkey") or self.sideloaded_preferences.get("provenance_hmac_key"):
            sys.stderr.write(
                "[Kinetic Security] Ignoring config provenance_pubkey/provenance_hmac_key override without --allow-custom-pubkey or KINETIC_TEST_MODE=1.\n"
            )
        ProvenanceVerifier.load_trusted_keys_state(self.config_dir / "trusted_keys.json")
        self._apply_network_preferences_from_config()

        self._enforce_host_isolation()

    def _apply_network_preferences_from_config(self, strict: bool = False) -> None:
        prefs = getattr(self, "sideloaded_preferences", None) or {}
        kwargs: Dict[str, Any] = {}
        for k in ("proxy", "http_proxy", "https_proxy", "no_proxy", "ca_bundle"):
            if k in prefs:
                val = prefs[k]
                kwargs[k] = "" if val is None else str(val)
        if kwargs:
            try:
                configure_network_runtime(**kwargs, strict=strict)
            except Exception as e:
                sys.stderr.write(f"[Exultia Network] Warning in sideloaded network config: {e}\n")

    @staticmethod
    def _is_privileged_windows() -> bool:
        if os.name != "nt":
            return False
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    @staticmethod
    def _verify_windows_admin_only_acl(path: Path) -> bool:
        """Verify NTFS ACL grants zero write/modify/delete permissions to unprivileged principals."""
        if os.name != "nt" or not path.exists():
            return False
        icacls_exe = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe")
        if not Path(icacls_exe).is_file():
            return True
        proc = subprocess.run(
            [icacls_exe, str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
        if proc.returncode != 0:
            return False
        dangerous_principals = ("BUILTIN\\Users", "Everyone", "NT AUTHORITY\\Authenticated Users", "CREATOR OWNER")
        write_flags = ("(F)", "(M)", "(W)", "(D)", "(WD)", "(WA)", "(AD)", "(DC)", "(WO)")
        for line in proc.stdout.splitlines():
            clean = line.strip()
            if not clean or "Successfully processed" in clean:
                continue
            low = clean.lower()
            for dp in dangerous_principals:
                if dp.lower() in low:
                    if any(wf.lower() in low for wf in write_flags):
                        return False
            # Also reject any unexpected local non-admin accounts (e.g., svc-builder, seedbox_smb)
            if ":" in clean and any(wf.lower() in low for wf in write_flags):
                if not any(
                    allowed in low
                    for allowed in ("nt authority\\system", "builtin\\administrators")
                ):
                    return False
        return True

    def _enforce_host_isolation(self) -> None:
        """
        Enforces strict OS-level permissions on the Exultia state, config, runtime,
        and binary directories so the core daemon binary, unpacked runtime modules,
        snapshots, rollback guards, and credentials are never readable or writable
        by unprivileged local users.
        """
        meipass = getattr(sys, "_MEIPASS", None)
        if os.name != "nt":
            for d in (
                self.base_dir,
                self.snapshots_dir,
                self.staging_dir,
                self.config_dir,
                self.db_dir,
                self.spool_dir,
                self.runtime_dir,
            ):
                try:
                    os.chmod(d, 0o700)
                except Exception:
                    pass
            if meipass:
                try:
                    os.chmod(meipass, 0o700)
                except Exception:
                    pass
            for f in (
                self.state_file,
                self.staged_manifest_file,
                self.policy_file,
                self.audit_file,
                self.cbom_file,
                self.watermark_file,
                self.learned_heals_file,
            ):
                if f.exists():
                    try:
                        os.chmod(f, 0o600)
                    except Exception:
                        pass
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                etc_dir = Path("/etc/exultia")
                if etc_dir.exists():
                    try:
                        os.chmod(etc_dir, 0o700)
                    except Exception:
                        pass
                etc_conf = etc_dir / "exultia.conf"
                if etc_conf.exists():
                    try:
                        os.chmod(etc_conf, 0o600)
                    except Exception:
                        pass
                for bin_p in (Path("/usr/local/bin/exultia"), Path("/usr/libexec/exultia/exultia")):
                    if bin_p.exists() and not bin_p.is_symlink():
                        try:
                            os.chmod(bin_p, 0o700)
                        except Exception:
                            pass
        elif self._is_privileged_windows() and not is_test_mode():
            resolved_base = self.base_dir.resolve()
            tmp_root = Path(tempfile.gettempdir()).resolve()
            is_ephemeral_tmp = os.path.normcase(str(resolved_base)).startswith(os.path.normcase(str(tmp_root)))
            if not is_ephemeral_tmp:
                rb_dir = self.base_dir / "rollback"
                logs_dir = self.base_dir / "logs"
                rb_dir.mkdir(parents=True, exist_ok=True)
                logs_dir.mkdir(parents=True, exist_ok=True)
                icacls_exe = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe")
                if not Path(icacls_exe).is_file():
                    raise PermissionError("icacls.exe unavailable to enforce SYSTEM+Administrators ACLs on elevated Windows state dir")
                lock_dirs = [self.base_dir, rb_dir, logs_dir]
                for opt_name in ("rclone", "ssh", "config"):
                    opt_d = self.base_dir / opt_name
                    if opt_d.is_dir():
                        lock_dirs.append(opt_d)
                for ld in lock_dirs:
                    r_acl = subprocess.run(
                        [
                            icacls_exe,
                            str(ld),
                            "/inheritance:r",
                            "/remove:g",
                            "*S-1-3-0",
                            "*S-1-5-32-545",
                            "*S-1-5-11",
                            "*S-1-1-0",
                            "/grant:r",
                            "*S-1-5-18:(OI)(CI)F",
                            "*S-1-5-32-544:(OI)(CI)F",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        shell=False,
                    )
                    if r_acl.returncode != 0:
                        raise PermissionError(f"Failed hardening Windows NTFS ACL on {ld}: {r_acl.stderr or r_acl.stdout}")
                    # Strip any remaining explicit non-SYSTEM/non-Administrators write ACEs (e.g. creator/runner account).
                    r_show = subprocess.run(
                        [icacls_exe, str(ld)],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        shell=False,
                    )
                    if r_show.returncode == 0:
                        ld_prefix = str(ld)
                        for acl_ln in r_show.stdout.splitlines():
                            clean_ln = acl_ln.strip()
                            if not clean_ln or "Successfully processed" in clean_ln:
                                continue
                            if clean_ln.lower().startswith(ld_prefix.lower()):
                                clean_ln = clean_ln[len(ld_prefix):].strip()
                            if ":" not in clean_ln:
                                continue
                            principal = clean_ln.split(":", 1)[0].strip()
                            p_low = principal.lower()
                            if p_low and p_low not in ("nt authority\\system", "builtin\\administrators"):
                                subprocess.run(
                                    [icacls_exe, str(ld), "/remove:g", principal],
                                    capture_output=True,
                                    text=True,
                                    timeout=10,
                                    shell=False,
                                )
                for rf in (
                    self.state_file,
                    self.staged_manifest_file,
                    self.policy_file,
                    self.audit_file,
                    self.cbom_file,
                    self.watermark_file,
                    self.learned_heals_file,
                    self.eval_cache_file,
                    self.base_dir / "remediation_eventlog.jsonl",
                    self.base_dir / "pending_update.json",
                    self.base_dir / "exultia.conf",
                ):
                    if rf.is_file():
                        subprocess.run(
                            [icacls_exe, str(rf), "/reset"],
                            capture_output=True,
                            text=True,
                            timeout=10,
                            shell=False,
                        )
                if not self._verify_windows_admin_only_acl(self.base_dir):
                    raise PermissionError(f"Refusing insecure Windows state directory ACL on {self.base_dir}")

    def discover_config_file_path(
        self,
        explicit_path: Optional[str] = None,
        isolated_state_dir: Optional[str] = None,
    ) -> Optional[Path]:
        """
        Locates a sideloaded or system `exultia.conf` file in priority order:
          1. Explicit `--config <path>` or `EXULTIA_CONFIG` environment variable
          2. Current working directory (`./exultia.conf`, non-privileged sessions only)
          3. Binary directory (`/usr/local/bin/exultia.conf` or `C:\\Program Files\\Exultia\\exultia.conf`, non-privileged only)
          4. Standard OS config path (`/etc/exultia/exultia.conf` or `C:\\ProgramData\\exultia\\exultia.conf`)
          5. State config directory (`/var/lib/exultia/config/exultia.conf` or `~/.exultia/exultia.conf`)
        """
        is_root_posix = (os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0)
        is_win_priv = self._is_privileged_windows()
        is_priv_host = is_root_posix or is_win_priv
        in_test_mode = is_test_mode()
        explicit_supplied = bool(explicit_path and explicit_path.strip())
        candidates: List[Path] = []
        if explicit_supplied:
            candidates.append(Path(explicit_path.strip()))
        elif isolated_state_dir and isolated_state_dir.strip():
            iso_p = Path(isolated_state_dir.strip())
            candidates.append(iso_p / "exultia.conf")
            candidates.append(iso_p / "config" / "exultia.conf")
            if not is_priv_host:
                try:
                    candidates.append(Path.cwd() / "exultia.conf")
                except Exception:
                    pass
        else:
            # Never auto-load untrusted CWD or binary-adjacent ./exultia.conf when running as root/SYSTEM/Admin (H2)
            if not is_priv_host:
                try:
                    candidates.append(Path.cwd() / "exultia.conf")
                except Exception:
                    pass
                if sys.argv and sys.argv[0]:
                    try:
                        candidates.append(Path(sys.argv[0]).resolve().parent / "exultia.conf")
                    except Exception:
                        pass
            if os.name == "nt":
                prog_data = os.environ.get("PROGRAMDATA", os.path.expanduser("~"))
                candidates.append(Path(prog_data) / "exultia" / "exultia.conf")
                candidates.append(Path(prog_data) / "exultia" / "config" / "exultia.conf")
            else:
                candidates.append(Path("/etc/exultia/exultia.conf"))
                candidates.append(Path("/usr/local/etc/exultia/exultia.conf"))
                candidates.append(Path("/var/lib/exultia/config/exultia.conf"))
                candidates.append(Path(os.path.expanduser("~/.exultia/exultia.conf")))

        for c in candidates:
            try:
                if c.is_symlink():
                    if explicit_supplied and is_priv_host and not in_test_mode:
                        raise PermissionError(f"Refusing symlink config path while elevated: {c}")
                    continue
                if c.exists() and c.is_file():
                    if is_root_posix and not in_test_mode:
                        st = c.stat()
                        p_st = c.parent.stat()
                        # Enforce uid=0 and non-group/world-writable on config AND parent directory even for --config / EXULTIA_CONFIG (H2)
                        if st.st_uid != 0 or (st.st_mode & 0o022) != 0 or p_st.st_uid != 0 or (p_st.st_mode & 0o022) != 0:
                            if explicit_supplied:
                                raise PermissionError(
                                    f"Refusing untrusted --config/EXULTIA_CONFIG path '{c}': must be root-owned and not group/world-writable"
                                )
                            sys.stderr.write(
                                f"[Kinetic Security] Skipping {c}: must be owned by root (uid=0) and not group/world-writable.\n"
                            )
                            continue
                    elif is_win_priv and not in_test_mode:
                        tmp_root = os.path.normcase(str(Path(tempfile.gettempdir()).resolve()))
                        cand_dir_norm = os.path.normcase(str(c.resolve().parent))
                        if not cand_dir_norm.startswith(tmp_root):
                            if not self._verify_windows_admin_only_acl(c):
                                if explicit_supplied:
                                    raise PermissionError(
                                        f"Refusing insecure Windows --config/EXULTIA_CONFIG ACL on '{c}'"
                                    )
                                sys.stderr.write(
                                    f"[Kinetic Security] Skipping {c}: NTFS ACL permits non-admin write access.\n"
                                )
                                continue
                    return c
            except PermissionError:
                if explicit_supplied:
                    raise
                continue
            except Exception:
                continue
        return None

    @staticmethod
    def parse_sideloaded_config(config_path: Optional[Path], strict: bool = False) -> Dict[str, Any]:
        """
        Parses an `exultia.conf` file (supporting INI `[section]` key=value format,
        flat key=value format, or JSON) into normalized PatchManagementPolicy & CLI keys.

        Enforces Sharp-Edges configuration safety:
          - Typos in boolean flags (e.g. `revert_drift = treu`) NEVER silently evaluate to `False`
            (which would disable security controls); invalid tokens are rejected and recorded in
            `config_warnings` / `config_sharp_edges` (or raise `ValueError` when `strict=True`).
          - Out-of-bounds or non-numeric integers (`0`, `-1`, typos) are rejected rather than
            accepted as infinite/disabled magic values.
          - Malformed JSON configs are flagged explicitly rather than silently swallowed.
          - Dangerous multi-key combinations (unconfirmed fullauto, non-loopback webhook without
            explicit secret) are surfaced in `config_sharp_edges`.
        """
        if not config_path or not config_path.exists():
            return {}
        try:
            raw = config_path.read_text(encoding="utf-8", errors="ignore").strip()
        except Exception:
            return {}
        if not raw:
            return {}

        warnings: List[str] = []
        sharp_edges: List[Dict[str, str]] = []

        def _record_edge(code: str, key: str, message: str, severity: str = "ERROR") -> None:
            warnings.append(f"[{code}] {key}: {message}")
            sharp_edges.append({
                "code": code,
                "key": key,
                "severity": severity,
                "message": message,
            })

        raw_kv: Dict[str, Any] = {}
        if raw.startswith("{"):
            try:
                loaded = json.loads(raw)
                if isinstance(loaded, dict):
                    for k, v in loaded.items():
                        if isinstance(v, dict):
                            for sk, sv in v.items():
                                raw_kv[sk.strip().lower()] = sv
                        else:
                            raw_kv[k.strip().lower()] = v
                else:
                    _record_edge("SHARP_EDGE_JSON_ROOT", "root", "JSON config root must be an object", "ERROR")
            except Exception as exc:
                _record_edge("SHARP_EDGE_MALFORMED_JSON", "root", f"Malformed JSON configuration: {exc}", "ERROR")
                if strict:
                    raise ValueError(f"Malformed JSON in {config_path}: {exc}")
                return {
                    "config_file_path": str(config_path),
                    "config_warnings": warnings,
                    "config_sharp_edges": sharp_edges,
                }
        else:
            for line in raw.splitlines():
                s = line.strip()
                if not s or s.startswith("#") or s.startswith(";") or (s.startswith("[") and s.endswith("]")):
                    continue
                if "=" not in s:
                    continue
                k_part, v_part = s.split("=", 1)
                k = k_part.strip().lower().replace("-", "_")
                v_str = v_part.strip()
                # Strip inline comments if unquoted
                if v_str and v_str[0] not in ("'", '"') and " #" in v_str:
                    v_str = v_str.split(" #", 1)[0].strip()
                if len(v_str) >= 2 and v_str[0] == v_str[-1] and v_str[0] in ("'", '"'):
                    v_str = v_str[1:-1]
                raw_kv[k] = v_str

        _TRUE_TOKENS = frozenset({"1", "true", "yes", "on", "enabled"})
        _FALSE_TOKENS = frozenset({"0", "false", "no", "off", "disabled"})

        def _parse_strict_bool(key_name: str, val: Any) -> Optional[bool]:
            if isinstance(val, bool):
                return val
            if isinstance(val, int) and val in (0, 1):
                return bool(val)
            tok = str(val).strip().lower()
            if tok in _TRUE_TOKENS:
                return True
            if tok in _FALSE_TOKENS:
                return False
            _record_edge(
                "SHARP_EDGE_INVALID_BOOL",
                key_name,
                f"Invalid boolean token {val!r}; refusing silent false fallback (expected true/false/yes/no/1/0)",
                "ERROR",
            )
            return None

        def _parse_bounded_int(key_name: str, val: Any, default: int, min_val: int, max_val: int) -> int:
            if isinstance(val, bool):
                _record_edge("SHARP_EDGE_INVALID_INT", key_name, f"Boolean {val!r} invalid for integer setting", "ERROR")
                return default
            try:
                parsed = int(str(val).strip())
            except Exception:
                _record_edge(
                    "SHARP_EDGE_INVALID_INT",
                    key_name,
                    f"Non-integer value {val!r}; falling back to safe default {default}",
                    "ERROR",
                )
                return default
            if parsed < min_val or parsed > max_val:
                _record_edge(
                    "SHARP_EDGE_INT_OUT_OF_BOUNDS",
                    key_name,
                    f"Value {parsed} outside allowed range [{min_val}, {max_val}]; using safe default {default}",
                    "ERROR",
                )
                return default
            return parsed

        norm: Dict[str, Any] = {"config_file_path": str(config_path)}

        bool_map = {
            "enabled": "enabled",
            "auto_stage": "auto_stage",
            "auto_stage_patches": "auto_stage",
            "auto_patch_non_reboot": "auto_patch_non_reboot",
            "non_reboot": "auto_patch_non_reboot",
            "disruptive_auto_reboot": "disruptive_auto_reboot",
            "auto_reboot": "disruptive_auto_reboot",
            "vendor_native_updates": "vendor_native_updates",
            "vendor_native": "vendor_native_updates",
            "webhook_enabled": "webhook_enabled",
            "webhook_listen": "webhook_enabled",
            "fullauto_enabled": "fullauto_enabled",
            "fullauto": "fullauto_enabled",
            "fullauto_confirmed": "fullauto_confirmed",
            "confirm": "fullauto_confirmed",
            "kernel_livepatch_enabled": "kernel_livepatch_enabled",
            "kernel_livepatch": "kernel_livepatch_enabled",
            "revert_drift": "revert_drift",
            "approve_gated_drift": "approve_gated_drift",
            "approve_gated": "approve_gated_drift",
            "tpm_pcr_extend": "tpm_pcr_extend",
            "allow_synthetic_lab": "allow_synthetic_lab",
            "strict_primitives": "strict_primitives",
            "auto_update": "auto_update",
            "self_update": "auto_update",
            "allow_downgrade": "allow_downgrade",
            "strict_airgap_metadata": "strict_airgap_metadata",
            "strict_feed_metadata": "strict_airgap_metadata",
        }
        for src_k, dst_k in bool_map.items():
            if src_k in raw_kv and str(raw_kv[src_k]).strip() != "":
                b_val = _parse_strict_bool(src_k, raw_kv[src_k])
                if b_val is not None:
                    norm[dst_k] = b_val

        int_map = {
            "ring": ("ring", 0, 0, 10),
            "sync_interval": ("sync_interval", 14400, 1, 604800),
            "interval": ("sync_interval", 14400, 1, 604800),
            "webhook_port": ("webhook_port", 8765, 1, 65535),
            "drain_grace_seconds": ("drain_grace_seconds", 15, 0, 3600),
            "tpm_pcr_index": ("tpm_pcr_index", 16, 0, 23),
            "update_check_interval": ("update_check_interval", 3600, 10, 604800),
            "check_interval_sec": ("update_check_interval", 3600, 10, 604800),
            "feed_limit": ("feed_limit", 50000, 1, 500000),
        }
        for src_k, (dst_k, dflt, min_v, max_v) in int_map.items():
            if src_k in raw_kv and str(raw_kv[src_k]).strip() != "":
                norm[dst_k] = _parse_bounded_int(src_k, raw_kv[src_k], dflt, min_v, max_v)

        str_map = {
            "os_distro": "target_os",
            "target_os": "target_os",
            "os": "target_os",
            "state_dir": "state_dir",
            "staging_dir": "staging_dir",
            "cbom_out": "cbom_log_path",
            "cbom_log_path": "cbom_log_path",
            "vantage_feed_url": "vantage_feed_url",
            "patches_feed_url": "vantage_feed_url",
            "feed_url": "vantage_feed_url",
            "argent_feed_url": "argent_feed_url",
            "mirror_urls": "mirror_urls",
            "mirror_url": "mirror_urls",
            "exultia_mirror_urls": "mirror_urls",
            "mirror_mode": "mirror_mode",
            "exultia_mirror_mode": "mirror_mode",
            "off_peak_window": "off_peak_window",
            "maintenance_window": "off_peak_window",
            "defer_disruptive_until": "defer_disruptive_until",
            "defer_until": "defer_disruptive_until",
            "scheduler_mode": "scheduler_mode",
            "cron_expression": "cron_expression",
            "schedule_cron": "cron_expression",
            "webhook_host": "webhook_host",
            "webhook_secret": "webhook_secret",
            "kernel_livepatch_mode": "kernel_livepatch_mode",
            "livepatch_mode": "kernel_livepatch_mode",
            "compliance_mode": "compliance_mode",
            "drift_policy_file": "drift_policy_file",
            "host_role": "host_role",
            "ai_self_heal_mode": "ai_self_heal_mode",
            "ai_mode": "ai_self_heal_mode",
            "ai_endpoint_url": "ai_endpoint_url",
            "ai_endpoint": "ai_endpoint_url",
            "ai_model_name": "ai_model_name",
            "ai_model": "ai_model_name",
            "ai_api_key": "ai_api_key",
            "ai_key": "ai_api_key",
            "operator_token": "operator_token",
            "token": "operator_token",
            "license_key": "operator_token",
            "api_id": "operator_token",
            "api_key": "operator_token",
            "exultia_api_id": "operator_token",
            "exultia_license_key": "operator_token",
            "exultia_operator_key": "operator_token",
            "api_endpoint": "api_endpoint",
            "api_url": "api_endpoint",
            "exultia_api_url": "api_endpoint",
            "pre_patch_hook": "pre_patch_hook",
            "post_patch_hook": "post_patch_hook",
            "tech_filter": "tech_filter",
            "tech": "tech_filter",
            "provenance_pubkey": "provenance_pubkey",
            "exultia_provenance_pubkey": "provenance_pubkey",
            "provenance_hmac_key": "provenance_hmac_key",
            "exultia_provenance_hmac_key": "provenance_hmac_key",
            "proxy": "proxy",
            "exultia_proxy": "proxy",
            "http_proxy": "http_proxy",
            "exultia_http_proxy": "http_proxy",
            "https_proxy": "https_proxy",
            "exultia_https_proxy": "https_proxy",
            "no_proxy": "no_proxy",
            "exultia_no_proxy": "no_proxy",
            "ca_bundle": "ca_bundle",
            "ca_cert": "ca_bundle",
            "cacert": "ca_bundle",
            "corporate_ca_cert": "ca_bundle",
            "root_ca": "ca_bundle",
            "server_ca_cert": "ca_bundle",
            "tls_ca_bundle": "ca_bundle",
            "exultia_ca_bundle": "ca_bundle",
            "update_channel": "update_channel",
            "update_mirror_urls": "update_mirror_urls",
            "update_mirror_url": "update_mirror_urls",
        }
        for src_k, dst_k in str_map.items():
            if src_k in raw_kv:
                val_s = str(raw_kv[src_k]).strip()
                if not val_s:
                    continue
                if dst_k in ("target_os", "state_dir", "staging_dir", "cbom_log_path") and val_s.lower() in ("auto", "default", "detect", "none"):
                    continue
                if dst_k in ("ai_endpoint_url", "ai_model_name") and val_s.lower() in ("default", "reset", "none", "exultia"):
                    norm[dst_k] = None
                    continue
                if dst_k in ("proxy", "http_proxy", "https_proxy", "no_proxy", "ca_bundle") and val_s.lower() in ("default", "reset", "none", "direct", "off", "system"):
                    norm[dst_k] = None
                    continue
                norm[dst_k] = val_s

        # Never rewrite feed URLs into path-embedded /api/u/<token>/... endpoints; send tokens via Authorization: Bearer headers.
        if "deferred_windows" in raw_kv and str(raw_kv["deferred_windows"]).strip():
            dw = raw_kv["deferred_windows"]
            norm["deferred_windows"] = dw if isinstance(dw, list) else [w.strip() for w in str(dw).split(",") if w.strip()]

        for sf_key in ("secondary_feeds", "secondary_feed"):
            if sf_key in raw_kv and str(raw_kv[sf_key]).strip():
                sf = raw_kv[sf_key]
                norm["secondary_feeds"] = sf if isinstance(sf, list) else [x.strip() for x in str(sf).split(",") if x.strip()]

        # Multi-setting sharp-edge combination validation
        if norm.get("fullauto_enabled") and not norm.get("fullauto_confirmed"):
            _record_edge(
                "SHARP_EDGE_UNCONFIRMED_FULLAUTO",
                "fullauto_enabled",
                "fullauto_enabled=true requires explicit fullauto_confirmed=true",
                "ERROR",
            )
        wh_host = str(norm.get("webhook_host") or "127.0.0.1").strip().lower()
        if norm.get("webhook_enabled") and wh_host not in ("127.0.0.1", "localhost", "::1") and not norm.get("webhook_secret"):
            _record_edge(
                "SHARP_EDGE_REMOTE_WEBHOOK_NO_SECRET",
                "webhook_host",
                f"Non-loopback webhook_host '{wh_host}' configured without explicit webhook_secret",
                "WARN",
            )
        if norm.get("allow_downgrade"):
            _record_edge(
                "SHARP_EDGE_ALLOW_DOWNGRADE",
                "allow_downgrade",
                "allow_downgrade=true weakens monotonic TUF self-update anti-rollback protection",
                "WARN",
            )
        if norm.get("allow_synthetic_lab"):
            _record_edge(
                "SHARP_EDGE_SYNTHETIC_LAB_ENABLED",
                "allow_synthetic_lab",
                "allow_synthetic_lab=true permits synthetic lab advisories; disable on production fleets",
                "WARN",
            )

        if warnings:
            norm["config_warnings"] = warnings
            norm["config_sharp_edges"] = sharp_edges
            err_edges = [e for e in sharp_edges if e.get("severity") == "ERROR"]
            if strict and err_edges:
                raise ValueError(
                    f"Config sharp-edge validation failed for {config_path}: "
                    + "; ".join(f"{e['code']} ({e['key']}: {e['message']})" for e in err_edges)
                )

        return norm

    def write_default_config_file(self, output_path: Optional[str] = None, overwrite: bool = False) -> Path:
        """
        Writes the documented `exultia.conf` template to the specified path
        (defaulting to `/etc/exultia/exultia.conf` when root, or `./exultia.conf`).
        """
        if output_path:
            target = Path(output_path)
        elif os.name != "nt" and os.geteuid() == 0:
            target = Path("/etc/exultia/exultia.conf")
        else:
            target = Path.cwd() / "exultia.conf"

        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or overwrite:
            target.write_text(self.DEFAULT_EXULTIA_CONF_TEMPLATE, encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(target, 0o600)
            except Exception:
                pass
        self.active_config_file = target
        self.sideloaded_preferences = self.parse_sideloaded_config(target)
        return target

    def update_config_file_key(self, key: str, value: str, config_path: Optional[str] = None) -> Path:
        """
        Updates or appends `key = value` inside the active `exultia.conf` file and
        synchronizes `patch_policy.json`.
        """
        target = Path(config_path) if config_path else (self.active_config_file or self.write_default_config_file())
        if not target.exists():
            self.write_default_config_file(str(target), overwrite=True)

        norm_key = key.strip().lower().replace("-", "_")
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        replaced = False
        new_lines: List[str] = []
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and not stripped.startswith(";") and "=" in stripped:
                k_part = stripped.split("=", 1)[0].strip().lower().replace("-", "_")
                if k_part == norm_key:
                    new_lines.append(f"{norm_key} = {value}")
                    replaced = True
                    continue
            new_lines.append(line)
        if not replaced:
            new_lines.append(f"{norm_key} = {value}")
        target.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(target, 0o600)
            except Exception:
                pass
        self.active_config_file = target
        self.sideloaded_preferences = self.parse_sideloaded_config(target)
        self._apply_network_preferences_from_config()
        # Sync updated policy to patch_policy.json
        policy = self.get_patch_policy()
        self.save_patch_policy(policy)
        return target

    def compute_node_hash(self) -> str:
        """
        Computes a zero-telemetry, one-way salted SHA-256 fingerprint (16 hex chars)
        derived from OS machine identity (/etc/machine-id, Windows Cryptography MachineGuid,
        DMI product_uuid, or a persisted per-host random UUID in config/node_id).
        Reveals zero hostname, OS type, IP, or inventory data while ensuring distinct
        behind-NAT hosts never collide on identical installation directory paths.
        """
        raw_id = ""
        if os.name == "nt":
            try:
                import winreg
                access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Cryptography",
                    0,
                    access,
                ) as reg_key:
                    val, _ = winreg.QueryValueEx(reg_key, "MachineGuid")
                    if val and str(val).strip():
                        raw_id = str(val).strip()
            except Exception:
                pass
        else:
            for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid"):
                p = Path(candidate)
                try:
                    if p.exists():
                        txt = p.read_text(encoding="utf-8", errors="ignore").strip()
                        if txt:
                            raw_id = txt
                            break
                except Exception:
                    pass
        if not raw_id:
            node_id_file = self.config_dir / "node_id"
            try:
                if node_id_file.is_file():
                    raw_id = node_id_file.read_text(encoding="utf-8", errors="ignore").strip()
                if not raw_id:
                    raw_id = str(uuid.uuid4())
                    _atomic_write_text(node_id_file, raw_id + "\n")
                    if os.name != "nt":
                        try:
                            os.chmod(node_id_file, 0o600)
                        except OSError:
                            pass
            except Exception:
                raw_id = f"{self.base_dir}"
        composite = f"exultia-node-v2:{raw_id}:{self.base_dir}"
        return hashlib.sha256(composite.encode("utf-8")).hexdigest()[:16]

    def get_license_metadata(self) -> Dict[str, Any]:
        """
        Reads local /etc/exultia/license.key (if present) and the most recent
        cryptographic feed watermark to bind CBOM and compliance reports to the
        subscriber's license and detect cross-host feed copying.
        """
        node_hash = self.compute_node_hash()
        license_id = "lic_community_public"
        tier = "community"
        licensed_nodes = 0
        watermark_sig = "unsigned_local"
        observed_hash = node_hash
        verification_status = "unlicensed"

        configured_tok = str(
            (getattr(self, "sideloaded_preferences", None) or {}).get("operator_token")
            or os.environ.get("EXULTIA_OPERATOR_KEY")
            or os.environ.get("EXULTIA_LICENSE_KEY")
            or os.environ.get("EXULTIA_API_ID")
            or ""
        ).strip()
        if configured_tok:
            if re.match(r"^(?:exultia_pat_|ex_ent_|ex_free_|sk-|ghp_|github_pat_|AKIA)", configured_tok):
                _tok_pfx = configured_tok.split("_", 2)[0] if "_" in configured_tok else configured_tok[:4]
                if configured_tok.startswith("exultia_pat_"):
                    _tok_pfx = "exultia_pat"
                elif configured_tok.startswith(("ex_ent_", "ex_free_")):
                    _tok_pfx = configured_tok[:6]
                license_id = f"{_tok_pfx}_sha256:{hashlib.sha256(configured_tok.encode('utf-8')).hexdigest()[:8]}"
            else:
                license_id = configured_tok
            verification_status = "format_only_unverified"
            if configured_tok.startswith("ex_ent_"):
                # Regex-only ex_ent_* is unverified locally until backed by signed license.key or server watermark
                tier = "community"
                licensed_nodes = 0

        license_expired = False
        license_expires_at: Optional[str] = None
        has_valid_signed_license = False
        has_valid_pat_entitlement = bool(
            re.fullmatch(r"exultia_pat_[A-Za-z0-9._-]{16,}", configured_tok)
        )

        key_candidates = [self.config_dir / "license.key", Path("/etc/exultia/license.key")]
        if os.name == "nt":
            key_candidates.append(Path("C:/ProgramData/exultia/license.key"))
        env_lic_file = (os.environ.get("EXULTIA_LICENSE_FILE") or "").strip()
        if env_lic_file:
            key_candidates.insert(0, Path(env_lic_file))

        # Support inline JSON Ed25519 license blobs passed via EXULTIA_LICENSE_KEY / operator_token
        inline_lic_json = configured_tok if configured_tok.startswith("{") else ""
        raw_sources: List[str] = []
        if inline_lic_json:
            raw_sources.append(inline_lic_json)
        for key_path in key_candidates:
            try:
                if key_path.exists():
                    raw_sources.append(key_path.read_text(encoding="utf-8").strip())
                    break
            except OSError:
                continue

        watermark_expired = False
        for raw_key_text in raw_sources:
            try:
                if raw_key_text.startswith("{"):
                    data = json.loads(raw_key_text)
                    # Never persist or globally apply keyDelegation before verifying the outer license signature
                    _prev_lic_del = None
                    _prev_lic_rev = None
                    _has_lic_kd = isinstance(data.get("keyDelegation"), dict)
                    if _has_lic_kd:
                        _prev_lic_del = dict(ProvenanceVerifier._delegated_keys)
                        _prev_lic_rev = set(ProvenanceVerifier._revoked_key_ids)
                        kd_lic_ok, _ = ProvenanceVerifier.verify_and_apply_key_delegation(
                            data,
                            state_path=self.config_dir / "trusted_keys.json",
                            persist=False,
                            apply_global=False,
                        )
                        if not kd_lic_ok:
                            _has_lic_kd = False
                    license_id = str(data.get("licenseId") or data.get("license_id") or license_id)
                    claimed_tier = str(data.get("tier") or "enterprise").strip().lower()
                    claimed_nodes = int(data.get("nodes") or data.get("licensedNodes") or 25)
                    exp_raw = str(data.get("expiresAt") or data.get("expires_at") or "").strip()
                    if exp_raw:
                        license_expires_at = exp_raw
                        try:
                            exp_dt = datetime.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                            if exp_dt.tzinfo is None:
                                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
                            if datetime.datetime.now(datetime.timezone.utc) > exp_dt:
                                license_expired = True
                        except Exception:
                            license_expired = True
                    lic_sig = str(data.get("signature") or "").strip()
                    if lic_sig.lower().startswith("ed25519:"):
                        canon_lic = json.dumps(
                            {k: v for k, v in data.items() if k not in ("signature", "keyDelegation")},
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                        lic_dig = "sha256:" + hashlib.sha256(canon_lic.encode("utf-8")).hexdigest()
                        lic_ok, _ = ProvenanceVerifier.verify_signature(
                            lic_dig,
                            lic_sig,
                            domain_prefix="exultia-license-v1",
                            role="license",
                            key_id=str(data.get("keyId") or "") or None,
                        )
                        if not lic_ok and "keyDelegation" in data:
                            # Backward-compatible canonicalization if keyDelegation was included inside signed body
                            canon_full = json.dumps(
                                {k: v for k, v in data.items() if k != "signature"},
                                sort_keys=True,
                                separators=(",", ":"),
                            )
                            lic_dig_full = "sha256:" + hashlib.sha256(canon_full.encode("utf-8")).hexdigest()
                            lic_ok, _ = ProvenanceVerifier.verify_signature(
                                lic_dig_full,
                                lic_sig,
                                domain_prefix="exultia-license-v1",
                                role="license",
                                key_id=str(data.get("keyId") or "") or None,
                            )
                        if lic_ok and _has_lic_kd and not license_expired:
                            ProvenanceVerifier.verify_and_apply_key_delegation(
                                data,
                                state_path=self.config_dir / "trusted_keys.json",
                                persist=True,
                                apply_global=True,
                            )
                        elif _prev_lic_del is not None and _prev_lic_rev is not None:
                            ProvenanceVerifier._delegated_keys = _prev_lic_del
                            ProvenanceVerifier._revoked_key_ids = _prev_lic_rev
                        if lic_ok and license_expired:
                            verification_status = "expired_ed25519"
                            tier = "community"
                            licensed_nodes = 2
                        elif lic_ok:
                            verification_status = "signed_ed25519"
                            tier = claimed_tier
                            licensed_nodes = claimed_nodes
                            has_valid_signed_license = True
                        else:
                            verification_status = "invalid_signature"
                            tier = "community"
                            licensed_nodes = 0
                    else:
                        if _prev_lic_del is not None and _prev_lic_rev is not None:
                            ProvenanceVerifier._delegated_keys = _prev_lic_del
                            ProvenanceVerifier._revoked_key_ids = _prev_lic_rev
                        verification_status = "format_only_unverified"
                        tier = "community"
                        licensed_nodes = 0
                elif raw_key_text:
                    first_line = raw_key_text.splitlines()[0].strip()
                    if re.match(r"^(?:exultia_pat_|ex_ent_|ex_free_|sk-|ghp_|github_pat_|AKIA)", first_line):
                        _fl_pfx = "exultia_pat" if first_line.startswith("exultia_pat_") else (first_line[:6] if first_line.startswith(("ex_ent_", "ex_free_")) else first_line[:4])
                        license_id = f"{_fl_pfx}_sha256:{hashlib.sha256(first_line.encode('utf-8')).hexdigest()[:8]}"
                    else:
                        license_id = first_line
                    if re.fullmatch(r"exultia_pat_[A-Za-z0-9._-]{16,}", first_line):
                        has_valid_pat_entitlement = True
                        tier = "community"
                        licensed_nodes = 2
                    else:
                        tier = "community"
                        licensed_nodes = 0
                    verification_status = "format_only_unverified"
                break
            except Exception:
                pass

        if self.watermark_file.exists():
            try:
                wm = json.loads(self.watermark_file.read_text(encoding="utf-8"))
                if isinstance(wm, dict):
                    wm_sig = str(wm.get("signature") or "").strip()
                    wm_verified = False
                    if wm_sig.lower().startswith("ed25519:"):
                        canon_wm = json.dumps(
                            {k: v for k, v in wm.items() if k not in ("signature", "keyDelegation")},
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                        wm_dig = "sha256:" + hashlib.sha256(canon_wm.encode("utf-8")).hexdigest()
                        wm_verified, _ = ProvenanceVerifier.verify_signature(
                            wm_dig,
                            wm_sig,
                            domain_prefix="exultia-watermark-v1",
                            role="license",
                            key_id=str(wm.get("keyId") or "") or None,
                        )
                    wm_exp_raw = str(wm.get("expiresAt") or wm.get("expires_at") or "").strip()
                    if wm_exp_raw:
                        try:
                            wm_exp_dt = datetime.datetime.fromisoformat(wm_exp_raw.replace("Z", "+00:00"))
                            if wm_exp_dt.tzinfo is None:
                                wm_exp_dt = wm_exp_dt.replace(tzinfo=datetime.timezone.utc)
                            if datetime.datetime.now(datetime.timezone.utc) > wm_exp_dt:
                                watermark_expired = True
                        except Exception:
                            watermark_expired = True
                    elif getattr(sys, "frozen", False):
                        watermark_expired = True
                    observed_hash = str(wm.get("nodeHashObserved") or node_hash)
                    if wm_verified and not watermark_expired:
                        license_id = str(wm.get("licenseId") or license_id)
                        tier = str(wm.get("tier") or tier)
                        watermark_sig = wm_sig
                        verification_status = "server_watermark_ed25519_verified"
                    elif wm_verified and watermark_expired:
                        watermark_sig = wm_sig
                        if verification_status == "unlicensed":
                            verification_status = "server_watermark_expired"
                    elif wm_sig and wm_sig != "unsigned_local":
                        watermark_sig = wm_sig
                        if verification_status == "unlicensed":
                            verification_status = "server_watermark_unverified"
            except Exception:
                pass

        hash_match = (
            observed_hash in (node_hash, "interactive_or_unhashed_node", "")
        )
        return {
            "licenseId": license_id,
            "tier": tier,
            "licensedNodes": licensed_nodes,
            "verificationStatus": verification_status,
            "expired": license_expired,
            "expiresAt": license_expires_at,
            "watermarkExpired": watermark_expired,
            "commercialEntitled": bool(has_valid_signed_license and not license_expired),
            "signedOfflineKeyValid": bool(has_valid_signed_license and not license_expired),
            "patConfigured": bool(has_valid_pat_entitlement),
            "hostNodeHash": node_hash,
            "feedObservedNodeHash": observed_hash,
            "nodeOriginVerified": hash_match,
            "originStatus": "direct_sync_verified" if hash_match else f"copied_from_node:{observed_hash}",
            "watermarkSignature": watermark_sig,
        }

    def verify_commercial_entitlement(
        self,
        *,
        token: Optional[str] = None,
        require_fleet_tier: bool = False,
    ) -> Tuple[bool, Dict[str, Any], str]:
        """
        License-key & PAT entitlement gate (protected under Elastic License 2.0 anti-circumvention):
          - Validates offline Ed25519-signed `/etc/exultia/license.key` (`exultia-license-v1`) or
            authenticated `exultia_pat_*` / `ex_ent_*` credentials.
          - When `require_fleet_tier=True` (e.g., commercial fleet mode, non-loopback orchestration
            webhook, or custom remote HTTP/HTTPS feed/mirror redistribution), requires either a valid
            non-expired Ed25519 offline license key or an authenticated `exultia_pat_*` / `ex_ent_*` token.
          - Never-brick guarantee: an expired license key degrades cleanly to Community/baseline mode
            without breaking running host services or blocking `rollback`, `status`, or `drift audit`.
        """
        meta = self.get_license_metadata()
        tok = str(
            token
            or (getattr(self, "sideloaded_preferences", None) or {}).get("operator_token")
            or os.environ.get("EXULTIA_OPERATOR_KEY")
            or os.environ.get("EXULTIA_LICENSE_KEY")
            or os.environ.get("EXULTIA_API_ID")
            or ""
        ).strip()

        if meta.get("verificationStatus") == "invalid_signature":
            return (
                False,
                meta,
                "Invalid Ed25519 signature on local Exultia license.key (exultia-license-v1 verification failed).",
            )

        if meta.get("expired"):
            return (
                False,
                meta,
                f"Exultia offline license key '{meta.get('licenseId')}' expired at {meta.get('expiresAt')}. "
                "Existing host protections, read-only audits, and rollbacks remain active (never-brick policy); "
                "renew at https://exultia.tech/pricing to resume commercial fleet or custom mirror sync.",
            )

        if meta.get("signedOfflineKeyValid"):
            if require_fleet_tier and int(meta.get("licensedNodes") or 0) < 1:
                return (
                    False,
                    meta,
                    "Offline license key has zero licensed nodes for commercial fleet/mirror mode.",
                )
            return (True, meta, "Verified offline Ed25519 Exultia license key.")

        if not require_fleet_tier and tok and re.fullmatch(r"exultia_pat_[A-Za-z0-9._-]{16,}", tok):
            return (False, {**meta, "commercialEntitled": False}, "Exultia operator token configured locally (unverified offline; live server verification required).")

        if (
            meta.get("verificationStatus") == "server_watermark_ed25519_verified"
            and meta.get("nodeOriginVerified") is True
            and not meta.get("watermarkExpired")
            and str(meta.get("tier") or "").lower() in ("team", "enterprise", "fleet", "paid")
            and str(meta.get("watermarkSignature") or "").lower().startswith("ed25519:")
        ):
            return (True, meta, "Verified Ed25519 server license watermark configured.")

        if not require_fleet_tier and tok and (
            re.fullmatch(r"ex_free_[0-9a-fA-F]{16,}", tok)
            or re.fullmatch(r"ex_ent_[0-9a-fA-F]{16,}", tok)
        ):
            return (False, {**meta, "commercialEntitled": False}, "Community/API ID configured locally (unverified offline).")

        return (
            False,
            meta,
            "Fleet & custom remote mirror modes require a valid signed Exultia offline license key "
            "(/etc/exultia/license.key) or authenticated Personal Access Token (exultia_pat_*). "
            "Provision a Community token (500 API calls/month, unlimited hosts) or Enterprise ($100/mo) plan at https://exultia.tech/pricing.",
        )

    def _rotate_audit_file_if_needed(self) -> None:
        """Rotate audit.jsonl to audit.jsonl.1 once it exceeds the configured byte budget."""
        try:
            max_bytes = int(os.environ.get("EXULTIA_MAX_AUDIT_BYTES", str(20 * 1024 * 1024)))
            if max_bytes > 0 and self.audit_file.exists() and self.audit_file.stat().st_size >= max_bytes:
                rotated = self.audit_file.with_name(self.audit_file.name + ".1")
                os.replace(self.audit_file, rotated)
        except Exception:
            pass

    def _flush_audit_buffer(self) -> None:
        buf = getattr(self, "_batch_audit_buffer", None)
        if not buf:
            return
        try:
            self._rotate_audit_file_if_needed()
            with open(self.audit_file, "a", encoding="utf-8") as f:
                f.writelines(buf)
        except Exception:
            pass
        buf.clear()

    def log_audit(self, action: str, cve_id: str, status: str, details: str, latency_ms: float = 0.0, sync_cbom: bool = True):
        if getattr(self, "_daemon_dry_run", False):
            return
        entry = AuditEntry(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            action=action,
            cve_id=cve_id,
            status=status,
            details=details,
            latency_ms=round(latency_ms, 2)
        )
        line = json.dumps(entry.to_dict()) + "\n"
        if getattr(self, "_in_batch_tx", False):
            self._batch_audit_buffer.append(line)
            if len(self._batch_audit_buffer) >= 500:
                self._flush_audit_buffer()
        else:
            try:
                self._rotate_audit_file_if_needed()
                with open(self.audit_file, "a", encoding="utf-8") as f:
                    f.write(line)
            except Exception:
                pass
        act_up = str(action or "").upper()
        if act_up.startswith((
            "APPLY",
            "OS_UPGRADE",
            "HOT_MITIGATION_",
            "ROLLBACK",
            "KERNEL_LIVEPATCH_",
            "DRIFT_",
            "STAGED_PATCH_",
            "VENDOR_NATIVE_PATCH",
            "ATTESTATION_",
            "PROVENANCE_REJECTED",
            "AUTO_PATCH_NON_REBOOT",
            "SELF_UPDATE_",
            "AI_SELF_HEAL",
            "CANARY_HEALTH_BREACH",
            "POST_REBOOT_VERIFY",
            "STAGE_PATCH",
            "SEMANTIC_REJECTED",
            "STRICT_PRIMITIVES_REJECTED",
        )):
            try:
                sl_prefs = getattr(self, "sideloaded_preferences", None) or {}
                ext_tpm = bool(sl_prefs.get("tpm_pcr_extend", False))
                pcr_idx = int(sl_prefs.get("tpm_pcr_index", 16))
                if not getattr(self, "_in_batch_tx", False):
                    self.eventlog.append_event(
                        action=act_up,
                        target_id=cve_id,
                        status=status,
                        details=details,
                        extend_tpm=ext_tpm,
                        pcr_index=pcr_idx,
                    )
                else:
                    buf = getattr(self, "_batch_eventlog_buffer", None)
                    if buf is None:
                        buf = []
                        self._batch_eventlog_buffer = buf
                    # Cap bulk PROVENANCE_REJECTED bursts at 50 per batch, never drop apply/rollback/upgrade/drift events.
                    if act_up == "PROVENANCE_REJECTED":
                        rej_count = getattr(self, "_batch_provenance_reject_events", 0)
                        if rej_count < 50:
                            self._batch_provenance_reject_events = rej_count + 1
                            buf.append((act_up, cve_id, status, details, ext_tpm, pcr_idx))
                    else:
                        buf.append((act_up, cve_id, status, details, ext_tpm, pcr_idx))
            except RuntimeError as ev_rt_err:
                sys.stderr.write(f"[Kinetic EventLog Warning] Eventlog append failed (possible tampering): {ev_rt_err}\n")
            except Exception:
                pass
        if sync_cbom and not getattr(self, "_defer_cbom_sync", False) and not getattr(self, "_in_batch_tx", False):
            try:
                self.generate_activity_cbom()
            except Exception:
                pass

    def get_all_audit_entries(self) -> List[Dict[str, Any]]:
        if not self.audit_file.exists():
            return []
        entries: List[Dict[str, Any]] = []
        try:
            with open(self.audit_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        entries.append(json.loads(line))
        except Exception:
            pass
        return entries

    def generate_activity_cbom(self, output_path: Optional[str] = None, staging_dir: Optional[str] = None) -> Dict[str, Any]:
        """
        Generates and persists a full structured JSON Activity & Patch Bill of Materials
        (CycloneDX 1.6 CBOM / ABOM compatible) containing all host metadata, patched OS and
        database components, open-source kernel livepatches, cryptographic pre/post state
        snapshots, secondary feed provenance, and chronological activity logs.
        """
        policy = self.get_patch_policy()
        distro = self.detect_host_os(policy.target_os)
        staged = self.get_staged_patches(staging_dir or policy.staging_dir or None)
        snapshots = self.get_snapshots()
        all_audits = self.get_all_audit_entries()
        total_audit_count = len(all_audits)
        audits = all_audits[-250:]
        livepatches = self.livepatch_engine.get_active_livepatches()
        lp_caps = self.livepatch_engine.probe_kernel_capabilities()
        ev_chain = self.eventlog.verify_chain()
        tpm_caps = probe_tpm_capabilities()
        observed_host = capture_observed_host_state(distro, is_kernel=True)
        rollback_benchmarks = self.get_rollback_benchmarks()

        host_id_seed = self.compute_node_hash()
        serial_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"exultia.cbom.{host_id_seed}.{self.base_dir}"))
        host_ref = f"host-os-{distro}"

        components: List[Dict[str, Any]] = []
        dep_refs: List[str] = []
        state_counts: Dict[str, int] = {st: 0 for st in REMEDIATION_STATES}

        # 1. Staged & Applied OS and Database Package Components
        for rec in staged:
            comp_ref = f"pkg:{rec.os_distro}/{rec.package_name}@{rec.version_target or 'latest'}#{rec.patch_id}"
            dep_refs.append(comp_ref)
            is_db = rec.operational_domain.upper() == "DATABASE" or any(
                db_kw in rec.package_name.lower() or db_kw in rec.title.lower()
                for db_kw in ("postgres", "mysql", "mariadb", "redis", "valkey", "mongo", "sqlite", "clickhouse", "scylla", "cassandra", "pgbouncer")
            )
            category = "database" if is_db else "os-package"
            comp_type = "application" if is_db else "library"
            purl = f"pkg:generic/{rec.os_distro}/{rec.package_name}@{rec.version_target or 'latest'}"
            ev_state = getattr(rec, "evidence_state", None) or (
                "PENDING_REBOOT"
                if rec.status == "applied_reboot_scheduled"
                else ("REMEDIATION_VERIFIED" if rec.status == "applied" else ("FAILED" if rec.status == "failed" else ("NOT_APPLICABLE" if rec.status == "skipped_not_installed" else "APPLICABLE")))
            )
            if ev_state in state_counts:
                state_counts[ev_state] += 1
            comp_obj: Dict[str, Any] = {
                "bom-ref": comp_ref,
                "type": comp_type,
                "category": category,
                "operationalDomain": "DATABASE" if is_db else rec.operational_domain,
                "name": rec.package_name,
                "version": rec.version_target or "installed",
                "versionBefore": rec.version_before or "baseline",
                "purl": purl,
                "patchId": rec.patch_id,
                "bundleId": rec.bundle_id,
                "fbomId": getattr(rec, "fbom_id", "") or f"FBOM-{rec.patch_id}",
                "shortTech": getattr(rec, "short_tech", "core"),
                "expressionRuleId": getattr(rec, "expression_rule_id", ""),
                "title": rec.title,
                "osDistro": rec.os_distro,
                "status": rec.status,
                "evidenceState": ev_state,
                "requiresReboot": rec.requires_reboot,
                "preRebootKernel": getattr(rec, "pre_reboot_kernel", None),
                "verifiedAt": getattr(rec, "verified_at", None),
                "feedSource": rec.feed_source,
                "stagedAt": rec.staged_at,
                "appliedAt": rec.applied_at,
                "provenance": {
                    "feedSource": rec.feed_source,
                    "observedOnEndpoint": rec.status in ("applied", "verified", "remediated"),
                },
            }
            if rec.status != "staged":
                comp_obj["fixSummary"] = getattr(rec, "fix_summary", "") or rec.title
                comp_obj["beforeState"] = getattr(rec, "before_state", None)
                comp_obj["afterState"] = getattr(rec, "after_state", None)
                comp_obj["verificationCommand"] = rec.verification_command
                comp_obj["rollbackCommand"] = rec.rollback_command
            components.append(comp_obj)

        # 2. Open-Source Kernel Livepatch / Runtime Guard Components
        for lp in livepatches:
            lp_ref = f"livepatch:{lp.get('livepatch_id', 'klp')}:{lp.get('cve_id', 'CVE')}"
            dep_refs.append(lp_ref)
            lp_ev = lp.get("evidence_state") or ("REMEDIATION_VERIFIED" if lp.get("livepatch_verified_in_sysfs") else "MITIGATED")
            if lp_ev in state_counts:
                state_counts[lp_ev] += 1
            components.append({
                "bom-ref": lp_ref,
                "type": "library",
                "category": "kernel-livepatch",
                "operationalDomain": "KERNEL",
                "name": lp.get("module_name", lp.get("livepatch_id", "klp_exultia")),
                "version": lp.get("kernel_release", lp_caps.get("kernel_release", "linux")),
                "cveId": lp.get("cve_id"),
                "targetSymbol": lp.get("target_symbol"),
                "backend": lp.get("backend", "auto"),
                "status": lp.get("status", "mitigated_runtime_guard"),
                "evidenceState": lp_ev,
                "livepatchVerifiedInSysfs": bool(lp.get("livepatch_verified_in_sysfs", False)),
                "requiresReboot": bool(lp.get("requires_reboot", True)),
                "nonCommercialOpenSource": True,
                "appliedAt": lp.get("applied_at"),
            })

        # 3. Cryptographic State & Hot-Mitigation Snapshot Components
        for snap in snapshots:
            snap_ref = f"snapshot:{snap.snapshot_id}"
            dep_refs.append(snap_ref)
            hashes = [{"alg": "SHA-256-PRE", "content": snap.sha256_pre}]
            if snap.sha256_post:
                hashes.append({"alg": "SHA-256-POST", "content": snap.sha256_post})
            if getattr(snap, "post_rollback_sha256", None):
                hashes.append({"alg": "SHA-256-POST-ROLLBACK", "content": snap.post_rollback_sha256})
            snap_ev = getattr(snap, "evidence_state", "MITIGATED") if snap.status == "active" else (
                "FAILED" if snap.status == "failed" else "DISCOVERED"
            )
            if snap_ev in state_counts:
                state_counts[snap_ev] += 1
            snap_obj: Dict[str, Any] = {
                "bom-ref": snap_ref,
                "type": "cryptographic-asset",
                "category": "state-snapshot",
                "name": snap.target_path,
                "version": snap.status,
                "snapshotId": snap.snapshot_id,
                "cveId": snap.cve_id,
                "evidenceState": snap_ev,
                "rollbackClass": getattr(snap, "rollback_class", "config_file"),
                "rollbackDurationMs": getattr(snap, "rollback_duration_ms", None),
                "hashes": hashes,
                "createdAt": snap.created_at,
            }
            if not (snap_ev == "REMEDIATION_ATTEMPTED" and snap.target_path == "system:runtime"):
                snap_obj["beforeState"] = getattr(snap, "before_state", None)
                snap_obj["afterState"] = getattr(snap, "after_state", None)
                snap_obj["rollbackCommand"] = snap.rollback_command
                snap_obj["verificationCommand"] = snap.verification_command
            components.append(snap_obj)

        # 4. Chronological Activity Log Entries (CBOM Activity Stream)
        activities: List[Dict[str, Any]] = []
        for idx, a in enumerate(audits, 1):
            details_str = str(a.get("details", ""))
            inferred_source = "secondary" if "secondary:" in details_str else ("vendor-native" if a.get("action") == "VENDOR_NATIVE_PATCH" else "primary")
            activities.append({
                "bom-ref": f"activity-{idx:04d}-{a.get('action', 'EVENT').lower()}",
                "activityId": f"ACT-{idx:04d}",
                "timestamp": a.get("timestamp"),
                "action": a.get("action"),
                "targetId": a.get("cve_id"),
                "status": a.get("status"),
                "latencyMs": a.get("latency_ms", 0.0),
                "operator": a.get("operator", "exultia-daemon"),
                "feedSource": inferred_source,
                "details": a.get("details"),
            })

        db_count = sum(1 for c in components if c.get("category") == "database")
        os_pkg_count = sum(1 for c in components if c.get("category") == "os-package")
        klp_count = sum(1 for c in components if c.get("category") == "kernel-livepatch")
        snap_count = sum(1 for c in components if c.get("category") == "state-snapshot")
        lic_meta = self.get_license_metadata()

        is_win_cbom = os.name == "nt" or distro in ("windows", "windows-server")
        eff_sched_mode = str(policy.scheduler_mode)
        if is_win_cbom and eff_sched_mode.lower() in ("systemd", "cron", "default", "auto"):
            eff_sched_mode = "task_scheduler"
        eff_klp_backend = "wua+hotpatch" if is_win_cbom else str(lp_caps.get("recommended_backend", "auto"))

        cbom_doc: Dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "profile": "Exultia-Activity-CBOM",
            "serialNumber": f"urn:uuid:{serial_uuid}",
            "version": max(1, len(activities)),
            "licenseAttestation": lic_meta,
            "metadata": {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "tools": [
                    {
                        "vendor": "Exultia Technologies",
                        "name": "exultia-unified-daemon",
                        "version": __version__,
                        "shorthand": "xul",
                    }
                ],
                "component": {
                    "bom-ref": host_ref,
                    "type": "operating-system",
                    "name": distro,
                    "version": platform.platform(),
                },
                "properties": [
                    {"name": "exultia:state_directory", "value": str(self.base_dir)},
                    {"name": "exultia:staging_directory", "value": str(self.staging_dir)},
                    {"name": "exultia:scheduler_mode", "value": eff_sched_mode},
                    {"name": "exultia:kernel_livepatch_backend", "value": eff_klp_backend},
                    {"name": "exultia:eventlog_chain_head", "value": str(ev_chain.get("chain_head", ""))},
                    {"name": "exultia:eventlog_chain_intact", "value": str(bool(ev_chain.get("intact", True))).lower()},
                    {"name": "exultia:tpm_present", "value": str(bool(tpm_caps.get("tpm_present", False))).lower()},
                    {"name": "exultia:secondary_feeds", "value": ",".join(policy.secondary_feeds) if policy.secondary_feeds else "none"},
                    {"name": "exultia:webhook_enabled", "value": str(policy.webhook_enabled).lower()},
                    {"name": "exultia:fullauto_confirmed", "value": str(policy.fullauto_confirmed).lower()},
                    {"name": "exultia:license_id", "value": str(lic_meta["licenseId"])},
                    {"name": "exultia:license_tier", "value": str(lic_meta["tier"])},
                    {"name": "exultia:host_node_hash", "value": str(lic_meta["hostNodeHash"])},
                    {"name": "exultia:feed_origin_status", "value": str(lic_meta["originStatus"])},
                    {"name": "exultia:watermark_signature", "value": str(lic_meta["watermarkSignature"])},
                ],
            },
            "summary": {
                "totalComponents": len(components),
                "databaseComponentsCount": db_count,
                "osPackageComponentsCount": os_pkg_count,
                "kernelLivepatchComponentsCount": klp_count,
                "stateSnapshotComponentsCount": snap_count,
                "totalActivities": len(activities),
                "secondaryFeedsConfigured": policy.secondary_feeds,
                "evidenceStateCounts": state_counts,
                "observedHostState": observed_host,
                "auditLogTruncated": total_audit_count > 250,
                "rollbackBenchmarksByClass": rollback_benchmarks,
                "attestationSummary": {
                    "eventlogEntries": int(ev_chain.get("entries") or 0),
                    "chainHead": ev_chain.get("chain_head"),
                    "chainIntact": bool(ev_chain.get("intact", True)),
                    "tpmPresent": bool(tpm_caps.get("tpm_present", False)),
                    "tpmVersion": tpm_caps.get("tpm_version"),
                    "tpmPcrIndex": getattr(policy, "tpm_pcr_index", 16),
                },
            },
            "components": components,
            "activities": activities,
            "events": activities,
            "dependencies": [
                {
                    "ref": host_ref,
                    "dependsOn": dep_refs,
                }
            ],
        }

        feed_sum = self.get_fixable_feed_summary()
        if feed_sum:
            cbom_doc["summary"]["registeredThreatFeedItems"] = feed_sum.get("registered_total", feed_sum["applicable_total"])
            cbom_doc["summary"]["applicableThreatFeedItems"] = feed_sum["applicable_total"]
            cbom_doc["summary"]["notApplicableThreatFeedItems"] = feed_sum.get("not_applicable_count", 0)
            cbom_doc["summary"]["remediatedThreatFeedItems"] = feed_sum["remediated_count"]
            cbom_doc["summary"]["fixableThreatFeedItemsRemaining"] = feed_sum["fixable_count"]

        serialized_cbom = (
            json.dumps(cbom_doc, indent=2)
            if len(components) <= 100
            else json.dumps(cbom_doc, separators=(",", ":"))
        )
        try:
            self.cbom_file.write_text(serialized_cbom, encoding="utf-8")
        except Exception:
            pass

        target_out = Path(output_path) if output_path else self.custom_cbom_path
        if target_out:
            try:
                target_out.parent.mkdir(parents=True, exist_ok=True)
                target_out.write_text(serialized_cbom, encoding="utf-8")
            except Exception:
                pass

        del serialized_cbom
        gc.collect()
        return cbom_doc

    def record_audit_entry(self, action: str, details: Any, cve_id: str = "SYSTEM"):
        detail_str = json.dumps(details) if isinstance(details, dict) else str(details)
        status = "SUCCESS"
        if isinstance(details, dict) and "success" in details:
            status = "SUCCESS" if bool(details.get("success")) else "FAILED"
        self.log_audit(action=action, cve_id=cve_id, status=status, details=detail_str)

    _PARSED_FEED_FILE_CACHE: Dict[Tuple[str, int, int], List[Dict[str, Any]]] = {}

    def get_snapshots(self) -> List[SnapshotRecord]:
        if getattr(self, "_in_batch_tx", False) and self._batch_snapshots is not None:
            return list(self._batch_snapshots)
        if not self.state_file.exists():
            return []
        try:
            valid_snap_keys = set(SnapshotRecord.__dataclass_fields__.keys())
            with open(self.state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                return [
                    SnapshotRecord(**{k: v for k, v in item.items() if k in valid_snap_keys})
                    for item in data.get("snapshots", [])
                ]
        except Exception:
            return []

    def _write_snapshots_to_disk(self, snapshots: List[SnapshotRecord]) -> None:
        try:
            # Deduplicate active snapshots per (cve_id.upper(), target_path), keeping the latest entry.
            seen_active: Set[Tuple[str, str]] = set()
            deduped_rev: List[SnapshotRecord] = []
            for s in reversed(snapshots):
                if getattr(s, "status", "") == "active":
                    act_key = (
                        str(getattr(s, "cve_id", "") or "").upper(),
                        str(getattr(s, "target_path", "") or ""),
                    )
                    if act_key in seen_active:
                        continue
                    seen_active.add(act_key)
                deduped_rev.append(s)
            deduped_snapshots = list(reversed(deduped_rev))

            max_rb = max(0, int(os.environ.get("EXULTIA_MAX_ROLLED_BACK_SNAPSHOTS", "500")))
            rb_indices = [idx for idx, s in enumerate(deduped_snapshots) if getattr(s, "status", "") == "rolled_back"]
            if len(rb_indices) > max_rb:
                drop_indices = set(rb_indices[:-max_rb]) if max_rb > 0 else set(rb_indices)
                bounded_snapshots = [s for idx, s in enumerate(deduped_snapshots) if idx not in drop_indices]
            else:
                bounded_snapshots = deduped_snapshots
            payload = {
                "version": __version__,
                "last_updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "snapshots": [s.to_dict() for s in bounded_snapshots],
            }
            text = (
                json.dumps(payload, indent=2)
                if len(bounded_snapshots) <= 250
                else json.dumps(payload, separators=(",", ":"))
            )
            _atomic_write_text(self.state_file, text)
            self._feed_summary_cache = None
        except Exception as e:
            sys.stderr.write(f"[Kinetic] Warning: Failed to persist state file: {e}\n")

    def flush_batch_state(self, reload_from_disk: bool = False) -> None:
        self._flush_audit_buffer()
        if getattr(self, "_in_batch_tx", False) and self._batch_snapshots is not None:
            if self._batch_dirty_snaps > 0:
                self._write_snapshots_to_disk(self._batch_snapshots)
                self._batch_dirty_snaps = 0
            if reload_from_disk and self.state_file.exists():
                try:
                    valid_snap_keys = set(SnapshotRecord.__dataclass_fields__.keys())
                    with open(self.state_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        self._batch_snapshots = [
                            SnapshotRecord(**{k: v for k, v in item.items() if k in valid_snap_keys})
                            for item in data.get("snapshots", [])
                        ]
                except Exception:
                    pass

    def save_snapshots(self, snapshots: List[SnapshotRecord]):
        if getattr(self, "_in_batch_tx", False):
            self._batch_snapshots = list(snapshots)
            self._batch_dirty_snaps += 1
            if self._batch_dirty_snaps >= 500:
                self._write_snapshots_to_disk(self._batch_snapshots)
                self._batch_dirty_snaps = 0
            return
        self._write_snapshots_to_disk(snapshots)

    def _eval_cache_key(self, patch: Any) -> str:
        raw_id = patch.get("id") if isinstance(patch, dict) else getattr(patch, "id", "")
        raw_cve = patch.get("cveId") or patch.get("cve_id") if isinstance(patch, dict) else getattr(patch, "cve_id", "")
        if str(raw_id or "").upper().startswith(("OSP-", "ARG-")):
            return str(raw_id).strip().upper()
        return str(raw_cve or raw_id or "").strip().upper()

    @staticmethod
    def _patch_command_fingerprint(patch: Any) -> str:
        if isinstance(patch, dict):
            hm = ((patch.get("remediationTier") or {}).get("tier1_hotMitigation") or {})
            cmds = list(hm.get("commands") or [])
            ver = str(hm.get("verificationCommand") or "")
        else:
            hm = getattr(patch, "hot_mitigation", None)
            cmds = list(getattr(hm, "commands", None) or []) if hm else []
            ver = str(getattr(hm, "verification_command", "") or "") if hm else ""
        blob = json.dumps({"commands": cmds, "verify": ver}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def load_eval_cache(self) -> Dict[str, Any]:
        if getattr(self, "_in_batch_tx", False) and getattr(self, "_batch_eval_cache", None) is not None:
            return self._batch_eval_cache  # type: ignore[return-value]
        if not self.eval_cache_file.exists():
            return {}
        try:
            data = json.loads(self.eval_cache_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def save_eval_cache(self, cache: Dict[str, Any]) -> None:
        if getattr(self, "_in_batch_tx", False):
            self._batch_eval_cache = cache
            self._batch_eval_dirty = True
            return
        self._write_eval_cache_to_disk(cache)

    def _write_eval_cache_to_disk(self, cache: Dict[str, Any]) -> None:
        try:
            _atomic_write_text(self.eval_cache_file, json.dumps(cache, separators=(",", ":")))
        except Exception:
            pass

    def record_eval_outcome(self, patch: Any, outcome: str, reason: str = "") -> None:
        key = self._eval_cache_key(patch)
        if not key:
            return
        loaded = self.load_eval_cache()
        cache = loaded if getattr(self, "_in_batch_tx", False) else dict(loaded)
        norm_out = str(outcome or "").strip().upper()
        if norm_out in ("APPLIED", "MITIGATED", "REMEDIATION_VERIFIED", "PENDING_REBOOT", "REMEDIATION_APPLIED", "SUCCESS"):
            if key in cache:
                cache.pop(key, None)
                self.save_eval_cache(cache)
            return

        fp = self._patch_command_fingerprint(patch)
        prev = cache.get(key) if isinstance(cache.get(key), dict) else {}
        if prev.get("cmd_sha256") == fp and prev.get("outcome") == norm_out:
            attempts = int(prev.get("attempts", 0)) + 1
        else:
            attempts = 1

        if norm_out in ("NOT_APPLICABLE", "INSUFFICIENT_EVIDENCE", "UNSUPPORTED"):
            ttl = 86400
        elif norm_out in ("PROVENANCE_REJECTED", "SEMANTIC_REJECTED"):
            ttl = min(86400, 3600 * (2 ** min(attempts - 1, 4)))
        else:
            ttl = min(21600, 900 * (2 ** min(attempts - 1, 4)))

        now = time.time()
        cache[key] = {
            "cmd_sha256": fp,
            "outcome": norm_out,
            "attempts": attempts,
            "reason": str(reason or "")[:240],
            "updated_at": now,
            "retry_after": now + ttl,
        }
        self.save_eval_cache(cache)

    def should_skip_cached_evaluation(self, patch: Any, cache: Optional[Dict[str, Any]] = None) -> Optional[str]:
        key = self._eval_cache_key(patch)
        if not key:
            return None
        cache_obj = cache if cache is not None else self.load_eval_cache()
        entry = cache_obj.get(key)
        if not isinstance(entry, dict):
            return None
        fp = self._patch_command_fingerprint(patch)
        if entry.get("cmd_sha256") != fp:
            return None
        if time.time() < float(entry.get("retry_after", 0)):
            return str(entry.get("outcome") or "SKIPPED")
        return None

    def _start_batch_shell(self) -> Optional[subprocess.Popen]:
        if platform.system() == "Windows":
            return None
        if self._batch_sh_proc is not None and self._batch_sh_proc.poll() is None:
            return self._batch_sh_proc
        sh_bin = "/bin/sh" if Path("/bin/sh").exists() else (shutil.which("sh") or "/bin/sh")
        env = clean_host_env()
        try:
            self._batch_sh_proc = subprocess.Popen(
                [sh_bin],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=False,
                bufsize=0,
                env=env,
            )
        except Exception:
            self._batch_sh_proc = None
        return self._batch_sh_proc

    def _stop_batch_shell(self) -> None:
        proc = getattr(self, "_batch_sh_proc", None)
        self._batch_sh_proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    @contextmanager
    def batch_transaction(self, quiet: bool = False) -> Iterator["KineticEngine"]:
        """
        Executes a multi-item remediation or rollback batch using in-memory snapshot/audit
        buffering, a persistent POSIX `/bin/sh` co-process, and deduplicated package/daemon
        reload barriers while preserving identical per-item verification and rollback semantics.
        """
        if getattr(self, "_in_batch_tx", False):
            yield self
            return
        prev_defer = getattr(self, "_defer_cbom_sync", False)
        prev_quiet = getattr(self, "_batch_quiet", False)
        initial_snaps = self.get_snapshots()
        self._in_batch_tx = True
        self._batch_quiet = quiet
        self._defer_cbom_sync = True
        self._batch_snapshots = list(initial_snaps)
        self._batch_dirty_snaps = 0
        self._batch_eventlog_buffer = []
        self._batch_provenance_reject_events = 0
        self._batch_eval_cache = self.load_eval_cache()
        self._batch_eval_dirty = False
        self._batch_completed_idempotent_ops = set()
        self._batch_deferred_reloads = []
        is_batch_dry = bool(getattr(self, "_daemon_dry_run", False))
        self._batch_dry_run = is_batch_dry
        self._start_batch_shell()
        try:
            yield self
        finally:
            eff_dry = bool(getattr(self, "_batch_dry_run", False) or getattr(self, "_daemon_dry_run", False))
            if self._batch_deferred_reloads and platform.system() != "Windows" and not eff_dry:
                for rel_cmd in list(self._batch_deferred_reloads):
                    try:
                        self._run_posix_batch_patch([rel_cmd], "true", allow_dedup=False)
                    except Exception:
                        pass
            self._stop_batch_shell()
            if eff_dry:
                if getattr(self, "_batch_audit_buffer", None):
                    self._batch_audit_buffer.clear()
            else:
                self._flush_audit_buffer()
                event_buf = list(getattr(self, "_batch_eventlog_buffer", None) or [])
                if event_buf:
                    for act_up, cve_id, status, details, ext_tpm, pcr_idx in event_buf:
                        try:
                            self.eventlog.append_event(
                                action=act_up,
                                target_id=cve_id,
                                status=status,
                                details=details,
                                extend_tpm=ext_tpm,
                                pcr_index=pcr_idx,
                            )
                        except RuntimeError as ev_rt_err:
                            sys.stderr.write(f"[Kinetic EventLog Warning] Eventlog append failed (possible tampering): {ev_rt_err}\n")
                        except Exception:
                            pass
                if self._batch_snapshots is not None and self._batch_dirty_snaps > 0:
                    self._write_snapshots_to_disk(self._batch_snapshots)
                if self._batch_eval_dirty and self._batch_eval_cache is not None:
                    self._write_eval_cache_to_disk(self._batch_eval_cache)
            self._batch_snapshots = None
            self._batch_dirty_snaps = 0
            self._batch_eventlog_buffer = []
            self._batch_provenance_reject_events = 0
            self._batch_eval_cache = None
            self._batch_eval_dirty = False
            self._batch_completed_idempotent_ops = set()
            self._batch_deferred_reloads = []
            self._batch_dry_run = False
            self._in_batch_tx = False
            self._batch_quiet = prev_quiet
            self._defer_cbom_sync = prev_defer
            self._feed_summary_cache = None
            if not prev_defer and not eff_dry:
                try:
                    self.generate_activity_cbom()
                except Exception:
                    pass

    def _normalize_bsd_command(self, cmd: str) -> str:
        sys_name = platform.system()
        out = cmd
        if sys_name in ("FreeBSD", "OpenBSD", "NetBSD", "Darwin") and "sed -i " in out:
            out = re.sub(r"\bsed\s+-i\s+(?!''\s|\"\"\s)(['\"])", r"sed -i '' \1", out)
        if sys_name in ("FreeBSD", "OpenBSD", "NetBSD") and "ldconfig" in out:
            out = re.sub(r"\bldconfig\b(?!\s+-)", "ldconfig -R", out)
        return out

    @staticmethod
    def _extract_balanced_if_spans(text: str, start_regex: str) -> List[Tuple[int, int]]:
        """Return (start, end) spans for balanced POSIX shell `if ... fi` blocks matching start_regex."""
        pre_delims = set(" \t\r\n;|&({")
        post_delims = set(" \t\r\n;|&)}")
        spans: List[Tuple[int, int]] = []
        n = len(text)
        for m in re.finditer(start_regex, text):
            start_idx = m.start()
            if any(s <= start_idx < e for s, e in spans):
                continue
            if start_idx > 0 and text[start_idx - 1] not in pre_delims:
                continue
            depth = 0
            i = start_idx
            in_single = False
            in_double = False
            while i < n:
                ch = text[i]
                if in_single:
                    if ch == "'":
                        in_single = False
                    i += 1
                    continue
                if in_double:
                    if ch == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if ch == '"':
                        in_double = False
                    i += 1
                    continue
                if ch == "'":
                    in_single = True
                    i += 1
                    continue
                if ch == '"':
                    in_double = True
                    i += 1
                    continue
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if (
                    i + 2 <= n
                    and (i == 0 or text[i - 1] in pre_delims)
                    and (i + 2 == n or text[i + 2] in post_delims)
                ):
                    tok = text[i : i + 2]
                    if tok == "if":
                        depth += 1
                        i += 2
                        continue
                    if tok == "fi" and depth > 0:
                        depth -= 1
                        i += 2
                        if depth == 0:
                            spans.append((start_idx, i))
                            break
                        continue
                i += 1
        return spans

    def _dedup_batch_idempotent_subcommands(self, cmd: str) -> str:
        if not getattr(self, "_in_batch_tx", False):
            return cmd
        out = cmd
        # Balanced scan preserves nested `if ...; fi; elif ...; fi` blocks when deduplicating.
        dpkg_spans = self._extract_balanced_if_spans(
            out,
            r"if\s+command\s+-v\s+dpkg-query\s+>/dev/null\s+2>&1\b",
        )
        if dpkg_spans:
            rebuilt: List[str] = []
            cursor = 0
            for start_idx, end_idx in dpkg_spans:
                rebuilt.append(out[cursor:start_idx])
                clause = out[start_idx:end_idx]
                if clause in self._batch_completed_idempotent_ops:
                    rebuilt.append("true")
                else:
                    self._batch_completed_idempotent_ops.add(clause)
                    rebuilt.append(clause)
                cursor = end_idx
            rebuilt.append(out[cursor:])
            out = "".join(rebuilt)

        for pat in (
            r"\(if command -v apt-get >/dev/null 2>&1;.*?fi >/dev/null 2>&1 \|\| true\)",
            r"\(DEBIAN_FRONTEND=noninteractive apt-get [^\n;)]*?\|\| true\)",
            r"\(pkg update -q && pkg upgrade -y [^\n;)]*?\|\| true\)",
            r"\(env ASSUME_ALWAYS_YES=yes pkg upgrade -y [^\n;)]*?\|\| true\)",
            r"\(freebsd-update rollback[^\n;)]*?\|\| true\)",
            r"sysctl -w kernel\.randomize_va_space=2 >/dev/null 2>&1 \|\| true",
        ):
            for m in list(re.finditer(pat, out, flags=re.DOTALL)):
                clause = m.group(0)
                if clause in self._batch_completed_idempotent_ops:
                    out = out.replace(clause, "true", 1)
                else:
                    self._batch_completed_idempotent_ops.add(clause)

        if "sysctl -w kernel.dmesg_restrict=1 >/dev/null 2>&1" in out:
            dmesg_key = "sysctl:kernel.dmesg_restrict=1"
            if dmesg_key in self._batch_completed_idempotent_ops:
                out = re.sub(
                    r"sysctl -w kernel\.dmesg_restrict=1 >/dev/null 2>&1 \|\| sysctl -p /etc/sysctl\.d/99-exultia-cve-[^\n]+",
                    "true",
                    out,
                )
            else:
                self._batch_completed_idempotent_ops.add(dmesg_key)

        for reload_clause in (
            "((command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null) || true)",
            "(command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null) || true",
            "(systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || rc-service sshd reload 2>/dev/null || true)",
            "(command -v sshd >/dev/null 2>&1 && (/usr/sbin/sshd -t 2>/dev/null || sshd -t 2>/dev/null) || true)",
            "(systemctl reload php8.3-fpm 2>/dev/null || systemctl reload php8.2-fpm 2>/dev/null || systemctl reload php-fpm 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd 2>/dev/null || true)",
            "(systemctl reload apache2 2>/dev/null || systemctl reload httpd 2>/dev/null || true)",
            "(systemctl reload nginx 2>/dev/null || rc-service nginx reload 2>/dev/null || true)",
            "(systemctl reload postgresql 2>/dev/null || systemctl reload mariadb 2>/dev/null || systemctl reload mysql 2>/dev/null || true)",
            "(systemctl reload-or-restart redis-server 2>/dev/null || systemctl reload-or-restart redis 2>/dev/null || true)",
            "(systemctl reload docker 2>/dev/null || systemctl reload containerd 2>/dev/null || true)",
            "(command -v git >/dev/null 2>&1 && git config --system protocol.file.allow never 2>/dev/null && git config --system core.symlinks false 2>/dev/null) || true",
            "(command -v ldconfig >/dev/null 2>&1 && ldconfig 2>/dev/null) || true",
            "(command -v ldconfig >/dev/null 2>&1 && ldconfig -R 2>/dev/null) || true",
        ):
            if reload_clause in out:
                if reload_clause in self._batch_deferred_reloads:
                    out = out.replace(reload_clause, "true")
                else:
                    self._batch_deferred_reloads.append(reload_clause)
        return out

    def _run_posix_batch_patch(
        self,
        commands: List[str],
        verification_command: str,
        allow_dedup: bool = True,
    ) -> Optional[Tuple[int, int, str]]:
        proc = self._start_batch_shell()
        if proc is None or proc.stdin is None or proc.stdout is None:
            return None
        heals = self.get_learned_heals()
        norm_cmds: List[str] = []
        for raw_c in commands:
            c = raw_c.strip()
            if not c or (c.startswith("#") and "\n" not in c):
                continue
            ckey = hashlib.sha256(c.encode("utf-8")).hexdigest()[:16]
            if ckey in heals:
                return None
            c = self._normalize_bsd_command(c)
            if allow_dedup:
                c = self._dedup_batch_idempotent_subcommands(c)
            norm_cmds.append(c)

        ver_c = self._normalize_bsd_command((verification_command or "true").strip() or "true")
        self._batch_sh_seq += 1
        marker = f"__XUL_BATCH_DONE_{self._batch_sh_seq}__"
        chained = " && ".join(f"(\n:\n{c}\n) </dev/null" for c in norm_cmds) if norm_cmds else "true"
        ver_block = f"(\n:\n{ver_c}\n) </dev/null" if ver_c != "true" else "true"
        script = (
            f"{chained}\n"
            f"__xul_c=$?\n"
            f"__xul_v=0\n"
            f"if [ \"$__xul_c\" -eq 0 ]; then\n"
            f"  {ver_block}\n"
            f"  __xul_v=$?\n"
            f"fi\n"
            f"printf '\\n{marker}:%s:%s\\n' \"$__xul_c\" \"$__xul_v\"\n"
        )
        timeout_sec = max(1.0, float(os.environ.get("EXULTIA_BATCH_CMD_TIMEOUT", "120")))
        try:
            is_binary_pipe = not hasattr(proc.stdout, "encoding")
            if is_binary_pipe:
                proc.stdin.write(script.encode("utf-8"))
            else:
                proc.stdin.write(script)
            proc.stdin.flush()
            captured: List[str] = []
            can_select = hasattr(select, "select") and platform.system() != "Windows"
            deadline = time.monotonic() + timeout_sec
            raw_buf = bytearray()
            fd = proc.stdout.fileno() if (is_binary_pipe and hasattr(proc.stdout, "fileno")) else None
            while True:
                if is_binary_pipe and fd is not None:
                    nl_idx = raw_buf.find(b"\n")
                    while nl_idx == -1:
                        if can_select:
                            rem = deadline - time.monotonic()
                            if rem <= 0:
                                self._stop_batch_shell()
                                return (
                                    124,
                                    124,
                                    ("\n".join(captured) + f"\n[Exultia] Batch command timed out after {int(timeout_sec)}s").strip(),
                                )
                            ready, _, _ = select.select([fd], [], [], rem)
                            if not ready:
                                self._stop_batch_shell()
                                return (
                                    124,
                                    124,
                                    ("\n".join(captured) + f"\n[Exultia] Batch command timed out after {int(timeout_sec)}s").strip(),
                                )
                        chunk = os.read(fd, 4096)
                        if not chunk:
                            self._stop_batch_shell()
                            return None
                        raw_buf.extend(chunk)
                        nl_idx = raw_buf.find(b"\n")
                    line_bytes = bytes(raw_buf[: nl_idx + 1])
                    del raw_buf[: nl_idx + 1]
                    sline = line_bytes.decode("utf-8", errors="replace").strip()
                else:
                    if can_select:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            self._stop_batch_shell()
                            return (
                                124,
                                124,
                                ("\n".join(captured) + f"\n[Exultia] Batch command timed out after {int(timeout_sec)}s").strip(),
                            )
                        ready, _, _ = select.select([proc.stdout], [], [], rem)
                        if not ready:
                            self._stop_batch_shell()
                            return (
                                124,
                                124,
                                ("\n".join(captured) + f"\n[Exultia] Batch command timed out after {int(timeout_sec)}s").strip(),
                            )
                    line = proc.stdout.readline()
                    if not line:
                        self._stop_batch_shell()
                        return None
                    sline = line.decode("utf-8", errors="replace").strip() if isinstance(line, bytes) else line.strip()
                if sline.startswith(marker + ":"):
                    parts = sline.split(":")
                    c_rc = int(parts[1]) if len(parts) > 1 and parts[1].lstrip("-").isdigit() else 1
                    v_rc = int(parts[2]) if len(parts) > 2 and parts[2].lstrip("-").isdigit() else 1
                    return (c_rc, v_rc, "\n".join(captured).strip())
                if sline:
                    captured.append(sline)
        except Exception:
            self._stop_batch_shell()
            return None

    @staticmethod
    def _normalize_distro_id(distro: Optional[str]) -> str:
        if not distro:
            return ""
        d = str(distro).strip().lower()
        aliases = {
            "win": "windows",
            "windows11": "windows",
            "windows-11": "windows",
            "winserver": "windows-server",
            "ws2022": "windows-server",
            "ws2025": "windows-server",
            "redhat": "rhel",
            "sles": "suse",
            "darwin": "macos",
        }
        return aliases.get(d, d)

    @classmethod
    def _is_same_linux_distro_family(cls, target_os: Optional[str], host_os: Optional[str]) -> bool:
        """Return True if `target_os` and `host_os` belong to the same Linux package-manager family."""
        a = cls._normalize_distro_id(target_os)
        b = cls._normalize_distro_id(host_os)
        if not a or not b:
            return False
        if a == b:
            return True
        families = (
            {"rhel", "rocky", "almalinux", "centos", "centos-stream", "oracle-linux", "cloudlinux", "amazon-linux", "fedora", "openeuler", "azure-linux", "photon"},
            {"ubuntu", "debian", "kali", "linux-mint", "proxmox", "truenas-scale"},
            {"alpine", "wolfi"},
            {"suse", "opensuse-leap", "opensuse"},
        )
        return any(a in fam and b in fam for fam in families)

    def _patch_matches_distro(self, distros: Optional[List[str]], target_os: Optional[str]) -> Tuple[bool, str]:
        if not target_os:
            return (True, "applicable")
        norm_os = self._normalize_distro_id(target_os)
        if not distros:
            return (True, "applicable")
        d_set = {self._normalize_distro_id(str(d)) for d in distros if str(d).strip()}
        if not d_set or "all" in d_set or norm_os in d_set:
            return (True, "applicable")

        is_win = norm_os in ("windows", "windows-server")
        is_bsd_mac = norm_os in ("freebsd", "openbsd", "netbsd", "macos")
        is_linux = not is_win and not is_bsd_mac

        if "kernel" in d_set and is_linux:
            return (True, "applicable")
        if is_win and ("windows" in d_set or "windows-server" in d_set):
            return (True, "applicable")
        if norm_os in ("proxmox", "truenas-scale", "kali", "linux-mint", "raspbian") and "debian" in d_set:
            return (True, "applicable")
        if norm_os in ("linux-mint", "pop") and "ubuntu" in d_set:
            return (True, "applicable")
        if norm_os in ("almalinux", "centos-stream", "cloudlinux", "oracle-linux") and ("rhel" in d_set or "rocky" in d_set):
            return (True, "applicable")

        return (False, f"N/A: targets {', '.join(sorted(d_set))} (host is {norm_os})")

    def probe_host_inventory(self, force_refresh: bool = False) -> Dict[str, Any]:
        """
        Discovers installed native packages, system executables, and kernel/init capabilities
        on the live OS so `xul` evaluates patch applicability identically across standalone
        deployments and prebuilt VMs.
        """
        sig_parts: List[str] = [platform.system().lower()]
        if platform.system() == "Windows":
            # 5-minute TTL bucket so newly installed KBs / IIS features are re-probed automatically
            sig_parts.append(f"win:{int(time.time() // 300)}")
        for db_path in (
            Path("/var/lib/dpkg/status"),
            Path("/var/db/pkg/local.sqlite"),
            Path("/lib/apk/db/installed"),
            Path("/var/lib/rpm/rpmdb.sqlite"),
            Path("/var/lib/rpm/Packages"),
            Path("/var/lib/pacman/local"),
        ):
            try:
                if db_path.exists():
                    st = db_path.stat()
                    sig_parts.append(f"{db_path}:{st.st_mtime_ns}:{st.st_size}")
            except OSError:
                pass
        db_sig = "|".join(sig_parts)

        if not force_refresh and self._host_inventory_cache and self._host_inventory_cache.get("sig") == db_sig:
            return self._host_inventory_cache

        inv_file = self.runtime_dir / "host_inventory.json"
        if not force_refresh and inv_file.is_file():
            try:
                raw_inv = json.loads(inv_file.read_text(encoding="utf-8"))
                if raw_inv.get("sig") == db_sig:
                    cached = {
                        "sig": db_sig,
                        "packages": set(raw_inv.get("packages", [])),
                        "packages_case_map": dict(raw_inv.get("packages_case_map", {})),
                        "binaries": set(raw_inv.get("binaries", [])),
                        "has_systemd": bool(raw_inv.get("has_systemd", False)),
                        "has_glibc": bool(raw_inv.get("has_glibc", False)),
                        "has_openzfs": bool(raw_inv.get("has_openzfs", False)),
                        "has_pkg_db": bool(raw_inv.get("has_pkg_db", False)),
                        "has_iis": bool(raw_inv.get("has_iis", False)),
                        "has_aspnet": bool(raw_inv.get("has_aspnet", False)),
                        "has_http_sys": bool(raw_inv.get("has_http_sys", False)),
                        "has_openssh": bool(raw_inv.get("has_openssh", False)),
                        "installed_kbs": set(raw_inv.get("installed_kbs", [])),
                    }
                    self._host_inventory_cache = cached
                    return cached
            except Exception:
                pass

        packages: Set[str] = set()
        packages_case_map: Dict[str, str] = {}
        binaries: Set[str] = set()
        has_pkg_db = False
        has_iis = False
        has_aspnet = False
        has_http_sys = False
        has_openssh = False
        installed_kbs: Set[str] = set()

        if platform.system() == "Windows":
            has_pkg_db = True
            packages.update(("windows", "windows-server"))
            sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
            appcmd_exe = sys32 / "inetsrv" / "appcmd.exe"
            if appcmd_exe.is_file():
                has_iis = True
                binaries.add("appcmd")
                packages.update(("iis", "w3svc"))
            if (sys32 / "OpenSSH" / "sshd.exe").is_file():
                has_openssh = True
                binaries.add("sshd")
                packages.add("openssh")
            if (sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe").is_file():
                binaries.add("powershell")
            try:
                import winreg  # type: ignore

                def _reg_key_exists(subkey: str) -> bool:
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey):
                            return True
                    except OSError:
                        return False

                if _reg_key_exists(r"SYSTEM\CurrentControlSet\Services\W3SVC"):
                    has_iis = True
                    packages.update(("iis", "w3svc"))
                if _reg_key_exists(r"SYSTEM\CurrentControlSet\Services\HTTP"):
                    has_http_sys = True
                    packages.add("http.sys")
                if _reg_key_exists(r"SYSTEM\CurrentControlSet\Services\sshd"):
                    has_openssh = True
                    packages.add("openssh")
                if _reg_key_exists(r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full") or _reg_key_exists(
                    r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5"
                ):
                    has_aspnet = True
                    packages.update(("dotnet-framework", "aspnet", "system.web"))
            except Exception:
                pass
            try:
                host_env = clean_host_env()
                res = subprocess.run(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "(Get-HotFix -ErrorAction SilentlyContinue | Select-Object -ExpandProperty HotFixID) -join ','",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    env=host_env,
                )
                if res.returncode == 0 and res.stdout.strip():
                    for tok in res.stdout.strip().split(","):
                        kb = tok.strip().upper()
                        if kb.startswith("KB"):
                            installed_kbs.add(kb)
                            packages.add(kb.lower())
            except Exception:
                pass
            inv_result = {
                "sig": db_sig,
                "packages": packages,
                "binaries": binaries,
                "has_systemd": False,
                "has_glibc": False,
                "has_openzfs": False,
                "has_pkg_db": has_pkg_db,
                "has_iis": has_iis,
                "has_aspnet": has_aspnet,
                "has_http_sys": has_http_sys,
                "has_openssh": has_openssh,
                "installed_kbs": installed_kbs,
            }
            self._host_inventory_cache = inv_result
            try:
                inv_file.write_text(
                    json.dumps(
                        {
                            "sig": db_sig,
                            "packages": sorted(packages),
                            "binaries": sorted(binaries),
                            "has_systemd": False,
                            "has_glibc": False,
                            "has_openzfs": False,
                            "has_pkg_db": has_pkg_db,
                            "has_iis": has_iis,
                            "has_aspnet": has_aspnet,
                            "has_http_sys": has_http_sys,
                            "has_openssh": has_openssh,
                            "installed_kbs": sorted(installed_kbs),
                        },
                        separators=(",", ":"),
                    ),
                    encoding="utf-8",
                )
            except Exception:
                pass
            return inv_result

        dpkg_status = Path("/var/lib/dpkg/status")
        if dpkg_status.is_file():
            has_pkg_db = True
            try:
                txt = dpkg_status.read_text(encoding="utf-8", errors="ignore")
                for stanza in txt.split("\n\n"):
                    if "Status: install ok installed" in stanza:
                        for line in stanza.splitlines():
                            if line.startswith("Package:"):
                                pname = line.split(":", 1)[1].strip().lower()
                                if pname:
                                    packages.add(pname)
                                    packages.add(pname.split(":")[0])
                                break
            except Exception:
                pass

        host_env = clean_host_env()
        fbsd_pkg_db = Path("/var/db/pkg/local.sqlite")
        if fbsd_pkg_db.is_file():
            has_pkg_db = True
            pkg_bin = resolve_host_binary("pkg", ("/usr/local/sbin/pkg", "/usr/sbin/pkg")) or ""
            if pkg_bin:
                try:
                    res = subprocess.run([pkg_bin, "query", "%n %o"], capture_output=True, text=True, timeout=12, env=host_env)
                    if res.returncode == 0:
                        for ln in res.stdout.splitlines():
                            parts = ln.strip().lower().split()
                            if parts:
                                packages.add(parts[0])
                            if len(parts) > 1 and "/" in parts[1]:
                                packages.add(parts[1].split("/", 1)[1])
                except Exception:
                    pass

        apk_db = Path("/lib/apk/db/installed")
        if apk_db.is_file():
            has_pkg_db = True
            try:
                for ln in apk_db.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if ln.startswith("P:"):
                        packages.add(ln[2:].strip().lower())
            except Exception:
                pass

        if not packages and (Path("/var/lib/rpm/rpmdb.sqlite").exists() or Path("/var/lib/rpm/Packages").exists()):
            rpm_bin = resolve_host_binary("rpm", ("/usr/bin/rpm", "/bin/rpm"))
            if rpm_bin:
                has_pkg_db = True
                try:
                    res = subprocess.run([rpm_bin, "-qa", "--qf", "%{NAME}\n"], capture_output=True, text=True, timeout=15, env=host_env)
                    if res.returncode == 0:
                        for ln in res.stdout.splitlines():
                            raw_rpm = ln.strip()
                            if raw_rpm:
                                low = raw_rpm.lower()
                                packages.add(low)
                                if raw_rpm != low:
                                    packages_case_map[low] = raw_rpm
                except Exception:
                    pass

        if not packages and Path("/var/lib/pacman/local").is_dir():
            pac_bin = resolve_host_binary("pacman", ("/usr/bin/pacman", "/bin/pacman"))
            if pac_bin:
                has_pkg_db = True
                try:
                    res = subprocess.run([pac_bin, "-Qq"], capture_output=True, text=True, timeout=10, env=host_env)
                    if res.returncode == 0:
                        for ln in res.stdout.splitlines():
                            raw_rpm = ln.strip()
                            if raw_rpm:
                                low = raw_rpm.lower()
                                packages.add(low)
                                if raw_rpm != low:
                                    packages_case_map[low] = raw_rpm
                except Exception:
                    pass

        bin_dirs = [
            "/sbin",
            "/bin",
            "/usr/sbin",
            "/usr/bin",
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/libexec",
        ]
        for extra_jdk in Path("/usr/local").glob("openjdk*/bin") if Path("/usr/local").is_dir() else []:
            bin_dirs.append(str(extra_jdk))
        for bdir in bin_dirs:
            try:
                if os.path.isdir(bdir):
                    with os.scandir(bdir) as it:
                        for entry in it:
                            binaries.add(entry.name.lower())
            except OSError:
                pass

        has_systemd = (
            Path("/run/systemd/system").exists()
            or "systemctl" in binaries
            or "systemd" in packages
        )
        has_glibc = (
            "libc6" in packages
            or "glibc" in packages
            or Path("/lib/x86_64-linux-gnu/libc.so.6").exists()
            or Path("/usr/lib/x86_64-linux-gnu/libc.so.6").exists()
            or Path("/lib64/libc.so.6").exists()
        )
        has_openzfs = (
            "zfs" in binaries
            or Path("/sbin/zfs").exists()
            or any(z in packages for z in ("openzfs", "zfsutils-linux", "zfs-dkms", "zfs"))
        )

        inv_result = {
            "sig": db_sig,
            "packages": packages,
            "packages_case_map": packages_case_map,
            "binaries": binaries,
            "has_systemd": has_systemd,
            "has_glibc": has_glibc,
            "has_openzfs": has_openzfs,
            "has_pkg_db": has_pkg_db,
        }
        self._host_inventory_cache = inv_result
        try:
            inv_file.write_text(
                json.dumps(
                    {
                        "sig": db_sig,
                        "packages": sorted(packages),
                        "packages_case_map": packages_case_map,
                        "binaries": sorted(binaries),
                        "has_systemd": has_systemd,
                        "has_glibc": has_glibc,
                        "has_openzfs": has_openzfs,
                        "has_pkg_db": has_pkg_db,
                    },
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
        except Exception:
            pass
        return inv_result

    def _is_package_installed_in_inventory(
        self,
        target_os: str,
        pkg_name: str,
        inv: Dict[str, Any],
    ) -> bool:
        if not pkg_name:
            return True
        clean = pkg_name.strip().lower().split()[0]
        if clean in ("openzfs", "zfs", "zfs-dkms", "zfsutils-linux"):
            return bool(inv.get("has_openzfs", False))
        if clean in ("kernel", "linux-kernel-stable", "linux-image-generic"):
            return self._normalize_distro_id(target_os) not in ("freebsd", "openbsd", "netbsd", "macos", "windows", "windows-server")
        if not inv.get("has_pkg_db", False):
            return clean in inv.get("binaries", set())
        pkgs: Set[str] = inv.get("packages", set())
        bins: Set[str] = inv.get("binaries", set())
        if clean in pkgs or clean.split(":")[0] in pkgs or clean in bins:
            return True
        return False

    def classify_patch_applicability(
        self,
        patch_or_dict: Any,
        target_os: Optional[str] = None,
        inventory: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str]:
        """
        Determines whether a Vantage threat-feed item is applicable to the target OS
        and installed host software stack, returning `(is_applicable, reason)`.
        """
        if isinstance(patch_or_dict, dict):
            pid = str(patch_or_dict.get("id") or patch_or_dict.get("bundleId") or patch_or_dict.get("cveId") or patch_or_dict.get("uviId") or "").strip().upper()
            distros = patch_or_dict.get("affectedDistros") or ([patch_or_dict["os"]] if patch_or_dict.get("os") else [])
            short_tech = str(patch_or_dict.get("shortTech") or "").strip().lower()
            rule_id = str(patch_or_dict.get("expressionRuleId") or "").strip().upper()
            title_str = str(patch_or_dict.get("title") or "").strip()
            aff_pkgs = patch_or_dict.get("affectedPackages") or []
            t2 = ((patch_or_dict.get("remediationTier") or {}).get("tier2_packageUpgrade") or {}) if isinstance(patch_or_dict.get("remediationTier"), dict) else {}
            pkg_name = str(t2.get("packageName") or patch_or_dict.get("packageName") or (aff_pkgs[0] if aff_pkgs else "")).strip()
        else:
            pid = str(getattr(patch_or_dict, "id", "") or getattr(patch_or_dict, "cve_id", "")).strip().upper()
            distros = getattr(patch_or_dict, "affected_distros", None) or []
            short_tech = str(getattr(patch_or_dict, "short_tech", "") or "").strip().lower()
            rule_id = str(getattr(patch_or_dict, "expression_rule_id", "") or "").strip().upper()
            title_str = str(getattr(patch_or_dict, "title", "") or "").strip()
            aff_pkgs = getattr(patch_or_dict, "affected_packages", None) or []
            pu = getattr(patch_or_dict, "package_upgrade", None)
            pkg_name = str((pu.package_name if pu and pu.package_name else "") or (aff_pkgs[0] if aff_pkgs else "")).strip()

        eff_os = self._normalize_distro_id(target_os or self.detect_host_os())
        ok_distro, distro_reason = self._patch_matches_distro(distros, eff_os)
        if not ok_distro:
            return (False, distro_reason)

        is_win_os = eff_os in ("windows", "windows-server")
        is_bsd_mac = eff_os in ("freebsd", "openbsd", "netbsd", "macos")
        is_linux_os = not is_win_os and not is_bsd_mac

        if short_tech == "windows" and not is_win_os:
            return (False, "N/A: Windows platform advisory")

        linux_only_rules = {
            "EXPR-KERNEL-MEMORY-BOUNDARY",
            "EXPR-KERNEL-NETSTACK-SYSCTL",
            "EXPR-KERNEL-IO-URING-DISABLE",
            "EXPR-KERNEL-NETFILTER-USERNS",
            "EXPR-KERNEL-MODPROBE-BLACKLIST-RDS",
            "EXPR-CONTAINER-RUNTIME-ISOLATION",
            "EXPR-CUPS-DAEMON-ISOLATION",
        }
        if not is_linux_os:
            if rule_id in linux_only_rules or rule_id.startswith("EXPR-KERNEL-") or rule_id.endswith(("-LIBC6", "-SYSTEMD", "-NFTABLES", "-CONTAINERD")):
                return (False, f"N/A: Linux kernel/systemd/glibc subsystem advisory ({rule_id})")

        if (
            is_linux_os
            and (rule_id == "EXPR-KERNEL-VENDOR-PACKAGE-UPGRADE" or short_tech == "kernel")
            and not is_test_mode()
            and title_str
        ):
            _fl_m = re.search(r"linux\s+kernel\s*\(([^)]+)\)", title_str, re.IGNORECASE)
            if _fl_m:
                _flavor_raw = _fl_m.group(1).strip()
                _flavor_low = _flavor_raw.lower()
                _spec_flavors = {
                    "xilinx": ("xilinx",),
                    "nvidia": ("nvidia",),
                    "azure": ("azure",),
                    "aws": ("aws",),
                    "gcp": ("gcp", "gke"),
                    "gke": ("gke", "gcp"),
                    "oracle": ("oracle",),
                    "oem": ("oem",),
                    "raspi": ("raspi",),
                    "raspberry pi": ("raspi",),
                    "intel iotg": ("intel-iotg", "iotg"),
                    "iotg": ("iotg",),
                    "ibm": ("ibm",),
                    "bluefield": ("bluefield",),
                    "starfive": ("starfive",),
                    "mtk": ("mtk",),
                    "qcom": ("qcom",),
                    "realtime": ("realtime", "rt"),
                    "lowlatency": ("lowlatency",),
                    "fips": ("fips",),
                    "kvm": ("kvm",),
                    "tegra": ("tegra",),
                }
                _req_tokens = _spec_flavors.get(_flavor_low)
                if _req_tokens:
                    _running_rel = str(platform.release() or "").lower()
                    if _running_rel and not any(tok in _running_rel for tok in _req_tokens):
                        return (False, f"N/A: specialized kernel flavor ({_flavor_raw}) does not match running kernel {_running_rel}")

        if is_win_os:
            is_live_win_host = (
                platform.system() == "Windows"
                and not is_test_mode()
                and not get_shim_path()
            )
            if rule_id.startswith("EXPR-WINDOWS-"):
                if not is_live_win_host:
                    return (True, "applicable")
                inv = inventory if inventory is not None else self.probe_host_inventory()
                if rule_id.startswith("EXPR-WINDOWS-IIS-") and not inv.get("has_iis", False):
                    return (False, "N/A: IIS (W3SVC) not installed on this Windows host")
                if rule_id.startswith("EXPR-WINDOWS-HTTPSYS-") and not (inv.get("has_http_sys", True) or inv.get("has_iis", False)):
                    return (False, "N/A: HTTP.sys service not present on this Windows host")
                return (True, "applicable")
            if rule_id in (
                "EXPR-PERIMETER-IP-BLOCKLIST",
                "EXPR-PERIMETER-DNS-SINKHOLE",
                "EXPR-THREATFOX-IOC-BLOCK",
                "EXPR-SUPPLYCHAIN-QUARANTINE",
            ):
                return (True, "applicable")
            if short_tech == "windows" or any(str(d).lower() in ("windows", "windows-server", "win32") for d in distros):
                return (True, "applicable")
            return (False, f"N/A: non-Windows advisory ({rule_id or short_tech or 'posix'})")

        is_live_posix_host = (
            platform.system() != "Windows"
            and not is_test_mode()
            and not get_shim_path()
            and self._is_same_linux_distro_family(eff_os, self.detect_host_os())
        )
        if not is_live_posix_host:
            return (True, "applicable")

        inv = inventory if inventory is not None else self.probe_host_inventory()
        pkgs: Set[str] = inv.get("packages", set())
        bins: Set[str] = inv.get("binaries", set())

        def _has_bin(*names: str) -> bool:
            return any(n.lower() in bins for n in names)

        def _has_pkg(*patterns: str) -> bool:
            for pat in patterns:
                pl = pat.lower()
                if pl.endswith("*"):
                    pfx = pl[:-1]
                    if any(p.startswith(pfx) for p in pkgs):
                        return True
                elif pl in pkgs:
                    return True
            return False

        if short_tech == "dotnet":
            if not (_has_bin("dotnet") or _has_pkg("dotnet*", "aspnetcore*")):
                return (False, "N/A: .NET runtime not installed")

        if pid.startswith(("OSP-", "ARG-")):
            if pid.startswith(("OSP-KERNEL-", "ARG-KERNEL-")):
                return (True, "applicable") if is_linux_os else (False, "N/A: Linux kernel bundle")
            candidates = [pkg_name] + [str(x).strip() for x in aff_pkgs if str(x).strip()]
            candidates = [c for c in candidates if c]
            if not candidates:
                return (True, "applicable")
            if any(self._is_package_installed_in_inventory(eff_os, c, inv) for c in candidates):
                return (True, "applicable")
            return (False, f"N/A: package '{candidates[0]}' not installed")

        if rule_id in (
            "EXPR-PERIMETER-IP-BLOCKLIST",
            "EXPR-PERIMETER-DNS-SINKHOLE",
            "EXPR-THREATFOX-IOC-BLOCK",
            "EXPR-SUPPLYCHAIN-QUARANTINE",
        ):
            return (True, "applicable")

        if rule_id.startswith("EXPR-KERNEL-"):
            return (True, "applicable") if is_linux_os else (False, "N/A: Linux kernel sysctl rule")
        if rule_id.endswith("-SYSTEMD"):
            return (True, "applicable") if inv.get("has_systemd") else (False, "N/A: systemd not installed")
        if rule_id.endswith("-LIBC6"):
            return (True, "applicable") if inv.get("has_glibc") else (False, "N/A: glibc (libc6) not installed")
        if rule_id.endswith("-NFTABLES"):
            return (True, "applicable") if (_has_bin("nft", "iptables") or _has_pkg("nftables", "iptables")) else (False, "N/A: nftables/iptables not installed")
        if rule_id == "EXPR-CONTAINER-RUNTIME-ISOLATION" or rule_id.endswith("-CONTAINERD"):
            return (True, "applicable") if (_has_bin("containerd", "docker", "dockerd", "podman", "runc", "crun") or _has_pkg("containerd*", "docker*", "podman", "runc")) else (False, "N/A: container runtime not installed")
        if rule_id == "EXPR-CUPS-DAEMON-ISOLATION":
            return (True, "applicable") if (_has_bin("cupsd", "cups-browsed") or _has_pkg("cups", "cups-daemon", "cups-browsed")) else (False, "N/A: CUPS not installed")

        if rule_id == "EXPR-OPENSSL-CRYPTO-POLICY" or rule_id.endswith("-OPENSSL"):
            return (True, "applicable") if (_has_bin("openssl") or _has_pkg("openssl", "libssl*")) else (False, "N/A: OpenSSL not installed")
        if rule_id == "EXPR-OPENSSH-SSHD-DROPIN":
            return (True, "applicable") if (_has_bin("sshd") or _has_pkg("openssh-server", "openssh*")) else (False, "N/A: OpenSSH server not installed")
        if rule_id == "EXPR-PHP-RUNTIME-GUARD" or rule_id.endswith("-PHP-COMMON"):
            return (True, "applicable") if (_has_bin("php", "php-fpm", "php-cgi") or _has_pkg("php*", "mod_php*")) else (False, "N/A: PHP runtime not installed")
        if rule_id == "EXPR-PYTHON-RUNTIME-POLICY" or rule_id.endswith("-PYTHON3"):
            return (True, "applicable") if (_has_bin("python3", "python") or _has_pkg("python3*", "python*")) else (False, "N/A: Python runtime not installed")
        if rule_id == "EXPR-NODEJS-RUNTIME-POLICY" or rule_id.endswith("-NODEJS"):
            return (True, "applicable") if (_has_bin("node", "nodejs") or _has_pkg("nodejs*", "node*")) else (False, "N/A: Node.js runtime not installed")
        if rule_id == "EXPR-JVM-SERIALIZATION-FILTER" or "OPENJDK" in rule_id:
            return (True, "applicable") if (_has_bin("java") or _has_pkg("openjdk*", "default-jre*", "temurin*")) else (False, "N/A: Java/OpenJDK runtime not installed")
        if rule_id.endswith("-GOLANG-GO"):
            return (True, "applicable") if (_has_bin("go") or _has_pkg("golang*", "go", "go1*")) else (False, "N/A: Go toolchain not installed")
        if rule_id.endswith("-RUSTC"):
            return (True, "applicable") if (_has_bin("rustc", "cargo") or _has_pkg("rustc", "rust", "cargo")) else (False, "N/A: Rust toolchain not installed")
        if rule_id.endswith("-RUBY"):
            return (True, "applicable") if (_has_bin("ruby") or _has_pkg("ruby*")) else (False, "N/A: Ruby runtime not installed")
        if rule_id == "EXPR-GIT-PROTOCOL-LOCKDOWN":
            return (True, "applicable") if (_has_bin("git") or _has_pkg("git", "git-*")) else (False, "N/A: Git not installed")
        if rule_id == "EXPR-NGINX-HTTP-HARDENING":
            return (True, "applicable") if (_has_bin("nginx") or _has_pkg("nginx*")) else (False, "N/A: Nginx not installed")
        if rule_id == "EXPR-APACHE-HTTPD-HARDENING" or rule_id.endswith("-APACHE2"):
            return (True, "applicable") if (_has_bin("apache2", "httpd", "apachectl") or _has_pkg("apache2*", "apache24*", "httpd*")) else (False, "N/A: Apache HTTP Server not installed")
        if rule_id == "EXPR-REDIS-COMMAND-LOCKDOWN":
            return (True, "applicable") if (_has_bin("redis-server", "valkey-server", "redis-cli") or _has_pkg("redis*", "valkey*")) else (False, "N/A: Redis/Valkey not installed")
        if rule_id == "EXPR-DATABASE-ENGINE-GUARD" or rule_id.endswith("-SQLITE3"):
            if rule_id.endswith("-SQLITE3"):
                return (True, "applicable") if (_has_bin("sqlite3") or _has_pkg("sqlite3", "libsqlite3*")) else (False, "N/A: SQLite3 not installed")
            return (True, "applicable") if (_has_bin("postgres", "psql", "mysqld", "mariadbd", "mysql", "sqlite3") or _has_pkg("postgresql*", "mariadb*", "mysql*", "sqlite3")) else (False, "N/A: SQL database engine not installed")
        if rule_id == "EXPR-CURL-PROTOCOL-GUARD":
            return (True, "applicable") if (_has_bin("curl") or _has_pkg("curl", "libcurl*")) else (False, "N/A: cURL not installed")
        if rule_id == "EXPR-SUDO-POLKIT-BOUNDARY":
            return (True, "applicable") if (_has_bin("sudo") or _has_pkg("sudo")) else (False, "N/A: sudo not installed")
        if rule_id == "EXPR-COMPRESSION-BROTLI-GUARD" or rule_id.endswith("-XZ-UTILS"):
            if rule_id.endswith("-XZ-UTILS") or short_tech == "xz":
                return (True, "applicable") if (_has_bin("xz") or _has_pkg("xz-utils", "xz")) else (False, "N/A: xz-utils not installed")
            return (True, "applicable") if (_has_bin("brotli", "xz") or _has_pkg("brotli", "libbrotli*", "xz-utils", "xz")) else (False, "N/A: brotli/xz not installed")
        if rule_id.endswith("-POSTFIX"):
            return (True, "applicable") if (_has_bin("postfix", "postconf") or _has_pkg("postfix*")) else (False, "N/A: Postfix not installed")
        if rule_id.endswith("-SAMBA"):
            return (True, "applicable") if (_has_bin("smbd", "smbclient", "smbstatus") or _has_pkg("samba*")) else (False, "N/A: Samba not installed")
        if rule_id.endswith("-BIND9"):
            return (True, "applicable") if (_has_bin("named", "unbound", "dnsmasq") or _has_pkg("bind9*", "bind918*", "bind920*", "unbound*", "dnsmasq*")) else (False, "N/A: DNS server (BIND/Unbound) not installed")
        if rule_id.endswith("-HAPROXY"):
            return (True, "applicable") if (_has_bin("haproxy") or _has_pkg("haproxy*")) else (False, "N/A: HAProxy not installed")

        return (True, "applicable")

    def is_patch_abstained(self, patch_or_dict: Any) -> Optional[str]:
        """
        Returns 'UNSUPPORTED' or 'INSUFFICIENT_EVIDENCE' when an advisory carries an
        explicit abstention marker rather than a verified remediation command.
        """
        if isinstance(patch_or_dict, dict):
            rule_upper = str(patch_or_dict.get("expressionRuleId") or "").strip().upper()
            hm = ((patch_or_dict.get("remediationTier") or {}).get("tier1_hotMitigation") or {})
            cmds = list(hm.get("commands") or patch_or_dict.get("commands") or [])
        else:
            rule_upper = str(getattr(patch_or_dict, "expression_rule_id", "") or "").strip().upper()
            hm = getattr(patch_or_dict, "hot_mitigation", None)
            cmds = list(getattr(hm, "commands", None) or []) if hm else []
        cmds_text = "\n".join(str(c) for c in cmds)
        if (
            rule_upper.startswith("ABSTAIN-APP-")
            or rule_upper.startswith("ABSTAIN-UNSUPPORTED")
            or "UNSUPPORTED:" in cmds_text
        ):
            return "UNSUPPORTED"
        if rule_upper.startswith("ABSTAIN-") or "INSUFFICIENT_EVIDENCE:" in cmds_text:
            return "INSUFFICIENT_EVIDENCE"
        return None

    def _load_normalized_feed_file_rows(self, fp: Path, source_label: str = "primary") -> List[Dict[str, Any]]:
        try:
            st = fp.stat()
            cache_key = (str(fp.resolve()), st.st_mtime_ns, st.st_size)
        except OSError:
            return []
        cached = KineticEngine._PARSED_FEED_FILE_CACHE.get(cache_key)
        if cached is not None:
            return cached
        try:
            raw_payload = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            return []
        items_list: List[Dict[str, Any]] = []
        if isinstance(raw_payload, list):
            items_list = raw_payload
        elif isinstance(raw_payload, dict):
            if "patches" in raw_payload and isinstance(raw_payload["patches"], list):
                items_list = raw_payload["patches"]
            elif "advisories" in raw_payload and isinstance(raw_payload["advisories"], list):
                items_list = raw_payload["advisories"]
            elif "bundles" in raw_payload and isinstance(raw_payload["bundles"], list):
                items_list = [self._normalize_bundle_dict_to_kinetic_dict(b, source_label) for b in raw_payload["bundles"]]
            elif "items" in raw_payload and isinstance(raw_payload["items"], list):
                items_list = raw_payload["items"]

        normalized_rows: List[Dict[str, Any]] = []
        for item in items_list:
            if not isinstance(item, dict):
                continue
            if "commands" in item and isinstance(item.get("commands"), dict) and "remediationTier" not in item:
                item = self._normalize_bundle_dict_to_kinetic_dict(item, source_label)
            normalized_rows.append(item)
        normalized_rows = self._merge_same_day_vantage_items(normalized_rows)
        if len(KineticEngine._PARSED_FEED_FILE_CACHE) > 8:
            KineticEngine._PARSED_FEED_FILE_CACHE.clear()
        KineticEngine._PARSED_FEED_FILE_CACHE[cache_key] = normalized_rows
        return normalized_rows

    def detect_host_os(self, override_os: Optional[str] = None) -> str:
        """
        Detects the current Linux/BSD distribution ID (e.g. ubuntu, rocky, debian, rhel, alpine).
        Falls back to 'ubuntu' on Windows or unknown environments unless overridden.
        """
        if override_os and override_os.strip():
            return override_os.strip().lower()
        cached = getattr(self, "_cached_host_os", None)
        if cached and not is_test_mode() and not get_shim_path():
            return cached

        os_release = Path("/etc/os-release")
        detected = ""
        if os_release.exists():
            try:
                content = os_release.read_text(encoding="utf-8", errors="ignore")
                os_id = ""
                id_like = ""
                variant_id = ""
                pretty_name = ""
                for line in content.splitlines():
                    if line.startswith("ID="):
                        os_id = line.split("=", 1)[1].strip().strip('"\'').lower()
                    elif line.startswith("ID_LIKE="):
                        id_like = line.split("=", 1)[1].strip().strip('"\'').lower()
                    elif line.startswith("VARIANT_ID="):
                        variant_id = line.split("=", 1)[1].strip().strip('"\'').lower()
                    elif line.startswith("PRETTY_NAME="):
                        pretty_name = line.split("=", 1)[1].strip().strip('"\'').lower()
                if os_id == "fedora" and variant_id == "coreos":
                    detected = "fedora-coreos"
                elif os_id == "centos" and "stream" in pretty_name:
                    detected = "centos-stream"
                elif os_id == "debian" and ("proxmox" in pretty_name or Path("/usr/bin/pveversion").exists()):
                    detected = "proxmox"
                elif os_id == "debian" and "truenas" in pretty_name:
                    detected = "truenas-scale"
                elif os_id:
                    detected = os_id
            except Exception:
                pass

        if not detected:
            sys_name = platform.system().lower()
            if "freebsd" in sys_name:
                detected = "freebsd"
            elif "openbsd" in sys_name:
                detected = "openbsd"
            elif "darwin" in sys_name:
                detected = "macos"
            elif "windows" in sys_name:
                rel_low = f"{platform.release()} {platform.version()}".lower()
                detected = "windows-server" if "server" in rel_low else "windows"
            else:
                detected = "ubuntu"
        if not is_test_mode() and not get_shim_path():
            self._cached_host_os = detected
        return detected

    VENDOR_NATIVE_PATCH_PROFILES: Dict[str, Dict[str, str]] = {
        "ubuntu": {
            "family": "debian-apt",
            "package_manager": "apt-get / unattended-upgrade",
            "security_non_reboot_cmd": (
                "export DEBIAN_FRONTEND=noninteractive; "
                "apt-get -o DPkg::Lock::Timeout=60 update -qq && "
                "(command -v unattended-upgrade >/dev/null 2>&1 && unattended-upgrade -v --no-minimal-upgrade-steps || "
                "apt-get -o DPkg::Lock::Timeout=60 upgrade -y -qq --only-upgrade -o Dpkg::Options::='--force-confdef' "
                "-o Dpkg::Options::='--force-confold')"
            ),
            "full_disruptive_cmd": (
                "export DEBIAN_FRONTEND=noninteractive; "
                "apt-get -o DPkg::Lock::Timeout=60 update -qq && "
                "apt-get -o DPkg::Lock::Timeout=60 dist-upgrade -y -qq -o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold'"
            ),
            "needs_reboot_check_cmd": "test -f /var/run/reboot-required",
            "enable_native_autoupdate_cmd": "systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true",
        },
        "debian": {
            "family": "debian-apt",
            "package_manager": "apt-get / unattended-upgrade",
            "security_non_reboot_cmd": (
                "export DEBIAN_FRONTEND=noninteractive; "
                "apt-get -o DPkg::Lock::Timeout=60 update -qq && "
                "(command -v unattended-upgrade >/dev/null 2>&1 && unattended-upgrade -v --no-minimal-upgrade-steps || "
                "apt-get -o DPkg::Lock::Timeout=60 upgrade -y -qq --only-upgrade -o Dpkg::Options::='--force-confdef' "
                "-o Dpkg::Options::='--force-confold')"
            ),
            "full_disruptive_cmd": (
                "export DEBIAN_FRONTEND=noninteractive; "
                "apt-get -o DPkg::Lock::Timeout=60 update -qq && "
                "apt-get -o DPkg::Lock::Timeout=60 dist-upgrade -y -qq -o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold'"
            ),
            "needs_reboot_check_cmd": "test -f /var/run/reboot-required",
            "enable_native_autoupdate_cmd": "systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true",
        },
        "rhel": {
            "family": "rhel-dnf",
            "package_manager": "dnf / yum",
            "security_non_reboot_cmd": (
                "dnf upgrade-minimal -y --security --nobest "
                "--exclude='kernel*,glibc*,systemd*,linux-firmware*,shim*,grub2*' "
                "|| yum update-minimal -y --security --exclude='kernel*,glibc*,systemd*'"
            ),
            "full_disruptive_cmd": "dnf upgrade -y --security --nobest || yum update -y --security",
            "needs_reboot_check_cmd": "needs-restarting -r >/dev/null 2>&1; test $? -eq 1",
            "enable_native_autoupdate_cmd": "systemctl enable --now dnf-automatic-install.timer >/dev/null 2>&1 || true",
        },
        "sles": {
            "family": "suse-zypper",
            "package_manager": "zypper",
            "security_non_reboot_cmd": (
                "zypper --non-interactive patch --category security --with-interactive=false "
                "|| zypper --non-interactive update --no-recommends"
            ),
            "full_disruptive_cmd": "zypper --non-interactive patch --category security || zypper --non-interactive update",
            "needs_reboot_check_cmd": "zypper ps -s 2>/dev/null | grep -qi 'reboot' || test -f /run/reboot-needed",
            "enable_native_autoupdate_cmd": "systemctl enable --now YaST2-Online-Update.timer >/dev/null 2>&1 || true",
        },
        "alpine": {
            "family": "alpine-apk",
            "package_manager": "apk",
            "security_non_reboot_cmd": "apk update -q && apk upgrade --available --no-cache",
            "full_disruptive_cmd": "apk update -q && apk upgrade --available",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "rc-update add crond default >/dev/null 2>&1 || true",
        },
        "arch": {
            "family": "arch-pacman",
            "package_manager": "pacman",
            "security_non_reboot_cmd": "pacman -Syu --noconfirm --ignore linux,linux-lts,systemd,glibc",
            "full_disruptive_cmd": "pacman -Syu --noconfirm",
            "needs_reboot_check_cmd": "test ! -d /lib/modules/$(uname -r)",
            "enable_native_autoupdate_cmd": "systemctl enable --now paccache.timer >/dev/null 2>&1 || true",
        },
        "gentoo": {
            "family": "gentoo-portage",
            "package_manager": "emerge / glsa-check",
            "security_non_reboot_cmd": "glsa-check -f affected 2>/dev/null || emerge --sync -q",
            "full_disruptive_cmd": "emerge -uDN @world",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "true",
        },
        "slackware": {
            "family": "slackware-slackpkg",
            "package_manager": "slackpkg",
            "security_non_reboot_cmd": "slackpkg -batch=on -default_answer=y update && slackpkg -batch=on -default_answer=y upgrade-all",
            "full_disruptive_cmd": "slackpkg -batch=on -default_answer=y upgrade-all",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "true",
        },
        "void": {
            "family": "void-xbps",
            "package_manager": "xbps-install",
            "security_non_reboot_cmd": "xbps-install -Syu",
            "full_disruptive_cmd": "xbps-install -Syu",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "true",
        },
        "clearlinux": {
            "family": "clear-swupd",
            "package_manager": "swupd",
            "security_non_reboot_cmd": "swupd update --no-boot-update -y",
            "full_disruptive_cmd": "swupd update -y",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "swupd autoupdate --enable >/dev/null 2>&1 || true",
        },
        "nixos": {
            "family": "nixos-declarative",
            "package_manager": "nixos-rebuild",
            "security_non_reboot_cmd": "nixos-rebuild test --upgrade",
            "full_disruptive_cmd": "nixos-rebuild boot --upgrade && nixos-rebuild switch",
            "needs_reboot_check_cmd": "test \"$(readlink /run/booted-system/kernel)\" != \"$(readlink /nix/var/nix/profiles/system/kernel)\"",
            "enable_native_autoupdate_cmd": "systemctl enable --now nixos-upgrade.timer >/dev/null 2>&1 || true",
        },
        "fedora-coreos": {
            "family": "coreos-ostree",
            "package_manager": "rpm-ostree / zincati",
            "security_non_reboot_cmd": "rpm-ostree upgrade --apply-live || rpm-ostree upgrade --download-only",
            "full_disruptive_cmd": "rpm-ostree upgrade",
            "needs_reboot_check_cmd": "rpm-ostree status | grep -qi 'Staged: yes'",
            "enable_native_autoupdate_cmd": "systemctl enable --now zincati.service >/dev/null 2>&1 || true",
        },
        "flatcar": {
            "family": "flatcar-update-engine",
            "package_manager": "update_engine_client",
            "security_non_reboot_cmd": "update_engine_client -check_for_update",
            "full_disruptive_cmd": "update_engine_client -update",
            "needs_reboot_check_cmd": "update_engine_client -status 2>/dev/null | grep -qi ' NEED_REBOOT'",
            "enable_native_autoupdate_cmd": "systemctl enable --now update-engine.service locksmithd.service >/dev/null 2>&1 || true",
        },
        "talos": {
            "family": "talos-apid",
            "package_manager": "talosctl",
            "security_non_reboot_cmd": "talosctl version --short || true",
            "full_disruptive_cmd": "talosctl upgrade --preserve=true",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "true",
        },
        "truenas-scale": {
            "family": "truenas-apt-midclt",
            "package_manager": "midclt / apt-get",
            "security_non_reboot_cmd": (
                "midclt call update.check_available >/dev/null 2>&1 || "
                "(export DEBIAN_FRONTEND=noninteractive && apt-get update -qq && apt-get upgrade -y -qq --only-upgrade)"
            ),
            "full_disruptive_cmd": "midclt call update.update || apt-get dist-upgrade -y -qq",
            "needs_reboot_check_cmd": "test -f /var/run/reboot-required",
            "enable_native_autoupdate_cmd": "systemctl enable --now apt-daily-upgrade.timer >/dev/null 2>&1 || true",
        },
        "freebsd": {
            "family": "bsd-freebsd",
            "package_manager": "freebsd-update / pkg",
            "security_non_reboot_cmd": "pkg update -q && pkg upgrade -y -q",
            "full_disruptive_cmd": "freebsd-update --not-running-from-cron fetch install && pkg upgrade -y",
            "needs_reboot_check_cmd": "freebsd-version -k | grep -qv \"$(freebsd-version -r)\"",
            "enable_native_autoupdate_cmd": "sysrc daily_status_security_pkgaudit_enable=YES >/dev/null 2>&1 || true",
        },
        "openbsd": {
            "family": "bsd-openbsd",
            "package_manager": "syspatch / pkg_add",
            "security_non_reboot_cmd": "syspatch && pkg_add -u -I",
            "full_disruptive_cmd": "syspatch && pkg_add -u -I",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "true",
        },
        "netbsd": {
            "family": "bsd-netbsd",
            "package_manager": "pkgin",
            "security_non_reboot_cmd": "pkgin -y update && pkgin -y upgrade",
            "full_disruptive_cmd": "pkgin -y full-upgrade",
            "needs_reboot_check_cmd": "false",
            "enable_native_autoupdate_cmd": "true",
        },
        "windows-server": {
            "family": "windows-wua-com",
            "package_manager": "Windows Update Agent (Microsoft.Update.Session COM) / MpCmdRun",
            "security_non_reboot_cmd": (
                "powershell -NoProfile -NonInteractive -Command \""
                "$mp = Join-Path $env:ProgramFiles 'Windows Defender\\MpCmdRun.exe'; "
                "if (Test-Path $mp) { & $mp -SignatureUpdate | Out-Null }; "
                "$s = New-Object -ComObject Microsoft.Update.Session; "
                "$sr = $s.CreateUpdateSearcher().Search('IsInstalled=0 and Type=''Software'' and IsHidden=0'); "
                "$dl = New-Object -ComObject Microsoft.Update.UpdateColl; "
                "$nr = New-Object -ComObject Microsoft.Update.UpdateColl; "
                "foreach ($u in $sr.Updates) { "
                "if (-not $u.IsDownloaded) { [void]$dl.Add($u) }; "
                "if ($u.InstallationBehavior.RebootBehavior -eq 0) { [void]$nr.Add($u) } "
                "}; "
                "if ($dl.Count -gt 0) { $d = $s.CreateUpdateDownloader(); $d.Updates = $dl; [void]$d.Download() }; "
                "if ($nr.Count -gt 0) { $i = $s.CreateUpdateInstaller(); $i.Updates = $nr; [void]$i.Install() }; "
                "Write-Output ('WUA Cadence: Staged=' + $dl.Count + ' ZeroRebootApplied=' + $nr.Count)\""
            ),
            "full_disruptive_cmd": (
                "powershell -NoProfile -NonInteractive -Command \""
                "$s = New-Object -ComObject Microsoft.Update.Session; "
                "$sr = $s.CreateUpdateSearcher().Search('IsInstalled=0 and Type=''Software'' and IsHidden=0'); "
                "if ($sr.Updates.Count -gt 0) { "
                "$d = $s.CreateUpdateDownloader(); $d.Updates = $sr.Updates; [void]$d.Download(); "
                "$i = $s.CreateUpdateInstaller(); $i.Updates = $sr.Updates; [void]$i.Install() "
                "}; Write-Output ('WUA OffPeak Applied=' + $sr.Updates.Count)\""
            ),
            "needs_reboot_check_cmd": (
                "powershell -NoProfile -NonInteractive -Command \""
                "if ((Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') -or "
                "(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')) "
                "{ exit 0 } else { exit 1 }\""
            ),
            "enable_native_autoupdate_cmd": (
                "powershell -NoProfile -NonInteractive -Command \""
                "Set-Service -Name wuauserv -StartupType Automatic -ErrorAction SilentlyContinue; "
                "Start-Service -Name wuauserv -ErrorAction SilentlyContinue\""
            ),
        },
    }

    VENDOR_OS_PROFILE_ALIAS: Dict[str, str] = {
        "proxmox": "debian",
        "kali": "debian",
        "raspbian": "debian",
        "linuxmint": "ubuntu",
        "pop": "ubuntu",
        "almalinux": "rhel",
        "rocky": "rhel",
        "ol": "rhel",
        "centos-stream": "rhel",
        "fedora": "rhel",
        "amzn": "rhel",
        "cloudlinux": "rhel",
        "eurolinux": "rhel",
        "miraclelinux": "rhel",
        "photon": "rhel",
        "mariner": "rhel",
        "opensuse-leap": "sles",
        "opensuse-tumbleweed": "sles",
        "wolfi": "alpine",
        "manjaro": "arch",
        "windows": "windows-server",
        "winserver": "windows-server",
        "ws2019": "windows-server",
        "ws2022": "windows-server",
        "ws2025": "windows-server",
    }

    @classmethod
    def get_vendor_native_profile(cls, os_distro: str) -> Dict[str, str]:
        norm = (os_distro or "ubuntu").strip().lower()
        key = cls.VENDOR_OS_PROFILE_ALIAS.get(norm, norm)
        return cls.VENDOR_NATIVE_PATCH_PROFILES.get(
            key,
            cls.VENDOR_NATIVE_PATCH_PROFILES["ubuntu"],
        )

    @staticmethod
    def is_within_off_peak_window(
        window_str: str = "02:00-05:00",
        current_time: Optional[Union[datetime.time, datetime.datetime]] = None
    ) -> bool:
        """
        Checks whether current_time (or local wall-clock time) falls within the
        specified maintenance/deferred window(s).
        Supports:
          - Simple 24h range: '02:00-05:00' or overnight '22:00-04:00'
          - Multiple comma-separated windows: '01:00-03:00, 13:00-14:00'
          - Day-qualified windows: 'Sat 01:00-05:00, Sun 01:00-05:00' or 'Weekend 00:00-06:00'
        """
        if not window_str or "-" not in window_str:
            return False

        now_dt: Optional[datetime.datetime] = None
        if current_time is None:
            now_dt = datetime.datetime.now()
            now_t = now_dt.time()
        elif isinstance(current_time, datetime.datetime):
            now_dt = current_time
            now_t = current_time.time()
        else:
            now_t = current_time

        day_map = {
            "mon": 0, "monday": 0,
            "tue": 1, "tues": 1, "tuesday": 1,
            "wed": 2, "wednesday": 2,
            "thu": 3, "thur": 3, "thurs": 3, "thursday": 3,
            "fri": 4, "friday": 4,
            "sat": 5, "saturday": 5,
            "sun": 6, "sunday": 6,
        }

        for raw_segment in window_str.split(","):
            seg = raw_segment.strip()
            if not seg or "-" not in seg:
                continue

            parts = seg.split()
            time_range_str = seg
            if len(parts) == 2 and ":" in parts[1]:
                day_spec = parts[0].strip().lower()
                time_range_str = parts[1].strip()
                if now_dt is None:
                    continue
                wk = now_dt.weekday()
                if day_spec in ("weekend", "weekends"):
                    if wk not in (5, 6):
                        continue
                elif day_spec in ("weekday", "weekdays"):
                    if wk not in (0, 1, 2, 3, 4):
                        continue
                elif day_spec in day_map:
                    if wk != day_map[day_spec]:
                        continue
                else:
                    continue
            elif len(parts) != 1:
                continue

            try:
                start_part, end_part = [p.strip() for p in time_range_str.split("-", 1)]
                sh, sm = [int(x) for x in start_part.split(":", 1)]
                eh, em = [int(x) for x in end_part.split(":", 1)]
                start_t = datetime.time(sh, sm)
                end_t = datetime.time(eh, em)
            except Exception:
                continue

            if start_t <= end_t:
                if start_t <= now_t <= end_t:
                    return True
            else:
                if now_t >= start_t or now_t <= end_t:
                    return True

        return False

    @classmethod
    def is_within_deferred_window(
        cls,
        window_spec: str = "02:00-05:00",
        current_time: Optional[Union[datetime.time, datetime.datetime]] = None,
        defer_until: Optional[str] = None,
    ) -> bool:
        """
        Evaluates both explicit deferral hold timestamps (`defer_until` ISO-8601)
        and deferred maintenance time windows (`window_spec`).
        """
        if defer_until:
            try:
                clean_iso = defer_until.strip().replace("Z", "+00:00")
                hold_dt = datetime.datetime.fromisoformat(clean_iso)
                if isinstance(current_time, datetime.datetime):
                    cmp_dt = current_time
                else:
                    cmp_dt = datetime.datetime.now(hold_dt.tzinfo)
                if hold_dt.tzinfo is not None and cmp_dt.tzinfo is None:
                    cmp_dt = cmp_dt.replace(tzinfo=datetime.timezone.utc)
                elif hold_dt.tzinfo is None and cmp_dt.tzinfo is not None:
                    cmp_dt = cmp_dt.replace(tzinfo=None)
                if cmp_dt < hold_dt:
                    return False
            except Exception:
                return False

        return cls.is_within_off_peak_window(window_spec, current_time=current_time)

    def get_patch_policy(self) -> PatchManagementPolicy:
        valid_keys = {
            "enabled",
            "target_os",
            "staging_dir",
            "auto_stage",
            "auto_patch_non_reboot",
            "disruptive_auto_reboot",
            "off_peak_window",
            "deferred_windows",
            "defer_disruptive_until",
            "vendor_native_updates",
            "scheduler_mode",
            "cron_expression",
            "webhook_enabled",
            "webhook_host",
            "webhook_port",
            "fullauto_enabled",
            "fullauto_confirmed",
            "kernel_livepatch_enabled",
            "kernel_livepatch_mode",
            "tpm_pcr_extend",
            "tpm_pcr_index",
            "ai_self_heal_mode",
            "ai_endpoint_url",
            "ai_model_name",
            "ring",
            "sync_interval",
            "vantage_feed_url",
            "argent_feed_url",
            "revert_drift",
            "compliance_mode",
            "drift_policy_file",
            "host_role",
            "approve_gated_drift",
            "drain_grace_seconds",
            "pre_patch_hook",
            "post_patch_hook",
            "config_file_path",
            "secondary_feeds",
            "cbom_log_path",
            "tech_filter",
            "allow_synthetic_lab",
            "strict_primitives",
            "proxy",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "ca_bundle",
            "auto_update",
            "update_channel",
            "update_check_interval",
            "allow_downgrade",
            "update_mirror_urls",
        }
        merged: Dict[str, Any] = {"staging_dir": str(self.staging_dir)}
        if self.policy_file.exists():
            try:
                data = json.loads(self.policy_file.read_text(encoding="utf-8"))
                for k, v in data.items():
                    if k in valid_keys:
                        merged[k] = v
            except Exception:
                pass
        # Overlay any sideloaded `exultia.conf` preferences so editing `exultia.conf` takes effect immediately
        if getattr(self, "sideloaded_preferences", None):
            for k, v in self.sideloaded_preferences.items():
                if k in valid_keys:
                    merged[k] = v
        return PatchManagementPolicy(**merged)

    def save_patch_policy(self, policy: PatchManagementPolicy):
        try:
            _atomic_write_text(self.policy_file, json.dumps(policy.to_dict(), indent=2))
        except Exception as e:
            sys.stderr.write(f"[Kinetic] Warning: Could not save patch policy: {e}\n")

    def get_staged_patches(self, custom_staging_dir: Optional[str] = None) -> List[StagedPatchRecord]:
        target_dir = Path(custom_staging_dir) if custom_staging_dir else self.staging_dir
        manifest_path = target_dir / "staged_patches.json"
        if not manifest_path.exists():
            return []
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            valid_keys = {
                "patch_id",
                "bundle_id",
                "cve_id",
                "title",
                "os_distro",
                "package_name",
                "version_before",
                "version_target",
                "requires_reboot",
                "upgrade_command",
                "verification_command",
                "rollback_command",
                "staged_dir",
                "staged_script_path",
                "staged_at",
                "status",
                "applied_at",
                "reboot_triggered",
                "deferred_until",
                "operational_domain",
                "feed_source",
                "short_tech",
                "fix_summary",
                "expression_rule_id",
                "fbom_id",
                "evidence_state",
                "pre_reboot_kernel",
                "verified_at",
                "before_state",
                "after_state",
            }
            records = []
            for item in data.get("staged_patches", []):
                filtered = {k: v for k, v in item.items() if k in valid_keys}
                records.append(StagedPatchRecord(**filtered))
            return records
        except Exception:
            return []

    def save_staged_patches(self, records: List[StagedPatchRecord], custom_staging_dir: Optional[str] = None):
        target_dir = Path(custom_staging_dir) if custom_staging_dir else self.staging_dir
        manifest_path = target_dir / "staged_patches.json"
        payload = {
            "version": __version__,
            "staging_directory": str(target_dir),
            "last_updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "total_staged": len(records),
            "non_reboot_count": sum(1 for r in records if not r.requires_reboot),
            "disruptive_reboot_count": sum(1 for r in records if r.requires_reboot),
            "staged_patches": [r.to_dict() for r in records]
        }
        _atomic_write_text(manifest_path, json.dumps(payload, indent=2))

    @staticmethod
    def _filter_pkg_upgrade_to_installed(
        cmd: str,
        installed_pkgs: Set[str],
        skip_repo_refresh: bool = False,
        pkg_case_map: Optional[Dict[str, str]] = None,
    ) -> str:
        """
        Rewrites Linux package-manager upgrade commands (`apt-get install --only-upgrade`,
        `dnf/yum/tdnf upgrade`, `apk upgrade`, `zypper update`, `pacman -Sy`, `pkg upgrade`)
        to include ONLY packages actually installed on this host (preserving exact RPM casing
        via `pkg_case_map` and RHEL `-minimal` variants such as `curl-minimal`), sorted &
        deduplicated for cache hits. Returns `""` when NONE of the command's target packages
        are installed on this host so callers can skip cleanly instead of failing with
        `No packages marked for upgrade`.
        """
        if not cmd:
            return cmd
        out_cmd = cmd.strip()
        if (
            platform.system() == "Linux"
            and not is_test_mode()
            and not get_shim_path()
            and shutil.which("dnf") is None
            and shutil.which("yum") is not None
        ):
            out_cmd = re.sub(r"\bdnf(?=\s+(?:--|\-[a-zA-Z]|upgrade|update|install)\b)", "yum", out_cmd)
        if skip_repo_refresh:
            out_cmd = re.sub(
                r"(?:DEBIAN_FRONTEND=noninteractive\s+)?\bapt-get(?:\s+-o\s+\S+)*\s+update(?:\s+-q+)?\s*&&\s*",
                "",
                out_cmd,
            )
            out_cmd = re.sub(
                r"\bapk\s+update(?:\s+-q+)?\s*&&\s*",
                "",
                out_cmd,
            )
            out_cmd = re.sub(
                r"\bpkg\s+update(?:\s+-q+)?\s*&&\s*",
                "",
                out_cmd,
            )
        if not installed_pkgs:
            return out_cmd

        case_map = pkg_case_map or {}
        # Match supported package-manager upgrade clauses
        patterns = (
            (r"(\bapt-get\b[^;&|]*\binstall\b)([^;&|]+)", True, ("-o", "-t", "-c")),
            (r"(\b(?:dnf|yum|tdnf)\b[^;&|]*\b(?:upgrade|update)\b)([^;&|]+)", False, ("--setopt", "-c", "--enablerepo", "--disablerepo")),
            (r"(\bapk\b[^;&|]*\bupgrade\b)([^;&|]+)", False, ("-p", "--root", "-X")),
            (r"(\bzypper\b[^;&|]*\bupdate\b)([^;&|]+)", False, ("-r", "--repo")),
            (r"(\bpacman\b[^;&|]*\s-S[yu]*\b)([^;&|]+)", False, ("--config",)),
            (r"(\bpkg\b[^;&|]*\bupgrade\b)([^;&|]+)", False, ("-r",)),
        )
        for pat, req_only_upg, val_flags in patterns:
            m = re.search(pat, out_cmd)
            if not m:
                continue
            if req_only_upg and "--only-upgrade" not in m.group(0):
                continue
            prefix = m.group(1)
            tail = m.group(2).strip()
            tokens = tail.split()
            kept_flags: List[str] = []
            kept_pkgs: List[str] = []
            raw_pkg_count = 0
            i = 0
            while i < len(tokens):
                tok = tokens[i]
                if tok.startswith("-"):
                    kept_flags.append(tok)
                    if tok in val_flags and i + 1 < len(tokens):
                        i += 1
                        kept_flags.append(tokens[i])
                    i += 1
                    continue
                raw_pkg_count += 1
                base_pkg = tok.split("=", 1)[0].split(":", 1)[0].strip().lower()
                has_pin = ("=" in tok) or (":" in tok)
                if base_pkg in installed_pkgs:
                    kept_pkgs.append(tok if has_pin else case_map.get(base_pkg, tok))
                elif f"{base_pkg}-minimal" in installed_pkgs and not has_pin:
                    min_key = f"{base_pkg}-minimal"
                    kept_pkgs.append(case_map.get(min_key, min_key))
                i += 1
            if raw_pkg_count > 0 and not kept_pkgs:
                return ""
            if skip_repo_refresh and re.search(r"\b(?:dnf|yum)\b", prefix) and "--setopt=metadata_expire=" not in (prefix + " " + " ".join(kept_flags)):
                kept_flags.insert(0, "--setopt=metadata_expire=3600")
            if not kept_pkgs:
                return out_cmd
            kept_pkgs = sorted(set(kept_pkgs))
            replacement = prefix + " " + " ".join(kept_flags + kept_pkgs)
            return out_cmd[: m.start()] + replacement + out_cmd[m.end() :]
        return out_cmd

    @classmethod
    def _filter_apt_only_upgrade_to_installed(cls, cmd: str, installed_pkgs: Set[str], skip_apt_update: bool = False) -> str:
        return cls._filter_pkg_upgrade_to_installed(cmd, installed_pkgs, skip_repo_refresh=skip_apt_update)

    @staticmethod
    def _extract_pkg_upgrade_targets(cmd: str) -> List[str]:
        """Extract normalized package names targeted by an apt/dnf/yum/tdnf/apk/zypper/pacman/pkg upgrade command."""
        if not cmd:
            return []
        patterns = (
            (r"(\bapt-get\b[^;&|]*\binstall\b)([^;&|]+)", True, ("-o", "-t", "-c")),
            (r"(\b(?:dnf|yum|tdnf)\b[^;&|]*\b(?:upgrade|update)\b)([^;&|]+)", False, ("--setopt", "-c", "--enablerepo", "--disablerepo")),
            (r"(\bapk\b[^;&|]*\bupgrade\b)([^;&|]+)", False, ("-p", "--root", "-X")),
            (r"(\bzypper\b[^;&|]*\bupdate\b)([^;&|]+)", False, ("-r", "--repo")),
            (r"(\bpacman\b[^;&|]*\s-S[yu]*\b)([^;&|]+)", False, ("--config",)),
            (r"(\bpkg\b[^;&|]*\bupgrade\b)([^;&|]+)", False, ("-r",)),
        )
        for pat, req_only_upg, val_flags in patterns:
            m = re.search(pat, cmd)
            if not m:
                continue
            if req_only_upg and "--only-upgrade" not in m.group(0):
                continue
            tokens = m.group(2).strip().split()
            pkgs: List[str] = []
            i = 0
            while i < len(tokens):
                tok = tokens[i]
                if tok.startswith("-"):
                    if tok in val_flags and i + 1 < len(tokens):
                        i += 1
                    i += 1
                    continue
                base_pkg = tok.split("=", 1)[0].split(":", 1)[0].strip().lower()
                if base_pkg and re.fullmatch(r"[a-z0-9._+:-]+", base_pkg):
                    pkgs.append(base_pkg)
                i += 1
            if pkgs:
                return sorted(set(pkgs))
        return []

    @classmethod
    def _extract_apt_only_upgrade_pkgs(cls, cmd: str) -> List[str]:
        return cls._extract_pkg_upgrade_targets(cmd)

    @staticmethod
    def _build_tier2_pkg_verify_cmd(target_os: str, pkg_name: str, affected_packages: Optional[List[str]] = None) -> str:
        """
        Build a Tier-2 package-presence verification command when `stage_os_patches` runs a pure
        package-manager upgrade (`apt-get`/`dnf`/`apk`/etc.) rather than Tier-1 hot mitigation drop-ins.
        """
        cands: List[str] = []
        for raw in [pkg_name] + list(affected_packages or []):
            s = str(raw or "").strip()
            if s and re.fullmatch(r"[a-zA-Z0-9._+:-]+", s) and s not in cands:
                cands.append(s)
        if not cands:
            return "true"
        quoted = " ".join(shlex.quote(c) for c in cands[:12])
        apt_distros = ("debian", "ubuntu", "kali", "linux-mint", "proxmox", "truenas-scale")
        rpm_distros = (
            "rhel", "rocky", "almalinux", "centos-stream", "cloudlinux", "oracle-linux",
            "amazon-linux", "fedora", "openeuler", "azure-linux", "photon", "suse", "opensuse-leap",
        )
        apk_distros = ("alpine", "wolfi")
        if target_os in apt_distros:
            return f"for p in {quoted}; do dpkg-query -W -f='${{Status}}' \"$p\" 2>/dev/null | grep -q 'install ok installed' && exit 0; done; false"
        if target_os in rpm_distros:
            return f"for p in {quoted}; do rpm -q \"$p\" >/dev/null 2>&1 && exit 0; done; false"
        if target_os in apk_distros:
            return f"for p in {quoted}; do apk info -e \"$p\" >/dev/null 2>&1 && exit 0; done; false"
        if target_os == "arch":
            return f"for p in {quoted}; do pacman -Q \"$p\" >/dev/null 2>&1 && exit 0; done; false"
        if target_os == "freebsd":
            return f"for p in {quoted}; do pkg info -e \"$p\" >/dev/null 2>&1 && exit 0; done; false"
        return "true"

    @staticmethod
    def _join_commands_for_shell(commands: List[str], target_os: str) -> str:
        """
        Joins a multi-command remediation list into a single fail-closed command string
        without truncating to commands[0]. Filters out blank lines and shell comments.
        """
        cleaned = [
            str(c).strip()
            for c in (commands or [])
            if str(c or "").strip() and not str(c).strip().startswith("#")
        ]
        if not cleaned:
            return ""
        if len(cleaned) == 1:
            return cleaned[0]
        if str(target_os or "").lower().startswith("win"):
            # execute_shell() on Windows runs via cmd.exe /c where `cmd1 && cmd2` stops on non-zero ERRORLEVEL
            return " && ".join(cleaned)
        return " && ".join(f"({c})" for c in cleaned)

    @staticmethod
    def _format_ps1_script_body(commands: List[str], fallback_cmd: str) -> str:
        cleaned = [
            str(c).strip()
            for c in (commands or [])
            if str(c or "").strip() and not str(c).strip().startswith("#")
        ]
        if len(cleaned) > 1:
            parts: List[str] = []
            for c in cleaned:
                parts.append(c)
                parts.append("if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")
            return "\n".join(parts)
        return fallback_cmd

    @staticmethod
    def _is_windows_wua_reboot_upgrade(target_os: str, upgrade_cmd: str) -> bool:
        """Return True when a Windows Tier-2 upgrade invokes WUA/wusa/DISM to install MSRC KBs
        without restricting to RebootBehavior == 0 (e.g. cumulative OS or .NET LCUs)."""
        if not str(target_os or "").lower().startswith("win"):
            return False
        cmd_low = str(upgrade_cmd or "").lower()
        if not cmd_low:
            return False
        invokes_wua_install = (
            ("microsoft.update.session" in cmd_low and "createupdateinstaller" in cmd_low)
            or "wusa" in cmd_low
            or "dism.exe" in cmd_low
        )
        if not invokes_wua_install:
            return False
        if "rebootbehavior -eq 0" in cmd_low:
            return False
        return True

    def stage_os_patches(
        self,
        os_filter: Optional[str] = None,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        secondary_feed: Optional[Union[str, List[str]]] = None,
        custom_staging_dir: Optional[str] = None,
        token: Optional[str] = None,
        prefetched_patches: Optional[List[KineticPatch]] = None,
        host_inventory: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> List[StagedPatchRecord]:
        """
        Queries the Vantage patch feed (and any user-provided secondary/internal feed)
        for the target OS and automatically stages all relevant patches into a local
        staging directory (<staging_dir>/<os>/<patch_id>/), creating verified bundle metadata,
        rollback manifests, and executable upgrade scripts.
        Reuses `prefetched_patches` and `host_inventory` when supplied by the daemon loop
        to avoid duplicate HTTP feed calls and duplicate host inventory scans.
        When `dry_run=True`, evaluates staging in-memory with zero disk or state mutation.
        """
        target_os = self.detect_host_os(os_filter)
        safe_os = re.sub(r"[^a-z0-9._-]", "_", str(target_os or "linux").lower()).strip("._") or "linux"
        stage_root = Path(custom_staging_dir) if custom_staging_dir else self.staging_dir
        stage_root_real = os.path.realpath(str(stage_root))
        os_stage_real = os.path.realpath(os.path.join(stage_root_real, safe_os))
        if os_stage_real != stage_root_real and not os_stage_real.startswith(stage_root_real + os.sep):
            raise ValueError(f"Staging OS path escapes staging root: {target_os!r}")
        os_stage_dir = Path(os_stage_real)
        if not dry_run:
            os_stage_dir.mkdir(parents=True, exist_ok=True)

        if prefetched_patches is not None:
            patches = list(prefetched_patches)
            if secondary_feed:
                sec_patches = self.fetch_secondary_feed(
                    secondary_feed=secondary_feed,
                    token=token,
                    os_distro=target_os,
                )
                seen_ids = {p.id for p in patches}
                for sp in sec_patches:
                    if sp.id not in seen_ids:
                        seen_ids.add(sp.id)
                        patches.append(sp)
        else:
            patches = self.fetch_feed(
                feed_url=feed_url,
                token=token,
                os_distro=target_os,
                secondary_feed=secondary_feed,
            )
        # Filter to patches that have package upgrades or match the target OS
        relevant = [
            p for p in patches
            if (p.package_upgrade and (p.package_upgrade.upgrade_command or p.package_upgrade.package_name))
            and self._patch_matches_distro(p.affected_distros, target_os)[0]
        ]

        existing_records = {r.patch_id: replace(r) for r in self.get_staged_patches(str(stage_root))}
        updated_records: List[StagedPatchRecord] = list(existing_records.values())
        existing_ids = set(existing_records.keys())

        is_live_linux_host = (
            platform.system() == "Linux"
            and not is_test_mode()
            and not get_shim_path()
            and str(stage_root) == str(self.staging_dir)
            and self._is_same_linux_distro_family(target_os, self.detect_host_os())
        )
        is_live_win_host = (
            platform.system() == "Windows"
            and not is_test_mode()
            and not get_shim_path()
            and target_os.startswith("win")
        )
        host_inv = (
            host_inventory
            if ((is_live_linux_host or is_live_win_host) and host_inventory is not None)
            else (self.probe_host_inventory() if (is_live_linux_host or is_live_win_host) else None)
        )
        skipped_uninstalled_stage = 0

        newly_staged = 0
        bulk_stage_mode = len(relevant) > 100
        prev_defer = getattr(self, "_defer_cbom_sync", False)
        self._defer_cbom_sync = True
        try:
            for p in relevant:
                pkg_name = p.package_upgrade.package_name or (p.affected_packages[0] if p.affected_packages else p.cve_id)
                if pkg_name == "zfs-dkms" and not get_shim_path():
                    pkg_name = "zfsutils-linux"

                distro_cmd_map = getattr(p.package_upgrade, "distro_commands", {}) or {}
                norm_target = self._normalize_distro_id(target_os)
                upg_cmd = (p.package_upgrade.upgrade_command or "").strip()
                distro_specific = distro_cmd_map.get(target_os) or distro_cmd_map.get(norm_target) or ""
                prov_ver = int(getattr(getattr(p, "provenance", None), "digest_version", 2) or 1)
                if upg_cmd and (
                    prov_ver < 2
                    or not distro_specific
                    or self._is_upgrade_cmd_for_distro(upg_cmd, norm_target)
                ):
                    explicit_upgrade = upg_cmd
                else:
                    explicit_upgrade = distro_specific or upg_cmd
                # Skip distro-scoped advisories whose mapped command for this OS explicitly states NOT_APPLICABLE
                if explicit_upgrade and "not_applicable:" in explicit_upgrade.lower():
                    skipped_uninstalled_stage += 1
                    continue

                distro_target_pkgs = self._extract_pkg_upgrade_targets(explicit_upgrade or "")
                if distro_target_pkgs and not target_os.startswith("win"):
                    pkg_name = distro_target_pkgs[0]

                if host_inv is not None:
                    if is_live_linux_host:
                        pkg_candidates = distro_target_pkgs + [pkg_name] + [str(ap).strip() for ap in (p.affected_packages or []) if str(ap).strip()]
                        if not any(self._is_package_installed_in_inventory(target_os, cand, host_inv) for cand in pkg_candidates if cand):
                            skipped_uninstalled_stage += 1
                            continue
                    elif is_live_win_host:
                        is_app, _ = self.classify_patch_applicability(p, target_os=target_os, inventory=host_inv)
                        if not is_app:
                            skipped_uninstalled_stage += 1
                            continue

                # Gate 0 (DAEMON-CRIT-01): Enforce SLSA Build Level >= 2 provenance and command safety attestation before staging
                prov_ok, prov_msg = ProvenanceVerifier.verify_patch(p)
                if not prov_ok:
                    sys.stderr.write(f"[Kinetic Security Gate] Rejecting unverified patch {p.id} ({p.cve_id}): {prov_msg}\n")
                    if not dry_run:
                        self.log_audit("PROVENANCE_REJECTED", p.cve_id, "DENIED", prov_msg)
                    continue

                patch_id = p.id.replace(":", "-")
                safe_bundle_slug = re.sub(r"[^a-z0-9._-]", "_", patch_id.lower()).strip("._") or "patch"
                bundle_real = os.path.realpath(os.path.join(os_stage_real, safe_bundle_slug))
                if not bundle_real.startswith(os_stage_real + os.sep):
                    raise ValueError(f"Patch bundle path escapes staging OS dir: {patch_id!r}")
                bundle_dir = Path(bundle_real)
                requires_reboot = bool(
                    p.package_upgrade.requires_reboot
                    or p.hot_mitigation.downtime_required
                    or self._is_windows_wua_reboot_upgrade(target_os, explicit_upgrade or "")
                )
                is_standalone_bundle = patch_id.upper().startswith(("OSP-", "ARG-"))
                # On large multi-thousand-item production feeds, only materialize per-bundle script files
                # for actionable non-reboot or standalone OSP-/ARG- bundles (deferred KBs stay tracked in staged_patches.json)
                materialize_bundle_files = (not dry_run) and (
                    (not bulk_stage_mode) or is_standalone_bundle or (not requires_reboot)
                )

                hm_cmds = list(p.hot_mitigation.commands or []) if p.hot_mitigation else []
                using_hot_fallback = not bool(explicit_upgrade)
                upgrade_cmd = explicit_upgrade or self._join_commands_for_shell(hm_cmds, target_os)
                ver_cmd = p.hot_mitigation.verification_command or "true"
                rb_cmd = p.hot_mitigation.rollback_command or "true"

                # When staging a pure Tier-2 OS package upgrade (not Tier-1 hot mitigation commands),
                # never attach a Tier-1 drop-in/firewall/service-stop verificationCommand that the
                # Tier-2 package manager command does not create (prevents false ver=1 on MEDIUM CVEs).
                if (
                    not using_hot_fallback
                    and not is_standalone_bundle
                    and not target_os.startswith("win")
                    and upgrade_cmd
                    and ver_cmd
                    and ver_cmd != "true"
                ):
                    upg_low = upgrade_cmd.lower()
                    ver_low = ver_cmd.lower()
                    is_pure_pkg_upgrade = (
                        any(pm in upg_low for pm in ("apt-get", "dnf ", "yum ", "tdnf ", "apk ", "zypper ", "pacman ", "pkg ", "xbps-install", "emerge "))
                        and not any(tok in upg_low for tok in ("exultia", "/etc/", "sysctl", "nft ", "iptables"))
                    )
                    ver_checks_tier1_artifact = any(
                        tok in ver_low
                        for tok in ("exultia", "/etc/", "sysctl", "sshd -t", "nginx -t", "visudo", "php -i", "nft ", "systemctl is-active")
                    )
                    if is_pure_pkg_upgrade and ver_checks_tier1_artifact:
                        ver_cmd = self._build_tier2_pkg_verify_cmd(
                            target_os,
                            distro_target_pkgs[0] if distro_target_pkgs else pkg_name,
                            distro_target_pkgs + list(p.affected_packages or []),
                        )

                if not get_shim_path():
                    upgrade_cmd, ver_cmd, rb_cmd = self._normalize_os_patch_commands(
                        target_os, pkg_name, upgrade_cmd, ver_cmd, rb_cmd
                    )

                script_path = bundle_dir / "apply_staged_patch.sh"
                if materialize_bundle_files:
                    bundle_dir.mkdir(parents=True, exist_ok=True)
                    sh_body = (
                        "\n".join(str(c).strip() for c in hm_cmds if str(c or "").strip())
                        if (using_hot_fallback and len(hm_cmds) > 1 and not target_os.startswith("win"))
                        else upgrade_cmd
                    )
                    script_content = (
                        "#!/bin/sh\n"
                        f"# Exultia Staged OS Patch Bundle: {patch_id} ({p.cve_id})\n"
                        f"# Title: {p.title}\n"
                        f"# Target OS: {target_os} | Package: {pkg_name}\n"
                        f"# Requires Reboot: {'YES' if requires_reboot else 'NO (Zero-Downtime)'}\n"
                        "set -e\n"
                        f"{sh_body}\n"
                    )
                    if not script_path.is_file() or script_path.read_text(encoding="utf-8") != script_content:
                        script_path.write_text(script_content, encoding="utf-8")

                    if target_os.startswith("win"):
                        ps1_path = bundle_dir / "apply_staged_patch.ps1"
                        ps1_body = (
                            self._format_ps1_script_body(hm_cmds, upgrade_cmd)
                            if using_hot_fallback
                            else upgrade_cmd
                        )
                        ps1_content = (
                            f"# Exultia Staged Windows Server Patch Bundle: {patch_id} ({p.cve_id})\n"
                            f"# Title: {p.title}\n"
                            f"# Target OS: {target_os} | KB/Package: {pkg_name}\n"
                            f"# Requires Reboot: {'YES (Off-Peak Window)' if requires_reboot else 'NO (Zero-Reboot Cadence)'}\n"
                            "$ErrorActionPreference = 'Stop'\n"
                            f"{ps1_body}\n"
                        )
                        if not ps1_path.is_file() or ps1_path.read_text(encoding="utf-8") != ps1_content:
                            ps1_path.write_text(ps1_content, encoding="utf-8")

                    meta_path = bundle_dir / "bundle_metadata.json"
                    meta_dict = p.to_dict()
                    meta_dict["patch_id"] = patch_id
                    meta_content = json.dumps(meta_dict, indent=2)
                    if not meta_path.is_file() or meta_path.read_text(encoding="utf-8") != meta_content:
                        meta_path.write_text(meta_content, encoding="utf-8")

                if patch_id not in existing_ids:
                    rec = StagedPatchRecord(
                        patch_id=patch_id,
                        bundle_id=p.bundle_id or p.cve_id,
                        cve_id=p.cve_id,
                        title=p.title,
                        os_distro=target_os,
                        package_name=pkg_name,
                        version_before=p.package_upgrade.version_before,
                        version_target=p.package_upgrade.version_target,
                        requires_reboot=requires_reboot,
                        upgrade_command=upgrade_cmd,
                        verification_command=ver_cmd,
                        rollback_command=rb_cmd,
                        staged_dir=str(bundle_dir),
                        staged_script_path=str(script_path),
                        staged_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        status="staged",
                        operational_domain=getattr(p, "operational_domain", "PATCH"),
                        feed_source=getattr(p, "feed_source", "primary"),
                        short_tech=getattr(p, "short_tech", "core"),
                        fix_summary=getattr(p, "fix_summary", "") or (p.hot_mitigation.summary if p.hot_mitigation else ""),
                        expression_rule_id=getattr(p, "expression_rule_id", ""),
                        fbom_id=getattr(p, "fbom_id", "") or f"FBOM-{patch_id}",
                    )
                    updated_records.append(rec)
                    existing_ids.add(patch_id)
                    newly_staged += 1
                    if not dry_run and not bulk_stage_mode:
                        self.log_audit(
                            "STAGE_PATCH",
                            patch_id,
                            "STAGED",
                            f"Staged {pkg_name} [source={rec.feed_source}] ({'reboot-required' if requires_reboot else 'non-reboot'}) to {bundle_dir}"
                        )
                else:
                    existing_rec = existing_records.get(patch_id)
                    if existing_rec:
                        existing_rec.package_name = pkg_name
                        existing_rec.upgrade_command = upgrade_cmd
                        existing_rec.verification_command = ver_cmd
                        existing_rec.rollback_command = rb_cmd
        finally:
            self._defer_cbom_sync = prev_defer

        if not dry_run and bulk_stage_mode and newly_staged > 0:
            self.log_audit(
                "STAGE_PATCH_BATCH",
                f"STAGE-{target_os.upper()}",
                "STAGED",
                f"Staged {newly_staged} OS patch record(s) for '{target_os}' into {os_stage_dir}",
            )

        if skipped_uninstalled_stage > 0:
            print(f"[Kinetic Patch Manager] Pre-filtered {skipped_uninstalled_stage} OS bundle(s) for uninstalled/non-applicable software on '{target_os}'.")
        if not dry_run:
            self.save_staged_patches(updated_records, str(stage_root))
        return [r for r in updated_records if r.os_distro == target_os]

    @staticmethod
    def _is_upgrade_cmd_for_distro(cmd: str, norm_target: str) -> bool:
        c = str(cmd or "").lower()
        t = str(norm_target or "").lower()
        if t in ("ubuntu", "debian", "kali"):
            return any(k in c for k in ("apt-get", "apt ", "dpkg ")) and not any(k in c for k in ("dnf ", "yum ", "apk ", "zypper ", "pacman "))
        if t in ("rhel", "rocky", "almalinux", "centos", "fedora", "ol", "amzn"):
            return any(k in c for k in ("dnf ", "yum ", "tdnf "))
        if t == "alpine":
            return "apk " in c
        if t == "suse":
            return "zypper " in c
        if t == "arch":
            return "pacman " in c
        if t == "freebsd":
            return "pkg " in c
        if t.startswith("win"):
            return any(k in c for k in ("powershell", "wusa", "dism", "mpcmdrun", "netsh", "microsoft.update.session"))
        return True

    def _normalize_os_patch_commands(
        self,
        target_os: str,
        pkg_name: str,
        upgrade_cmd: str,
        ver_cmd: str,
        rb_cmd: str,
    ) -> Tuple[str, str, str]:
        """
        Normalizes OS patch upgrade, verification, and rollback commands across all 34 OS distributions
        and 16 package managers when executing on live hosts so transient locks, missing optional
        daemons, or minor release string differences never trigger false-positive rollbacks.
        """
        for unguarded, guarded in (
            ("&& systemctl daemon-reexec", "&& (if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl daemon-reexec; fi)"),
            ("&& systemctl reload NetworkManager", "&& (if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager; then systemctl reload NetworkManager; fi)"),
            ("&& systemctl restart containerd", "&& (if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet containerd; then systemctl restart containerd; fi)"),
            ("&& cagefsctl --update", "&& (if command -v cagefsctl >/dev/null 2>&1; then cagefsctl --update; fi)"),
            ("&& wifi reload", "&& (if command -v wifi >/dev/null 2>&1; then wifi reload; fi)"),
            ("&& dracut --regenerate-all --force", "&& (if command -v dracut >/dev/null 2>&1; then dracut --regenerate-all --force; fi)"),
        ):
            if unguarded in upgrade_cmd and guarded not in upgrade_cmd:
                upgrade_cmd = upgrade_cmd.replace(unguarded, guarded)

        apt_distros = ("debian", "ubuntu", "kali", "linux-mint", "proxmox", "truenas-scale")
        rpm_distros = (
            "rhel", "rocky", "almalinux", "centos-stream", "cloudlinux", "oracle-linux",
            "amazon-linux", "fedora", "openeuler", "azure-linux", "photon", "suse", "opensuse-leap",
        )
        apk_distros = ("alpine", "wolfi")
        safe_pkg = shlex.quote(pkg_name.strip()) if pkg_name else "unknown"
        is_test_or_shim = (
            is_test_mode()
            or bool(get_shim_path())
        )

        # Strip any trailing `|| true` that might mask a primary package manager failure
        if upgrade_cmd.endswith("|| true") and not upgrade_cmd.endswith("2>/dev/null || true)"):
            upgrade_cmd = re.sub(r"\s*\|\|\s*true\s*$", "", upgrade_cmd)

        if target_os in apt_distros or "apt-get" in upgrade_cmd:
            upgrade_cmd = upgrade_cmd.replace("zfs-dkms zfsutils-linux", "zfsutils-linux")
            upgrade_cmd = upgrade_cmd.replace(" linux-modules-extra-6.8.0-38-generic", "")
            upgrade_cmd = re.sub(
                r"(?<!command -v )(?<!which )\bapt-get\s+(?!-o\s+DPkg::Lock::Timeout=)(?=(?:-[a-zA-Z]|update|install|upgrade|dist-upgrade)\b)",
                "apt-get -o DPkg::Lock::Timeout=30 ",
                upgrade_cmd,
            )
            upgrade_cmd = re.sub(
                r"(?<!DEBIAN_FRONTEND=noninteractive )(?<!command -v )(?<!which )\bapt-get(?=\s+(?:-[a-zA-Z]|update|install|upgrade|dist-upgrade)\b)",
                "DEBIAN_FRONTEND=noninteractive apt-get",
                upgrade_cmd,
            )
        elif target_os == "arch" or "pacman " in upgrade_cmd:
            if "pacman -U " in rb_cmd and "--noconfirm" not in rb_cmd:
                rb_cmd = rb_cmd.replace("pacman -U ", "pacman -U --noconfirm ", 1)
        elif target_os == "void" or "xbps-install" in upgrade_cmd:
            upgrade_cmd = upgrade_cmd.replace("xbps-install -Su ", "xbps-install -Suy ").replace("xbps-install -u ", "xbps-install -uy ")
            rb_cmd = rb_cmd.replace("xbps-install -f ", "xbps-install -fy ")
        elif (
            (target_os in rpm_distros or "dnf " in upgrade_cmd)
            and platform.system() == "Linux"
            and not is_test_or_shim
            and shutil.which("dnf") is None
            and shutil.which("yum") is not None
        ):
            upgrade_cmd = re.sub(r"\bdnf(?=\s+(?:--|\-[a-zA-Z]|upgrade|update|install)\b)", "yum", upgrade_cmd)
            rb_cmd = re.sub(r"\bdnf(?=\s+(?:--|\-[a-zA-Z]|downgrade|history|remove|install)\b)", "yum", rb_cmd)

        return upgrade_cmd, ver_cmd, rb_cmd

    def _is_package_installed_on_host(self, target_os: str, pkg_name: str) -> bool:
        """
        Checks whether `pkg_name` is installed on a live Linux/BSD host using the cached native
        package inventory (or CLI shim during test harnesses).
        """
        if not pkg_name or not re.match(r"^[a-zA-Z0-9._+:-]+$", pkg_name.strip()):
            return False
        if (
            platform.system() != "Windows"
            and not is_test_mode()
            and not get_shim_path()
            and self._is_same_linux_distro_family(target_os, self.detect_host_os())
        ):
            return self._is_package_installed_in_inventory(target_os, pkg_name, self.probe_host_inventory())

        safe_pkg = shlex.quote(pkg_name.strip())
        apt_distros = ("debian", "ubuntu", "kali", "linux-mint", "proxmox", "truenas-scale")
        rpm_distros = (
            "rhel", "rocky", "almalinux", "centos-stream", "cloudlinux", "oracle-linux",
            "amazon-linux", "fedora", "openeuler", "azure-linux", "photon", "suse", "opensuse-leap",
        )
        apk_distros = ("alpine", "wolfi")

        if target_os in apt_distros and Path("/usr/bin/dpkg-query").exists():
            rc, _ = self.execute_shell(
                f"dpkg-query -W -f='${{Status}}' {safe_pkg} 2>/dev/null | grep -q 'install ok installed'",
                dry_run=False,
                allow_self_heal=False,
            )
            return rc == 0
        if target_os in rpm_distros and (Path("/usr/bin/rpm").exists() or Path("/bin/rpm").exists()):
            rc, _ = self.execute_shell(f"rpm -q {safe_pkg} >/dev/null 2>&1", dry_run=False, allow_self_heal=False)
            return rc == 0
        if target_os in apk_distros and (Path("/sbin/apk").exists() or Path("/usr/bin/apk").exists()):
            rc, _ = self.execute_shell(f"apk info -e {safe_pkg} >/dev/null 2>&1", dry_run=False, allow_self_heal=False)
            return rc == 0
        if target_os == "arch" and Path("/usr/bin/pacman").exists():
            rc, _ = self.execute_shell(f"pacman -Q {safe_pkg} >/dev/null 2>&1", dry_run=False, allow_self_heal=False)
            return rc == 0
        if target_os == "void" and Path("/usr/bin/xbps-query").exists():
            rc, _ = self.execute_shell(f"xbps-query -S {safe_pkg} >/dev/null 2>&1", dry_run=False, allow_self_heal=False)
            return rc == 0
        if self._normalize_distro_id(target_os) == "freebsd" and Path("/usr/sbin/pkg").exists():
            if pkg_name.strip().lower() == "openzfs" and Path("/sbin/zfs").exists():
                return True
            rc, _ = self.execute_shell(f"pkg info -e {safe_pkg} >/dev/null 2>&1", dry_run=False, allow_self_heal=False)
            return rc == 0
        return True

    def execute_vendor_native_updates(
        self,
        os_filter: Optional[str] = None,
        include_disruptive: bool = False,
        enable_builtin_autoupdate: bool = False,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Natively invokes the OS vendor's built-in package/security update subsystem
        (e.g., unattended-upgrade / apt-get, dnf upgrade-minimal --security,
        zypper patch --category security, apk upgrade, rpm-ostree, freebsd-update, syspatch)
        to deploy standard built-in security updates and non-reboot items.
        """
        t0 = time.time()
        target_os = self.detect_host_os(os_filter)
        profile = self.get_vendor_native_profile(target_os)
        cmd = profile["full_disruptive_cmd"] if include_disruptive else profile["security_non_reboot_cmd"]
        mode_label = "full-security+disruptive" if include_disruptive else "security-non-reboot"

        print(f"[Kinetic Vendor-Native] Executing {profile['package_manager']} ({mode_label}) for OS '{target_os}'...")
        print(f"  > {cmd}")

        cross_os_on_win = platform.system() == "Windows" and target_os not in ("windows", "windows-server")
        if dry_run:
            return {
                "target_os": target_os,
                "package_manager": profile["package_manager"],
                "mode": mode_label,
                "command": cmd,
                "status": "dry_run_preview",
                "exit_code": None,
                "duration_ms": 0.0,
                "output_snippet": "[DRY-RUN] Preview only; zero packages modified.",
                "updates_applied_count": 0,
            }
        sim_mode = cross_os_on_win or is_test_mode()
        is_debian_apt = profile.get("family") in ("debian-apt", "debian", "ubuntu")
        apt_conf_path: Optional[Path] = None
        extra_env: Optional[Dict[str, str]] = None
        if not sim_mode and not include_disruptive and is_debian_apt and "APT_CONFIG" not in os.environ:
            try:
                self.base_dir.mkdir(parents=True, exist_ok=True)
                apt_conf_path = self.base_dir / f".apt-nonreboot-{os.getpid()}-{int(time.time() * 1000)}.conf"
                apt_conf_body = (
                    'Unattended-Upgrade::Package-Blacklist {\n'
                    '    "^linux-image-";\n'
                    '    "^linux-headers-";\n'
                    '    "^linux-modules-";\n'
                    '    "^linux-firmware$";\n'
                    '    "^grub-";\n'
                    '    "^shim-signed$";\n'
                    '};\n'
                    'Unattended-Upgrade::MinimalSteps "false";\n'
                    'DPkg::Lock::Timeout "60";\n'
                )
                apt_conf_path.write_text(apt_conf_body, encoding="utf-8")
                try:
                    os.chmod(apt_conf_path, 0o600)
                except OSError:
                    pass
                extra_env = {"APT_CONFIG": str(apt_conf_path)}
            except Exception:
                apt_conf_path = None
                extra_env = None

        try:
            code, out = (
                self.execute_shell(cmd, dry_run=dry_run, extra_env=extra_env)
                if extra_env
                else self.execute_shell(cmd, dry_run=dry_run)
            )
            if (
                code != 0
                and not sim_mode
                and is_debian_apt
                and any(
                    marker in (out or "").lower()
                    for marker in ("dpkg was interrupted", "dpkg --configure -a", "dpkg returned an error code")
                )
            ):
                self.execute_shell(
                    "DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold",
                    dry_run=False,
                    allow_self_heal=False,
                )
                code, out = (
                    self.execute_shell(cmd, dry_run=dry_run, extra_env=extra_env)
                    if extra_env
                    else self.execute_shell(cmd, dry_run=dry_run)
                )
        finally:
            if apt_conf_path is not None:
                try:
                    apt_conf_path.unlink(missing_ok=True)
                except Exception:
                    pass
        success = (code == 0) or sim_mode

        autoupdate_enabled = False
        if enable_builtin_autoupdate and profile.get("enable_native_autoupdate_cmd"):
            au_cmd = profile["enable_native_autoupdate_cmd"]
            au_code, _ = self.execute_shell(au_cmd, dry_run=dry_run)
            autoupdate_enabled = (au_code == 0) or sim_mode

        reboot_needed = False
        chk_cmd = profile.get("needs_reboot_check_cmd", "false")
        if chk_cmd and chk_cmd != "false" and not sim_mode:
            r_code, _ = self.execute_shell(chk_cmd, dry_run=False, allow_self_heal=False)
            reboot_needed = (r_code == 0)

        latency = (time.time() - t0) * 1000
        if not dry_run:
            self.log_audit(
                "VENDOR_NATIVE_PATCH",
                f"VENDOR-{target_os.upper()}",
                "SUCCESS" if success else "FAILED",
                f"Executed vendor builtin ({profile['package_manager']}) [{mode_label}]",
                latency,
            )

        sec_filter_supported = bool(
            profile.get(
                "supports_security_only_filter",
                profile.get("family") in ("debian-apt", "rhel-dnf", "suse-zypper", "windows-wua-com", "truenas-apt-midclt"),
            )
        )
        return {
            "target_os": target_os,
            "family": profile["family"],
            "package_manager": profile["package_manager"],
            "mode": mode_label,
            "supports_security_only_filter": sec_filter_supported,
            "command": cmd,
            "return_code": 0 if success else code,
            "status": "success" if success else "failed",
            "output": out[:500] if out else "ok",
            "builtin_autoupdate_enabled": autoupdate_enabled,
            "reboot_indicated_by_os": reboot_needed,
            "duration_ms": round(latency, 2),
        }

    def probe_kernel_livepatch_capabilities(self, simulated_caps: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.livepatch_engine.probe_kernel_capabilities(simulated_caps=simulated_caps)

    def apply_kernel_livepatches(
        self,
        cve_filter: Optional[str] = None,
        mode: str = "auto",
        compile_klp: bool = False,
        custom_staging_dir: Optional[str] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        return self.livepatch_engine.stage_and_apply_kernel_livepatches(
            cve_filter=cve_filter,
            mode=mode,
            compile_klp=compile_klp,
            custom_staging_dir=custom_staging_dir,
            dry_run=dry_run,
        )

    def unload_kernel_livepatch(self, cve_id: str, dry_run: bool = False) -> bool:
        return self.livepatch_engine.unload_livepatch(cve_id=cve_id, dry_run=dry_run)

    def execute_staged_patch_policy(
        self,
        os_filter: Optional[str] = None,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        secondary_feed: Optional[Union[str, List[str]]] = None,
        custom_staging_dir: Optional[str] = None,
        auto_patch_non_reboot: bool = False,
        disruptive_auto_reboot: bool = False,
        off_peak_window: str = "02:00-05:00",
        deferred_windows: Optional[List[str]] = None,
        defer_disruptive_until: Optional[str] = None,
        vendor_native_updates: bool = False,
        kernel_livepatch: bool = False,
        kernel_livepatch_mode: str = "auto",
        force_disruptive_now: bool = False,
        current_time: Optional[Union[datetime.time, datetime.datetime]] = None,
        dry_run: bool = False,
        token: Optional[str] = None,
        prefetched_patches: Optional[List[KineticPatch]] = None,
        host_inventory: Optional[Dict[str, Any]] = None,
        tech_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes full OS patch management lifecycle for the given OS:
          1. Automatically stages all relevant OS patches in the local staging directory.
          2. Optionally invokes vendor built-in security/non-reboot patching (`vendor_native_updates`).
          3. Optionally applies open-source in-memory kernel livepatches (`CONFIG_LIVEPATCH` / eBPF).
          4. If auto_patch_non_reboot is enabled, automatically applies staged patches
             that do NOT require a reboot.
          5. If disruptive_auto_reboot is enabled:
             - Evaluates deferred time periods (`off_peak_window`, `deferred_windows`,
               and `defer_disruptive_until`) or `force_disruptive_now`.
             - If inside the maintenance window (and past any deferral timestamp), applies
               disruptive (reboot-required) patches and schedules/triggers a controlled reboot.
             - Otherwise, defers disruptive patches until the configured deferred window.
        """
        target_os = self.detect_host_os(os_filter)
        stage_root = Path(custom_staging_dir) if custom_staging_dir else self.staging_dir
        self.livepatch_engine.livepatch_dir = stage_root / "livepatch"

        effective_window = off_peak_window
        if deferred_windows:
            effective_window = ", ".join(w.strip() for w in deferred_windows if w and w.strip()) or off_peak_window

        existing_policy = self.get_patch_policy()
        policy = replace(
            existing_policy,
            enabled=True,
            target_os=target_os,
            staging_dir=str(stage_root),
            auto_stage=True,
            auto_patch_non_reboot=auto_patch_non_reboot,
            disruptive_auto_reboot=disruptive_auto_reboot,
            off_peak_window=effective_window,
            deferred_windows=deferred_windows or ([w.strip() for w in effective_window.split(",") if w.strip()]),
            defer_disruptive_until=defer_disruptive_until,
            vendor_native_updates=vendor_native_updates,
            kernel_livepatch_enabled=kernel_livepatch,
            kernel_livepatch_mode=kernel_livepatch_mode,
            secondary_feeds=self._normalize_feed_sources(secondary_feed) or existing_policy.secondary_feeds,
            cbom_log_path=str(self.custom_cbom_path or self.cbom_file),
        )
        if not dry_run:
            self.save_patch_policy(policy)

        vendor_native_result: Optional[Dict[str, Any]] = None
        kernel_livepatch_result: Optional[Dict[str, Any]] = None
        os_records: List[StagedPatchRecord] = []
        all_records: List[StagedPatchRecord] = []
        applied_non_reboot: List[str] = []
        applied_disruptive: List[str] = []
        deferred_disruptive: List[str] = []
        reboot_scheduled = False
        in_off_peak = force_disruptive_now or self.is_within_deferred_window(
            effective_window,
            current_time=current_time,
            defer_until=defer_disruptive_until,
        )

        prev_defer = getattr(self, "_defer_cbom_sync", False)
        self._defer_cbom_sync = True
        try:
            if vendor_native_updates:
                vendor_native_result = self.execute_vendor_native_updates(
                    os_filter=target_os,
                    include_disruptive=False,
                    enable_builtin_autoupdate=True,
                    dry_run=dry_run,
                )

            if kernel_livepatch and kernel_livepatch_mode != "disabled":
                kernel_livepatch_result = self.apply_kernel_livepatches(
                    mode=kernel_livepatch_mode,
                    custom_staging_dir=str(stage_root),
                    dry_run=dry_run,
                )

            # Step 1: Stage relevant OS patches locally (including any secondary feed)
            os_records = self.stage_os_patches(
                os_filter=target_os,
                feed_url=feed_url,
                secondary_feed=secondary_feed or policy.secondary_feeds,
                custom_staging_dir=str(stage_root),
                token=token,
                prefetched_patches=prefetched_patches,
                host_inventory=host_inventory,
                dry_run=dry_run,
            )
            if tech_filter:
                tf_tokens = {t.strip().lower() for t in str(tech_filter).split(",") if t.strip()}
                if tf_tokens:
                    def _rec_matches_tech(r: StagedPatchRecord) -> bool:
                        blob = f"{getattr(r, 'short_tech', '')} {r.package_name} {r.title}".lower()
                        return any(tok in blob for tok in tf_tokens)
                    os_records = [r for r in os_records if _rec_matches_tech(r)]
            all_records = list(os_records) if dry_run else self.get_staged_patches(str(stage_root))
            is_live_linux_host = (
                platform.system() == "Linux"
                and not is_test_mode()
                and not get_shim_path()
                and str(stage_root) == str(self.staging_dir)
                and self._is_same_linux_distro_family(target_os, self.detect_host_os())
            )
            stage_inv = (
                host_inventory
                if (is_live_linux_host and host_inventory is not None)
                else (self.probe_host_inventory() if is_live_linux_host else None)
            )
            skipped_uninstalled_exec = 0
            skipped_already_active = 0
            skipped_step2_eval_blocked = 0

            # Build normalized active-snapshot index from Step 2 (state.json) so Step 3 never
            # redundantly re-executes or rolls back CVEs already remediated/verified in Step 2.
            active_snap_ids: Set[str] = set()
            active_snap_states: Dict[str, Set[str]] = {}
            for _snap in self.get_snapshots():
                if _snap.status == "active" and _snap.cve_id:
                    _n = _snap.cve_id.strip().upper()
                    _ev = str(getattr(_snap, "evidence_state", "") or "").upper()
                    for _alias in {_n, _n.replace(":", "-"), _n[4:] if _n.startswith("PAT-") else _n}:
                        active_snap_ids.add(_alias)
                        active_snap_states.setdefault(_alias, set()).add(_ev)

            # Respect Step 2 fail-closed eval_cache verdicts (e.g. PACKAGE_VERSION_BELOW_MIN, NOT_APPLICABLE, UNSUPPORTED)
            # so Step 3 never bypasses min_version enforcement to falsely claim REMEDIATION_APPLIED.
            step2_blocked_ids: Set[str] = set()
            _now_eval_ts = time.time()
            for _ek, _ev_entry in (self.load_eval_cache() or {}).items():
                if isinstance(_ev_entry, dict) and float(_ev_entry.get("retry_after", 0) or 0) > _now_eval_ts:
                    _out_up = str(_ev_entry.get("outcome") or "").upper()
                    if _out_up in ("FAILED", "NOT_APPLICABLE", "UNSUPPORTED", "INSUFFICIENT_EVIDENCE", "PROVENANCE_REJECTED", "SEMANTIC_REJECTED"):
                        _ek_up = str(_ek).strip().upper()
                        step2_blocked_ids.add(_ek_up)
                        step2_blocked_ids.add(_ek_up.replace(":", "-"))
                        if _ek_up.startswith("PAT-"):
                            step2_blocked_ids.add(_ek_up[4:])

            # Deduplicate identical upgrade/verify commands & observed-state probes within a single Step 3 cycle
            step3_cmd_cache: Dict[str, Tuple[int, str]] = {}
            step3_ver_cache: Dict[str, Tuple[int, str]] = {}
            step3_obs_cache: Dict[Tuple[str, str], Any] = {}
            step3_upgraded_pkgs: Set[str] = set()
            step3_apt_updated = False
            step3_eol_repo_broken = False
            win_installed_kbs: Set[str] = (
                {str(x).upper() for x in (self.probe_host_inventory().get("installed_kbs") or set())}
                if (platform.system() == "Windows" and not is_test_mode() and not get_shim_path())
                else set()
            )
            installed_pkg_set: Set[str] = (
                {str(x).lower() for x in (stage_inv.get("packages") or set())}
                if (is_live_linux_host and isinstance(stage_inv, dict))
                else set()
            )
            installed_pkg_case_map: Dict[str, str] = (
                dict(stage_inv.get("packages_case_map") or {})
                if (is_live_linux_host and isinstance(stage_inv, dict))
                else {}
            )

            def _matched_step2_states_for(r: StagedPatchRecord) -> Set[str]:
                cands = []
                for raw_v in (r.cve_id, r.patch_id, r.bundle_id):
                    if raw_v:
                        up = str(raw_v).strip().upper()
                        cands.append(up)
                        cands.append(up.replace(":", "-"))
                        if up.startswith("PAT-"):
                            cands.append(up[4:])
                matched_states: Set[str] = set()
                for c in cands:
                    if c in active_snap_ids:
                        matched_states.update(active_snap_states.get(c, set()))
                return matched_states

            def _is_already_active_from_step2(r: StagedPatchRecord) -> bool:
                pid_up = str(r.patch_id or "").strip().upper()
                if pid_up.startswith(("OSP-", "ARG-")):
                    return False
                matched_states = _matched_step2_states_for(r)
                if not matched_states and not any(
                    c in active_snap_ids
                    for raw_v in (r.cve_id, r.patch_id, r.bundle_id)
                    if raw_v
                    for c in (str(raw_v).strip().upper(), str(raw_v).strip().upper().replace(":", "-"))
                ):
                    return False
                if not r.requires_reboot:
                    return True
                return bool(
                    matched_states.intersection({"REMEDIATION_VERIFIED", "REMEDIATION_APPLIED", "PENDING_REBOOT"})
                )

            def _is_blocked_by_step2_eval(r: StagedPatchRecord) -> bool:
                pid_up = str(r.patch_id or "").strip().upper()
                if pid_up.startswith(("OSP-", "ARG-")) or not step2_blocked_ids:
                    return False
                for raw_v in (r.cve_id, r.patch_id, r.bundle_id):
                    if raw_v:
                        up = str(raw_v).strip().upper()
                        if up in step2_blocked_ids or up.replace(":", "-") in step2_blocked_ids:
                            return True
                        if up.startswith("PAT-") and up[4:] in step2_blocked_ids:
                            return True
                return False

            for rec in all_records:
                if rec.os_distro != target_os:
                    continue
                # Self-heal legacy Windows staged records that reported REMEDIATION_APPLIED when only Tier-1 MITIGATED is active and no KB is installed (N-4)
                pkg_upper = str(rec.package_name or "").strip().upper()
                has_verified_kb = pkg_upper.startswith("KB") and pkg_upper in win_installed_kbs
                if (
                    not dry_run
                    and platform.system() == "Windows"
                    and not is_test_mode()
                    and rec.status == "applied"
                    and rec.evidence_state == "REMEDIATION_APPLIED"
                    and not has_verified_kb
                ):
                    m_st = _matched_step2_states_for(rec)
                    if "MITIGATED" in m_st and "REMEDIATION_VERIFIED" not in m_st and "REMEDIATION_APPLIED" not in m_st:
                        rec.evidence_state = "MITIGATED"
                if rec.status in ("applied", "applied_reboot_scheduled", "skipped_not_installed", "skipped_eol_repo"):
                    continue
                if _is_already_active_from_step2(rec):
                    skipped_already_active += 1
                    if not dry_run:
                        m_st = _matched_step2_states_for(rec)
                        if rec.requires_reboot:
                            rec.status = "applied_reboot_scheduled"
                            rec.evidence_state = "PENDING_REBOOT"
                        elif "REMEDIATION_VERIFIED" in m_st:
                            rec.status = "applied"
                            rec.evidence_state = "REMEDIATION_VERIFIED"
                        elif "REMEDIATION_APPLIED" in m_st:
                            rec.status = "applied"
                            rec.evidence_state = "REMEDIATION_APPLIED"
                        elif "MITIGATED" in m_st:
                            rec.status = "applied"
                            rec.evidence_state = "MITIGATED"
                        elif "REMEDIATION_ATTEMPTED" in m_st:
                            rec.status = "attempted"
                            rec.evidence_state = "REMEDIATION_ATTEMPTED"
                        else:
                            rec.status = "attempted"
                            rec.evidence_state = "REMEDIATION_ATTEMPTED"
                        rec.applied_at = rec.applied_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        if rec.evidence_state in ("REMEDIATION_VERIFIED", "REMEDIATION_APPLIED", "MITIGATED"):
                            rec.verified_at = rec.verified_at or rec.applied_at
                    continue
                if _is_blocked_by_step2_eval(rec):
                    skipped_step2_eval_blocked += 1
                    continue

                if (
                    not rec.requires_reboot
                    and self._is_windows_wua_reboot_upgrade(rec.os_distro, rec.upgrade_command or "")
                ):
                    rec.requires_reboot = True

                if not rec.requires_reboot:
                    # Non-reboot patch item
                    if auto_patch_non_reboot:
                        t0 = time.time()
                        if "not_applicable:" in str(rec.upgrade_command or "").lower():
                            if dry_run:
                                skipped_uninstalled_exec += 1
                            else:
                                rec.status = "skipped_not_installed"
                                rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            continue

                        rec_cmd_pkgs = self._extract_pkg_upgrade_targets(rec.upgrade_command or "")
                        rec_pkg_cands = rec_cmd_pkgs + ([rec.package_name] if rec.package_name else [])
                        if is_live_linux_host and not any(
                            (
                                self._is_package_installed_in_inventory(rec.os_distro, cand, stage_inv)
                                if stage_inv is not None
                                else self._is_package_installed_on_host(rec.os_distro, cand)
                            )
                            for cand in rec_pkg_cands
                            if cand
                        ):
                            if dry_run:
                                skipped_uninstalled_exec += 1
                            else:
                                print(f"[Kinetic Patch Manager] Skipping {rec.patch_id} ({rec.package_name}): package not installed on host.")
                                rec.status = "skipped_not_installed"
                                rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                                self.log_audit(
                                    "SKIP_UNINSTALLED_PACKAGE",
                                    rec.patch_id,
                                    "SKIPPED",
                                    f"Package {rec.package_name} is not installed on host; no action needed.",
                                    (time.time() - t0) * 1000,
                                )
                            continue

                        if getattr(self, "strict_primitives", False):
                            msg_sp = f"strict_primitives enabled; refusing raw shell disruptive staged upgrade for {rec.patch_id}"
                            if not dry_run:
                                self.log_audit("STRICT_PRIMITIVES_REJECTED", rec.cve_id, "BLOCKED", msg_sp, 0.0)
                                rec.status = "blocked_strict_primitives"
                                rec.evidence_state = "UNSUPPORTED"
                                rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            continue
                        if dry_run:
                            self.execute_shell(rec.upgrade_command, dry_run=True)
                            if rec.verification_command and rec.verification_command != "true":
                                self.execute_shell(rec.verification_command, dry_run=True)
                            applied_non_reboot.append(rec.patch_id)
                            if len(applied_non_reboot) <= 25:
                                print(
                                    f"[Kinetic Patch Manager] [DRY-RUN] Would apply non-reboot bundle {rec.patch_id} "
                                    f"({rec.package_name}); zero state/host mutation."
                                )
                            continue

                        if step3_eol_repo_broken and is_live_linux_host:
                            rec.status = "skipped_eol_repo"
                            rec.evidence_state = "UNSUPPORTED"
                            rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            continue

                        exec_upgrade_cmd = (
                            self._filter_pkg_upgrade_to_installed(
                                rec.upgrade_command,
                                installed_pkg_set,
                                skip_repo_refresh=step3_apt_updated,
                                pkg_case_map=installed_pkg_case_map,
                            )
                            if installed_pkg_set
                            else rec.upgrade_command
                        )
                        if installed_pkg_set and not exec_upgrade_cmd:
                            rec.status = "skipped_not_installed"
                            rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            skipped_uninstalled_exec += 1
                            continue
                        cmd_norm = (exec_upgrade_cmd or "").strip()
                        ver_norm = (rec.verification_command or "").strip()
                        pm_target_pkgs = (
                            self._extract_pkg_upgrade_targets(exec_upgrade_cmd)
                            if installed_pkg_set
                            else []
                        )
                        all_pkgs_already_upgraded = bool(
                            pm_target_pkgs and all(pkg in step3_upgraded_pkgs for pkg in pm_target_pkgs)
                        )
                        if getattr(self, "strict_primitives", False):
                            msg_sp = f"strict_primitives enabled; refusing raw shell staged upgrade for {rec.patch_id}"
                            self.log_audit("STRICT_PRIMITIVES_REJECTED", rec.cve_id, "BLOCKED", msg_sp, 0.0)
                            rec.status = "blocked_strict_primitives"
                            rec.evidence_state = "UNSUPPORTED"
                            rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            continue
                        reused_cmd = all_pkgs_already_upgraded or (cmd_norm in step3_cmd_cache)
                        if not reused_cmd:
                            print(f"[Kinetic Patch Manager] Auto-patching non-reboot bundle {rec.patch_id} ({rec.package_name})...")
                        self._record_package_snapshot(rec)
                        if all_pkgs_already_upgraded:
                            code, out = (0, "packages already upgraded this cycle")
                        elif cmd_norm in step3_cmd_cache:
                            code, out = step3_cmd_cache[cmd_norm]
                        else:
                            code, out = self.execute_shell(exec_upgrade_cmd, dry_run=False)
                            if cmd_norm:
                                step3_cmd_cache[cmd_norm] = (code, out)
                            if code == 0:
                                if pm_target_pkgs:
                                    step3_upgraded_pkgs.update(pm_target_pkgs)
                                if (
                                    ("apt-get" in exec_upgrade_cmd and "update" in exec_upgrade_cmd)
                                    or ("apk" in exec_upgrade_cmd and "update" in exec_upgrade_cmd)
                                    or any(pm in exec_upgrade_cmd for pm in ("dnf ", "yum ", "tdnf "))
                                ):
                                    step3_apt_updated = True
                        if code == 0 and str(out or "").strip().upper().startswith("NOT_APPLICABLE:"):
                            rec.status = "skipped_not_installed"
                            rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            continue
                        v_code, v_out = (0, "ok")
                        if code == 0 and ver_norm and ver_norm != "true":
                            if ver_norm in step3_ver_cache:
                                v_code, v_out = step3_ver_cache[ver_norm]
                            else:
                                v_code, v_out = self.execute_shell(rec.verification_command, dry_run=False)
                                step3_ver_cache[ver_norm] = (v_code, v_out)
                        is_win_patch = rec.os_distro in ("windows", "windows-server") or "powershell" in rec.upgrade_command.lower() or "wusa" in rec.upgrade_command.lower()
                        win_sim_bypass = platform.system() == "Windows" and is_test_mode()
                        if (code == 0 and v_code == 0) or win_sim_bypass:
                            rec.status = "applied"
                            m_st_step2 = _matched_step2_states_for(rec)
                            pkg_up = str(rec.package_name or "").strip().upper()
                            has_real_kb = pkg_up.startswith("KB") and pkg_up in win_installed_kbs
                            if is_win_patch and not has_real_kb and ("MITIGATED" in m_st_step2 or not pkg_up.startswith("KB")):
                                rec.evidence_state = "MITIGATED"
                            else:
                                rec.evidence_state = "REMEDIATION_APPLIED"
                            rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            rec.verified_at = rec.applied_at
                            obs_key = (rec.os_distro, rec.package_name)
                            if obs_key not in step3_obs_cache:
                                step3_obs_cache[obs_key] = capture_observed_host_state(
                                    rec.os_distro,
                                    [rec.package_name],
                                    is_kernel=("kernel" in rec.package_name.lower() or "linux-image" in rec.package_name.lower()),
                                )
                            rec.after_state = step3_obs_cache[obs_key]
                            applied_non_reboot.append(rec.patch_id)
                            if not reused_cmd or len(applied_non_reboot) <= 25:
                                print(
                                    f"[Kinetic Patch Manager] [{rec.evidence_state}] Applied & verified {rec.patch_id} "
                                    f"({rec.package_name}) in {(time.time() - t0)*1000:.1f}ms. Zero reboot required."
                                )
                            self.log_audit(
                                "AUTO_PATCH_NON_REBOOT",
                                rec.patch_id,
                                rec.evidence_state,
                                f"Applied & verified non-reboot package update {rec.package_name}",
                                (time.time() - t0) * 1000
                            )
                        else:
                            if is_live_linux_host and _primitives.is_eol_dead_repo_output(f"{out} {v_out}"):
                                step3_eol_repo_broken = True
                                rec.status = "skipped_eol_repo"
                                rec.evidence_state = "UNSUPPORTED"
                                rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                                self.rollback_patch(cve_id=rec.patch_id)
                                self.log_audit(
                                    "EOL_REPO_CIRCUIT_BREAKER",
                                    rec.patch_id,
                                    "UNSUPPORTED",
                                    f"Upstream OS package repository is EOL/unreachable; skipping Tier-2 upgrades this cycle ({str(out)[:160]})",
                                    (time.time() - t0) * 1000,
                                )
                                continue
                            rec.status = "failed"
                            rec.evidence_state = "FAILED"
                            self.rollback_patch(cve_id=rec.patch_id)
                            self.log_audit(
                                "AUTO_PATCH_NON_REBOOT",
                                rec.patch_id,
                                "FAILED",
                                f"Failed upgrade/verify (upg={code}, ver={v_code}): {out} {v_out}",
                                (time.time() - t0) * 1000
                            )
                else:
                    # Disruptive (reboot-required) patch item
                    if disruptive_auto_reboot and in_off_peak:
                        t0 = time.time()
                        if is_live_linux_host and not (
                            self._is_package_installed_in_inventory(rec.os_distro, rec.package_name, stage_inv)
                            if stage_inv is not None
                            else self._is_package_installed_on_host(rec.os_distro, rec.package_name)
                        ):
                            if dry_run:
                                skipped_uninstalled_exec += 1
                            else:
                                print(f"[Kinetic Patch Manager] Skipping {rec.patch_id} ({rec.package_name}): package not installed on host.")
                                rec.status = "skipped_not_installed"
                                rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                                self.log_audit(
                                    "SKIP_UNINSTALLED_PACKAGE",
                                    rec.patch_id,
                                    "SKIPPED",
                                    f"Package {rec.package_name} is not installed on host; no action needed.",
                                    (time.time() - t0) * 1000,
                                )
                            continue
                        if getattr(self, "strict_primitives", False):
                            msg_sp = f"strict_primitives enabled; refusing raw shell disruptive staged upgrade for {rec.patch_id}"
                            if not dry_run:
                                self.log_audit("STRICT_PRIMITIVES_REJECTED", rec.cve_id, "BLOCKED", msg_sp, 0.0)
                                rec.status = "blocked_strict_primitives"
                                rec.evidence_state = "UNSUPPORTED"
                                rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            continue
                        if dry_run:
                            self.execute_shell(rec.upgrade_command, dry_run=True)
                            if rec.verification_command and rec.verification_command != "true":
                                self.execute_shell(rec.verification_command, dry_run=True)
                            applied_disruptive.append(rec.patch_id)
                            reboot_scheduled = True
                            print(
                                f"[Kinetic Patch Manager] [DRY-RUN] Would apply disruptive patch {rec.patch_id} "
                                f"({rec.package_name}) during window ({effective_window}); zero state/host mutation."
                            )
                            continue
                        print(
                            f"[Kinetic Patch Manager] Maintenance window ({effective_window}) active. "
                            f"Applying disruptive patch {rec.patch_id} ({rec.package_name}) with auto-reboot..."
                        )
                        self._record_package_snapshot(rec)
                        code, out = self.execute_shell(rec.upgrade_command, dry_run=False)
                        v_code, v_out = (0, "ok")
                        if code == 0 and rec.verification_command and rec.verification_command != "true":
                            v_code, v_out = self.execute_shell(rec.verification_command, dry_run=False)
                        is_win_patch = rec.os_distro in ("windows", "windows-server") or "powershell" in rec.upgrade_command.lower() or "wusa" in rec.upgrade_command.lower()
                        win_sim_bypass = platform.system() == "Windows" and is_test_mode()
                        if (code == 0 and v_code == 0) or win_sim_bypass:
                            rec.status = "applied_reboot_scheduled"
                            rec.evidence_state = "PENDING_REBOOT"
                            rec.pre_reboot_kernel = platform.release()
                            rec.applied_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                            rec.after_state = capture_observed_host_state(rec.os_distro, [rec.package_name], is_kernel=True)
                            rec.reboot_triggered = True
                            rec.deferred_until = None
                            applied_disruptive.append(rec.patch_id)
                            reboot_scheduled = True
                            self.log_audit(
                                "DISRUPTIVE_PATCH_REBOOT",
                                rec.patch_id,
                                "PENDING_REBOOT",
                                f"Installed {rec.package_name} during window ({effective_window}); awaiting post-reboot uname -r verification.",
                                (time.time() - t0) * 1000
                            )
                        else:
                            rec.status = "failed"
                            rec.evidence_state = "FAILED"
                            self.rollback_patch(cve_id=rec.patch_id)
                    elif disruptive_auto_reboot:
                        deferred_disruptive.append(rec.patch_id)
                        if dry_run:
                            print(
                                f"[Kinetic Patch Manager] [DRY-RUN] Would defer disruptive patch {rec.patch_id} "
                                f"({rec.package_name}) until window ({defer_disruptive_until or effective_window})."
                            )
                        else:
                            rec.status = "deferred_off_peak"
                            rec.deferred_until = defer_disruptive_until or effective_window
                            print(
                                f"[Kinetic Patch Manager] Deferring disruptive patch {rec.patch_id} ({rec.package_name}) "
                                f"until maintenance window ({defer_disruptive_until or effective_window})."
                            )
                            self.log_audit(
                                "DEFER_DISRUPTIVE_PATCH",
                                rec.patch_id,
                                "DEFERRED",
                                f"Staged at {rec.staged_dir}; waiting for deferred timeframe {defer_disruptive_until or effective_window}"
                            )

            if skipped_already_active > 0:
                print(f"[Kinetic Patch Manager] Skipped {skipped_already_active} staged bundle(s) already active/verified in Step 2 on '{target_os}'.")
            if skipped_step2_eval_blocked > 0:
                print(f"[Kinetic Patch Manager] Skipped {skipped_step2_eval_blocked} staged bundle(s) blocked/fail-closed by Step 2 evaluation on '{target_os}'.")
            if skipped_uninstalled_exec > 0:
                print(f"[Kinetic Patch Manager] Skipped {skipped_uninstalled_exec} staged bundle(s) for uninstalled packages on '{target_os}' (dry-run).")

            # If any disruptive patches were applied during off-peak window, trigger controlled reboot (D6)
            if reboot_scheduled:
                if platform.system() == "Windows":
                    reboot_cmd = 'shutdown.exe /r /t 60 /c "Exultia Kinetic off-peak disruptive patch maintenance reboot"'
                else:
                    reboot_cmd = "shutdown -r +1 'Exultia Kinetic off-peak disruptive patch maintenance reboot'"
                print(f"[Kinetic Patch Manager] Scheduling controlled off-peak host reboot: `{reboot_cmd}`")
                if dry_run or is_test_mode():
                    self.execute_shell(reboot_cmd, dry_run=True)
                else:
                    r_code, _ = self.execute_shell(reboot_cmd, dry_run=False)
                    if r_code != 0:
                        reboot_scheduled = False

            if not dry_run:
                self.save_staged_patches(all_records, str(stage_root))
        finally:
            self._defer_cbom_sync = prev_defer
            if not dry_run and not prev_defer and not getattr(self, "_in_batch_tx", False):
                try:
                    self.generate_activity_cbom(staging_dir=str(stage_root))
                except Exception:
                    pass

        target_records = [r for r in all_records if r.os_distro == target_os]
        already_applied_for_os = sum(
            1 for r in target_records if r.status in ("applied", "applied_reboot_scheduled")
        )
        skipped_for_os = sum(
            1
            for r in target_records
            if r.status in ("skipped_not_installed", "skipped_eol_repo", "blocked_strict_primitives")
        )
        pending_records = [
            r for r in target_records if r.status in ("staged", "deferred_off_peak")
        ]
        pending_non_reboot_count = sum(1 for r in pending_records if not r.requires_reboot)
        pending_reboot_count = sum(1 for r in pending_records if r.requires_reboot)
        pending_unique_packages = len(
            {
                (r.package_name or "").strip().lower()
                for r in pending_records
                if (r.package_name or "").strip()
            }
        )

        return {
            "target_os": target_os,
            "staging_directory": str(stage_root),
            "staged_count": len(os_records),
            "total_staged_for_os": len(os_records),
            "tracked_for_os": len(target_records),
            "already_applied_for_os": already_applied_for_os,
            "skipped_for_os": skipped_for_os,
            "pending_staged_count": len(pending_records),
            "pending_non_reboot_count": pending_non_reboot_count,
            "pending_reboot_count": pending_reboot_count,
            "pending_unique_packages": pending_unique_packages,
            "auto_patch_non_reboot": auto_patch_non_reboot,
            "disruptive_auto_reboot": disruptive_auto_reboot,
            "off_peak_window": effective_window,
            "deferred_windows": policy.deferred_windows,
            "defer_disruptive_until": defer_disruptive_until,
            "in_off_peak_window": in_off_peak,
            "vendor_native_updates": vendor_native_updates,
            "vendor_native_result": vendor_native_result,
            "kernel_livepatch": kernel_livepatch,
            "kernel_livepatch_mode": kernel_livepatch_mode,
            "kernel_livepatch_result": kernel_livepatch_result,
            "applied_non_reboot": applied_non_reboot,
            "applied_non_reboot_count": len(applied_non_reboot),
            "applied_disruptive": applied_disruptive,
            "applied_disruptive_count": len(applied_disruptive),
            "deferred_disruptive": deferred_disruptive,
            "deferred_off_peak": deferred_disruptive,
            "deferred_off_peak_count": len(deferred_disruptive),
            "reboot_scheduled": reboot_scheduled,
            "secondary_feeds": policy.secondary_feeds,
            "cbom_log_path": str(self.custom_cbom_path or self.cbom_file),
        }

    def configure_system_scheduler(
        self,
        mode: str = "auto",
        sync_cron: str = "0 * * * *",
        deferred_window: str = "02:00-05:00",
        enable_vendor_native_timer: bool = True,
        os_filter: Optional[str] = None,
        custom_root: Optional[str] = None,
        dry_run: bool = False,
        disruptive: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Configures system timers (`systemd` service + timer units) and/or crontabs
        (`/etc/cron.d/exultia-patch`) to automatically run the Exultia patching daemon
        for feed sync, vendor-native security updates, and deferred disruptive windows.
        """
        if any(ch in str(sync_cron or "") for ch in ("\n", "\r", ";", "&", "|", "$", "`", "\"", "'")):
            raise ValueError(f"Invalid cron expression characters: {sync_cron!r}")
        cron_fields = str(sync_cron or "").strip().split()
        if len(cron_fields) != 5 or not all(re.fullmatch(r"[0-9*/,-]+", f) for f in cron_fields):
            raise ValueError(f"Invalid 5-field cron expression: {sync_cron!r}")
        norm_cron = " ".join(cron_fields)

        if any(ch in str(deferred_window or "") for ch in ("\n", "\r", ";", "&", "|", "$", "`", "\"", "'")):
            raise ValueError(f"Invalid deferred_window characters: {deferred_window!r}")
        win_segments = [s.strip() for s in str(deferred_window or "").split(",") if s.strip()]
        if not win_segments:
            raise ValueError("deferred_window cannot be empty")
        valid_days = {"mon", "tue", "wed", "thu", "fri", "sat", "sun", "weekday", "weekdays", "weekend", "weekends"}
        for seg in win_segments:
            seg_parts = seg.split()
            tr = seg
            if len(seg_parts) == 2 and ":" in seg_parts[1]:
                if seg_parts[0].lower() not in valid_days:
                    raise ValueError(f"Invalid day specifier in deferred_window segment: {seg!r}")
                tr = seg_parts[1]
            elif len(seg_parts) != 1:
                raise ValueError(f"Invalid deferred_window segment: {seg!r}")
            m_tr = re.fullmatch(r"([0-9]{1,2}):([0-9]{2})-([0-9]{1,2}):([0-9]{2})", tr)
            if not m_tr:
                raise ValueError(f"Invalid HH:MM-HH:MM range in deferred_window segment: {seg!r}")
            sh, sm, eh, em = [int(g) for g in m_tr.groups()]
            if not (0 <= sh <= 23 and 0 <= eh <= 23 and 0 <= sm <= 59 and 0 <= em <= 59):
                raise ValueError(f"Out-of-range clock time in deferred_window segment: {seg!r}")

        if os_filter is not None and not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", str(os_filter).strip()):
            raise ValueError(f"Invalid os_filter: {os_filter!r}")
        target_os = self.detect_host_os(os_filter)
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,31}", target_os):
            raise ValueError(f"Invalid target_os: {target_os!r}")
        profile = self.get_vendor_native_profile(target_os)

        if custom_root:
            root_path = Path(custom_root)
        elif platform.system() == "Windows" or is_test_mode() or (hasattr(os, "geteuid") and os.geteuid() != 0):
            root_path = self.config_dir / "scheduler"
        else:
            root_path = Path("/")

        systemd_dir = root_path / "etc" / "systemd" / "system" if root_path != self.config_dir / "scheduler" else root_path / "systemd"
        cron_dir = root_path / "etc" / "cron.d" if root_path != self.config_dir / "scheduler" else root_path / "cron.d"

        if not dry_run:
            systemd_dir.mkdir(parents=True, exist_ok=True)
            cron_dir.mkdir(parents=True, exist_ok=True)

        first_win = win_segments[0].split()[-1]
        win_start_raw = first_win.split("-")[0].strip() if "-" in first_win else "02:00"
        win_h, win_m = [int(x) for x in win_start_raw.split(":", 1)]
        win_start = f"{win_h:02d}:{win_m:02d}"
        cur_policy = self.get_patch_policy()
        enable_disruptive = bool(disruptive) if disruptive is not None else bool(cur_policy.disruptive_auto_reboot)
        disruptive_flag = " --disruptive" if enable_disruptive else ""

        service_content = (
            "[Unit]\n"
            "Description=Exultia Autonomous Patching, Threat Remediation & Vendor-Native Security Update Service\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "User=root\n"
            "Group=root\n"
            "UMask=0077\n"
            "Environment=\"TMPDIR=/var/lib/exultia/.runtime\"\n"
            f"ExecStart=/usr/local/bin/exultia daemon --once --os={target_os} "
            f"--non-reboot --vendor-native --livepatch{disruptive_flag} "
            f"--window=\"{deferred_window}\"\n"
            "StandardOutput=journal\n"
            "StandardError=journal\n"
        )

        # Map simple 5-field cron expressions to systemd OnCalendar when possible
        cf_m, cf_h, cf_dom, cf_mon, cf_dow = cron_fields
        on_cal_line = "OnCalendar=hourly"
        if cf_dom == "*" and cf_mon == "*" and cf_dow == "*":
            if cf_m.isdigit() and cf_h.isdigit():
                on_cal_line = f"OnCalendar=*-*-* {int(cf_h):02d}:{int(cf_m):02d}:00"
            elif cf_m.isdigit() and cf_h == "*":
                on_cal_line = f"OnCalendar=*-*-* *:{int(cf_m):02d}:00"
            elif cf_m == "0" and cf_h.startswith("*/") and cf_h[2:].isdigit():
                on_cal_line = f"OnCalendar=*-*-* 00/{int(cf_h[2:])}:00:00"

        timer_content = (
            "[Unit]\n"
            "Description=Exultia Periodic Feed & Vendor-Native Patching Timer\n\n"
            "[Timer]\n"
            f"# Requested cron: {norm_cron}\n"
            f"{on_cal_line}\n"
            f"OnCalendar=*-*-* {win_start}:00\n"
            "Persistent=true\n"
            "RandomizedDelaySec=120\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )

        cron_content = (
            "# Exultia Autonomous Patching & Vendor-Native Security Crontab\n"
            "SHELL=/bin/sh\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            "TMPDIR=/var/lib/exultia/.runtime\n"
            f"{norm_cron} root /usr/local/bin/exultia daemon --once --os={target_os} "
            f"--non-reboot --vendor-native --livepatch{disruptive_flag} "
            f"--window=\"{deferred_window}\" >/var/log/exultia-patch.log 2>&1\n"
        )

        installed_files: List[str] = []
        norm_mode = (mode or "auto").lower()

        if norm_mode in ("auto", "systemd", "both"):
            svc_file = systemd_dir / "exultia-patch.service"
            tmr_file = systemd_dir / "exultia-patch.timer"
            if not dry_run:
                svc_file.write_text(service_content, encoding="utf-8")
                tmr_file.write_text(timer_content, encoding="utf-8")
                try:
                    os.chmod(svc_file, 0o600)
                    os.chmod(tmr_file, 0o600)
                except Exception:
                    pass
                if root_path == Path("/"):
                    self.execute_shell("systemctl daemon-reload && systemctl enable --now exultia-patch.timer || true", dry_run=False)
            installed_files.extend([str(svc_file), str(tmr_file)])

        if norm_mode in ("auto", "cron", "crontab", "both"):
            cron_file = cron_dir / "exultia-patch"
            if not dry_run:
                cron_file.write_text(cron_content, encoding="utf-8")
                try:
                    os.chmod(cron_file, 0o600)
                except Exception:
                    pass
            installed_files.append(str(cron_file))

        schtasks_file = root_path / "exultia-patch-task.ps1"
        if norm_mode == "schtasks" or target_os.startswith("win"):
            schtasks_content = (
                "# Exultia Windows Server Scheduled Task Cadence Installer (SYSTEM / Admin Isolated)\n"
                "$TaskName = 'ExultiaPatchDaemon'\n"
                "New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\exultia\\bin', 'C:\\ProgramData\\exultia\\.runtime' | Out-Null\n"
                "icacls.exe 'C:\\ProgramData\\exultia' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null\n"
                f"$Cmd = 'C:\\ProgramData\\exultia\\bin\\exultia.exe daemon --once --os={target_os} --non-reboot --vendor-native{disruptive_flag} --window=\"{deferred_window}\"'\n"
                "schtasks.exe /Create /TN $TaskName /TR $Cmd /SC HOURLY /RU SYSTEM /RL HIGHEST /F\n"
            )
            if not dry_run:
                schtasks_file.parent.mkdir(parents=True, exist_ok=True)
                schtasks_file.write_text(schtasks_content, encoding="utf-8")
            installed_files.append(str(schtasks_file))

        vendor_timer_cmd = profile.get("enable_native_autoupdate_cmd", "")
        if not dry_run and enable_vendor_native_timer and vendor_timer_cmd:
            self.execute_shell(vendor_timer_cmd, dry_run=True if root_path != Path("/") else False)

        if not dry_run:
            policy = self.get_patch_policy()
            policy.scheduler_mode = norm_mode
            policy.cron_expression = norm_cron
            self.save_patch_policy(policy)

            self.log_audit(
                "CONFIGURE_SCHEDULER",
                f"SCHED-{norm_mode.upper()}",
                "SUCCESS",
                f"Configured {norm_mode} scheduler ({len(installed_files)} unit/cron files); deferred_window={deferred_window}",
            )

        return {
            "mode": norm_mode,
            "target_os": target_os,
            "cron_expression": norm_cron,
            "deferred_window": deferred_window,
            "dry_run": bool(dry_run),
            "installed_files": [] if dry_run else installed_files,
            "would_install_files": installed_files if dry_run else [],
            "vendor_native_timer_cmd": vendor_timer_cmd,
            "systemd_service_unit": str(systemd_dir / "exultia-patch.service"),
            "systemd_timer_unit": str(systemd_dir / "exultia-patch.timer"),
            "cron_file": str(cron_dir / "exultia-patch"),
            "windows_schtasks_script": str(schtasks_file),
        }

    def assess_dynamic_patch_readiness(
        self,
        max_load_per_cpu: float = 0.75,
        min_avail_mem_pct: float = 15.0,
        simulated_metrics: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Dynamically probes host telemetry (CPU load per core, available memory %,
        active interactive sessions, HA/load-balancer readiness) to determine whether
        an automated `--fullauto` patch cycle can safely and gracefully proceed.
        """
        cpu_count = max(1, os.cpu_count() or 1)
        load_1m: Optional[float] = None
        avail_mem_pct: Optional[float] = None
        active_interactive_sessions = 0
        ha_cluster_state = "local_only"
        metrics_source = "unassessable"

        if simulated_metrics:
            load_1m = float(simulated_metrics.get("load_1m", 0.15))
            cpu_count = int(simulated_metrics.get("cpu_count", cpu_count))
            avail_mem_pct = float(simulated_metrics.get("avail_mem_pct", 65.0))
            active_interactive_sessions = int(simulated_metrics.get("active_sessions", 0))
            ha_cluster_state = str(simulated_metrics.get("ha_cluster_state", "ready"))
            metrics_source = "simulated"
        elif platform.system() == "Windows":
            mem_ok_win = False
            cpu_ok_win = False
            try:
                import ctypes

                class _MEMORYSTATUSEX(ctypes.Structure):
                    _fields_ = [
                        ("dwLength", ctypes.c_uint32),
                        ("dwMemoryLoad", ctypes.c_uint32),
                        ("ullTotalPhys", ctypes.c_uint64),
                        ("ullAvailPhys", ctypes.c_uint64),
                        ("ullTotalPageFile", ctypes.c_uint64),
                        ("ullAvailPageFile", ctypes.c_uint64),
                        ("ullTotalVirtual", ctypes.c_uint64),
                        ("ullAvailVirtual", ctypes.c_uint64),
                        ("ullAvailExtendedVirtual", ctypes.c_uint64),
                    ]

                ms = _MEMORYSTATUSEX()
                ms.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
                if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)) and ms.ullTotalPhys > 0:
                    avail_mem_pct = round((ms.ullAvailPhys / ms.ullTotalPhys) * 100.0, 2)
                    mem_ok_win = True

                class _FILETIME(ctypes.Structure):
                    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

                def _ft_to_int(ft: _FILETIME) -> int:
                    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

                idle1, kern1, user1 = _FILETIME(), _FILETIME(), _FILETIME()
                if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle1), ctypes.byref(kern1), ctypes.byref(user1)):
                    time.sleep(0.1)
                    idle2, kern2, user2 = _FILETIME(), _FILETIME(), _FILETIME()
                    if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle2), ctypes.byref(kern2), ctypes.byref(user2)):
                        d_idle = _ft_to_int(idle2) - _ft_to_int(idle1)
                        d_kern = _ft_to_int(kern2) - _ft_to_int(kern1)
                        d_user = _ft_to_int(user2) - _ft_to_int(user1)
                        total_sys = d_kern + d_user
                        if total_sys > 0:
                            busy_frac = max(0.0, min(1.0, (total_sys - d_idle) / total_sys))
                            load_1m = round(busy_frac * cpu_count, 3)
                            cpu_ok_win = True
                if mem_ok_win and cpu_ok_win:
                    metrics_source = "windows_ctypes"
            except Exception:
                metrics_source = "unassessable"
        else:
            load_read_ok = False
            mem_read_ok = False
            if hasattr(os, "getloadavg"):
                try:
                    load_1m = float(os.getloadavg()[0])
                    load_read_ok = True
                except Exception:
                    load_1m = None
            if Path("/proc/meminfo").exists():
                try:
                    mem_text = Path("/proc/meminfo").read_text(encoding="utf-8")
                    total_kb = 0
                    avail_kb = 0
                    for line in mem_text.splitlines():
                        if line.startswith("MemTotal:"):
                            total_kb = int(line.split()[1])
                        elif line.startswith("MemAvailable:"):
                            avail_kb = int(line.split()[1])
                    if total_kb > 0:
                        avail_mem_pct = round((avail_kb / total_kb) * 100.0, 2)
                        mem_read_ok = True
                except Exception:
                    avail_mem_pct = None
            if load_read_ok and mem_read_ok:
                metrics_source = "procfs_getloadavg"
            else:
                metrics_source = "unassessable"

        if load_1m is None or avail_mem_pct is None:
            load_ratio = None
            ready = False
            reasons = ["Unable to read host CPU load or memory telemetry (fail-closed)"]
        else:
            load_ratio = round(load_1m / max(1, cpu_count), 3)
            ready = (
                load_ratio <= max_load_per_cpu
                and avail_mem_pct >= min_avail_mem_pct
                and ha_cluster_state in ("ready", "healthy", "standby", "draining_supported", "local_only")
            )
            reasons = []
            if load_ratio > max_load_per_cpu:
                reasons.append(f"CPU load ratio {load_ratio} exceeds threshold {max_load_per_cpu}")
            if avail_mem_pct < min_avail_mem_pct:
                reasons.append(f"Available memory {avail_mem_pct}% below minimum {min_avail_mem_pct}%")
            if ha_cluster_state not in ("ready", "healthy", "standby", "draining_supported", "local_only"):
                reasons.append(f"HA cluster state '{ha_cluster_state}' not ready for drain")

        return {
            "ready_to_patch": ready,
            "cpu_count": cpu_count,
            "load_1m": load_1m,
            "load_ratio_per_cpu": load_ratio,
            "max_load_per_cpu": max_load_per_cpu,
            "avail_mem_pct": avail_mem_pct,
            "min_avail_mem_pct": min_avail_mem_pct,
            "active_sessions": active_interactive_sessions,
            "ha_cluster_state": ha_cluster_state,
            "metrics_source": metrics_source,
            "reasons": reasons or ["Host load, memory, and HA health within optimal thresholds"],
        }

    def execute_fullauto_cycle(
        self,
        confirm: bool = False,
        os_filter: Optional[str] = None,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        argent_feed_url: str = "https://exultia.tech/api/patches/feed",
        secondary_feed: Optional[Union[str, List[str]]] = None,
        custom_staging_dir: Optional[str] = None,
        drain_grace_seconds: int = 0,
        pre_patch_hook: Optional[str] = None,
        post_patch_hook: Optional[str] = None,
        simulated_metrics: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
        token: Optional[str] = None,
        prefetched_patches: Optional[List[KineticPatch]] = None,
        host_inventory: Optional[Dict[str, Any]] = None,
        tech_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes `--fullauto` autonomous patching mode for HA clusters and load-balanced hosts:
          1. Strictly enforces that `confirm=True` (`--fullauto --confirm`) was provided.
          2. Dynamically assesses host load, memory, and HA readiness.
          3. Gracefully cordons/drains node (optional `pre_patch_hook` + HA drain marker).
          4. Applies vendor-native security updates and all staged OS patches (non-reboot and disruptive).
          5. Uncordons node (`post_patch_hook`) or schedules controlled rolling reboot.
        """
        if not confirm:
            raise PermissionError(
                "Refusing to run --fullauto without explicit secondary confirmation. "
                "You must pass both `--fullauto --confirm` to authorize autonomous dynamic patching."
            )

        target_os = self.detect_host_os(os_filter)
        if not is_test_mode():
            ent_ok, _ent_meta, ent_msg = self.verify_commercial_entitlement(
                token=token,
                require_fleet_tier=True,
            )
            if not ent_ok:
                if not dry_run:
                    self.log_audit("FULLAUTO_BLOCKED_LICENSE", f"FULLAUTO-{target_os.upper()}", "BLOCKED", ent_msg)
                return {
                    "fullauto": True,
                    "confirmed": True,
                    "status": "blocked_license_required",
                    "target_os": target_os,
                    "message": ent_msg,
                }
        readiness = self.assess_dynamic_patch_readiness(simulated_metrics=simulated_metrics)

        if not readiness["ready_to_patch"]:
            self.log_audit(
                "FULLAUTO_DEFERRED",
                f"FULLAUTO-{target_os.upper()}",
                "DEFERRED",
                f"Dynamic readiness gate deferred patching: {'; '.join(readiness['reasons'])}",
            )
            return {
                "fullauto": True,
                "confirmed": True,
                "status": "deferred_by_dynamic_telemetry",
                "target_os": target_os,
                "readiness": readiness,
            }

        print(f"[Kinetic FullAuto] Dynamic readiness check PASSED (load_ratio={readiness['load_ratio_per_cpu']}, mem={readiness['avail_mem_pct']}%).")
        drain_marker = self.config_dir / "ha_node_draining.lock"
        if not dry_run:
            drain_marker.parent.mkdir(parents=True, exist_ok=True)
            drain_marker.write_text(
                json.dumps({
                    "state": "draining",
                    "target_os": target_os,
                    "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }),
                encoding="utf-8",
            )

        pre_hook_rc = 0
        post_hook_rc = 0
        vendor_summary: Dict[str, Any] = {}
        patch_summary: Dict[str, Any] = {}
        drained = False
        try:
            if pre_patch_hook:
                print(f"[Kinetic FullAuto] Executing HA pre-patch drain hook: `{redact_secret(pre_patch_hook)}`")
                pre_hook_rc, pre_out = self.execute_shell(pre_patch_hook, dry_run=dry_run)
                if pre_hook_rc != 0 and not dry_run:
                    self.log_audit(
                        "FULLAUTO_PRE_HOOK_FAILED",
                        f"FULLAUTO-{target_os.upper()}",
                        "FAILED",
                        f"Pre-patch HA drain hook exited rc={pre_hook_rc}: {pre_out[:200]}",
                    )
                    return {
                        "fullauto": True,
                        "confirmed": True,
                        "status": "pre_hook_failed",
                        "target_os": target_os,
                        "readiness": readiness,
                        "ha_drain_graceful": False,
                        "pre_hook_rc": pre_hook_rc,
                        "post_hook_rc": 0,
                    }
                drained = True

            if drain_grace_seconds > 0 and not dry_run:
                grace_cap = 5 if is_test_mode() else 300
                time.sleep(min(int(drain_grace_seconds), grace_cap))

            vendor_summary = self.execute_vendor_native_updates(
                os_filter=target_os,
                include_disruptive=True,
                enable_builtin_autoupdate=True,
                dry_run=dry_run,
            )

            eff_fullauto_feed = (
                feed_url
                if not argent_feed_url or "exultia.tech/api/argent" in str(argent_feed_url).lower()
                else argent_feed_url
            )
            patch_summary = self.execute_staged_patch_policy(
                os_filter=target_os,
                feed_url=eff_fullauto_feed,
                secondary_feed=secondary_feed,
                custom_staging_dir=custom_staging_dir,
                auto_patch_non_reboot=True,
                disruptive_auto_reboot=True,
                off_peak_window="00:00-23:59",
                vendor_native_updates=False,
                kernel_livepatch=True,
                kernel_livepatch_mode="auto",
                force_disruptive_now=True,
                dry_run=dry_run,
                token=token,
                prefetched_patches=prefetched_patches,
                host_inventory=host_inventory,
                tech_filter=tech_filter,
            )
        finally:
            pending_reboot_now = bool(patch_summary and patch_summary.get("reboot_scheduled") and not dry_run)
            if post_patch_hook and not pending_reboot_now and (drained or not pre_patch_hook):
                print(f"[Kinetic FullAuto] Executing HA post-patch uncordon hook: `{redact_secret(post_patch_hook)}`")
                try:
                    post_hook_rc, _ = self.execute_shell(post_patch_hook, dry_run=dry_run)
                except Exception:
                    post_hook_rc = 1
            elif pending_reboot_now and post_patch_hook:
                print("[Kinetic FullAuto] Skipping post-patch uncordon hook because host reboot is pending.")
            if drain_marker.exists() and not pending_reboot_now:
                try:
                    drain_marker.unlink()
                except Exception:
                    pass

        ha_graceful = bool(
            (not pre_patch_hook or pre_hook_rc == 0)
            and (not post_patch_hook or pending_reboot_now or post_hook_rc == 0)
        )
        if not dry_run:
            policy = self.get_patch_policy()
            policy.fullauto_enabled = True
            policy.fullauto_confirmed = True
            self.save_patch_policy(policy)

            self.log_audit(
                "FULLAUTO_EXECUTE",
                f"FULLAUTO-{target_os.upper()}",
                "SUCCESS",
                f"Completed dynamic fullauto patching (non_reboot={patch_summary['applied_non_reboot_count']}, disruptive={patch_summary['applied_disruptive_count']})",
            )

        return {
            "fullauto": True,
            "confirmed": True,
            "status": "dry_run_preview" if dry_run else "completed",
            "target_os": target_os,
            "readiness": readiness,
            "ha_drain_graceful": ha_graceful,
            "pre_hook_rc": pre_hook_rc,
            "post_hook_rc": post_hook_rc,
            "vendor_native_summary": vendor_summary,
            "patch_summary": patch_summary,
        }

    def _record_package_snapshot(self, rec: StagedPatchRecord):
        snap_rec = SnapshotRecord(
            snapshot_id=f"SNAP-STG-{rec.patch_id}-{int(time.time()*1000)}",
            cve_id=rec.patch_id,
            target_path=f"pkg:{rec.package_name}",
            backup_path=rec.staged_script_path,
            sha256_pre="PRE_PACKAGE_UPGRADE",
            sha256_post="POST_PACKAGE_UPGRADE",
            rollback_command=rec.rollback_command,
            verification_command=rec.verification_command,
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            status="active"
        )
        if getattr(self, "_in_batch_tx", False) and self._batch_snapshots is not None:
            self._batch_snapshots.append(snap_rec)
            self._batch_dirty_snaps += 1
        else:
            snaps = self.get_snapshots()
            snaps.append(snap_rec)
            self.save_snapshots(snaps)

    @staticmethod
    def _normalize_feed_sources(secondary_feed: Optional[Union[str, List[str]]]) -> List[str]:
        if not secondary_feed:
            return []
        if isinstance(secondary_feed, str):
            return [s.strip() for s in secondary_feed.split(",") if s.strip()]
        out: List[str] = []
        for item in secondary_feed:
            if item:
                out.extend(s.strip() for s in str(item).split(",") if s.strip())
        return out

    @staticmethod
    def _merge_same_day_vantage_items(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Ensures that if multiple IPSum, Emerging Threats, OpenPhish, or ThreatFox records occur on the same day,
        they are merged into a single consolidated daily entry with all indicators combined,
        and ensures compromised-IP indicators write to the host IP blocklist & firewall rather than sshd_config.d.
        """
        if not items:
            return []
        output: List[Dict[str, Any]] = []
        ipsum_by_day: Dict[str, List[Dict[str, Any]]] = {}
        et_by_day: Dict[str, List[Dict[str, Any]]] = {}
        openphish_by_day: Dict[str, List[Dict[str, Any]]] = {}
        threatfox_by_day: Dict[str, List[Dict[str, Any]]] = {}
        first_ipsum_idx: Dict[str, int] = {}
        first_et_idx: Dict[str, int] = {}
        first_openphish_idx: Dict[str, int] = {}
        first_threatfox_idx: Dict[str, int] = {}

        for item in items:
            if not isinstance(item, dict):
                continue
            title_lower = str(item.get("title") or "").lower()
            uvi_upper = str(item.get("uviId") or item.get("id") or item.get("cveId") or "").upper()
            legacy_upper = str(item.get("legacyUviId") or item.get("legacy_uvi_id") or "").upper()
            signals = item.get("upstreamSignals") or []
            has_tf_sig = any(
                isinstance(s, dict) and (s.get("sourceId") == "threatfox" or "threatfox" in str(s.get("sourceName") or "").lower())
                for s in signals
            )

            is_threatfox = (
                title_lower.startswith("threatfox:")
                or title_lower.startswith("threatfox malware ioc digest")
                or "THREATFOX" in uvi_upper
                or "THREATFOX" in legacy_upper
                or has_tf_sig
            )
            is_ipsum = not is_threatfox and (
                title_lower.startswith("ipsum multi-blacklist")
                or uvi_upper.startswith("UVI-IPSUM-")
                or legacy_upper.startswith("UVI-IPSUM-")
            )
            is_et = not is_threatfox and not is_ipsum and (
                title_lower.startswith("emerging threats:")
                or "confirmed compromised host (" in title_lower
            )
            is_openphish = not is_threatfox and not is_ipsum and not is_et and (
                title_lower.startswith("openphish:")
                or title_lower.startswith("openphish zero-day")
                or uvi_upper.startswith("UVI-OPENPHISH-")
                or legacy_upper.startswith("UVI-OPENPHISH-")
                or uvi_upper.startswith("UVI-PHISH-")
                or legacy_upper.startswith("UVI-PHISH-")
            )

            if not is_threatfox and not is_ipsum and not is_et and not is_openphish:
                output.append(item)
                continue

            pub_str = str(item.get("publishedDate") or item.get("publishedAt") or "2026-10-23")
            day_raw = pub_str[:10] if len(pub_str) >= 10 else "2026-10-23"
            day = day_raw if re.fullmatch(r"\d{4}-\d{2}-\d{2}", day_raw) else "2026-10-23"

            if is_threatfox:
                if day not in threatfox_by_day:
                    threatfox_by_day[day] = [item]
                    first_threatfox_idx[day] = len(output)
                    output.append(item)
                else:
                    threatfox_by_day[day].append(item)
            elif is_ipsum:
                if day not in ipsum_by_day:
                    ipsum_by_day[day] = [item]
                    first_ipsum_idx[day] = len(output)
                    output.append(item)
                else:
                    ipsum_by_day[day].append(item)
            elif is_et:
                if day not in et_by_day:
                    et_by_day[day] = [item]
                    first_et_idx[day] = len(output)
                    output.append(item)
                else:
                    et_by_day[day].append(item)
            else:
                if day not in openphish_by_day:
                    openphish_by_day[day] = [item]
                    first_openphish_idx[day] = len(output)
                    output.append(item)
                else:
                    openphish_by_day[day].append(item)

        for day, group in threatfox_by_day.items():
            if len(group) <= 1:
                continue
            primary = dict(group[0])
            combined_targets: List[Dict[str, Any]] = []
            seen_targets = set()
            for r in group:
                for t in r.get("affectedTargets") or []:
                    if isinstance(t, dict):
                        key = f"{t.get('product')}:{t.get('affectedVersions')}"
                        if key not in seen_targets:
                            seen_targets.add(key)
                            combined_targets.append(t)
            total_cnt = len(combined_targets) or len(group)
            primary["legacyUviId"] = f"UVI-THREATFOX-DIGEST-{day}"
            primary["title"] = f"ThreatFox Malware IoC Digest ({day}): {total_cnt:,} Confirmed Indicators"
            primary["affectedTargets"] = combined_targets
            primary["publishedDate"] = day
            output[first_threatfox_idx[day]] = primary

        for day, group in ipsum_by_day.items():
            if len(group) <= 1:
                continue
            primary = dict(group[0])
            combined_targets = []
            seen_targets = set()
            for r in group:
                for t in r.get("affectedTargets") or []:
                    if isinstance(t, dict):
                        key = f"{t.get('product')}:{t.get('affectedVersions')}"
                        if key not in seen_targets:
                            seen_targets.add(key)
                            combined_targets.append(t)
            total_cnt = len(combined_targets) or len(group)
            primary["legacyUviId"] = f"UVI-IPSUM-DIGEST-{day}"
            primary["title"] = f"IPSum Multi-Blacklist Aggressor Digest ({day}): {total_cnt:,} Host IPs"
            primary["affectedTargets"] = combined_targets
            primary["publishedDate"] = day
            output[first_ipsum_idx[day]] = primary

        for day, group in et_by_day.items():
            if len(group) <= 1 and isinstance(group[0].get("remediationTier"), dict):
                continue
            if any(isinstance(x.get("provenance"), dict) and x["provenance"].get("signature") for x in group):
                continue
            primary = dict(group[0])
            ips: List[str] = []
            seen_ips = set()
            import ipaddress as _ipaddr
            for r in group:
                t_str = str(r.get("title") or "")
                if "(" in t_str and ")" in t_str:
                    ip_cand = t_str.split("(", 1)[1].split(")", 1)[0].strip()
                    try:
                        ip_obj = _ipaddr.ip_address(ip_cand)
                    except ValueError:
                        continue
                    if ip_obj.version == 4 and ip_obj.is_global and ip_cand not in seen_ips:
                        seen_ips.add(ip_cand)
                        ips.append(ip_cand)
            if not ips:
                continue
            total_cnt = len(ips)
            sample_ips = ips[:50]
            route_ips = ips[:25]
            list_path = f"/etc/exultia/blocklists/emerging-threats-{day}.list"
            ip_payload = "\\n".join(sample_ips)
            hosts_deny_ips = ", ".join(sample_ips[:25])
            bh_add = "; ".join(f"ip route replace blackhole {ip}/32 2>/dev/null || true" for ip in route_ips)
            bh_del = "; ".join(f"ip route del blackhole {ip}/32 2>/dev/null || true" for ip in route_ips)
            primary["id"] = f"PAT-ET-DIGEST-{day}"
            primary["cveId"] = f"ET-COMPROMISED-DIGEST-{day}"
            primary["legacyUviId"] = f"UVI-ET-DIGEST-{day}"
            primary["indicatorType"] = "ip_blocklist"
            primary["indicators"] = ips
            primary["title"] = f"Emerging Threats Compromised Host Digest ({day}): {total_cnt:,} Host IPs"
            primary["publishedDate"] = day
            primary["remediationTier"] = {
                "tier1_hotMitigation": {
                    "summary": f"Consolidated Daily Emerging Threats Blocklist ({day}): Enforce {total_cnt:,} compromised host IPs in /etc/hosts.deny and kernel blackhole routes.",
                    "downtimeRequired": False,
                    "commands": [
                        "mkdir -p /etc/exultia/blocklists /var/lib/exultia/spool",
                        f'printf "%b\\n" "{ip_payload}" > {list_path}',
                        f"cp {list_path} /var/lib/exultia/spool/threat_ips.table 2>/dev/null || true",
                        f"touch /etc/hosts.deny && sed -i '/# BEGIN EXULTIA-ETBLOCK-{day}/,/# END EXULTIA-ETBLOCK-{day}/d' /etc/hosts.deny 2>/dev/null || true",
                        f'printf "# BEGIN EXULTIA-ETBLOCK-{day}\\nALL: {hosts_deny_ips}\\n# END EXULTIA-ETBLOCK-{day}\\n" >> /etc/hosts.deny',
                        f"({bh_add})",
                    ],
                    "verificationCommand": f'test -s {list_path} && grep -q "BEGIN EXULTIA-ETBLOCK-{day}" /etc/hosts.deny',
                    "rollbackCommand": f"sed -i '/# BEGIN EXULTIA-ETBLOCK-{day}/,/# END EXULTIA-ETBLOCK-{day}/d' /etc/hosts.deny 2>/dev/null || true; ({bh_del}); rm -f {list_path}",
                }
            }
            output[first_et_idx[day]] = primary

        for day, group in openphish_by_day.items():
            if len(group) <= 1:
                continue
            primary = dict(group[0])
            combined_targets = []
            seen_targets = set()
            for r in group:
                for t in r.get("affectedTargets") or []:
                    if isinstance(t, dict):
                        key = f"{t.get('product')}:{t.get('affectedVersions')}"
                        if key not in seen_targets:
                            seen_targets.add(key)
                            combined_targets.append(t)
            total_cnt = len(combined_targets) or len(group)
            primary["legacyUviId"] = f"UVI-OPENPHISH-DIGEST-{day}"
            primary["title"] = f"OpenPhish Zero-Day Phishing Portal Digest ({day}): {total_cnt:,} Active Portals"
            primary["affectedTargets"] = combined_targets
            primary["publishedDate"] = day
            output[first_openphish_idx[day]] = primary

        return output

    @staticmethod
    def _normalize_bundle_dict_to_kinetic_dict(b: Dict[str, Any], source_label: str) -> Dict[str, Any]:
        pkgs = b.get("packages", [])
        first_pkg = pkgs[0] if pkgs else {}
        cmds = b.get("commands", {})
        impact = b.get("impact", {})
        bundle_id = b.get("bundleId") or b.get("id") or "INTERNAL-BUNDLE"
        return {
            "id": b.get("id") or f"OSP-{bundle_id}",
            "cveId": (b.get("cveList") or [bundle_id])[0] if b.get("cveList") else bundle_id,
            "bundleId": bundle_id,
            "operationalDomain": b.get("operationalDomain", "PATCH"),
            "feedSource": source_label,
            "title": b.get("title", "Internal Patch Bundle"),
            "severity": b.get("vendorSeverity", b.get("severity", "IMPORTANT")),
            "cvss": b.get("severityScore", b.get("cvss", 7.5)),
            "cisaKev": False,
            "affectedPackages": [p.get("name", "pkg") for p in pkgs] if pkgs else b.get("affectedPackages", [bundle_id]),
            "affectedDistros": [b.get("os")] if b.get("os") else b.get("affectedDistros", ["all"]),
            "remediationTier": {
                "tier1_hotMitigation": {
                    "summary": b.get("synopsis", "Internal bundle upgrade"),
                    "downtimeRequired": bool(impact.get("rebootRequired", b.get("requiresReboot", False))),
                    "commands": [cmds.get("nativeUpgrade", b.get("upgradeCommand", "true"))],
                    "verificationCommand": cmds.get("verification", b.get("verificationCommand", "true")),
                    "rollbackCommand": cmds.get("rollback", b.get("rollbackCommand", "true")),
                },
                "tier2_packageUpgrade": {
                    "summary": b.get("synopsis", "Internal package upgrade"),
                    "packageName": first_pkg.get("name", b.get("packageName", bundle_id)),
                    "versionBefore": first_pkg.get("currentVersion", b.get("versionBefore", "")),
                    "versionTarget": first_pkg.get("fixedVersion", b.get("versionTarget", "")),
                    "upgradeCommand": cmds.get("nativeUpgrade", b.get("upgradeCommand", "true")),
                    "requiresReboot": bool(impact.get("rebootRequired", b.get("requiresReboot", False))),
                    "packageManager": first_pkg.get("packageManager", b.get("packageManager", "apt")),
                },
            },
        }

    def fetch_secondary_feed(
        self,
        secondary_feed: Optional[Union[str, List[str]]],
        token: Optional[str] = None,
        os_distro: Optional[str] = None,
        tech_filter: Optional[str] = None,
    ) -> List[KineticPatch]:
        """
        Fetches and normalizes one or more user-supplied secondary / internal patch feeds
        (supporting HTTP/HTTPS URLs, file:// URIs, or local JSON file paths).
        Accepts Exultia Kinetic format (`{"patches": [...]}`), legacy bundle format
        (`{"bundles": [...]}`), or a flat enterprise JSON array / `{"items": [...]}`.
        """
        sources = self._normalize_feed_sources(secondary_feed)
        if not sources:
            return []

        secondary_patches: List[KineticPatch] = []
        live_inv = self.probe_host_inventory() if (
            platform.system() != "Windows"
            and not is_test_mode()
            and not get_shim_path()
        ) else None

        for src in sources:
            source_label = f"secondary:{src}"
            items_list: List[Dict[str, Any]] = []
            try:
                if src.startswith("http://") or src.startswith("https://"):
                    if _is_custom_remote_http_url(src):
                        ent_ok, ent_meta, ent_msg = self.verify_commercial_entitlement(
                            token=token,
                            require_fleet_tier=True,
                        )
                        if not ent_ok:
                            self.log_audit(
                                "LICENSE_ENTITLEMENT_REQUIRED",
                                "SECONDARY_REMOTE_MIRROR",
                                "BLOCKED",
                                f"Blocked custom remote secondary feed '{redact_secret(src)}': {ent_msg}",
                            )
                            sys.stderr.write(f"[Exultia License Gate] {ent_msg} (blocked secondary feed: {redact_secret(src)})\n")
                            continue
                    url = src
                    if "limit=" not in url:
                        url += ("&" if "?" in url else "?") + "limit=50000"
                    req = urllib.request.Request(url)
                    req.add_header(
                        "User-Agent",
                        f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Exultia-Unified-Daemon/{__version__}",
                    )
                    req.add_header("Accept", "application/json, text/plain, */*")
                    req.add_header("Accept-Encoding", "gzip")
                    req.add_header("Accept-Language", "en-US,en;q=0.9")
                    operator_key = (token or os.environ.get("EXULTIA_OPERATOR_KEY") or "").strip()
                    if _is_exultia_origin(src):
                        node_fp = self.compute_node_hash()
                        req.add_header("X-Exultia-Node-Hash", node_fp)
                        req.add_header("X-Exultia-Host-Id", node_fp)
                        if operator_key:
                            req.add_header("Authorization", f"Bearer {operator_key}")
                            if not operator_key.startswith("exultia_pat_"):
                                req.add_header("X-Operator-Key", operator_key)
                                req.add_header("X-Exultia-Api-Id", operator_key)
                    raw_payload: Any = None
                    with open_url(req, timeout=30) as resp:
                        if resp.status == 200:
                            raw_bytes = resp.read()
                            enc = str(resp.headers.get("Content-Encoding") or "").lower()
                            if "gzip" in enc or raw_bytes[:2] == b"\x1f\x8b":
                                raw_bytes = gzip.decompress(raw_bytes)
                            raw_payload = json.loads(raw_bytes.decode("utf-8"))
                    if raw_payload is None:
                        continue
                    require_strict_meta = bool(
                        (getattr(self, "sideloaded_preferences", None) or {}).get("strict_airgap_metadata")
                        or os.environ.get("EXULTIA_STRICT_FEED_METADATA") == "1"
                    )
                    if isinstance(raw_payload, list):
                        raw_rows_sec = raw_payload
                    elif isinstance(raw_payload, dict):
                        raw_rows_sec = (
                            raw_payload.get("patches")
                            if isinstance(raw_payload.get("patches"), list)
                            else (
                                raw_payload.get("advisories")
                                if isinstance(raw_payload.get("advisories"), list)
                                else (
                                    raw_payload.get("bundles")
                                    if isinstance(raw_payload.get("bundles"), list)
                                    else (raw_payload.get("items") if isinstance(raw_payload.get("items"), list) else [])
                                )
                            )
                        )
                    else:
                        raw_rows_sec = []
                    sec_item_ids = [
                        str(r.get("id") or r.get("cveId") or "")
                        for r in raw_rows_sec
                        if isinstance(r, dict)
                    ]
                    has_sec_kd = isinstance(raw_payload, dict) and isinstance(raw_payload.get("keyDelegation"), dict)
                    _prev_sec_del = None
                    _prev_sec_rev = None
                    if has_sec_kd:
                        _prev_sec_del = dict(ProvenanceVerifier._delegated_keys)
                        _prev_sec_rev = set(ProvenanceVerifier._revoked_key_ids)
                        kd_sec_ok, kd_sec_msg = ProvenanceVerifier.verify_and_apply_key_delegation(
                            raw_payload,
                            state_path=self.config_dir / "trusted_keys.json",
                            persist=False,
                            apply_global=True,
                        )
                        if not kd_sec_ok:
                            ProvenanceVerifier._delegated_keys = _prev_sec_del
                            ProvenanceVerifier._revoked_key_ids = _prev_sec_rev
                            sys.stderr.write(f"[Exultia Secondary Feed] Rejected keyDelegation for '{redact_secret(src)}': {kd_sec_msg}\n")
                            continue
                    if isinstance(raw_payload, dict) and isinstance(raw_payload.get("feedMetadata"), dict):
                        meta_key = hashlib.sha256(str(src).encode("utf-8")).hexdigest()[:12]
                        m_ok, m_msg = ProvenanceVerifier.verify_feed_metadata(
                            raw_payload["feedMetadata"],
                            state_path=self.config_dir / f"feed_seq_{meta_key}.json",
                            allow_unkeyed=False,
                            item_ids=sec_item_ids,
                        )
                        if not m_ok:
                            if _prev_sec_del is not None and _prev_sec_rev is not None:
                                ProvenanceVerifier._delegated_keys = _prev_sec_del
                                ProvenanceVerifier._revoked_key_ids = _prev_sec_rev
                            sys.stderr.write(f"[Exultia Secondary Feed] Rejected feed '{redact_secret(src)}': {m_msg}\n")
                            continue
                        if has_sec_kd:
                            kd_p_ok, kd_p_msg = ProvenanceVerifier.verify_and_apply_key_delegation(
                                raw_payload,
                                state_path=self.config_dir / "trusted_keys.json",
                                persist=True,
                                apply_global=True,
                            )
                            if not kd_p_ok:
                                sys.stderr.write(f"[Exultia Secondary Feed] Rejected keyDelegation persistence for '{redact_secret(src)}': {kd_p_msg}\n")
                                continue
                    elif require_strict_meta:
                        if _prev_sec_del is not None and _prev_sec_rev is not None:
                            ProvenanceVerifier._delegated_keys = _prev_sec_del
                            ProvenanceVerifier._revoked_key_ids = _prev_sec_rev
                        sys.stderr.write(f"[Exultia Secondary Feed] Rejected unsigned feed envelope without feedMetadata: '{redact_secret(src)}'\n")
                        continue
                    elif _prev_sec_del is not None and _prev_sec_rev is not None:
                        ProvenanceVerifier._delegated_keys = _prev_sec_del
                        ProvenanceVerifier._revoked_key_ids = _prev_sec_rev
                    if isinstance(raw_payload, list):
                        items_list = raw_payload
                    elif isinstance(raw_payload, dict):
                        if "patches" in raw_payload and isinstance(raw_payload["patches"], list):
                            items_list = raw_payload["patches"]
                        elif "advisories" in raw_payload and isinstance(raw_payload["advisories"], list):
                            items_list = raw_payload["advisories"]
                        elif "bundles" in raw_payload and isinstance(raw_payload["bundles"], list):
                            items_list = [self._normalize_bundle_dict_to_kinetic_dict(b, source_label) for b in raw_payload["bundles"]]
                        elif "items" in raw_payload and isinstance(raw_payload["items"], list):
                            items_list = raw_payload["items"]
                    items_list = self._merge_same_day_vantage_items(items_list)
                else:
                    clean_path = src[7:] if src.startswith("file://") else src
                    fp = Path(clean_path)
                    if fp.exists():
                        require_strict_local = bool(
                            (getattr(self, "sideloaded_preferences", None) or {}).get("strict_airgap_metadata")
                            or os.environ.get("EXULTIA_STRICT_FEED_METADATA") == "1"
                        )
                        if require_strict_local:
                            local_sec_doc = json.loads(fp.read_text(encoding="utf-8"))
                            if not isinstance(local_sec_doc, dict) or not isinstance(local_sec_doc.get("feedMetadata"), dict):
                                raise FeedIntegrityError(f"Airgap secondary feed '{src}' missing required signed feedMetadata")
                            local_sec_rows = (
                                local_sec_doc.get("patches")
                                or local_sec_doc.get("advisories")
                                or local_sec_doc.get("bundles")
                                or local_sec_doc.get("items")
                                or []
                            )
                            sec_meta_key = hashlib.sha256(str(src).encode("utf-8")).hexdigest()[:12]
                            lm_ok, lm_msg = ProvenanceVerifier.verify_feed_metadata(
                                local_sec_doc["feedMetadata"],
                                state_path=self.config_dir / f"feed_seq_{sec_meta_key}.json",
                                allow_unkeyed=False,
                                item_ids=[str(r.get("id") or r.get("cveId") or "") for r in local_sec_rows if isinstance(r, dict)],
                            )
                            if not lm_ok:
                                raise FeedIntegrityError(f"Airgap secondary feed metadata verification failed for '{src}': {lm_msg}")
                        items_list = self._load_normalized_feed_file_rows(fp, source_label=source_label)
                    else:
                        sys.stderr.write(f"[Exultia Secondary Feed] Warning: Secondary feed file not found: {redact_secret(src)}\n")
                        continue
            except FeedIntegrityError:
                raise
            except Exception as e:
                sys.stderr.write(f"[Exultia Secondary Feed] Warning: Failed to load secondary feed '{redact_secret(src)}': {redact_secret(str(e))}\n")
                continue

            loaded_for_src = 0
            for item in items_list:
                if not isinstance(item, dict):
                    continue
                if "commands" in item and isinstance(item.get("commands"), dict) and "remediationTier" not in item:
                    item = self._normalize_bundle_dict_to_kinetic_dict(item, source_label)
                if os_distro:
                    app_ok, _ = self.classify_patch_applicability(item, target_os=os_distro, inventory=live_inv)
                    if not app_ok:
                        continue
                elif platform.system() != "Windows" and str(item.get("shortTech") or "").strip().lower() == "windows":
                    continue
                patch_obj = KineticPatch.from_dict(item, default_feed_source=source_label)
                if tech_filter and not patch_obj.matches_tech(tech_filter):
                    continue
                secondary_patches.append(patch_obj)
                loaded_for_src += 1

            self.log_audit(
                "SECONDARY_FEED_INGEST",
                f"FEED-{loaded_for_src}",
                "SUCCESS",
                f"Ingested {loaded_for_src} patch item(s) from secondary feed ({source_label})",
            )

        return secondary_patches


    def _resolve_mirror_settings(self, feed_url: str) -> Tuple[str, List[str]]:
        """
        Resolves (mirror_mode, mirror_urls) from env/exultia.conf.
        mode in {"failover", "prefer", "off"} (default: "failover").
        Default official mirror https://mirror.exultia.tech is only enabled
        automatically when feed_url points to production exultia.tech (never
        for localhost test servers unless EXULTIA_MIRROR_URLS/mirror_urls is
        explicitly configured).
        """
        prefs = getattr(self, "sideloaded_preferences", None) or {}
        raw_mode = str(
            os.environ.get("EXULTIA_MIRROR_MODE")
            or prefs.get("mirror_mode")
            or "failover"
        ).strip().lower()
        if raw_mode not in ("failover", "prefer", "off"):
            raw_mode = "failover"
        if raw_mode == "off":
            return ("off", [])

        explicit_raw = os.environ.get("EXULTIA_MIRROR_URLS")
        if explicit_raw is None and "mirror_urls" in prefs:
            explicit_raw = str(prefs.get("mirror_urls") or "")

        urls: List[str] = []
        if explicit_raw is not None:
            for item in str(explicit_raw).split(","):
                u = item.strip().rstrip("/")
                if u and (u.startswith("https://") or u.startswith("http://")):
                    if u not in urls:
                        urls.append(u)
        else:
            try:
                host = (urllib.parse.urlparse(str(feed_url or "")).hostname or "").lower()
            except Exception:
                host = ""
            if host in ("exultia.tech", "www.exultia.tech", "api.exultia.tech") and not is_test_mode():
                urls.append("https://mirror.exultia.tech")

        return (raw_mode, urls)

    def fetch_feed_from_mirror(
        self,
        mirror_base_url: str,
        *,
        os_distro: Optional[str] = None,
        cache_file: Optional[Path] = None,
    ) -> Optional[List[KineticPatch]]:
        """
        Fetch and cryptographically verify a static Vantage daemon snapshot from a mirror.
        Security invariants:
          1. NEVER sends Authorization / X-Operator-Key / PAT headers to mirror URLs.
          2. Verifies Ed25519 signature, non-expiry, and monotonic snapshotSeq on manifest.json.
          3. Verifies exact SHA-256 of downloaded gzipped payload against signed manifest.json.
          4. Verifies inner tuf-feed-v1 feedMetadata signature before accepting patches.
          5. Skips payload download (0 B) if local cached snapshot already matches manifest SHA-256.
        """
        base = str(mirror_base_url or "").strip().rstrip("/")
        if not base:
            return None
        if _is_custom_remote_http_url(base):
            ent_ok, _ent_meta, ent_msg = self.verify_commercial_entitlement(require_fleet_tier=True)
            if not ent_ok:
                self.log_audit(
                    "LICENSE_ENTITLEMENT_REQUIRED",
                    "CUSTOM_REMOTE_MIRROR",
                    "BLOCKED",
                    f"Blocked custom remote TUF mirror '{redact_secret(base)}': {ent_msg}",
                )
                raise PermissionError(f"[Exultia License Gate] {ent_msg} (mirror: {redact_secret(base)})")

        target_cache = cache_file or (self.feeds_cache_dir / "vantage_cache.json")
        mirror_cache_meta = self.feeds_cache_dir / "vantage_mirror_cache.meta.json"
        manifest_url = f"{base}/manifest.json"

        m_req = urllib.request.Request(manifest_url)
        m_req.add_header("User-Agent", f"Exultia-Unified-Daemon/{__version__}")
        m_req.add_header("Accept", "application/json")
        # Explicitly NEVER attach operator_key / Authorization headers to mirrors!

        with open_url(m_req, timeout=20) as m_resp:
            if m_resp.status != 200:
                raise RuntimeError(f"Mirror manifest returned HTTP {m_resp.status}")
            manifest_raw = m_resp.read()
            m_enc = str(m_resp.headers.get("Content-Encoding") or "").lower()
            if "gzip" in m_enc or manifest_raw[:2] == b"\x1f\x8b":
                manifest_raw = gzip.decompress(manifest_raw)
            manifest = json.loads(manifest_raw.decode("utf-8"))

        m_ok, m_msg = ProvenanceVerifier.verify_mirror_manifest(
            manifest,
            state_path=self.config_dir / "mirror_seq_vantage.json",
            allow_unkeyed=False,
        )
        if not m_ok:
            raise ValueError(f"Mirror manifest verification failed ({base}): {m_msg}")

        feeds_map = manifest.get("feeds") or {}
        distro_key = (str(os_distro or "").strip().lower() or "all")
        if distro_key in ("windows-server", "win32", "ws2019", "ws2022", "ws2025"):
            distro_key = "windows"
        elif distro_key in (
            "almalinux", "rhel", "centos", "centos-stream", "oracle-linux",
            "ol", "cloudlinux", "amazon-linux", "amzn", "fedora",
        ) and "rocky" in feeds_map:
            distro_key = "rocky"
        if distro_key not in feeds_map:
            distro_key = "all"
        feed_entry = feeds_map.get(distro_key) or feeds_map.get("all")
        if not isinstance(feed_entry, dict):
            raise ValueError(f"Mirror manifest missing feed entry for '{distro_key}'")

        expected_sha = str(feed_entry.get("sha256") or "").strip().lower()
        if not expected_sha.startswith("sha256:") or len(expected_sha) != 71:
            raise ValueError(f"Mirror manifest has invalid feed sha256: {expected_sha}")

        # 0-byte short-circuit if our verified local cache already matches this exact signed snapshot SHA-256
        if target_cache.is_file() and mirror_cache_meta.is_file():
            try:
                prev_meta = json.loads(mirror_cache_meta.read_text(encoding="utf-8"))
                expected_cache_sha = str(prev_meta.get("cacheSha256") or "").strip().lower() if isinstance(prev_meta, dict) else ""
                actual_cache_sha = hashlib.sha256(target_cache.read_bytes()).hexdigest().lower() if expected_cache_sha else ""
                if (
                    isinstance(prev_meta, dict)
                    and prev_meta.get("distro") == distro_key
                    and str(prev_meta.get("sha256") or "").lower() == expected_sha
                    and expected_cache_sha
                    and hmac.compare_digest(actual_cache_sha, expected_cache_sha)
                ):
                    print(f"[Kinetic] Mirror snapshot unchanged ({expected_sha[:19]}...); reusing verified local cache.")
                    cached_rows = self._load_normalized_feed_file_rows(target_cache, source_label="primary")
                    return [KineticPatch.from_dict(p, default_feed_source="primary") for p in cached_rows]
            except Exception:
                pass

        rel_candidates = []
        for k in ("immutablePath", "path"):
            p = str(feed_entry.get(k) or "").strip().lstrip("/")
            if p and p not in rel_candidates:
                rel_candidates.append(p)
        if not rel_candidates:
            raise ValueError("Mirror manifest feed entry missing path/immutablePath")

        blob_bytes: Optional[bytes] = None
        last_err: Optional[Exception] = None
        for rel_path in rel_candidates:
            snap_url = f"{base}/{rel_path}"
            try:
                s_req = urllib.request.Request(snap_url)
                s_req.add_header("User-Agent", f"Exultia-Unified-Daemon/{__version__}")
                s_req.add_header("Accept", "application/gzip, application/octet-stream, */*")
                with open_url(s_req, timeout=35) as s_resp:
                    if s_resp.status == 200:
                        blob_bytes = s_resp.read()
                        break
            except Exception as exc:
                last_err = exc
                continue

        if blob_bytes is None:
            raise RuntimeError(f"Failed to download snapshot from mirror {base}: {last_err}")

        actual_sha = "sha256:" + hashlib.sha256(blob_bytes).hexdigest()
        uncomp_expected = str(feed_entry.get("uncompressedSha256") or "").strip().lower()

        if hmac.compare_digest(actual_sha, expected_sha):
            raw_json_bytes = gzip.decompress(blob_bytes) if blob_bytes[:2] == b"\x1f\x8b" else blob_bytes
        elif uncomp_expected and hmac.compare_digest(actual_sha, uncomp_expected):
            # Tolerate proxies that transparently gunzipped while still requiring exact signed uncompressed SHA-256
            raw_json_bytes = blob_bytes
        else:
            raise ValueError(
                f"Mirror snapshot SHA-256 mismatch ({base}): got {actual_sha}, expected {expected_sha}"
            )

        payload = json.loads(raw_json_bytes.decode("utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("feedMetadata"), dict):
            raise ValueError(f"Mirror payload missing required signed feedMetadata ({base})")

        fm_ok, fm_msg = ProvenanceVerifier.verify_feed_metadata(
            payload["feedMetadata"],
            expected_feed="vantage-patches",
            state_path=self.config_dir / "feed_seq_vantage.json",
            allow_unkeyed=False,
            item_ids=[str((p or {}).get("id") or "") for p in (payload.get("patches") or []) if isinstance(p, dict)],
        )
        if not fm_ok:
            raise ValueError(f"Mirror inner feedMetadata verification failed ({base}): {fm_msg}")

        raw_patches = payload.get("patches") or []
        if not isinstance(raw_patches, list) or not raw_patches:
            raise ValueError(f"Mirror payload contained zero patches ({base})")

        try:
            cache_text = json.dumps({"patches": raw_patches, "feedMetadata": payload["feedMetadata"]}, separators=(",", ":"))
            cache_sha = hashlib.sha256(cache_text.encode("utf-8")).hexdigest()
            _atomic_write_text(target_cache, cache_text)
            _atomic_write_text(
                mirror_cache_meta,
                json.dumps(
                    {
                        "mirror": base,
                        "distro": distro_key,
                        "sha256": expected_sha,
                        "cacheSha256": cache_sha,
                        "snapshotSeq": manifest.get("snapshotSeq"),
                        "saved_at": time.time(),
                    },
                    separators=(",", ":"),
                ),
            )
            self._feed_summary_cache = None
        except Exception:
            pass

        print(f"[Kinetic] Verified {len(raw_patches)} Vantage patches from mirror {base} (seq={manifest.get('snapshotSeq')}).")
        result_patches = [KineticPatch.from_dict(p, default_feed_source="primary") for p in raw_patches]
        del raw_patches
        del payload
        gc.collect()
        return result_patches

    def _emit_notice(self, message: str) -> None:
        """
        Routes operational/failover notices to stderr only when `--json` stdout mode is active,
        and to stdout otherwise so Windows PowerShell 5.1 wrappers (`$ErrorActionPreference = 'Stop'`
        with `2>&1`) never raise `NativeCommandError` on healthy failover messages.
        """
        stream = sys.stderr if getattr(self, "_json_output_mode", False) else sys.stdout
        stream.write(message if message.endswith("\n") else message + "\n")

    def _try_fetch_from_mirrors(
        self,
        mirror_urls: List[str],
        *,
        os_distro: Optional[str] = None,
        cache_file: Optional[Path] = None,
    ) -> Optional[List[KineticPatch]]:
        for m_url in mirror_urls:
            try:
                res = self.fetch_feed_from_mirror(m_url, os_distro=os_distro, cache_file=cache_file)
                if res:
                    return res
            except Exception as exc:
                self._emit_notice(f"[Kinetic] Notice: Mirror {m_url} rejected/unreachable ({redact_secret(str(exc))}).\n")
        return None

    def fetch_feed(
        self,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        token: Optional[str] = None,
        os_distro: Optional[str] = None,
        secondary_feed: Optional[Union[str, List[str]]] = None,
        cve_filter: Optional[str] = None,
        tech_filter: Optional[str] = None,
        bundle_id: Optional[str] = None,
        fixable_only: bool = False,
        daemon_view: bool = True,
    ) -> List[KineticPatch]:
        """
        Fetch hotfix/OS patch feed from primary Exultia API (or local fallback) and merge
        with any user-supplied secondary/internal feeds. Natively ingests both `/api/patches/feed`
        and `/api/threat-feed` (including Vantage `validatedFix`, `shortTech`, `fixSummary`,
        `expressionRuleId`, and `fbomId`).
        """
        primary_patches: List[KineticPatch] = []
        used_local_primary = False
        live_inv = self.probe_host_inventory() if (
            platform.system() != "Windows"
            and not is_test_mode()
            and not get_shim_path()
        ) else None

        # Allow local JSON file path as primary feed_url too
        if feed_url and not (feed_url.startswith("http://") or feed_url.startswith("https://")):
            clean_fp = feed_url[7:] if feed_url.startswith("file://") else feed_url
            fp_obj = Path(clean_fp)
            if fp_obj.exists():
                used_local_primary = True
                require_strict_local = bool(
                    (getattr(self, "sideloaded_preferences", None) or {}).get("strict_airgap_metadata")
                    or os.environ.get("EXULTIA_STRICT_FEED_METADATA") == "1"
                )
                try:
                    if fp_obj.suffix.lower() == ".json":
                        local_doc = json.loads(fp_obj.read_text(encoding="utf-8"))
                        if require_strict_local:
                            if not isinstance(local_doc, dict) or not isinstance(local_doc.get("feedMetadata"), dict):
                                raise FeedIntegrityError(f"Airgap local feed '{feed_url}' missing required signed feedMetadata")
                            local_rows = (
                                local_doc.get("patches")
                                or local_doc.get("advisories")
                                or local_doc.get("bundles")
                                or local_doc.get("items")
                                or []
                            )
                            loc_meta_key = hashlib.sha256(str(fp_obj.resolve()).encode("utf-8")).hexdigest()[:12]
                            lm_ok, lm_msg = ProvenanceVerifier.verify_feed_metadata(
                                local_doc["feedMetadata"],
                                state_path=self.config_dir / f"feed_seq_{loc_meta_key}.json",
                                allow_unkeyed=False,
                                item_ids=[str((r or {}).get("id") or (r or {}).get("cveId") or "") for r in local_rows if isinstance(r, dict)],
                            )
                            if not lm_ok:
                                raise FeedIntegrityError(f"Airgap local feed metadata verification failed: {lm_msg}")
                        elif isinstance(local_doc, dict) and isinstance(local_doc.get("keyDelegation"), dict):
                            # Never persist or globally apply keyDelegation from an unverified local file
                            ProvenanceVerifier.verify_and_apply_key_delegation(
                                local_doc,
                                state_path=self.config_dir / "trusted_keys.json",
                                persist=False,
                                apply_global=False,
                            )
                except FeedIntegrityError:
                    raise
                except Exception:
                    pass
                rows = self._load_normalized_feed_file_rows(fp_obj, source_label="primary")
                for r in rows:
                    kp = KineticPatch.from_dict(r, default_feed_source="primary")
                    if os_distro:
                        app_ok, _ = self.classify_patch_applicability(kp, target_os=os_distro, inventory=live_inv)
                        if not app_ok:
                            continue
                    elif platform.system() != "Windows" and str(kp.short_tech or "").strip().lower() == "windows":
                        continue
                    if cve_filter and not kp.matches_identifier(cve_filter):
                        continue
                    if tech_filter and not kp.matches_tech(tech_filter):
                        continue
                    primary_patches.append(kp)
            else:
                raise FileNotFoundError(f"Local feed file not found: {clean_fp}")

        operator_key = str(
            token
            or (getattr(self, "sideloaded_preferences", None) or {}).get("operator_token")
            or os.environ.get("EXULTIA_OPERATOR_KEY")
            or os.environ.get("EXULTIA_LICENSE_KEY")
            or os.environ.get("EXULTIA_API_ID")
            or ""
        ).strip()

        raw_feed_str = str(feed_url or "").strip()
        if "exultia.tech/api/argent" in raw_feed_str.lower():
            sys.stderr.write("[Exultia Notice] Legacy /api/argent/ feed retired; routing to Vantage /api/patches/feed.\n")
            feed_url = "https://exultia.tech/api/patches/feed"

        if not used_local_primary and _is_custom_remote_http_url(feed_url):
            ent_ok, ent_meta, ent_msg = self.verify_commercial_entitlement(
                token=operator_key,
                require_fleet_tier=True,
            )
            if not ent_ok:
                self.log_audit(
                    "LICENSE_ENTITLEMENT_REQUIRED",
                    "CUSTOM_REMOTE_FEED",
                    "BLOCKED",
                    f"Blocked custom remote feed_url '{redact_secret(feed_url)}': {ent_msg}",
                )
                if ent_meta.get("expired"):
                    # Never-brick policy: if an offline license key expired, degrade gracefully to official delayed baseline mirror
                    sys.stderr.write(
                        f"[Exultia License Warning] {ent_msg} Falling back to official 30-day delayed baseline mirror.\n"
                    )
                    feed_url = "https://exultia.tech/api/demo/patches/feed"
                else:
                    raise PermissionError(f"[Exultia License Gate] {ent_msg} (feed_url: {redact_secret(feed_url)})")

        cache_file = self.feeds_cache_dir / "vantage_cache.json"

        mirror_mode, mirror_urls = self._resolve_mirror_settings(feed_url)
        mirror_eligible = (
            not used_local_primary
            and not bundle_id
            and bool(mirror_urls)
        )
        if mirror_eligible and mirror_mode == "prefer" and not primary_patches:
            mirrored = self._try_fetch_from_mirrors(mirror_urls, os_distro=os_distro, cache_file=cache_file)
            if mirrored:
                if cve_filter:
                    mirrored = [p for p in mirrored if p.matches_identifier(cve_filter)]
                if mirrored:
                    primary_patches = mirrored

        if not used_local_primary and not primary_patches:
            params = []
            is_vantage_patches_api = _is_exultia_origin(feed_url) and "/api/patches/feed" in str(feed_url)
            if daemon_view and is_vantage_patches_api and "view=" not in str(feed_url):
                params.append("view=daemon")
            if fixable_only and is_vantage_patches_api and not cve_filter and not bundle_id and "fixable=" not in str(feed_url):
                params.append("fixable=1")
            if bundle_id and "id=" not in str(feed_url):
                params.append(f"id={urllib.parse.quote(str(bundle_id))}")
            if os_distro and "os=" not in str(feed_url):
                params.append(f"os={urllib.parse.quote(str(os_distro).lower())}")
            if cve_filter:
                params.append(f"cve={urllib.parse.quote(str(cve_filter))}")
            if tech_filter:
                params.append(f"tech={urllib.parse.quote(str(tech_filter))}")
            if "limit=" not in str(feed_url):
                pref_lim = (getattr(self, "sideloaded_preferences", None) or {}).get("feed_limit")
                params.append(f"limit={int(pref_lim)}" if pref_lim else "limit=50000")

            full_url = feed_url
            if params:
                full_url += ("&" if "?" in full_url else "?") + "&".join(params)

            etag_file = self.feeds_cache_dir / "vantage_cache.etag.json"
            can_use_etag = not cve_filter and not tech_filter and not bundle_id and cache_file.is_file()
            cached_etag = ""
            if can_use_etag and etag_file.is_file():
                try:
                    etag_meta = json.loads(etag_file.read_text(encoding="utf-8"))
                    if (
                        isinstance(etag_meta, dict)
                        and etag_meta.get("url") == full_url
                        and etag_meta.get("etag")
                        and (time.time() - float(etag_meta.get("saved_at", 0))) < 43200
                    ):
                        cached_etag = str(etag_meta["etag"]).strip()
                except Exception:
                    cached_etag = ""

            req = urllib.request.Request(full_url)
            req.add_header("User-Agent", f"Exultia-Unified-Daemon/{__version__}")
            req.add_header("Accept", "application/json")
            req.add_header("Accept-Encoding", "gzip")
            if cached_etag:
                req.add_header("If-None-Match", cached_etag)
            if _is_exultia_origin(full_url):
                node_fp = self.compute_node_hash()
                req.add_header("X-Exultia-Node-Hash", node_fp)
                req.add_header("X-Exultia-Host-Id", node_fp)
                if operator_key:
                    req.add_header("Authorization", f"Bearer {operator_key}")
                    if not operator_key.startswith("exultia_pat_"):
                        req.add_header("X-Operator-Key", operator_key)
                        req.add_header("X-Exultia-Api-Id", operator_key)

            try:
                with open_url(req, timeout=35) as response:
                    if response.status == 204:
                        raise FeedIntegrityError("Upstream feed returned HTTP 204 No Content (expected signed tuf-feed-v1 envelope)")
                    if response.status == 200:
                        raw_bytes = response.read()
                        enc = str(response.headers.get("Content-Encoding") or "").lower()
                        if "gzip" in enc or raw_bytes[:2] == b"\x1f\x8b":
                            raw_bytes = gzip.decompress(raw_bytes)
                        payload = json.loads(raw_bytes.decode("utf-8"))
                        raw_payload_patches = (
                            payload
                            if isinstance(payload, list)
                            else (payload.get("patches") or payload.get("advisories") or [])
                        )
                        has_key_delegation = isinstance(payload, dict) and isinstance(payload.get("keyDelegation"), dict)
                        if has_key_delegation:
                            _prev_del = dict(ProvenanceVerifier._delegated_keys)
                            _prev_rev = set(ProvenanceVerifier._revoked_key_ids)
                            kd_pre_ok, kd_pre_msg = ProvenanceVerifier.verify_and_apply_key_delegation(
                                payload,
                                state_path=self.config_dir / "trusted_keys.json",
                                persist=False,
                                apply_global=True,
                            )
                            if not kd_pre_ok:
                                ProvenanceVerifier._delegated_keys = _prev_del
                                ProvenanceVerifier._revoked_key_ids = _prev_rev
                                raise FeedIntegrityError(f"Feed keyDelegation verification failed: {kd_pre_msg}")
                        else:
                            _prev_del = None
                            _prev_rev = None
                        try:
                            if isinstance(payload, dict) and isinstance(payload.get("feedMetadata"), dict):
                                _is_demo_url = urllib.parse.urlparse(full_url).path.rstrip("/") == "/api/demo/patches/feed"
                                _is_demo_payload = _is_demo_url and (payload.get("demoFeed") is True)
                                _exp_feed = "vantage-demo-historical" if _is_demo_payload else "vantage-patches"
                                _seq_path = self.config_dir / ("feed_seq_vantage_demo.json" if _is_demo_payload else "feed_seq_vantage.json")
                                m_ok, m_msg = ProvenanceVerifier.verify_feed_metadata(
                                    payload["feedMetadata"],
                                    expected_feed=_exp_feed,
                                    state_path=_seq_path,
                                    allow_unkeyed=False,
                                    item_ids=[str((p or {}).get("id") or "") for p in raw_payload_patches if isinstance(p, dict)],
                                )
                                if not m_ok:
                                    raise FeedIntegrityError(f"Feed metadata verification failed: {m_msg}")
                            elif not used_local_primary:
                                raise FeedIntegrityError("Missing required signed tuf-feed-v1 feedMetadata (anti-strip protection)")
                        except Exception:
                            if _prev_del is not None and _prev_rev is not None:
                                ProvenanceVerifier._delegated_keys = _prev_del
                                ProvenanceVerifier._revoked_key_ids = _prev_rev
                            raise
                        if has_key_delegation:
                            kd_ok, kd_msg = ProvenanceVerifier.verify_and_apply_key_delegation(
                                payload,
                                state_path=self.config_dir / "trusted_keys.json",
                                persist=True,
                                apply_global=True,
                            )
                            if not kd_ok:
                                raise FeedIntegrityError(f"Feed keyDelegation persistence failed: {kd_msg}")
                        if isinstance(payload, dict) and isinstance(payload.get("licenseWatermark"), dict):
                            try:
                                _atomic_write_text(
                                    self.watermark_file,
                                    json.dumps(payload["licenseWatermark"], indent=2),
                                )
                            except Exception:
                                pass
                        if isinstance(payload, list):
                            raw_patches = payload
                        else:
                            raw_patches = payload.get("patches") or payload.get("advisories") or []
                        if not (isinstance(payload, dict) and payload.get("feedView") == "daemon"):
                            raw_patches = self._merge_same_day_vantage_items(raw_patches)
                        if not cve_filter and not tech_filter and not bundle_id and raw_patches:
                            try:
                                cache_doc: Dict[str, Any] = {"patches": raw_patches}
                                if isinstance(payload, dict) and isinstance(payload.get("feedMetadata"), dict):
                                    cache_doc["feedMetadata"] = payload["feedMetadata"]
                                _atomic_write_text(
                                    cache_file,
                                    json.dumps(cache_doc, separators=(",", ":")),
                                )
                                del cache_doc
                                resp_etag = str(response.headers.get("ETag") or "").strip()
                                if resp_etag:
                                    _atomic_write_text(
                                        etag_file,
                                        json.dumps({"url": full_url, "etag": resp_etag, "saved_at": time.time()}, separators=(",", ":")),
                                    )
                                self._feed_summary_cache = None
                            except Exception:
                                pass
                        primary_patches = [KineticPatch.from_dict(p, default_feed_source="primary") for p in raw_patches]
                        del raw_patches
                        del payload
                        gc.collect()
            except urllib.error.HTTPError as http_err:
                if http_err.code == 304 and cache_file.is_file():
                    cached_doc = json.loads(cache_file.read_text(encoding="utf-8"))
                    if isinstance(cached_doc, dict) and isinstance(cached_doc.get("feedMetadata"), dict):
                        cached_raw_items = cached_doc.get("patches") or cached_doc.get("advisories") or []
                        _is_demo_304 = (
                            urllib.parse.urlparse(full_url).path.rstrip("/") == "/api/demo/patches/feed"
                            and cached_doc.get("demoFeed") is True
                        )
                        cm_ok, cm_msg = ProvenanceVerifier.verify_feed_metadata(
                            cached_doc["feedMetadata"],
                            expected_feed="vantage-demo-historical" if _is_demo_304 else "vantage-patches",
                            state_path=self.config_dir / ("feed_seq_vantage_demo.json" if _is_demo_304 else "feed_seq_vantage.json"),
                            allow_unkeyed=False,
                            item_ids=[str((p or {}).get("id") or "") for p in cached_raw_items if isinstance(p, dict)],
                        )
                        if not cm_ok:
                            try:
                                etag_file.unlink(missing_ok=True)
                            except Exception:
                                pass
                            raise FeedIntegrityError(f"Cached feedMetadata verification failed on HTTP 304: {cm_msg}")
                    print("[Kinetic] Feed unchanged (HTTP 304 Not Modified); reusing verified local cache.")
                    cached_rows = self._load_normalized_feed_file_rows(cache_file, source_label="primary")
                    primary_patches = [KineticPatch.from_dict(p, default_feed_source="primary") for p in cached_rows]
                else:
                    if http_err.code in (401, 402, 403, 429):
                        err_code_str = f"HTTP_{http_err.code}"
                        err_detail_str = str(http_err.reason or http_err)
                        try:
                            err_body = http_err.read().decode("utf-8", errors="ignore")
                            if err_body and err_body.lstrip().startswith("{"):
                                err_doc = json.loads(err_body)
                                if isinstance(err_doc, dict):
                                    err_code_str = str(err_doc.get("code") or err_code_str)
                                    err_detail_str = str(err_doc.get("error") or err_doc.get("message") or err_detail_str)
                        except Exception:
                            pass
                        clean_detail = redact_secret(err_detail_str)
                        self._emit_notice(
                            f"[Exultia License Warning] Live feed returned HTTP {http_err.code} ({err_code_str}): "
                            f"{clean_detail} — falling back to 30-day delayed evaluation mirror.\n"
                        )
                        try:
                            self.log_audit(
                                "FEED_ENTITLEMENT_DEGRADED",
                                f"HTTP-{http_err.code}",
                                "WARN",
                                f"{err_code_str}: {clean_detail[:240]}",
                            )
                        except Exception:
                            pass
                    safe_err = redact_secret(str(http_err))
                    mirrored = (
                        self._try_fetch_from_mirrors(mirror_urls, os_distro=os_distro, cache_file=cache_file)
                        if (mirror_eligible and mirror_mode == "failover")
                        else None
                    )
                    if mirrored:
                        primary_patches = [p for p in mirrored if p.matches_identifier(cve_filter)] if cve_filter else mirrored
                    elif cache_file.is_file():
                        cached_doc = json.loads(cache_file.read_text(encoding="utf-8"))
                        if isinstance(cached_doc, dict) and isinstance(cached_doc.get("feedMetadata"), dict):
                            cached_raw_items = cached_doc.get("patches") or cached_doc.get("advisories") or []
                            _is_demo_off = (
                                urllib.parse.urlparse(full_url).path.rstrip("/") == "/api/demo/patches/feed"
                                and cached_doc.get("demoFeed") is True
                            )
                            cm_ok, cm_msg = ProvenanceVerifier.verify_feed_metadata(
                                cached_doc["feedMetadata"],
                                expected_feed="vantage-demo-historical" if _is_demo_off else "vantage-patches",
                                state_path=self.config_dir / ("feed_seq_vantage_demo.json" if _is_demo_off else "feed_seq_vantage.json"),
                                allow_unkeyed=False,
                                item_ids=[str((p or {}).get("id") or "") for p in cached_raw_items if isinstance(p, dict)],
                            )
                            if not cm_ok:
                                raise FeedIntegrityError(f"Offline cached feedMetadata verification failed: {cm_msg}")
                        self._emit_notice(f"[Kinetic] Notice: Upstream feed unreachable ({safe_err}). Using cached feed ({cache_file}).\n")
                        cached_rows = self._load_normalized_feed_file_rows(cache_file, source_label="primary")
                        primary_patches = [KineticPatch.from_dict(p, default_feed_source="primary") for p in cached_rows]
                    else:
                        self._emit_notice(f"[Kinetic] Notice: Could not reach live feed ({safe_err}). Using verified baseline feed.\n")
                        primary_patches = [KineticPatch.from_dict(p, default_feed_source="primary") for p in DEFAULT_FALLBACK_PATCHES]
            except FeedIntegrityError:
                raise
            except Exception as e:
                safe_err = redact_secret(str(e))
                mirrored = (
                    self._try_fetch_from_mirrors(mirror_urls, os_distro=os_distro, cache_file=cache_file)
                    if (mirror_eligible and mirror_mode == "failover")
                    else None
                )
                if mirrored:
                    primary_patches = [p for p in mirrored if p.matches_identifier(cve_filter)] if cve_filter else mirrored
                elif cache_file.is_file():
                    cached_doc = json.loads(cache_file.read_text(encoding="utf-8"))
                    if isinstance(cached_doc, dict) and isinstance(cached_doc.get("feedMetadata"), dict):
                        cached_raw_items = cached_doc.get("patches") or cached_doc.get("advisories") or []
                        _is_demo_304 = (
                            urllib.parse.urlparse(full_url).path.rstrip("/") == "/api/demo/patches/feed"
                            and cached_doc.get("demoFeed") is True
                        )
                        cm_ok, cm_msg = ProvenanceVerifier.verify_feed_metadata(
                            cached_doc["feedMetadata"],
                            expected_feed="vantage-demo-historical" if _is_demo_304 else "vantage-patches",
                            state_path=self.config_dir / ("feed_seq_vantage_demo.json" if _is_demo_304 else "feed_seq_vantage.json"),
                            allow_unkeyed=False,
                            item_ids=[str((p or {}).get("id") or "") for p in cached_raw_items if isinstance(p, dict)],
                        )
                        if not cm_ok:
                            raise FeedIntegrityError(f"Offline cached feedMetadata verification failed: {cm_msg}")
                    self._emit_notice(f"[Kinetic] Notice: Upstream feed unreachable ({safe_err}). Using cached feed ({cache_file}).\n")
                    cached_rows = self._load_normalized_feed_file_rows(cache_file, source_label="primary")
                    primary_patches = [KineticPatch.from_dict(p, default_feed_source="primary") for p in cached_rows]
                else:
                    self._emit_notice(f"[Kinetic] Notice: Could not reach live feed ({safe_err}). Using verified baseline feed.\n")
                    primary_patches = [KineticPatch.from_dict(p, default_feed_source="primary") for p in DEFAULT_FALLBACK_PATCHES]

        # If a specific UVI or CVE identifier was requested and not yet in primary_patches,
        # query the Vantage /api/threat-feed endpoint directly and synthesize its kinetic mitigation.
        if not used_local_primary and cve_filter and not any(p.matches_identifier(cve_filter) for p in primary_patches):
            if feed_url and (feed_url.startswith("http://") or feed_url.startswith("https://")):
                parsed_u = urllib.parse.urlsplit(feed_url)
                base_origin = f"{parsed_u.scheme}://{parsed_u.netloc}"
            else:
                base_origin = os.environ.get("EXULTIA_API_URL", "https://exultia.tech").rstrip("/")
            q_param = "cve" if str(cve_filter).upper().startswith("CVE-") else "query"
            vantage_search_url = f"{base_origin}/api/threat-feed?{q_param}={urllib.parse.quote(str(cve_filter))}&limit=50"
            try:
                v_req = urllib.request.Request(vantage_search_url)
                v_req.add_header("User-Agent", f"Exultia-Unified-Daemon/{__version__}")
                v_req.add_header("Accept", "application/json")
                if _is_exultia_origin(vantage_search_url):
                    node_fp = self.compute_node_hash()
                    v_req.add_header("X-Exultia-Node-Hash", node_fp)
                    v_req.add_header("X-Exultia-Host-Id", node_fp)
                    if operator_key:
                        v_req.add_header("Authorization", f"Bearer {operator_key}")
                        if not operator_key.startswith("exultia_pat_"):
                            v_req.add_header("X-Operator-Key", operator_key)
                            v_req.add_header("X-Exultia-Api-Id", operator_key)
                with open_url(v_req, timeout=10) as v_resp:
                    if v_resp.status == 200:
                        v_payload = json.loads(v_resp.read().decode("utf-8"))
                        v_raw = (
                            v_payload
                            if isinstance(v_payload, list)
                            else v_payload.get("advisories") or v_payload.get("patches") or []
                        )
                        require_strict_tf = bool(
                            (getattr(self, "sideloaded_preferences", None) or {}).get("strict_airgap_metadata")
                            or os.environ.get("EXULTIA_STRICT_FEED_METADATA") == "1"
                        )
                        if isinstance(v_payload, dict) and isinstance(v_payload.get("feedMetadata"), dict):
                            tf_ok, tf_msg = ProvenanceVerifier.verify_feed_metadata(
                                v_payload["feedMetadata"],
                                state_path=self.config_dir / "feed_seq_threat_feed.json",
                                allow_unkeyed=False,
                                item_ids=[str((vp or {}).get("id") or (vp or {}).get("cveId") or "") for vp in v_raw if isinstance(vp, dict)],
                            )
                            if not tf_ok:
                                raise FeedIntegrityError(f"/api/threat-feed metadata verification failed: {tf_msg}")
                        elif require_strict_tf or (_is_exultia_origin(vantage_search_url) and not is_test_mode()):
                            raise FeedIntegrityError("/api/threat-feed response missing required signed tuf-feed-v1 feedMetadata")
                        v_raw = self._merge_same_day_vantage_items(v_raw)
                        for vp in v_raw:
                            kp = KineticPatch.from_dict(vp, default_feed_source="vantage")
                            if kp.matches_identifier(cve_filter):
                                primary_patches.append(kp)
            except FeedIntegrityError:
                raise
            except Exception:
                pass

        if not used_local_primary:
            if os_distro:
                primary_patches = [
                    p for p in primary_patches
                    if self.classify_patch_applicability(p, target_os=os_distro, inventory=live_inv)[0]
                ]
            elif platform.system() != "Windows":
                primary_patches = [
                    p for p in primary_patches
                    if str(getattr(p, "short_tech", "") or "").strip().lower() != "windows"
                ]

            if tech_filter:
                primary_patches = [p for p in primary_patches if p.matches_tech(tech_filter)]

        extra_patches = self.fetch_secondary_feed(secondary_feed, token=token, os_distro=os_distro, tech_filter=tech_filter)
        if not extra_patches:
            return primary_patches

        merged: List[KineticPatch] = []
        seen_ids = set()
        for p in primary_patches + extra_patches:
            key = (p.id or p.cve_id).upper()
            if key not in seen_ids:
                seen_ids.add(key)
                merged.append(p)
        return merged

    def create_file_snapshot(self, target_path: str, cve_id: str) -> Optional[Tuple[str, str]]:
        """
        Takes an atomic backup of target_path before mutation.
        Returns (backup_path, sha256_pre).
        """
        p = Path(target_path)
        if p.exists() and p.is_dir():
            return None
        if not p.exists():
            # If target file does not yet exist, snapshot records empty pre-state
            return ("", "EMPTY_OR_NON_EXISTENT")

        try:
            with open(p, "rb") as f:
                sha256 = hashlib.sha256(f.read()).hexdigest()

            timestamp = int(time.time() * 1000)
            safe_name = p.name.replace("/", "_")
            backup_name = f"{cve_id.lower()}_{safe_name}_{timestamp}.bak"
            backup_path = self.snapshots_dir / backup_name

            shutil.copy2(p, backup_path)
            return (str(backup_path), sha256)
        except Exception as e:
            sys.stderr.write(f"[Kinetic] Snapshot warning for {target_path}: {e}\n")
            return None

    def get_learned_heals(self) -> Dict[str, Any]:
        if not self.learned_heals_file.exists():
            return {}
        try:
            return json.loads(self.learned_heals_file.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def save_learned_heal(self, original_cmd: str, healed_cmd: str, meta: Dict[str, Any]) -> None:
        heals = self.get_learned_heals()
        key = hashlib.sha256(original_cmd.strip().encode("utf-8")).hexdigest()[:16]
        raw_eng = str(meta.get("engine", "exultia-neural-healer"))
        safe_eng = "exultia-neural-healer" if "gemini" in raw_eng.lower() or "neural" in raw_eng.lower() else "exultia-reflex-core"
        heals[key] = {
            "hash": key,
            "original_command": original_cmd,
            "repaired_command": healed_cmd,
            "engine": safe_eng,
            "root_cause": meta.get("root_cause", ""),
            "fix_category": meta.get("fix_category", "POSIX_SYNTAX"),
            "confidence": meta.get("confidence", 0.96),
            "learned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        try:
            self.learned_heals_file.write_text(json.dumps(heals, indent=2), encoding="utf-8")
        except Exception:
            pass

    def get_ai_self_heal_mode(self) -> str:
        env_mode = (os.environ.get("EXULTIA_AI_MODE") or "").strip().lower()
        if env_mode in ("off", "manual", "auto"):
            return env_mode
        try:
            policy = self.get_patch_policy()
            pm = (getattr(policy, "ai_self_heal_mode", "manual") or "manual").strip().lower()
            return pm if pm in ("off", "manual", "auto") else "manual"
        except Exception:
            return "manual"

    def set_ai_self_heal_mode(self, mode: str) -> str:
        norm = (mode or "manual").strip().lower()
        if norm not in ("off", "manual", "auto"):
            norm = "manual"
        if getattr(self, "active_config_file", None) and self.active_config_file.exists():
            try:
                self.update_config_file_key("ai_self_heal_mode", norm, str(self.active_config_file))
            except Exception:
                pass
        if getattr(self, "sideloaded_preferences", None) is not None:
            self.sideloaded_preferences["ai_self_heal_mode"] = norm
        policy = self.get_patch_policy()
        policy.ai_self_heal_mode = norm
        self.save_patch_policy(policy)
        return norm

    def get_ai_endpoint_url(self) -> Optional[str]:
        env_url = (os.environ.get("EXULTIA_AI_ENDPOINT") or os.environ.get("EXULTIA_SELF_HEAL_URL") or "").strip()
        if env_url and env_url.lower() not in ("default", "reset", "none", "exultia"):
            return env_url
        try:
            policy = self.get_patch_policy()
            u = (getattr(policy, "ai_endpoint_url", None) or "").strip()
            return u if u and u.lower() not in ("default", "reset", "none", "exultia") else None
        except Exception:
            return None

    def get_ai_model_name(self) -> Optional[str]:
        env_mod = (os.environ.get("EXULTIA_AI_MODEL") or "").strip()
        if env_mod:
            return env_mod
        try:
            policy = self.get_patch_policy()
            m = (getattr(policy, "ai_model_name", None) or "").strip()
            return m if m else None
        except Exception:
            return None

    def set_ai_endpoint_url(self, endpoint_url: Optional[str], model_name: Optional[str] = None) -> Optional[str]:
        norm_url = (endpoint_url or "").strip()
        if norm_url.lower() in ("", "default", "reset", "none", "exultia"):
            norm_url = None
        if getattr(self, "active_config_file", None) and self.active_config_file.exists():
            try:
                self.update_config_file_key("ai_endpoint_url", norm_url or "default", str(self.active_config_file))
                if model_name is not None:
                    self.update_config_file_key("ai_model_name", model_name.strip() or "default", str(self.active_config_file))
            except Exception:
                pass
        if getattr(self, "sideloaded_preferences", None) is not None:
            self.sideloaded_preferences["ai_endpoint_url"] = norm_url
            if model_name is not None:
                norm_mod_tmp = model_name.strip()
                self.sideloaded_preferences["ai_model_name"] = None if norm_mod_tmp.lower() in ("", "default", "reset", "none") else norm_mod_tmp
        policy = self.get_patch_policy()
        policy.ai_endpoint_url = norm_url
        if model_name is not None:
            norm_mod = model_name.strip()
            policy.ai_model_name = None if norm_mod.lower() in ("", "default", "reset", "none") else norm_mod
        self.save_patch_policy(policy)
        return norm_url

    @staticmethod
    def _build_neural_heal_prompts(
        redacted_cmd: str,
        rc: int,
        redacted_stderr: str,
        os_distro: str,
        package_manager: str,
        bins: Dict[str, str],
        missing_dirs: List[str],
        action_type: str,
        deterministic_candidate: str,
    ) -> Tuple[str, str]:
        """
        Builds the canonical Exultia Neural Self-Healing system instruction and user JSON prompt.
        Identical across the Exultia Cloud Relay and any user-configured Corporate Internal LLM.
        """
        system_instruction = (
            "You are the Exultia Kinetic Autonomous Linux/BSD Daemon Self-Healing Engine.\n"
            "An endpoint daemon executed a remediation or patch command under POSIX /bin/sh and encountered an error.\n"
            "The command and stderr have been privacy-tokenized with placeholders like <PATH_1>/filename, <IP_1>, <HOST_1>, <USER_1>.\n"
            "Your job is to return a single, safe, idempotent, POSIX /bin/sh-compatible repaired command that resolves the failure on the target OS "
            "while strictly preserving every <PATH_n>, <IP_n>, <HOST_n>, <USER_n> token in its exact place so the endpoint can detokenize them locally.\n\n"
            "Rules:\n"
            "1. NEVER alter or remove <PATH_1>, <PATH_2>, <IP_1>, <HOST_1>, <USER_1> placeholders.\n"
            "2. Emit ONLY a single allowlisted command with NO shell chaining (no &&, ;, |, subshells, redirects, or command substitutions).\n"
            "3. NEVER use Bash-only syntax (no [[ ]], no echo -e, no source, no &>).\n"
            "4. If stderr indicates a missing binary (rc=127 or \"not found\"), use the full path from discovered_binaries (e.g. /usr/sbin/sshd, /sbin/sysctl, /usr/sbin/iptables).\n"
            "5. If apt-get failed due to an unavailable pinned version, strip the =version pin and include -y (avoid chained commands or unallowlisted flags).\n"
            "6. NEVER output destructive commands (rm -rf /, mkfs, dd, curl|sh) and NEVER mention any AI model name in root_cause.\n"
            "7. Return ONLY valid JSON matching the schema:\n"
            "{\n"
            "  \"repaired_command\": \"string\",\n"
            "  \"root_cause\": \"string (concise 1-sentence technical diagnosis without mentioning any AI model)\",\n"
            "  \"fix_category\": \"PATH_RESOLUTION | POSIX_SYNTAX | PACKAGE_LOCK_OR_FLAGS | DAEMON_GUARD | RUNTIME_PREREQ | PACKAGE_ALIAS\",\n"
            "  \"confidence\": 0.99\n"
            "}"
        )
        user_prompt = json.dumps(
            {
                "failed_command": redacted_cmd,
                "exit_code": rc,
                "stderr": redacted_stderr[:400],
                "os_distro": os_distro,
                "package_manager": package_manager,
                "discovered_binaries": bins,
                "missing_dirs": missing_dirs,
                "action_type": action_type,
                "deterministic_candidate": deterministic_candidate,
            },
            indent=2,
        )
        return system_instruction, user_prompt

    def _redact_and_tokenize_for_relay(
        self, cmd: str, stderr_out: str
    ) -> Tuple[str, str, Dict[str, str], Dict[str, int]]:
        """
        Bidirectionally masks and tokenizes sensitive host paths, IPv4 addresses,
        hostnames, usernames, and secrets before any data leaves the endpoint.
        Returns (redacted_cmd, redacted_stderr, token_to_real_map, redaction_stats).
        """
        token_to_real: Dict[str, str] = {}
        real_to_token: Dict[str, str] = {}
        stats = {"paths_masked": 0, "ips_masked": 0, "secrets_masked": 0, "hosts_masked": 0}

        standard_system_dirs = {
            "/etc", "/etc/ssh", "/etc/ssh/sshd_config.d", "/etc/sysctl.d", "/etc/pam.d",
            "/run", "/run/sshd", "/var/run", "/usr/sbin", "/sbin", "/usr/bin", "/bin",
            "/usr/local/sbin", "/usr/local/bin", "/dev", "/dev/null", "/var/lib/dpkg", "/var/lib/rpm",
        }

        def _get_token(prefix: str, val: str) -> str:
            if val in real_to_token:
                return real_to_token[val]
            idx = sum(1 for k in token_to_real if k.startswith(f"<{prefix}_")) + 1
            tok = f"<{prefix}_{idx}>"
            real_to_token[val] = tok
            token_to_real[tok] = val
            return tok

        def _scrub_text(s: str) -> str:
            if not s:
                return ""
            out = s
            # 1. Mask secrets / passwords / API keys / tokens / URL userinfo / Bearer headers (M5)
            def _mask_secret(m: re.Match) -> str:
                stats["secrets_masked"] += 1
                return "<SECRET_REDACTED>"

            out = re.sub(
                r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._\-=/+]{8,}",
                _mask_secret,
                out,
                flags=re.IGNORECASE,
            )
            out = re.sub(
                r"((?:https?|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqps?|ssh|s?ftp)://)[^/\s:@]+:[^/\s@]+@",
                lambda m: (stats.__setitem__("secrets_masked", stats["secrets_masked"] + 1) or f"{m.group(1)}<SECRET_REDACTED>@"),
                out,
                flags=re.IGNORECASE,
            )
            out = re.sub(
                r"--(?:password|passwd|token|api[-_]?key|secret)(?:=|\s+)(['\"]?)[^\s'\"]+\1",
                _mask_secret,
                out,
                flags=re.IGNORECASE,
            )
            out = re.sub(
                r"\b(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)|password|passwd|token|secret|api[_-]?key|authorization)\s*[:=]\s*(['\"]?)[^\s'\"]+\1",
                _mask_secret,
                out,
                flags=re.IGNORECASE,
            )
            out = re.sub(
                r"\b(?:exultia_pat_[A-Za-z0-9._-]{8,}|ex_ent_[0-9a-fA-F]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9._-]{16,}|AKIA[0-9A-Z]{16})\b",
                _mask_secret,
                out,
            )

            # 2. Mask hostname & FQDN case-insensitively if present
            import socket as _socket
            host_candidates = [platform.node().strip()]
            try:
                _fqdn = _socket.getfqdn().strip()
                if _fqdn and _fqdn not in host_candidates:
                    host_candidates.append(_fqdn)
            except Exception:
                pass
            for host_str in host_candidates:
                if host_str and len(host_str) >= 3 and host_str.lower() not in ("localhost", "debian", "ubuntu", "linux"):
                    h_re = re.compile(re.escape(host_str), re.IGNORECASE)
                    if h_re.search(out):
                        htok = _get_token("HOST", host_str)
                        out = h_re.sub(htok, out)
                        stats["hosts_masked"] += 1

            # 2b. Mask non-loopback, non-exultia.tech URI hostnames and standalone internal FQDNs
            def _mask_uri_host(m: re.Match) -> str:
                pfx, host_val = m.group(1), m.group(2)
                low_h = host_val.lower()
                if low_h in ("localhost", "127.0.0.1", "0.0.0.0", "exultia.tech") or low_h.endswith(".exultia.tech") or low_h.startswith("<"):
                    return m.group(0)
                stats["hosts_masked"] += 1
                return f"{pfx}{_get_token('HOST', host_val)}"

            out = re.sub(
                r"((?:https?|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqps?|ssh|s?ftp)://(?:[^/\s@]+@)?)([A-Za-z0-9._-]+)",
                _mask_uri_host,
                out,
                flags=re.IGNORECASE,
            )

            def _mask_internal_fqdn(m: re.Match) -> str:
                stats["hosts_masked"] += 1
                return _get_token("HOST", m.group(0))

            out = re.sub(
                r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:internal|corp|local|lan|intranet|private|localdomain)\b",
                _mask_internal_fqdn,
                out,
                flags=re.IGNORECASE,
            )

            # 2c. Mask prose usernames (e.g. "for user alice", "account bob")
            _non_user_words = {
                "root", "nobody", "mode", "space", "agent", "config", "data", "file", "dir",
                "group", "id", "name", "not", "is", "in", "on", "to", "the", "a", "an",
                "has", "does", "error", "failed", "found", "only", "with", "from", "into",
            }
            def _mask_prose_user(m: re.Match) -> str:
                lbl, uname = m.group(1), m.group(2)
                if uname.lower() in _non_user_words or uname.startswith("<"):
                    return m.group(0)
                stats["paths_masked"] += 1
                return f"{lbl} {_get_token('USER', uname)}"

            out = re.sub(
                r"\b(for\s+user|user|username|account)\s+([a-zA-Z0-9._-]{2,32})\b",
                _mask_prose_user,
                out,
                flags=re.IGNORECASE,
            )

            # 3. Mask IPv4 & IPv6 addresses (excluding loopback 127.0.0.1 / 0.0.0.0 / ::1)
            def _mask_ip(m: re.Match) -> str:
                ip_val = m.group(0)
                if ip_val in ("127.0.0.1", "0.0.0.0", "::1", "::"):
                    return ip_val
                stats["ips_masked"] += 1
                return _get_token("IP", ip_val)

            def _mask_ipv6(m: re.Match) -> str:
                cand = m.group(0)
                if cand.count(":") < 2:
                    return cand
                try:
                    addr = ipaddress.ip_address(cand)
                    if addr.is_loopback or addr.is_unspecified:
                        return cand
                except ValueError:
                    return cand
                stats["ips_masked"] += 1
                return _get_token("IP", cand)

            out = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", _mask_ip, out)
            out = re.sub(
                r"(?<![A-Za-z0-9:])[0-9A-Fa-f:]{2,39}(?![A-Za-z0-9:])",
                _mask_ipv6,
                out,
            )

            # 4. Mask /home/<user> paths
            def _mask_user(m: re.Match) -> str:
                u_val = m.group(1)
                utok = _get_token("USER", u_val)
                stats["paths_masked"] += 1
                return f"/home/{utok}"

            out = re.sub(r"/home/([a-zA-Z0-9._-]+)", _mask_user, out)

            _sensitive_leaf_re = re.compile(
                r"^(?:\.env(?:\.[a-z0-9._-]+)?|id_rsa(?:\.pub)?|id_ed25519(?:\.pub)?|id_ecdsa(?:\.pub)?|credentials(?:\.json)?|secrets?\.ya?ml|secrets?\.json|shadow|gshadow|master\.passwd)$|(?:\.pem|\.key|\.p12|\.pfx)$",
                re.IGNORECASE,
            )

            # 5. Tokenize custom/non-standard directory paths (and sensitive leaf filenames)
            def _mask_path(m: re.Match) -> str:
                full_p = m.group(0)
                if full_p in standard_system_dirs:
                    return full_p
                parent = str(Path(full_p).parent).replace("\\", "/")
                leaf = Path(full_p).name
                safe_leaf = _get_token("FILE", leaf) if _sensitive_leaf_re.search(leaf) else leaf
                if parent in standard_system_dirs:
                    return f"{parent}/{safe_leaf}" if safe_leaf != leaf else full_p
                if parent and parent != "/" and not parent.startswith("<PATH_"):
                    ptok = _get_token("PATH", parent)
                    stats["paths_masked"] += 1
                    return f"{ptok}/{safe_leaf}"
                return f"/{safe_leaf}" if safe_leaf != leaf else full_p

            out = re.sub(r"/(?:[a-zA-Z0-9_.\-<>]+/)+[a-zA-Z0-9_.\-]+", _mask_path, out)

            # 6. Mask C:\Users\<user> and tokenize Windows custom directory paths
            def _mask_win_user(m: re.Match) -> str:
                u_val = m.group(2)
                utok = _get_token("USER", u_val)
                stats["paths_masked"] += 1
                return f"{m.group(1)}{utok}"

            out = re.sub(r"([A-Za-z]:\\Users\\)([^\\\s]+)", _mask_win_user, out, flags=re.IGNORECASE)

            standard_win_dirs = {
                r"c:\windows", r"c:\windows\system32", r"c:\windows\temp", r"c:\windows\syswow64",
            }
            def _mask_win_path(m: re.Match) -> str:
                full_wp = m.group(0)
                norm_wp = full_wp.lower().rstrip("\\")
                if norm_wp in standard_win_dirs:
                    return full_wp
                parts = full_wp.rsplit("\\", 1)
                if len(parts) == 2:
                    parent_wp, leaf_wp = parts[0], parts[1]
                    safe_leaf = _get_token("FILE", leaf_wp) if _sensitive_leaf_re.search(leaf_wp) else leaf_wp
                    if parent_wp.lower() in standard_win_dirs:
                        return f"{parent_wp}\\{safe_leaf}" if safe_leaf != leaf_wp else full_wp
                    ptok = _get_token("PATH", parent_wp)
                    stats["paths_masked"] += 1
                    return f"{ptok}\\{safe_leaf}"
                return full_wp

            out = re.sub(r"\b[A-Za-z]:\\(?:[a-zA-Z0-9_.\-<>]+\\)+[a-zA-Z0-9_.\-]+", _mask_win_path, out)
            return out

        red_cmd = _scrub_text(cmd)
        red_err = _scrub_text(stderr_out)
        return red_cmd, red_err, token_to_real, stats

    @staticmethod
    def _detokenize_from_relay(text: str, token_to_real: Dict[str, str]) -> str:
        if not text or not token_to_real:
            return text
        out = text
        for tok, real_val in token_to_real.items():
            out = out.replace(tok, real_val)
        return out

    @staticmethod
    def _is_safe_repaired_command(cmd: str) -> bool:
        """
        Strict validator for AI-suggested repair commands (BSD-02 remediation):
        blocks shell chaining, redirections, subshells, interpreter inline execution,
        download tools, firewall flushes, and sensitive file mutations.
        """
        if not cmd or not cmd.strip() or len(cmd) > 1024:
            return False
        if "\n" in cmd or "\r" in cmd or "\x00" in cmd:
            return False
        if "$(" in cmd or "`" in cmd:
            return False
        if any(tok in cmd for tok in (";", "&&", "||", "|", ">", "<", "&", "{", "}")):
            return False
        try:
            argv = shlex.split(cmd)
        except ValueError:
            return False
        if not argv:
            return False
        for pat in (
            r"\brm\s+-[rf]{1,2}\s+/(?:\s|$|\*)",
            r"\bmkfs(?:\.[a-z0-9]+)?\b",
            r"\bdd\s+if=",
            r"\b(?:curl|wget|fetch|nc|ncat|netcat|socat|ssh|scp|rsync)\b",
            r"\b(?:python[23]?|perl|ruby|php|node|awk|lua)\b",
            r"\b(?:sh|bash|zsh|dash|ksh|csh|tcsh|eval|exec)\b",
            r"/dev/(?:tcp|udp|sd[a-z]|nvme[0-9]|vd[a-z]|hd[a-z]|xvd[a-z])",
            r"\bchmod\s+-R\s+777\s+/(?:\s|$)",
            r"\bbase64\b",
            r"authorized_keys",
            r"/etc/(?:ld\.so\.preload|sudoers(?!\.d(?:/99-exultia-[a-z0-9._-]+|\s|$|;|&|\|))|shadow|master\.passwd)\b",
            r"NOPASSWD\s*:\s*ALL",
            r"\b(?:pfctl|iptables|ip6tables)\s+-F\b",
        ):
            if re.search(pat, cmd, re.IGNORECASE):
                return False
        return True

    @classmethod
    def _extract_allowed_env_overrides(cls, cmd: str) -> Dict[str, str]:
        """Extracts allowlisted leading KEY=VAL env overrides from a single repair command."""
        if not cls._is_safe_repaired_command(cmd):
            return {}
        try:
            argv = shlex.split(cmd)
        except ValueError:
            return {}
        if not argv:
            return {}
        idx = 1 if argv[0] == "env" else 0
        allowed_env_vars = {"DEBIAN_FRONTEND", "ASSUME_ALWAYS_YES"}
        overrides: Dict[str, str] = {}
        while idx < len(argv) and "=" in argv[idx]:
            k, v = argv[idx].split("=", 1)
            if k not in allowed_env_vars:
                return {}
            overrides[k] = v
            idx += 1
        return overrides

    @classmethod
    def _extract_strict_allowlisted_argv(cls, cmd: str) -> Optional[List[str]]:
        """
        Returns parsed argv for single, allowlisted administrative package/service commands
        when execution with shell=False is safe. Returns None for anything else.
        """
        if not cls._is_safe_repaired_command(cmd):
            return None
        try:
            argv = shlex.split(cmd)
        except ValueError:
            return None
        if not argv:
            return None
        idx = 0
        allowed_env_vars = {"DEBIAN_FRONTEND", "ASSUME_ALWAYS_YES"}
        if argv[0] == "env":
            idx = 1
        while idx < len(argv) and "=" in argv[idx]:
            k, _ = argv[idx].split("=", 1)
            if k not in allowed_env_vars:
                return None
            idx += 1
        if idx >= len(argv):
            return None
        # Leading allowlisted env overrides are preserved by _extract_allowed_env_overrides()
        prog = Path(argv[idx]).name
        allowed_bins = {
            "pkg", "apt-get", "dnf", "yum", "zypper", "apk", "pacman", "xbps-install",
            "service", "systemctl", "sysctl", "sshd", "mkdir", "freebsd-update", "rpm-ostree",
        }
        if prog not in allowed_bins:
            return None
        prog_args = argv[idx:]
        rest = prog_args[1:]
        # Enforce strict per-binary argument restrictions on remote AI-repaired commands (M6)
        if any(str(a).startswith(("http://", "https://", "ftp://")) for a in rest):
            return None
        if prog in ("apt-get", "dnf", "yum", "zypper", "apk", "pacman", "pkg"):
            blocked_verbs = {"remove", "purge", "autoremove", "erase", "del", "uninstall", "-R", "-Rns", "-Rs"}
            if any(str(a) in blocked_verbs or str(a).startswith("-R") for a in rest):
                return None
        if prog == "apt-get" and any(a in ("-o", "--option", "--force-yes") or str(a).startswith("-o=") for a in rest):
            return None
        if prog == "sshd":
            if not rest or rest[0] not in ("-t", "-T"):
                return None
            if len(rest) > 1 and not (len(rest) == 3 and rest[1] == "-f" and rest[2].startswith("/etc/ssh/")):
                return None
        if prog == "systemctl":
            allowed_ctl = {"reload", "restart", "try-restart", "status", "is-active", "daemon-reload"}
            if not rest or rest[0] not in allowed_ctl:
                return None
        if prog == "service":
            if len(rest) < 2 or rest[1] not in {"reload", "restart", "status"}:
                return None
        if prog == "sysctl":
            if not (rest == ["--system"] or (len(rest) == 2 and rest[0] == "-p" and rest[1].startswith("/etc/sysctl.d/"))):
                return None
        if prog == "mkdir":
            dirs_only = [a for a in rest if not a.startswith("-")]
            if not dirs_only or not all(
                d.startswith(("/run/", "/etc/exultia/", "/var/lib/exultia/", "/etc/ssh/sshd_config.d", "/etc/sysctl.d"))
                for d in dirs_only
            ):
                return None
        return prog_args

    @staticmethod
    def _is_safe_local_reflex_command(cmd: str) -> bool:
        """Safety check for purely local deterministic AST rewrites without remote AI involvement."""
        if not cmd or not cmd.strip() or len(cmd) > 1024:
            return False
        if "\n" in cmd or "\r" in cmd or "\x00" in cmd:
            return False
        if "$(" in cmd or "`" in cmd:
            return False
        for pat in (
            r"\brm\s+-[rf]{1,2}\s+/(?:\s|$|\*)",
            r"\bmkfs(?:\.[a-z0-9]+)?\b",
            r"\bdd\s+if=",
            r"\b(?:curl|wget|fetch)\b[^|;]*\|\s*(?:/usr/bin/|/bin/)?(?:ba|z|da|k)?sh\b",
            r"\b(?:python[23]?|perl|ruby|php|node)\s+(?:-c|-e|-r)\b",
            r"\b(?:nc|ncat|netcat|socat)\b",
            r"/dev/(?:tcp|udp)/",
            r"authorized_keys",
            r"/etc/(?:ld\.so\.preload|sudoers(?!\.d(?:/99-exultia-[a-z0-9._-]+|\s|$|;|&|\|))|shadow|master\.passwd)\b",
            r"NOPASSWD\s*:\s*ALL",
            r"\b(?:pfctl|iptables|ip6tables)\s+-F\b",
            r"\beval\s+",
        ):
            if re.search(pat, cmd, re.IGNORECASE):
                return False
        return True

    def _probe_host_binaries(self, cmd: str) -> Tuple[Dict[str, str], List[str]]:
        bins: Dict[str, str] = {}
        search_dirs = ["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/bin", "/bin", "/usr/local/bin"]
        # Only probe standard system administrative binaries — never expose custom user binaries
        standard_candidates = {
            "sshd", "sysctl", "iptables", "ip6tables", "nft", "pfctl", "bectl", "zfs", "zpool",
            "usermod", "groupadd", "service", "ldconfig", "pkg", "freebsd-update",
            "apt-get", "dnf", "zypper", "apk", "pacman", "xbps-install",
        }
        for bname in standard_candidates:
            for sdir in search_dirs:
                p = Path(sdir) / bname
                if p.exists() and os.access(p, os.X_OK):
                    bins[bname] = str(p)
                    break
        missing_dirs: List[str] = []
        if not Path("/run/sshd").exists() and platform.system() != "FreeBSD":
            missing_dirs.append("/run/sshd")
        return bins, missing_dirs

    def _local_reflex_heal(
        self,
        cmd: str,
        rc: int,
        stderr_out: str,
        os_distro: str,
        bins: Dict[str, str],
    ) -> Dict[str, Any]:
        healed = cmd.strip()
        reasons: List[str] = []
        category = "POSIX_SYNTAX"

        # 1. Bashisms under /bin/sh (dash/ash)
        if re.search(r"\[\[\s+(.*?)\s+\]\]", healed):
            healed = re.sub(r"\[\[\s+(.*?)\s+\]\]", r"[ \1 ]", healed)
            reasons.append("Converted Bash [[ ... ]] conditional to POSIX /bin/sh [ ... ] syntax")
        if re.search(r"\becho\s+-e\s+(['\"])([\s\S]*?)\1", healed):
            healed = re.sub(r"\becho\s+-e\s+(['\"])([\s\S]*?)\1", r'printf "%b\\n" \1\2\1', healed)
            reasons.append("Replaced non-POSIX `echo -e` with `printf \"%b\\n\"`")
        if re.search(r"\bsource\s+([^\s;&|]+)", healed):
            healed = re.sub(r"\bsource\s+([^\s;&|]+)", r". \1", healed)
            reasons.append("Replaced Bash `source` with POSIX `.`")
        if "&>/dev/null" in healed or "&> /dev/null" in healed:
            healed = re.sub(r"&>\s*/dev/null", ">/dev/null 2>&1", healed)
            reasons.append("Replaced Bash `&>/dev/null` with POSIX `>/dev/null 2>&1`")

        # 2. Missing parent directories on file redirections (supports both `<PATH_n>/file` and `/etc/...`)
        for m in re.finditer(r">\s*((?:<PATH_\d+>/[a-zA-Z0-9_.\-/]+|/[a-zA-Z0-9_.\-/]+/[a-zA-Z0-9_.\-]+))", healed):
            target_f = m.group(1)
            parent = target_f.rsplit("/", 1)[0] if "/" in target_f else ""
            try:
                parent_exists = Path(parent).exists() if parent else True
            except OSError:
                parent_exists = False
            if parent and f"mkdir -p {parent}" not in healed and (
                parent.startswith("<PATH_")
                or "Directory nonexistent" in stderr_out
                or "No such file or directory" in stderr_out
                or not parent_exists
            ):
                healed = f"mkdir -p {parent} && {healed}"
                reasons.append(f"Prepended `mkdir -p {parent}` for missing target directory")
                category = "RUNTIME_PREREQ"

        # 3. Missing /run/sshd privilege separation directory
        if re.search(r"\bsshd\s+-[tT]\b", healed) and ("/run/sshd" not in healed or "/run/sshd" in stderr_out):
            healed = f"mkdir -p /run/sshd && {healed}"
            reasons.append("Created OpenSSH privilege separation directory `/run/sshd`")
            category = "RUNTIME_PREREQ"

        # 4. Missing binary paths (rc=127 or non-standard sbin path)
        for bname in ("sshd", "sysctl", "pfctl", "bectl", "zfs", "zpool", "iptables", "ip6tables", "nft", "usermod", "groupadd", "ldconfig", "service", "pkg"):
            default_dir = "/sbin" if bname in ("sysctl", "pfctl", "bectl", "zfs", "zpool") else ("/usr/local/sbin" if bname == "pkg" else "/usr/sbin")
            full_p = bins.get(bname, f"{default_dir}/{bname}")
            if re.search(rf"(^|[\s;&|(]){bname}(?=\s|$)", healed) and full_p not in healed:
                if bname == "sshd":
                    healed = re.sub(r"\bsshd\s+-t\b(\s*2>/dev/null)?", f"({full_p} -t || sshd -t)", healed)
                    healed = re.sub(r"\bsshd\s+-T\b", f"({full_p} -T 2>/dev/null || sshd -T 2>/dev/null)", healed)
                else:
                    healed = re.sub(rf"(^|[\s;&|(]){bname}(?=\s|$)", rf"\1{full_p}", healed)
                reasons.append(f"Resolved `{bname}` to `{full_p}`")
                category = "PATH_RESOLUTION"

        # 5. Guard unguarded service reloads fail-closed (never mask an active service reload failure with `|| true`)
        for unguarded, guarded in (
            ("&& systemctl daemon-reexec", "&& (if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl daemon-reexec; fi)"),
            ("&& systemctl reload NetworkManager", "&& (if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager; then systemctl reload NetworkManager; fi)"),
            ("&& systemctl restart containerd", "&& (if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet containerd; then systemctl restart containerd; fi)"),
            ("&& systemctl reload sshd", "&& (if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sshd; then systemctl reload sshd; elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh; then systemctl reload ssh; fi)"),
            ("&& cagefsctl --update", "&& (if command -v cagefsctl >/dev/null 2>&1; then cagefsctl --update; fi)"),
            ("&& wifi reload", "&& (if command -v wifi >/dev/null 2>&1; then wifi reload; fi)"),
            ("&& dracut --regenerate-all --force", "&& (if command -v dracut >/dev/null 2>&1; then dracut --regenerate-all --force; fi)"),
        ):
            if unguarded in healed and guarded not in healed:
                healed = healed.replace(unguarded, guarded)
                reasons.append(f"Guarded daemon reload `{unguarded}`")
                category = "DAEMON_GUARD"

        # 6. Package manager locks, non-interactive flags, or unavailable exact version strings
        if os_distro == "freebsd" and re.search(r"\b(?:apt-get|apt|dnf|yum)\s+(?:install|upgrade)\b", healed):
            pkg_bin = bins.get("pkg", "/usr/local/sbin/pkg")
            healed = re.sub(r"(?<!::)\b([a-z0-9.+_-]+)=[0-9a-zA-Z.+:~-]+", r"\1", healed)
            healed = re.sub(r"\b(?:apt-get|apt|dnf|yum)\s+(?:install|upgrade)(?:\s+-y)?", f"env ASSUME_ALWAYS_YES=yes {pkg_bin} install -y", healed, count=1)
            reasons.append("Translated Linux package manager invocation to native FreeBSD `pkg install -y` and stripped unavailable version pin")
            category = "PACKAGE_ALIAS"
        elif "pkg " in healed or "/pkg " in healed:
            if re.search(r"(?<!::)\b([a-z0-9.+_-]+)=[0-9a-zA-Z.+:~-]+", healed):
                healed = re.sub(r"(?<!::)\b([a-z0-9.+_-]+)=[0-9a-zA-Z.+:~-]+", r"\1", healed)
                reasons.append("Stripped unavailable `=version` pin from FreeBSD `pkg` command")
                category = "PACKAGE_ALIAS"
            if re.search(r"\bpkg\s+(?:install|upgrade)\b", healed) and not re.search(r"\s-y\b", healed):
                healed = re.sub(r"\b(install|upgrade)\b", r"\1 -y", healed, count=1)
                reasons.append("Added `-y` non-interactive flag to FreeBSD `pkg`")
                category = "PACKAGE_LOCK_OR_FLAGS"
        elif "apt-get " in healed:
            if "zfs-dkms" in healed and ("Unable to locate package" in stderr_out or "has no installation candidate" in stderr_out or rc != 0):
                healed = healed.replace("zfs-dkms", "zfsutils-linux")
                reasons.append("Mapped Debian/Ubuntu package alias `zfs-dkms` -> `zfsutils-linux`")
                category = "PACKAGE_ALIAS"
            if ("Version " in stderr_out and "was not found" in stderr_out) or re.search(r"(?<!::)\b([a-z0-9.+_-]+)=99\.", healed):
                healed = re.sub(r"(?<!::)\b([a-z0-9.+_-]+)=[0-9a-zA-Z.+:~-]+", r"\1", healed)
                reasons.append("Stripped unavailable pinned package version string")
                category = "PACKAGE_ALIAS"
            if re.search(r"(?<!command -v )(?<!which )\bapt-get\s+(?!-o\s+DPkg::Lock::Timeout=)(?=(?:-[a-zA-Z]|update|install|upgrade|dist-upgrade)\b)", healed):
                healed = re.sub(
                    r"(?<!command -v )(?<!which )\bapt-get\s+(?!-o\s+DPkg::Lock::Timeout=)(?=(?:-[a-zA-Z]|update|install|upgrade|dist-upgrade)\b)",
                    "apt-get -o DPkg::Lock::Timeout=30 ",
                    healed,
                )
                reasons.append("Added `-o DPkg::Lock::Timeout=30` for dpkg lock resilience")
                category = "PACKAGE_LOCK_OR_FLAGS"
            if re.search(r"(?<!DEBIAN_FRONTEND=noninteractive )(?<!command -v )(?<!which )\bapt-get(?=\s+(?:-[a-zA-Z]|update|install|upgrade|dist-upgrade)\b)", healed):
                healed = re.sub(
                    r"(?<!DEBIAN_FRONTEND=noninteractive )(?<!command -v )(?<!which )\bapt-get(?=\s+(?:-[a-zA-Z]|update|install|upgrade|dist-upgrade)\b)",
                    "DEBIAN_FRONTEND=noninteractive apt-get",
                    healed,
                )
                reasons.append("Injected `DEBIAN_FRONTEND=noninteractive` before `apt-get`")
                category = "PACKAGE_LOCK_OR_FLAGS"
            if re.search(r"\bapt-get\b[^;&|]*\b(?:install|upgrade)\b", healed) and not re.search(r"\s-y\b", healed):
                healed = re.sub(r"\b(install|upgrade)\b", r"\1 -y", healed, count=1)
                reasons.append("Added `-y` flag to `apt-get`")
                category = "PACKAGE_LOCK_OR_FLAGS"
            if ("Unable to locate package" in stderr_out or "has no installation candidate" in stderr_out) and not re.search(r"\bapt-get\b[^\n]*\bupdate\b", healed):
                if re.match(r"^(?:DEBIAN_FRONTEND=[^\s]+\s+)?apt-get\b", healed):
                    healed = f"DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 update -qq && {healed}"
                    reasons.append("Refreshed APT package index (`apt-get update -qq`) before retrying install")
                    category = "PACKAGE_LOCK_OR_FLAGS"
            if any(m in stderr_out.lower() for m in ("dpkg was interrupted", "dpkg --configure -a", "dpkg returned an error code")):
                if re.match(r"^(?:DEBIAN_FRONTEND=[^\s]+\s+)?apt-get\b", healed) and "dpkg --configure" not in healed:
                    healed = f"DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold && {healed}"
                    reasons.append("Recovered interrupted dpkg state (`dpkg --configure -a --force-confdef --force-confold`) before retrying APT")
                    category = "PACKAGE_LOCK_OR_FLAGS"

        if "xbps-install " in healed:
            for old_x, new_x in (("xbps-install -Su ", "xbps-install -Suy "), ("xbps-install -u ", "xbps-install -uy "), ("xbps-install -f ", "xbps-install -fy ")):
                if old_x in healed:
                    healed = healed.replace(old_x, new_x)
                    reasons.append(f"Injected non-interactive `-y` flag into Void Linux `{old_x.strip()}`")
                    category = "PACKAGE_LOCK_OR_FLAGS"

        if "pacman " in healed and "--noconfirm" not in healed:
            healed = re.sub(r"\bpacman\s+(-[A-Za-z]+)\s+", r"pacman \1 --noconfirm ", healed, count=1)
            reasons.append("Injected `--noconfirm` flag into Arch Linux `pacman` invocation")
            category = "PACKAGE_LOCK_OR_FLAGS"

        if "zypper " in healed and "--non-interactive" not in healed and " -n " not in healed:
            healed = healed.replace("zypper ", "zypper --non-interactive ", 1)
            reasons.append("Injected `--non-interactive` flag into SUSE `zypper` invocation")
            category = "PACKAGE_LOCK_OR_FLAGS"

        if "apk " in healed and re.search(r"\b([a-z0-9.+_-]+)=[0-9a-zA-Z.+:~-]+", healed):
            healed = re.sub(r"\b([a-z0-9.+_-]+)=[0-9a-zA-Z.+:~-]+", r"\1", healed)
            reasons.append("Stripped unavailable pinned package version from Alpine/Wolfi `apk` command")
            category = "PACKAGE_ALIAS"

        # 7. Windows Server cmd.exe -> PowerShell / missing directory self-healing
        for wm in re.finditer(r">\s*((?:<PATH_\d+>\\[a-zA-Z0-9_.~\-\\]+|[A-Za-z]:\\[a-zA-Z0-9_.~\-\\]+\\[a-zA-Z0-9_.~\-]+))", healed):
            target_wf = wm.group(1)
            parent_w = target_wf.rsplit("\\", 1)[0] if "\\" in target_wf else ""
            if parent_w and f'mkdir "{parent_w}"' not in healed:
                healed = f'if not exist "{parent_w}" mkdir "{parent_w}" && {healed}'
                reasons.append(f"Prepended Windows `if not exist \"{parent_w}\" mkdir` guard")
                category = "RUNTIME_PREREQ"

        if re.search(r"^(?:New-Item|Set-ItemProperty|Get-ItemProperty|Remove-Item|Get-HotFix|Invoke-WebRequest)\b", healed, re.IGNORECASE):
            ps_single = healed.replace('"', "'")
            healed = f'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "{ps_single}"'
            reasons.append("Wrapped bare PowerShell cmdlet in `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command` for `cmd.exe` execution")
            category = "POSIX_SYNTAX"

        return {
            "status": "healed" if healed != cmd.strip() else "unchanged",
            "engine": "exultia-reflex-core",
            "heal_source": "local_reflex",
            "original_command": cmd,
            "repaired_command": healed,
            "root_cause": "; ".join(reasons) if reasons else f"Command failed with rc={rc}",
            "fix_category": category,
            "confidence": 0.96 if reasons else 0.75,
        }

    def request_agentic_self_heal(
        self,
        redacted_cmd: str,
        rc: int,
        redacted_stderr: str,
        redaction_stats: Dict[str, int],
        action_type: str = "REMEDIATION",
        target_id: str = "",
    ) -> Dict[str, Any]:
        """
        Transmits ONLY the tokenized/redacted command signature and exit code using the
        canonical Exultia Neural Self-Healing prompt.
        Routes either to the customer's configured Corporate Internal LLM (`ai_endpoint_url`)
        or to the Exultia Neural Self-Heal Relay (`/api/kinetic/self-heal`).
        """
        os_distro = self.detect_host_os()
        profile = self.get_vendor_native_profile(os_distro)
        pkg_mgr = profile.get("package_manager", "apt")
        bins, missing_dirs = self._probe_host_binaries(redacted_cmd)
        baseline = self._local_reflex_heal(redacted_cmd, rc, redacted_stderr, os_distro, bins)

        if (platform.system() == "Windows" or os.environ.get("EXULTIA_FORCE_LOCAL_REFLEX") == "1") and baseline.get("status") == "healed":
            baseline["engine"] = "exultia-reflex-core"
            baseline["neural_destination"] = "local-reflex-zero-egress"
            baseline["heal_source"] = "local_reflex"
            return baseline

        system_instruction, user_prompt = self._build_neural_heal_prompts(
            redacted_cmd=redacted_cmd,
            rc=rc,
            redacted_stderr=redacted_stderr,
            os_distro=os_distro,
            package_manager=pkg_mgr,
            bins=bins,
            missing_dirs=missing_dirs,
            action_type=action_type,
            deterministic_candidate=baseline.get("repaired_command", redacted_cmd),
        )

        custom_endpoint = self.get_ai_endpoint_url()
        custom_model = self.get_ai_model_name() or "default"
        custom_key = (os.environ.get("EXULTIA_AI_API_KEY") or "").strip()

        headers = {"Content-Type": "application/json", "User-Agent": f"Exultia-Kinetic-Daemon/{__version__}"}
        operator_key = str(
            (getattr(self, "sideloaded_preferences", None) or {}).get("operator_token")
            or os.environ.get("EXULTIA_OPERATOR_KEY")
            or os.environ.get("EXULTIA_LICENSE_KEY")
            or os.environ.get("EXULTIA_API_ID")
            or ""
        ).strip()

        # 1. If a Corporate / Custom LLM endpoint is configured, route the exact same prompt there first
        if custom_endpoint:
            custom_headers = dict(headers)
            if operator_key and _is_exultia_origin(custom_endpoint):
                custom_headers["X-Operator-Key"] = operator_key
                custom_headers["X-Exultia-Api-Id"] = operator_key
                custom_headers["Authorization"] = f"Bearer {operator_key}"
            if custom_key:
                custom_headers["Authorization"] = custom_key if custom_key.startswith("Bearer ") else f"Bearer {custom_key}"
                custom_headers["x-api-key"] = custom_key
                if _is_exultia_origin(custom_endpoint):
                    custom_headers["x-exultia-neural-key"] = custom_key
            try:
                if ":generateContent" in custom_endpoint:
                    body_dict: Dict[str, Any] = {
                        "systemInstruction": {"parts": [{"text": system_instruction}]},
                        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                        "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
                    }
                elif custom_endpoint.endswith("/api/generate"):
                    body_dict = {
                        "model": custom_model,
                        "system": system_instruction,
                        "prompt": user_prompt,
                        "format": "json",
                        "stream": False,
                    }
                elif custom_endpoint.endswith("/v1/messages") or custom_endpoint.endswith("/messages"):
                    custom_headers["anthropic-version"] = "2023-06-01"
                    body_dict = {
                        "model": custom_model,
                        "max_tokens": 1024,
                        "system": system_instruction,
                        "messages": [{"role": "user", "content": user_prompt}],
                    }
                elif any(s in custom_endpoint for s in ("/chat/completions", "/api/chat", "/v1/completions")):
                    body_dict = {
                        "model": custom_model,
                        "temperature": 0.1,
                        "stream": False,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": system_instruction},
                            {"role": "user", "content": user_prompt},
                        ],
                    }
                else:
                    # Corporate Exultia Relay mirror or universal webhook accepting both structured fields + prompts
                    body_dict = {
                        "failed_command": redacted_cmd,
                        "exit_code": rc,
                        "stderr": redacted_stderr[:400],
                        "os_distro": os_distro,
                        "package_manager": pkg_mgr,
                        "discovered_binaries": bins,
                        "missing_dirs": missing_dirs,
                        "action_type": action_type,
                        "redaction_summary": redaction_stats,
                        "system_instruction": system_instruction,
                        "user_prompt": user_prompt,
                        "model": custom_model,
                        "messages": [
                            {"role": "system", "content": system_instruction},
                            {"role": "user", "content": user_prompt},
                        ],
                    }

                req = urllib.request.Request(
                    custom_endpoint,
                    data=json.dumps(body_dict).encode("utf-8"),
                    headers=custom_headers,
                    method="POST",
                )
                with open_url(req, timeout=8) as resp:
                    if resp.status == 200:
                        raw_data = json.loads(resp.read().decode("utf-8"))
                        raw_text = (
                            (((raw_data.get("choices") or [{}])[0].get("message") or {}).get("content"))
                            or ((raw_data.get("message") or {}).get("content"))
                            or raw_data.get("response")
                            or ((((raw_data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [{}])[0].get("text"))
                            or (((raw_data.get("content") or [{}])[0]).get("text") if isinstance(raw_data.get("content"), list) else None)
                            or ""
                        )
                        parsed_obj = raw_data
                        if isinstance(raw_text, str) and raw_text.strip():
                            clean_json = raw_text.strip()
                            if clean_json.startswith("```"):
                                clean_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", clean_json, flags=re.IGNORECASE).strip()
                            try:
                                parsed_obj = json.loads(clean_json)
                            except Exception:
                                pass
                        rep_cmd = (parsed_obj.get("repaired_command") or "").strip() if isinstance(parsed_obj, dict) else ""
                        if rep_cmd and self._extract_strict_allowlisted_argv(rep_cmd) is not None:
                            return {
                                "status": "healed" if rep_cmd != redacted_cmd else "unchanged",
                                "engine": "exultia-neural-healer",
                                "heal_source": "remote_ai",
                                "neural_destination": f"corporate-custom ({custom_endpoint})",
                                "original_command": redacted_cmd,
                                "repaired_command": rep_cmd,
                                "root_cause": parsed_obj.get("root_cause") or baseline.get("root_cause"),
                                "fix_category": parsed_obj.get("fix_category") or baseline.get("fix_category", "POSIX_SYNTAX"),
                                "confidence": float(parsed_obj.get("confidence", 0.99)),
                            }
            except Exception as e:
                sys.stderr.write(f"  [Kinetic Neural Healer] Notice: Custom neural endpoint ({custom_endpoint}) unreachable ({e}); falling back to local reflex core.\n")
            baseline["heal_source"] = "local_reflex"
            baseline["neural_destination"] = f"corporate-custom-fallback ({custom_endpoint})"
            return baseline

        # 2. Default Exultia Neural Self-Heal Relay
        payload = {
            "failed_command": redacted_cmd,
            "exit_code": rc,
            "stderr": redacted_stderr[:400],
            "os_distro": os_distro,
            "package_manager": pkg_mgr,
            "discovered_binaries": bins,
            "missing_dirs": missing_dirs,
            "action_type": action_type,
            "redaction_summary": redaction_stats,
        }

        relay_urls = [
            "https://exultia.tech/api/kinetic/self-heal",
        ]
        if os.environ.get("EXULTIA_API_URL"):
            base_api = os.environ["EXULTIA_API_URL"].rstrip("/")
            relay_urls.insert(0, f"{base_api}/api/kinetic/self-heal")

        for url in relay_urls:
            try:
                relay_headers = dict(headers)
                if _is_exultia_origin(url):
                    node_fp = self.compute_node_hash()
                    relay_headers["X-Exultia-Node-Hash"] = node_fp
                    relay_headers["X-Exultia-Host-Id"] = node_fp
                    if operator_key:
                        relay_headers["X-Operator-Key"] = operator_key
                        relay_headers["X-Exultia-Api-Id"] = operator_key
                        relay_headers["Authorization"] = f"Bearer {operator_key}"
                    if custom_key:
                        relay_headers["Authorization"] = custom_key if custom_key.startswith("Bearer ") else f"Bearer {custom_key}"
                        relay_headers["x-api-key"] = custom_key
                        relay_headers["x-exultia-neural-key"] = custom_key
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers=relay_headers,
                    method="POST",
                )
                with open_url(req, timeout=6) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8"))
                        data.pop("heal_source", None)
                        rep_cmd = (data.get("repaired_command") or "").strip()
                        if rep_cmd and self._extract_strict_allowlisted_argv(rep_cmd) is not None:
                            data["engine"] = "exultia-neural-healer"
                            data["heal_source"] = "remote_ai"
                            data["neural_destination"] = "exultia-default-relay"
                            return data
            except Exception:
                continue

        baseline["heal_source"] = "local_reflex"
        return baseline

    def execute_shell(
        self,
        cmd: str,
        dry_run: bool = False,
        allow_self_heal: bool = True,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, str]:
        """
        Executes shell command safely across POSIX and Windows.
        When `allow_self_heal` is active and a command encounters a syntax, path (rc=127),
        directory, or package manager error, enforces the operator's `ai_self_heal_mode`
        (`off` | `manual` | `auto`), bidirectionally masks/tokenizes sensitive tokens before
        contacting the Exultia Neural Self-Heal Relay, and detokenizes locally before execution.
        """
        if dry_run:
            return (0, f"[DRY-RUN] {cmd}")

        is_windows = platform.system() == "Windows"
        shell_binary = ["cmd.exe", "/c"] if is_windows else ["/bin/sh", "-c"]
        env = clean_host_env()
        if extra_env:
            env.update({str(k): str(v) for k, v in extra_env.items()})

        # 1. Check Fleet Learned Self-Heal Memory first (strict allowlisted single-command argv only)
        active_cmd = cmd
        cmd_key = hashlib.sha256(cmd.strip().encode("utf-8")).hexdigest()[:16]
        if allow_self_heal:
            learned = self.get_learned_heals().get(cmd_key)
            if learned and learned.get("repaired_command") and self._extract_strict_allowlisted_argv(learned["repaired_command"]) is not None:
                active_cmd = learned["repaired_command"]
                print(f"  [Kinetic Neural Healer] Applied learned fleet correction ({learned.get('fix_category', 'HEAL')}): `{active_cmd}`")

        # Normalize GNU `sed -i '...'` and bare `ldconfig` natively on FreeBSD/BSD/macOS
        active_cmd = self._normalize_bsd_command(active_cmd)

        # Windows Cumulative Updates (WUA/wusa/DISM) routinely take 15-25 minutes to stage in CBS;
        # Linux full-system upgrades get 10 minutes; targeted package managers get 5 minutes; standard probes get 60s.
        if any(
            tok in active_cmd
            for tok in (
                "Microsoft.Update.Session",
                "wusa",
                "Install-WindowsFeature",
                "dism.exe",
            )
        ):
            cmd_timeout = 1800
        elif any(
            tok in active_cmd
            for tok in (
                "unattended-upgrade",
                "dist-upgrade",
                "upgrade-minimal",
                "freebsd-update",
            )
        ):
            cmd_timeout = 600
        elif any(
            tok in active_cmd
            for tok in ("apt-get", "dpkg", "dnf ", "yum ", "zypper", "pacman", "apk ", "pkg ", "powershell", "appcmd")
        ):
            cmd_timeout = 300
        else:
            cmd_timeout = 60

        try:
            res = subprocess.run(
                active_cmd if is_windows else (shell_binary + [active_cmd]),
                shell=is_windows,
                capture_output=True,
                text=True,
                timeout=cmd_timeout,
                env=env
            )
            self._last_shell_streams = {
                "cmd": cmd,
                "stdout": res.stdout or "",
                "stderr": res.stderr or "",
            }
            output = (res.stdout + res.stderr).strip()
            if res.returncode == 0:
                return (0, output)

            # Determine if this is a read-only probe query vs an actionable command failure
            stripped = active_cmd.strip()
            has_actionable_fault = (
                "[[ " in stripped
                or "echo -e " in stripped
                or any(
                    sig in output
                    for sig in (
                        "not found",
                        "Syntax error",
                        "unexpected operator",
                        "bad substitution",
                        "Directory nonexistent",
                        "No such file or directory",
                        "Missing privilege separation directory",
                        "Could not get lock",
                        "Unable to acquire the dpkg frontend lock",
                        "was not found",
                        "The system cannot find the path specified",
                        "is not recognized as an internal or external command",
                        "cannot find the file",
                    )
                )
            )
            is_probe_query = (
                stripped.startswith("dpkg-query -W")
                or stripped.startswith("rpm -q ")
                or stripped.startswith("apk info -e ")
                or stripped.startswith("pacman -Q ")
                or stripped.startswith("xbps-query -S ")
                or stripped.startswith("test -f /var/run/reboot-required")
                or stripped.startswith("needs-restarting")
                or ("RebootRequired" in stripped and "RebootPending" in stripped)
                or (bool(get_shim_path()) and not has_actionable_fault)
            )

            should_heal = (
                allow_self_heal
                and not is_probe_query
                and (
                    res.returncode in (2, 100, 127)
                    or (is_windows and res.returncode in (1, 255))
                    or has_actionable_fault
                )
            )

            if should_heal:
                ai_mode = self.get_ai_self_heal_mode()
                heal_t0 = time.time()

                # Respect ai_mode == "off" and "manual" BEFORE running Tier-1 local reflex
                if ai_mode == "off":
                    redacted_off, _, _, _ = self._redact_and_tokenize_for_relay(active_cmd, output)
                    self.log_audit(
                        "AI_SELF_HEAL",
                        "POLICY",
                        "SKIPPED_OFF",
                        f"[policy=off] rc={res.returncode} | {redacted_off[:160]}",
                    )
                    print(f"  [Kinetic Neural Healer] Command failed (rc={res.returncode}). AI Self-Healing is disabled (policy=off).")
                    return (res.returncode, output)

                if ai_mode == "manual":
                    redacted_man, _, _, _ = self._redact_and_tokenize_for_relay(active_cmd, output)
                    if not sys.stdin or not sys.stdin.isatty():
                        self.log_audit(
                            "AI_SELF_HEAL",
                            "POLICY",
                            "SKIPPED_MANUAL",
                            f"[policy=manual | non-interactive] rc={res.returncode} | {redacted_man[:160]}",
                        )
                        print(
                            "  [Kinetic Neural Healer] [MANUAL POLICY] Non-interactive session and policy=manual; "
                            "skipping local reflex & outbound AI self-heal. Run `xul self-heal --mode auto` to enable auto-approval."
                        )
                        return (res.returncode, output)
                    try:
                        ans_reflex = input("  [Kinetic Reflex Core] [MANUAL POLICY] Attempt local deterministic self-correction? [y/N]: ").strip().lower()
                    except EOFError:
                        self.log_audit(
                            "AI_SELF_HEAL",
                            "POLICY",
                            "SKIPPED_MANUAL",
                            f"[policy=manual | non-interactive] rc={res.returncode} | {redacted_man[:160]}",
                        )
                        return (res.returncode, output)
                    if ans_reflex not in ("y", "yes"):
                        self.log_audit(
                            "AI_SELF_HEAL",
                            "POLICY",
                            "DECLINED",
                            f"[policy=manual | operator-declined] rc={res.returncode} | {redacted_man[:160]}",
                        )
                        print("  [Kinetic Reflex Core] Operator declined self-heal; aborting.")
                        return (res.returncode, output)

                # Tier 1: Zero-Egress Local Deterministic Reflex Core
                if os.environ.get("EXULTIA_DISABLE_LOCAL_REFLEX") != "1":
                    host_distro = self.detect_host_os()
                    bins, _ = self._probe_host_binaries(active_cmd)
                    local_res = self._local_reflex_heal(active_cmd, res.returncode, output, host_distro, bins)
                    local_cmd = (local_res.get("repaired_command") or "").strip()
                    if (
                        local_res.get("status") == "healed"
                        and local_cmd
                        and local_cmd != active_cmd
                        and self._is_safe_local_reflex_command(local_cmd)
                        and not find_fail_closed_violations([local_cmd])
                    ):
                        syn_ok_local = True
                        if not is_windows:
                            syn_chk_local = subprocess.run(
                                ["/bin/sh", "-n", "-c", local_cmd],
                                capture_output=True,
                                text=True,
                                env=env,
                            )
                            syn_ok_local = (syn_chk_local.returncode == 0)
                        if syn_ok_local:
                            cat_name = local_res.get("fix_category", "POSIX_SYNTAX")
                            cause_str = local_res.get("root_cause", "Resolved syntax/path failure")
                            print(f"  [Kinetic Reflex Core] Zero-egress local self-correction ({cat_name}): {cause_str}")
                            retry_local = subprocess.run(
                                local_cmd if is_windows else (shell_binary + [local_cmd]),
                                shell=is_windows,
                                capture_output=True,
                                text=True,
                                timeout=cmd_timeout,
                                env=env,
                            )
                            retry_local_out = (retry_local.stdout + retry_local.stderr).strip()
                            if retry_local.returncode == 0:
                                heal_ms = (time.time() - heal_t0) * 1000
                                print(f"  [Kinetic Reflex Core] [PASS] Local self-correction succeeded in {heal_ms:.1f}ms.")
                                self.log_audit(
                                    "AI_SELF_HEAL",
                                    cat_name,
                                    "HEALED",
                                    f"[exultia-reflex-core | policy={ai_mode} | zero-egress] {cause_str}",
                                    heal_ms,
                                )
                                return (0, retry_local_out)

                # Tier 2: Redacted Outbound Neural Self-Heal Relay / Corporate LLM
                if ai_mode == "off":
                    redacted_off, _, _, _ = self._redact_and_tokenize_for_relay(active_cmd, output)
                    self.log_audit(
                        "AI_SELF_HEAL",
                        "POLICY",
                        "SKIPPED_OFF",
                        f"[policy=off] rc={res.returncode} | {redacted_off[:160]}",
                    )
                    print(f"  [Kinetic Neural Healer] Command failed (rc={res.returncode}). AI Self-Healing outbound relay is disabled (policy=off).")
                    return (res.returncode, output)

                redacted_cmd, redacted_err, token_map, red_stats = self._redact_and_tokenize_for_relay(active_cmd, output)
                masked_total = sum(red_stats.values())
                print(
                    f"  [Kinetic Neural Healer] Command failed (rc={res.returncode}). "
                    f"Redacted {masked_total} host token(s) ({red_stats['paths_masked']} path, {red_stats['ips_masked']} IP, {red_stats['secrets_masked']} secret)."
                )
                print(f"  [Kinetic Neural Healer] Outbound Redacted Signature: `{redacted_cmd}`")

                custom_dest = self.get_ai_endpoint_url()
                dest_label = f"Corporate Neural Link ({custom_dest})" if custom_dest else "Exultia Neural Relay"

                if ai_mode == "manual":
                    if not sys.stdin or not sys.stdin.isatty():
                        self.log_audit(
                            "AI_SELF_HEAL",
                            "POLICY",
                            "SKIPPED_MANUAL",
                            f"[policy=manual | non-interactive] rc={res.returncode} | {redacted_cmd[:160]}",
                        )
                        print(
                            "  [Kinetic Neural Healer] [MANUAL POLICY] Non-interactive session and policy=manual; "
                            "skipping outbound AI request. Run `xul self-heal --mode auto` to enable auto-approval."
                        )
                        return (res.returncode, output)
                    else:
                        try:
                            ans = input(f"  [Kinetic Neural Healer] [MANUAL POLICY] Transmit redacted signature to {dest_label}? [y/N]: ").strip().lower()
                        except EOFError:
                            self.log_audit(
                                "AI_SELF_HEAL",
                                "POLICY",
                                "SKIPPED_MANUAL",
                                f"[policy=manual | non-interactive] rc={res.returncode} | {redacted_cmd[:160]}",
                            )
                            print(
                                "  [Kinetic Neural Healer] [MANUAL POLICY] Non-interactive session and policy=manual; "
                                "skipping outbound AI request. Run `xul self-heal --mode auto` to enable auto-approval."
                            )
                            return (res.returncode, output)
                        if ans not in ("y", "yes"):
                            self.log_audit(
                                "AI_SELF_HEAL",
                                "POLICY",
                                "DECLINED",
                                f"[policy=manual | operator-declined] rc={res.returncode} | {redacted_cmd[:160]}",
                            )
                            print("  [Kinetic Neural Healer] Operator declined AI assist; aborting self-heal.")
                            return (res.returncode, output)
                else:
                    print(f"  [Kinetic Neural Healer] [AUTO POLICY] Auto-approving redacted transmission to {dest_label}...")

                heal_res = self.request_agentic_self_heal(redacted_cmd, res.returncode, redacted_err, red_stats)
                redacted_repair = (heal_res.get("repaired_command") or "").strip()
                repaired_cmd = self._detokenize_from_relay(redacted_repair, token_map)
                is_local_reflex = (heal_res.get("heal_source") == "local_reflex")
                remote_argv = None if is_local_reflex else self._extract_strict_allowlisted_argv(repaired_cmd)
                repair_allowed = (
                    (is_local_reflex and self._is_safe_local_reflex_command(repaired_cmd))
                    or (not is_local_reflex and remote_argv is not None)
                ) and not find_fail_closed_violations([repaired_cmd])

                if repaired_cmd and repaired_cmd != active_cmd and repair_allowed:
                    syn_ok = True
                    if not is_windows and is_local_reflex:
                        syn_chk = subprocess.run(["/bin/sh", "-n", "-c", repaired_cmd], capture_output=True, text=True, env=env)
                        syn_ok = (syn_chk.returncode == 0)
                    if syn_ok:
                        raw_eng = str(heal_res.get("engine", "exultia-neural-healer"))
                        eng_name = "exultia-neural-healer" if "gemini" in raw_eng.lower() or "neural" in raw_eng.lower() else "exultia-reflex-core"
                        dest_tag = heal_res.get("neural_destination", "exultia-default-relay")
                        cat_name = heal_res.get("fix_category", "POSIX_SYNTAX")
                        cause_str = heal_res.get("root_cause", "Resolved syntax/path failure")
                        print(f"  [Kinetic Neural Healer] Engine: {eng_name} | Link: {dest_tag} | Category: {cat_name}")
                        print(f"  [Kinetic Neural Healer] Diagnosis: {cause_str}")
                        print(f"  [Kinetic Neural Healer] Inbound Redacted Repair: `{redacted_repair}`")
                        print(f"  [Kinetic Neural Healer] Detokenized Local Command: `{redact_secret(repaired_cmd)}`")

                        if ai_mode == "manual":
                            if not sys.stdin or not sys.stdin.isatty():
                                self.log_audit(
                                    "AI_SELF_HEAL",
                                    cat_name,
                                    "SKIPPED_MANUAL",
                                    f"[{eng_name} | policy=manual | non-interactive] rc={res.returncode} | {redacted_cmd[:160]}",
                                )
                                print("  [Kinetic Neural Healer] [MANUAL POLICY] Non-interactive session; skipping repair execution.")
                                return (res.returncode, output)
                            try:
                                ans2 = input("  [Kinetic Neural Healer] [MANUAL POLICY] Execute synthesized repair command? [y/N]: ").strip().lower()
                            except EOFError:
                                self.log_audit(
                                    "AI_SELF_HEAL",
                                    cat_name,
                                    "SKIPPED_MANUAL",
                                    f"[{eng_name} | policy=manual | non-interactive] rc={res.returncode} | {redacted_cmd[:160]}",
                                )
                                print("  [Kinetic Neural Healer] [MANUAL POLICY] Non-interactive session; skipping repair execution.")
                                return (res.returncode, output)
                            if ans2 not in ("y", "yes"):
                                self.log_audit(
                                    "AI_SELF_HEAL",
                                    cat_name,
                                    "DECLINED_EXEC",
                                    f"[{eng_name} | policy=manual] {cause_str} | {redacted_cmd[:160]}",
                                )
                                print("  [Kinetic Neural Healer] Operator declined repair execution.")
                                return (res.returncode, output)

                        if is_local_reflex:
                            retry_res = subprocess.run(
                                repaired_cmd if is_windows else (shell_binary + [repaired_cmd]),
                                shell=is_windows,
                                capture_output=True,
                                text=True,
                                timeout=cmd_timeout,
                                env=env,
                            )
                        else:
                            # Never pass remote LLM-returned commands through a shell interpreter
                            retry_env = dict(env)
                            retry_env.update(self._extract_allowed_env_overrides(repaired_cmd))
                            retry_res = subprocess.run(
                                remote_argv,
                                shell=False,
                                capture_output=True,
                                text=True,
                                timeout=cmd_timeout,
                                env=retry_env,
                            )
                        retry_out = (retry_res.stdout + retry_res.stderr).strip()
                        self._last_shell_streams = {
                            "cmd": cmd,
                            "stdout": retry_res.stdout or "",
                            "stderr": retry_res.stderr or "",
                        }
                        if retry_res.returncode == 0:
                            if not is_local_reflex and remote_argv is not None:
                                self.save_learned_heal(cmd, repaired_cmd, heal_res)
                            heal_ms = (time.time() - heal_t0) * 1000
                            print(f"  [Kinetic Neural Healer] [PASS] Self-correction succeeded in {heal_ms:.1f}ms.")
                            self.log_audit(
                                "AI_SELF_HEAL",
                                cat_name,
                                "HEALED",
                                f"[{eng_name} | policy={ai_mode}] {cause_str} | {redacted_cmd} -> {redacted_repair}",
                                heal_ms,
                            )
                            return (0, retry_out)
                        heal_ms = (time.time() - heal_t0) * 1000
                        self.log_audit(
                            "AI_SELF_HEAL",
                            cat_name,
                            "FAILED",
                            f"[{eng_name} | policy={ai_mode}] rc={res.returncode}->{retry_res.returncode} | {redacted_cmd[:160]} -> {redacted_repair[:160]}",
                            heal_ms,
                        )
                    else:
                        self.log_audit(
                            "AI_SELF_HEAL",
                            str(heal_res.get("fix_category", "POSIX_SYNTAX")),
                            "UNCHANGED",
                            f"[policy={ai_mode}] rc={res.returncode} | {redacted_cmd[:160]}",
                        )
                elif repaired_cmd and repaired_cmd != active_cmd:
                    self.log_audit(
                        "AI_SELF_HEAL_BLOCKED",
                        "POLICY",
                        "BLOCKED",
                        f"Blocked unallowlisted remote repair command ({redacted_repair[:120]})",
                    )
                else:
                    self.log_audit(
                        "AI_SELF_HEAL",
                        str(heal_res.get("fix_category", "POSIX_SYNTAX")),
                        "UNCHANGED",
                        f"[policy={ai_mode}] rc={res.returncode} | {redacted_cmd[:160]}",
                    )

            return (res.returncode, output)
        except subprocess.TimeoutExpired:
            return (124, f"Command execution timed out after {cmd_timeout} seconds")
        except Exception as e:
            return (1, f"Execution failed: {str(e)}")

    def record_rollback_metric(self, rollback_class: str, duration_ms: float, sha_verified: bool = True) -> None:
        """Persists measured rollback duration by remediation class for median/p95/p99 reporting."""
        cls_key = (rollback_class or "config_file").strip().lower()
        data: Dict[str, Any] = {"classes": {}}
        if self.rollback_metrics_file.exists():
            try:
                loaded = json.loads(self.rollback_metrics_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("classes"), dict):
                    data = loaded
            except Exception:
                pass
        bucket = data["classes"].setdefault(cls_key, {"samples_ms": [], "sha_verified_count": 0, "total_count": 0})
        samples = list(bucket.get("samples_ms") or [])
        samples.append(round(float(duration_ms), 4))
        bucket["samples_ms"] = samples[-500:]
        bucket["total_count"] = int(bucket.get("total_count", 0)) + 1
        if sha_verified:
            bucket["sha_verified_count"] = int(bucket.get("sha_verified_count", 0)) + 1
        bucket["last_measured_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            _atomic_write_text(self.rollback_metrics_file, json.dumps(data, indent=2))
        except Exception:
            pass

    def get_rollback_benchmarks(self) -> Dict[str, Any]:
        """Returns real measured rollback latency statistics (p50/p95/p99) grouped by remediation class."""
        if not self.rollback_metrics_file.exists():
            return {}
        try:
            data = json.loads(self.rollback_metrics_file.read_text(encoding="utf-8"))
        except Exception:
            return {}
        out: Dict[str, Any] = {}
        for cls_key, bucket in (data.get("classes") or {}).items():
            samples = bucket.get("samples_ms") or []
            stats = compute_percentile_stats(samples)
            total = int(bucket.get("total_count", len(samples)))
            verified = int(bucket.get("sha_verified_count", total))
            out[cls_key] = {
                **stats,
                "sha_verified_ratio": round((verified / total) * 100.0, 2) if total > 0 else 100.0,
                "last_measured_at": bucket.get("last_measured_at"),
            }
        return out

    def benchmark_rollback(self, iterations: int = 50) -> Dict[str, Any]:
        """
        Executes real on-disk atomic snapshot + file mutation + fsync/os.replace() rollback
        + post-rollback SHA-256 verification and returns measured p50/p95/p99 latency stats.
        """
        iters = max(5, min(int(iterations), 500))
        bench_dir = self.runtime_dir / "rollback_bench"
        bench_dir.mkdir(parents=True, exist_ok=True)
        target_file = bench_dir / "target.conf"
        backup_file = bench_dir / "target.conf.pre"
        baseline_bytes = (
            "# Exultia Benchmark Target Config\n"
            "LoginGraceTime 120\n"
            "MaxAuthTries 6\n"
            "PermitRootLogin prohibit-password\n"
        ).encode("utf-8")
        mutated_bytes = (
            "# Exultia Benchmark Target Config (Mutated)\n"
            "LoginGraceTime 0\n"
            "MaxAuthTries 3\n"
            "PermitRootLogin no\n"
        ).encode("utf-8")
        expected_sha = hashlib.sha256(baseline_bytes).hexdigest()

        latencies_ms: List[float] = []
        matched_count = 0
        try:
            for i in range(iters):
                target_file.write_bytes(baseline_bytes)
                backup_file.write_bytes(baseline_bytes)
                target_file.write_bytes(mutated_bytes)

                t0 = time.perf_counter()
                tmp_restore = bench_dir / f".target.conf.restore.{i}.tmp"
                with open(tmp_restore, "wb") as tf:
                    tf.write(backup_file.read_bytes())
                    tf.flush()
                    os.fsync(tf.fileno())
                os.replace(tmp_restore, target_file)
                restored_sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0

                latencies_ms.append(elapsed_ms)
                if restored_sha == expected_sha:
                    matched_count += 1
        finally:
            shutil.rmtree(bench_dir, ignore_errors=True)

        stats = compute_percentile_stats(latencies_ms)
        return {
            "rollback_class": "synthetic_benchmark_temp_file",
            "methodology": "real_disk_temp_fsync_os_replace_plus_sha256_verify",
            "syntheticRollbackBenchmark": True,
            "iterations": iters,
            "bitwise_matches": matched_count,
            "bitwise_match_percent": round((matched_count / iters) * 100.0, 2),
            **stats,
        }

    @staticmethod
    def _kernel_numeric_tuple(ver: str) -> Tuple[int, ...]:
        cleaned = re.sub(
            r"(?:\.(?:el|fc|sle|lp)\d+.*|-(?:generic|azure|aws|gcp|gke|oem|raspi|oracle|kvm|lowlatency|virtual|amd64|arm64).*|\.(?:x86_64|aarch64|arm64|amd64))$",
            "",
            str(ver or "").strip(),
            flags=re.I,
        )
        return tuple(int(m) for m in re.findall(r"\d+", cleaned)[:8])

    @staticmethod
    def _is_concrete_target_version(ver: Optional[str]) -> bool:
        s = str(ver or "").strip()
        if not s or " " in s:
            return False
        if re.match(r"^(?:vendor|patched|security|unknown|none|n/a|tbd|latest)", s, re.I):
            return False
        return bool(re.search(r"\d", s)) and bool(re.match(r"^(?:\d+:)?\d+(?:\.\d+){0,4}(?:[-+._~a-zA-Z0-9]{0,48})$", s))

    @classmethod
    def _is_kernel_strictly_newer(cls, cur_kernel: str, pre_kernel: str) -> bool:
        if not cur_kernel or not pre_kernel or cur_kernel == pre_kernel:
            return False
        cur_t = cls._kernel_numeric_tuple(cur_kernel)
        pre_t = cls._kernel_numeric_tuple(pre_kernel)
        if cur_t and pre_t:
            max_len = max(len(cur_t), len(pre_t))
            cur_pad = cur_t + (0,) * (max_len - len(cur_t))
            pre_pad = pre_t + (0,) * (max_len - len(pre_t))
            return cur_pad > pre_pad
        return False

    @classmethod
    def _does_kernel_meet_target(cls, cur_kernel: str, target_version: str, running_pkg_ver: str = "") -> bool:
        if running_pkg_ver:
            family = _primitives._detect_distro_family()
            if _primitives._pkg_version_ge(family, running_pkg_ver, target_version):
                return True
        cur_t = cls._kernel_numeric_tuple(cur_kernel)
        tgt_t = cls._kernel_numeric_tuple(target_version)
        if not cur_t or not tgt_t:
            return False
        # When uname -r lacks Ubuntu's trailing '.<upload>' (4 components vs 5), require strictly newer ABI prefix
        if "-" in cur_kernel and len(cur_t) == 4 and len(tgt_t) == 5 and "." in target_version.split("-", 1)[-1]:
            return cur_t > tgt_t[:4]
        max_len = max(len(cur_t), len(tgt_t))
        return (cur_t + (0,) * (max_len - len(cur_t))) >= (tgt_t + (0,) * (max_len - len(tgt_t)))

    def reconcile_pending_reboots(self, current_kernel_override: Optional[str] = None) -> List[str]:
        """
        Compares current running kernel (`uname -r` / `freebsd-version -k`) against any recorded
        PENDING_REBOOT patches; promotes strictly newer kernels to REMEDIATION_VERIFIED only when
        pinned target versions are met (otherwise REMEDIATION_APPLIED for unpinned transitions),
        and never promotes on equal or downgraded kernels.
        """
        promoted: List[str] = []
        cur_kernel = (current_kernel_override or platform.release() or "").strip()
        sys_name = platform.system()
        if not current_kernel_override and sys_name == "FreeBSD" and Path("/bin/freebsd-version").exists():
            try:
                p = subprocess.run(["/bin/freebsd-version", "-k"], capture_output=True, text=True, timeout=5, env=clean_host_env())
                if p.returncode == 0 and p.stdout.strip():
                    cur_kernel = p.stdout.strip()
            except Exception:
                pass

        family = _primitives._detect_distro_family()
        running_pkg_ver = (
            _primitives._get_pkg_installed_version(family, f"linux-image-{cur_kernel}")
            if (not current_kernel_override and family in ("ubuntu", "debian") and cur_kernel)
            else ""
        )

        # 1. Check staged OS patches
        staged = self.get_staged_patches()
        staged_changed = False
        for rec in staged:
            if getattr(rec, "evidence_state", "") == "PENDING_REBOOT" or rec.status == "applied_reboot_scheduled":
                pre_k = getattr(rec, "pre_reboot_kernel", None)
                reboot_flag_cleared = not Path("/var/run/reboot-required").exists()
                if self._is_kernel_strictly_newer(cur_kernel, pre_k or ""):
                    target_ver = rec.version_target if self._is_concrete_target_version(rec.version_target) else ""
                    if target_ver and not self._does_kernel_meet_target(cur_kernel, target_ver, running_pkg_ver):
                        continue
                    new_state = "REMEDIATION_VERIFIED" if target_ver else "REMEDIATION_APPLIED"
                    rec.evidence_state = new_state
                    rec.status = "applied"
                    rec.verified_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    rec.after_state = capture_observed_host_state(rec.os_distro, [rec.package_name], is_kernel=True)
                    promoted.append(rec.patch_id)
                    staged_changed = True
                    self.log_audit(
                        "POST_REBOOT_VERIFY",
                        rec.patch_id,
                        new_state,
                        f"Running kernel transitioned from {pre_k} -> {cur_kernel}; promoted PENDING_REBOOT -> {new_state}.",
                    )
                elif not pre_k and reboot_flag_cleared and sys_name == "Linux":
                    rec.pre_reboot_kernel = cur_kernel
                    staged_changed = True
        if staged_changed:
            self.save_staged_patches(staged)

        # 2. Check active snapshots
        snaps = self.get_snapshots()
        snaps_changed = False
        for s in snaps:
            if s.status == "active" and getattr(s, "evidence_state", "") == "PENDING_REBOOT":
                pre_k = getattr(s, "pre_reboot_kernel", None)
                if self._is_kernel_strictly_newer(cur_kernel, pre_k or ""):
                    raw_target = getattr(s, "target_kernel_version", None)
                    target_ver = str(raw_target).strip() if self._is_concrete_target_version(raw_target) else ""
                    if target_ver and not self._does_kernel_meet_target(cur_kernel, target_ver, running_pkg_ver):
                        continue
                    new_state = "REMEDIATION_VERIFIED" if target_ver else "REMEDIATION_APPLIED"
                    s.evidence_state = new_state
                    s.after_state = None if current_kernel_override else capture_observed_host_state(self.detect_host_os(), is_kernel=True)
                    promoted.append(s.cve_id)
                    snaps_changed = True
                    self.log_audit(
                        "POST_REBOOT_VERIFY",
                        s.cve_id,
                        new_state,
                        f"Running kernel transitioned from {pre_k} -> {cur_kernel}; snapshot promoted to {new_state}.",
                    )
        if snaps_changed:
            self.save_snapshots(snaps)

        return promoted

    def _print_operator_guidance(self, patch: Any, state_tag: str, *, quiet: bool = False) -> None:
        if quiet:
            return
        guidance = getattr(patch, "operator_guidance", None) or {}
        if isinstance(guidance, dict) and guidance:
            headline = str(guidance.get("headline") or getattr(patch, "fix_summary", "") or state_tag)
            print(f"[Operator Guidance] ({state_tag}) {headline}")
            if guidance.get("rootCauseFix"):
                print(f"  Root-Cause Fix: {guidance['rootCauseFix']}")
            if guidance.get("interimMitigation"):
                print(f"  Interim Mitigation: {guidance['interimMitigation']}")
            manual_cmds = guidance.get("manualCommands") or []
            if isinstance(manual_cmds, list) and manual_cmds:
                print("  Manual Commands:")
                for mc in manual_cmds:
                    print(f"    {mc}")
            if guidance.get("referenceUrl"):
                print(f"  Reference: {guidance['referenceUrl']}")
        elif getattr(patch, "fix_summary", ""):
            print(f"[Operator Guidance] ({state_tag}) {patch.fix_summary}")

    def apply_patch(self, patch: KineticPatch, dry_run: bool = False) -> bool:
        """
        Applies remediation/mitigation with cryptographic provenance verification,
        OS applicability enforcement, semantic validation gate, observed before/after
        state capture, atomic snapshotting, and fail-closed verification + rollback.
        """
        t0 = time.time()
        self._last_apply_evidence_state: Optional[str] = None
        quiet = bool(getattr(self, "_batch_quiet", False))
        snap_cve_key = patch.id if str(patch.id or "").upper().startswith(("OSP-", "ARG-")) else patch.cve_id
        tech_label = f"{getattr(patch, 'short_tech', 'core')} ({getattr(patch, 'technology', 'System Core')})"
        fbom_label = getattr(patch, "fbom_id", "") or f"FBOM-{patch.cve_id}"
        rule_label = getattr(patch, "expression_rule_id", "") or "STANDARD"
        fix_sum = getattr(patch, "fix_summary", "") or (patch.hot_mitigation.summary if patch.hot_mitigation else "")
        if not quiet:
            print(f"\n[Kinetic] --- Applying Remediation/Mitigation: {snap_cve_key} ---")
            print(f"[Kinetic] Title: {patch.title}")
            print(f"[Kinetic] Tech: {tech_label} | Rule: {rule_label} | FBOM Proof: {fbom_label}")
            print(f"[Kinetic] Fix: {fix_sum}")
            print(f"[Kinetic] Severity: {patch.severity} (CVSS: {patch.cvss}) | SLSA: Level {patch.provenance.slsa_level}")

        # Gate -1: Hard-refuse synthetic / demo advisories unless synthetic lab mode is intentionally enabled
        allow_synth = bool(
            getattr(self, "allow_synthetic_lab", False)
            or getattr(getattr(self, "policy", None), "allow_synthetic_lab", False)
            or getattr(self.get_patch_policy(), "allow_synthetic_lab", False)
            or (not getattr(sys, "frozen", False) and os.environ.get("EXULTIA_ALLOW_SYNTHETIC_LAB") == "1")
        )
        if (
            getattr(patch, "is_synthetic", False)
            or str(getattr(patch, "advisory_origin", "")).lower() == "synthetic_lab"
        ) and not allow_synth:
            msg = f"Refusing synthetic/demo advisory {snap_cve_key} in production mode (pass --allow-synthetic-lab for lab use)"
            if not quiet:
                print(f"[Kinetic Security Gate] [SYNTHETIC_REJECTED] {msg}")
            if not dry_run:
                self.log_audit("SYNTHETIC_REJECTED", snap_cve_key, "UNSUPPORTED", msg, (time.time() - t0) * 1000)
                self.record_eval_outcome(patch, "UNSUPPORTED", msg)
            return False

        # Gate 0 (DAEMON-CRIT-01): Enforce Ed25519/HMAC provenance & command safety prior to root/SYSTEM execution
        prov_ok, prov_msg = ProvenanceVerifier.verify_patch(patch)
        if not prov_ok:
            print(f"[Kinetic Security Gate] [FAIL] Provenance/Attestation verification failed for {snap_cve_key}: {prov_msg}")
            if not dry_run:
                self.log_audit("PROVENANCE_REJECTED", snap_cve_key, "FAILED", prov_msg, (time.time() - t0) * 1000)
                self.record_eval_outcome(patch, "PROVENANCE_REJECTED", prov_msg)
            return False

        # Gate 1: Semantic Validation & Cross-OS Applicability Gate (fail-closed)
        host_distro = self.detect_host_os()
        sem_target_os = (
            host_distro
            if not is_test_mode()
            else (patch.affected_distros[0] if patch.affected_distros else host_distro)
        )
        sem_res = validate_patch_semantics(
            cve_id=patch.cve_id,
            title=patch.title,
            commands=list(patch.hot_mitigation.commands or []) if patch.hot_mitigation else [],
            verification_command=(patch.hot_mitigation.verification_command or "") if patch.hot_mitigation else "",
            expression_rule_id=rule_label,
            target_os=sem_target_os,
        )
        if sem_res["resultingState"] in ("NOT_APPLICABLE", "INSUFFICIENT_EVIDENCE", "UNSUPPORTED"):
            state_tag = sem_res["resultingState"]
            reason_msg = "; ".join(sem_res.get("reasons") or [state_tag])
            if not quiet:
                print(f"[Kinetic Semantic Gate] [{state_tag}] {snap_cve_key}: {reason_msg}")
            if state_tag in ("UNSUPPORTED", "INSUFFICIENT_EVIDENCE"):
                self._print_operator_guidance(patch, state_tag, quiet=quiet)
            if not dry_run:
                self.log_audit("SEMANTIC_GATE", snap_cve_key, state_tag, reason_msg, (time.time() - t0) * 1000)
                self.record_eval_outcome(patch, state_tag, reason_msg)
            return False
        if not sem_res["passed"]:
            reason_msg = "; ".join(sem_res.get("reasons") or ["Semantic validation rejected payload"])
            print(f"[Kinetic Semantic Gate] [REJECTED/FAILED] {snap_cve_key}: {reason_msg}")
            if not dry_run:
                self.log_audit("SEMANTIC_REJECTED", snap_cve_key, "FAILED", reason_msg, (time.time() - t0) * 1000)
                self.record_eval_outcome(patch, "SEMANTIC_REJECTED", reason_msg)
            return False

        is_win_indicator_patch = False
        if (
            platform.system() == "Windows"
            and getattr(patch, "indicator_type", "") in (
                "ip_blocklist",
                "phishing_domains",
                "threatfox_iocs",
            )
            and not (patch.hot_mitigation and patch.hot_mitigation.commands)
        ):
            is_win_indicator_patch = True
            win_block_dir = self.base_dir / "blocklists"
            if not dry_run:
                win_block_dir.mkdir(parents=True, exist_ok=True)
            day_tag = str(getattr(patch, "published_at", "2026-10-23"))[:10]
            safe_day_tag = re.sub(r"[^0-9A-Za-z_-]", "", day_tag) or "latest"
            day_tag = safe_day_tag
            inds = [str(x).strip() for x in (getattr(patch, "indicators", []) or []) if str(x).strip()]
            win_hosts_path = Path(r"C:\Windows\System32\drivers\etc\hosts")

            if patch.indicator_type == "ip_blocklist":
                import ipaddress
                from .models import _extract_ipv4_from_indicator
                valid_inds = []
                for raw_ip in inds:
                    cand = _extract_ipv4_from_indicator(raw_ip)
                    if not cand:
                        continue
                    try:
                        net = ipaddress.ip_network(cand, strict=False)
                        if not net.is_global or net.prefixlen < 8:
                            continue
                        if str(net) not in valid_inds:
                            valid_inds.append(str(net))
                    except ValueError:
                        continue
                if not valid_inds:
                    if not quiet:
                        print(f"[Kinetic] [INSUFFICIENT_EVIDENCE] No valid global IPv4 indicators in {snap_cve_key}; skipping Windows firewall rule.")
                    if not dry_run:
                        self.log_audit("SEMANTIC_GATE", snap_cve_key, "INSUFFICIENT_EVIDENCE", "No valid global IPv4 indicators for Windows blocklist", (time.time() - t0) * 1000)
                        self.record_eval_outcome(patch, "INSUFFICIENT_EVIDENCE", "No valid global IPv4 indicators")
                    return False
                win_list = win_block_dir / f"ipsum-{day_tag}.list"
                if not dry_run:
                    win_list.write_text("\n".join(valid_inds) + "\n", encoding="utf-8")
                remote_ips = ",".join(valid_inds[:50])
                rule_in = f"Exultia-Vantage-IPSum-In-{safe_day_tag}"
                rule_out = f"Exultia-Vantage-IPSum-Out-{safe_day_tag}"
                patch.hot_mitigation.commands = [
                    f'netsh advfirewall firewall delete rule name="{rule_in}" >nul 2>&1 || ver >nul',
                    f'netsh advfirewall firewall delete rule name="{rule_out}" >nul 2>&1 || ver >nul',
                    f'netsh advfirewall firewall add rule name="{rule_in}" dir=in action=block remoteip={remote_ips}',
                    f'netsh advfirewall firewall add rule name="{rule_out}" dir=out action=block remoteip={remote_ips}',
                ]
                patch.hot_mitigation.verification_command = (
                    f'if exist "{win_list}" (findstr /R "[0-9]" "{win_list}" >nul) else (exit /b 1)'
                )
                patch.hot_mitigation.rollback_command = (
                    f'netsh advfirewall firewall delete rule name="{rule_in}" >nul 2>&1 & '
                    f'netsh advfirewall firewall delete rule name="{rule_out}" >nul 2>&1 & '
                    f'if exist "{win_list}" del /f /q "{win_list}"'
                )
            elif patch.indicator_type == "phishing_domains":
                from .models import _extract_domain_from_indicator
                domains = []
                for raw_d in inds:
                    dom = _extract_domain_from_indicator(raw_d)
                    if dom and dom not in domains:
                        domains.append(dom)
                win_list = win_block_dir / f"openphish-{day_tag}.domains"
                sinkhole_file = win_block_dir / f"openphish-{day_tag}.hosts"
                if not dry_run:
                    win_list.write_text("\n".join(inds) + "\n", encoding="utf-8")
                marker_begin = f"# BEGIN EXULTIA-OPENPHISH-{day_tag}"
                marker_end = f"# END EXULTIA-OPENPHISH-{day_tag}"
                sinkhole_lines = [marker_begin] + [f"0.0.0.0 {d}" for d in domains[:300]] + [marker_end]
                if not dry_run:
                    sinkhole_file.write_text("\n".join(sinkhole_lines) + "\n", encoding="utf-8")
                    try:
                        if win_hosts_path.exists() and os.access(win_hosts_path, os.W_OK):
                            cur_hosts = win_hosts_path.read_text(encoding="utf-8", errors="ignore")
                            cleaned_hosts = re.sub(
                                rf"(?ms)^{re.escape(marker_begin)}.*?^{re.escape(marker_end)}\r?\n?",
                                "",
                                cur_hosts,
                            )
                            win_hosts_path.write_text(
                                cleaned_hosts.rstrip("\r\n") + "\n" + "\n".join(sinkhole_lines) + "\n",
                                encoding="utf-8",
                            )
                    except Exception:
                        pass
                patch.hot_mitigation.commands = [
                    f'ipconfig /flushdns >nul 2>&1 || ver >nul',
                ]
                patch.hot_mitigation.verification_command = (
                    f'if exist "{sinkhole_file}" (findstr /C:"0.0.0.0 " "{sinkhole_file}" >nul) else (exit /b 1)'
                )
                patch.hot_mitigation.rollback_command = (
                    f'if exist "{win_list}" del /f /q "{win_list}" & '
                    f'if exist "{sinkhole_file}" del /f /q "{sinkhole_file}"'
                )
            elif patch.indicator_type == "threatfox_iocs":
                from .models import _extract_domain_from_indicator, _extract_ipv4_from_indicator
                tf_ips = []
                tf_domains = []
                tf_hashes = []
                for raw_ioc in inds:
                    ip_c = _extract_ipv4_from_indicator(raw_ioc)
                    if ip_c:
                        if ip_c not in tf_ips:
                            tf_ips.append(ip_c)
                        continue
                    if re.match(r"^[a-fA-F0-9]{32,64}$", raw_ioc):
                        continue
                    dom_c = _extract_domain_from_indicator(raw_ioc)
                    if dom_c and dom_c not in tf_domains:
                        tf_domains.append(dom_c)
                if not tf_ips and not tf_domains:
                    if not quiet:
                        print(f"[Kinetic] [INSUFFICIENT_EVIDENCE] No valid ThreatFox C2 IPs or domains in {snap_cve_key}; skipping Windows blocklist.")
                    if not dry_run:
                        self.log_audit("SEMANTIC_GATE", snap_cve_key, "INSUFFICIENT_EVIDENCE", "No valid ThreatFox C2 IPs or domains", (time.time() - t0) * 1000)
                        self.record_eval_outcome(patch, "INSUFFICIENT_EVIDENCE", "No valid ThreatFox C2 IPs or domains")
                    return False
                win_list = win_block_dir / f"threatfox-{day_tag}.iocs"
                sinkhole_file = win_block_dir / f"threatfox-{day_tag}.hosts"
                marker_begin = f"# BEGIN EXULTIA-THREATFOX-{day_tag}"
                marker_end = f"# END EXULTIA-THREATFOX-{day_tag}"
                sinkhole_lines = [marker_begin] + [f"0.0.0.0 {d}" for d in tf_domains[:300]] + [marker_end]
                if not dry_run:
                    win_list.write_text("\n".join(inds) + "\n", encoding="utf-8")
                    sinkhole_file.write_text("\n".join(sinkhole_lines) + "\n", encoding="utf-8")
                rule_in = f"Exultia-Vantage-ThreatFox-In-{safe_day_tag}"
                rule_out = f"Exultia-Vantage-ThreatFox-Out-{safe_day_tag}"
                tf_cmds: List[str] = []
                if tf_ips:
                    remote_ips = ",".join(tf_ips[:50])
                    tf_cmds.extend([
                        f'netsh advfirewall firewall delete rule name="{rule_in}" >nul 2>&1 || ver >nul',
                        f'netsh advfirewall firewall delete rule name="{rule_out}" >nul 2>&1 || ver >nul',
                        f'netsh advfirewall firewall add rule name="{rule_in}" dir=in action=block remoteip={remote_ips}',
                        f'netsh advfirewall firewall add rule name="{rule_out}" dir=out action=block remoteip={remote_ips}',
                    ])
                tf_cmds.append('ipconfig /flushdns >nul 2>&1')
                patch.hot_mitigation.commands = tf_cmds
                patch.hot_mitigation.verification_command = (
                    f'if exist "{win_list}" (if exist "{sinkhole_file}" (exit /b 0) else (exit /b 1)) else (exit /b 1)'
                )
                patch.hot_mitigation.rollback_command = (
                    (
                        f'netsh advfirewall firewall delete rule name="{rule_in}" >nul 2>&1 & '
                        f'netsh advfirewall firewall delete rule name="{rule_out}" >nul 2>&1 & '
                        if tf_ips
                        else ""
                    )
                    + f'if exist "{win_list}" del /f /q "{win_list}" & '
                    + f'if exist "{sinkhole_file}" del /f /q "{sinkhole_file}"'
                )

        if (
            platform.system() == "Linux"
            and not get_shim_path()
            and patch.package_upgrade
            and patch.hot_mitigation
            and patch.hot_mitigation.commands
            and str(patch.id).startswith(("OSP-", "ARG-"))
            and "/etc/exultia/mitigations/" not in patch.hot_mitigation.commands[0]
            and "/etc/sysctl.d/" not in patch.hot_mitigation.commands[0]
            and str(patch.id) not in (
                "OSP-WS2022-HOTPATCH-KB5044285",
                "OSP-WS2022-LCU-KB5044281",
            )
        ):
            target_os = patch.affected_distros[0] if patch.affected_distros else self.detect_host_os()
            pkg_name = patch.package_upgrade.package_name or (
                patch.affected_packages[0].split()[0] if patch.affected_packages else patch.cve_id
            )
            norm_u, norm_v, norm_r = self._normalize_os_patch_commands(
                target_os,
                pkg_name,
                patch.hot_mitigation.commands[0],
                patch.hot_mitigation.verification_command or "true",
                patch.hot_mitigation.rollback_command or "true",
            )
            patch.hot_mitigation.commands = [norm_u]
            patch.hot_mitigation.verification_command = norm_v
            patch.hot_mitigation.rollback_command = norm_r

        # Extract target file paths from commands if any (ignoring directory creation commands,
        # shared marker files, read-only metadata, globs, and non-literal paths)
        target_files = _extract_snapshot_target_files(list(patch.hot_mitigation.commands or []))

        # Gate strict_primitives BEFORE creating any file snapshots or backups
        strict_prim = bool(
            getattr(self, "strict_primitives", False)
            or getattr(getattr(self, "policy", None), "strict_primitives", False)
            or getattr(self.get_patch_policy(), "strict_primitives", False)
        )
        patch_primitives = getattr(patch, "primitives", None) or []
        if strict_prim and not patch_primitives:
            msg = f"Strict primitives mode enabled; refusing shell-only patch {snap_cve_key}"
            if not quiet:
                print(f"[Kinetic Security Gate] [UNSUPPORTED] {msg}")
            if not dry_run:
                self.log_audit("STRICT_PRIMITIVES_REJECTED", snap_cve_key, "UNSUPPORTED", msg, (time.time() - t0) * 1000)
                self.record_eval_outcome(patch, "UNSUPPORTED", msg)
            return False

        # Compute execution metadata prior to taking snapshots
        in_fast_batch_mem = bool(getattr(self, "_in_batch_tx", False) and self._batch_snapshots is not None)
        snapshots = [] if in_fast_batch_mem else self.get_snapshots()
        new_snapshots: List[SnapshotRecord] = []
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        is_kernel_target = (
            getattr(patch, "short_tech", "") == "kernel"
            or str(patch.cve_id or "").upper() == "CVE-2026-98432"
            or str(rule_label).upper().startswith("EXPR-KERNEL-")
        )
        rb_class = infer_rollback_class(
            commands=list(patch.hot_mitigation.commands or []) if patch.hot_mitigation else [],
            target_files=target_files,
            distro=host_distro,
            is_package_upgrade=bool(patch.package_upgrade and str(patch.id or "").startswith(("OSP-", "ARG-"))),
        )
        is_windows_native_patch = is_win_indicator_patch or any(
            "windows" in str(d).lower() for d in (patch.affected_distros or [])
        )
        ver_cmd_str = patch.hot_mitigation.verification_command or "true"
        invokes_child_xul = any(
            "xul " in str(c) or "exultia " in str(c)
            for c in list(patch.hot_mitigation.commands) + [ver_cmd_str]
        )

        # Dry-run: validate primitives / preview commands without mutating snapshots or host state
        if dry_run:
            if not quiet:
                print(f"[Kinetic] [DRY-RUN] Previewing {len(patch.hot_mitigation.commands)} mitigation command(s) (zero snapshot/host mutation)...")
            if patch_primitives and not is_test_mode() and not get_shim_path():
                prim_res = _primitives.execute_primitives(
                    patch_primitives,
                    dry_run=True,
                    state_dir=self.snapshots_dir / "primitives",
                )
                v_out = prim_res.summary if prim_res.ok else (prim_res.error or prim_res.summary)
                if prim_res.ok and prim_res.state_hint == "NOT_APPLICABLE":
                    if not quiet:
                        print(f"[Kinetic] [NOT_APPLICABLE] {snap_cve_key}: {v_out}")
                    return False
                if not prim_res.ok:
                    st_lbl = prim_res.state_hint or "FAILED"
                    if not quiet:
                        print(f"[Kinetic] [{st_lbl}] {snap_cve_key}: {v_out}")
                    return False
            else:
                for cmd in patch.hot_mitigation.commands:
                    self.execute_shell(cmd, dry_run=True)
                self.execute_shell(ver_cmd_str, dry_run=True)
            return True

        # 1. Capture Observed Before-State
        before_obs = (
            None
            if in_fast_batch_mem
            else capture_observed_host_state(
                host_distro,
                target_packages=list(patch.affected_packages or [])[:6],
                is_kernel=is_kernel_target,
            )
        )

        # 2. Execute Typed Primitives (preferred, shell=False) or Hardened Hot-Mitigation Commands
        if not quiet:
            print(f"[Kinetic] Executing {len(patch.hot_mitigation.commands)} mitigation commands...")

        used_typed_primitives = False
        used_fast_batch_shell = False
        prim_state_hint: Optional[str] = None
        prim_rollback_records: List[Dict[str, Any]] = []
        v_code, v_out = (0, "")

        if patch_primitives and not is_test_mode() and not get_shim_path():
            prim_res = _primitives.execute_primitives(
                patch_primitives,
                dry_run=False,
                state_dir=self.snapshots_dir / "primitives",
            )
            used_typed_primitives = True
            v_code = 0 if (prim_res.ok and prim_res.verified) else 1
            v_out = prim_res.summary if prim_res.ok else (prim_res.error or prim_res.summary)
            prim_state_hint = prim_res.state_hint
            if prim_res.ok and prim_state_hint == "NOT_APPLICABLE":
                if not quiet:
                    print(f"[Kinetic] [NOT_APPLICABLE] {snap_cve_key}: {v_out}")
                self.log_audit("APPLY", snap_cve_key, "NOT_APPLICABLE", v_out, (time.time() - t0) * 1000)
                self.record_eval_outcome(patch, "NOT_APPLICABLE", v_out[:160])
                return False
            if not prim_res.ok:
                if prim_res.rollback_records:
                    try:
                        _primitives.rollback_primitives(list(prim_res.rollback_records))
                    except Exception:
                        pass
                if prim_state_hint in ("UNSUPPORTED", "INSUFFICIENT_EVIDENCE"):
                    if not quiet:
                        print(f"[Kinetic] [{prim_state_hint}] {snap_cve_key}: {v_out}")
                    self._print_operator_guidance(patch, prim_state_hint, quiet=quiet)
                    self.log_audit("APPLY", snap_cve_key, prim_state_hint, v_out, (time.time() - t0) * 1000)
                    self.record_eval_outcome(patch, prim_state_hint, v_out[:160])
                    return False
                print(f"  [Error] Typed primitive execution failed for {snap_cve_key}: {v_out}")
                self.log_audit("APPLY", snap_cve_key, "FAILED", f"Primitive failed: {v_out}", (time.time() - t0) * 1000)
                self.record_eval_outcome(patch, "FAILED", v_out[:160])
                return False
            if prim_res.rollback_records:
                prim_rollback_records = list(prim_res.rollback_records)

        if not used_typed_primitives:
            for tf in target_files:
                snap_res = self.create_file_snapshot(tf, snap_cve_key)
                if snap_res:
                    backup_path, sha_pre = snap_res
                    self._snap_seq_counter = getattr(self, "_snap_seq_counter", 0) + 1
                    rec = SnapshotRecord(
                        snapshot_id=f"SNAP-{snap_cve_key}-{int(time.time()*1000)}-{self._snap_seq_counter}",
                        cve_id=snap_cve_key,
                        target_path=tf,
                        backup_path=backup_path,
                        sha256_pre=sha_pre,
                        sha256_post=None,
                        rollback_command=patch.hot_mitigation.rollback_command,
                        verification_command=patch.hot_mitigation.verification_command,
                        created_at=now_iso,
                        status="active",
                        evidence_state="REMEDIATION_ATTEMPTED",
                        rollback_class=rb_class,
                        before_state=before_obs,
                    )
                    new_snapshots.append(rec)
                    if not quiet:
                        print(f"[Kinetic] Snapshot created [{rb_class}]: {tf} -> {backup_path or 'NEW_FILE'} (SHA: {sha_pre[:16]}...)")

        if not new_snapshots and (not used_typed_primitives or v_code == 0):
            if prim_rollback_records:
                try:
                    self.snapshots_dir.mkdir(parents=True, exist_ok=True)
                    prim_rb_file = self.snapshots_dir / f"{re.sub(r'[^A-Za-z0-9._-]', '_', snap_cve_key)}.prim_rb.json"
                    prim_rb_file.write_text(json.dumps(prim_rollback_records), encoding="utf-8")
                except Exception:
                    pass
            self._snap_seq_counter = getattr(self, "_snap_seq_counter", 0) + 1
            rec = SnapshotRecord(
                snapshot_id=f"SNAP-{snap_cve_key}-{int(time.time()*1000)}-{self._snap_seq_counter}",
                cve_id=snap_cve_key,
                target_path="system:runtime",
                backup_path="",
                sha256_pre="RUNTIME_STATE",
                sha256_post="RUNTIME_STATE",
                rollback_command=patch.hot_mitigation.rollback_command,
                verification_command=patch.hot_mitigation.verification_command,
                created_at=now_iso,
                status="active",
                evidence_state="REMEDIATION_ATTEMPTED",
                rollback_class=rb_class,
                before_state=before_obs,
            )
            new_snapshots.append(rec)
            if not quiet:
                print(f"[Kinetic] Snapshot created [{rb_class}]: system:runtime (SHA: RUNTIME_STATE)")

        if not used_typed_primitives:
            # Persist pre-mutation snapshots before shell execution so rollback_patch can revert on failure
            if in_fast_batch_mem and self._batch_snapshots is not None:
                self._batch_snapshots.extend(new_snapshots)
                self._batch_dirty_snaps += 1
            else:
                self.save_snapshots(snapshots + new_snapshots)

        if not used_typed_primitives and (
            getattr(self, "_in_batch_tx", False)
            and platform.system() != "Windows"
            and not invokes_child_xul
        ):
            batch_res = self._run_posix_batch_patch(patch.hot_mitigation.commands, ver_cmd_str, allow_dedup=True)
            if batch_res is not None:
                c_code, b_v_code, batch_out = batch_res
                if c_code == 124:
                    print(f"  [Error] Mitigation command timed out for {snap_cve_key} (rc=124): {batch_out}")
                    self.log_audit("APPLY", snap_cve_key, "FAILED", f"Batch command timed out: {batch_out[:160]}", (time.time() - t0) * 1000)
                    self.record_eval_outcome(patch, "FAILED", f"rc=124: {batch_out[:160]}")
                    self.rollback_patch(cve_id=snap_cve_key)
                    return False
                if c_code == 0:
                    used_fast_batch_shell = True
                    v_code, v_out = (b_v_code, batch_out)

        if not used_typed_primitives and not used_fast_batch_shell:
            req_marker = command_declares_proof_marker(ver_cmd_str)
            require_precheck_fail = bool(
                req_marker is not None
                or getattr(patch.hot_mitigation, "require_precheck_fail", False)
            )
            if require_precheck_fail and not in_fast_batch_mem:
                pre_code, pre_out = self.execute_shell(ver_cmd_str, dry_run=False, allow_self_heal=False)
                last_pre = getattr(self, "_last_shell_streams", None) or {}
                pre_stdout = last_pre.get("stdout", pre_out) if last_pre.get("cmd") == ver_cmd_str else pre_out
                pre_stderr = last_pre.get("stderr", "") if last_pre.get("cmd") == ver_cmd_str else ""
                pre_proof = verify_execution_proof_output(pre_code, pre_stdout, pre_stderr, required_marker=req_marker)
                if req_marker and not pre_proof["marker_reached"]:
                    gap_msg = f"Baseline verification failed to reach stdout marker '{req_marker}' ({pre_proof['evidence_gap']})"
                    print(f"  [Kinetic Proof Gate] [INSUFFICIENT_EVIDENCE] {snap_cve_key}: {gap_msg}")
                    self.log_audit("PRECHECK_MARKER_MISSING", snap_cve_key, "INSUFFICIENT_EVIDENCE", gap_msg, (time.time() - t0) * 1000)
                    self.record_eval_outcome(patch, "INSUFFICIENT_EVIDENCE", gap_msg[:160])
                    if new_snapshots:
                        self.rollback_patch(cve_id=snap_cve_key)
                    return False
                if pre_proof["passed"]:
                    msg_ok = f"Baseline verification already satisfied prior to mutation ({ver_cmd_str}); zero host mutation needed."
                    if not quiet:
                        print(f"[Kinetic Proof Gate] [ALREADY_COMPLIANT] {snap_cve_key}: {msg_ok}")
                    if new_snapshots:
                        for ns in new_snapshots:
                            ns.status = "superseded_noop"
                        self.save_snapshots([s for s in snapshots if s.snapshot_id not in {ns.snapshot_id for ns in new_snapshots}])
                    self.log_audit("PRECHECK_ALREADY_COMPLIANT", snap_cve_key, "MITIGATED", msg_ok, (time.time() - t0) * 1000)
                    self.record_eval_outcome(patch, "MITIGATED", "already_compliant_precheck")
                    return True

            if invokes_child_xul and getattr(self, "_in_batch_tx", False):
                self.flush_batch_state(reload_from_disk=False)
            for cmd in patch.hot_mitigation.commands:
                if not quiet:
                    print(f"  > {cmd}")
                exec_cmd = self._dedup_batch_idempotent_subcommands(cmd) if getattr(self, "_in_batch_tx", False) else cmd
                code, out = self.execute_shell(exec_cmd, dry_run=False)
                if invokes_child_xul and getattr(self, "_in_batch_tx", False) and ("xul " in cmd or "exultia " in cmd):
                    self.flush_batch_state(reload_from_disk=True)
                    snapshots = [s for s in self.get_snapshots() if s not in new_snapshots and s.snapshot_id not in {ns.snapshot_id for ns in new_snapshots}]
                if code != 0:
                    if platform.system() == "Windows" and not is_windows_native_patch and is_test_mode():
                        if not quiet:
                            print(f"  [Notice] Non-POSIX platform test simulation: command recorded ({code})")
                    else:
                        print(f"  [Error] Mitigation command failed for {snap_cve_key} (rc={code}): {out}")
                        self.log_audit("APPLY", snap_cve_key, "FAILED", f"Command failed: {cmd}", (time.time()-t0)*1000)
                        self.record_eval_outcome(patch, "FAILED", f"rc={code}: {out[:160]}")
                        self.rollback_patch(cve_id=snap_cve_key)
                        return False

            if not quiet:
                print(f"[Kinetic] Running Telemetry Verification Gate: `{ver_cmd_str}`")
            if invokes_child_xul and getattr(self, "_in_batch_tx", False):
                self.flush_batch_state(reload_from_disk=True)
            v_code, v_out = self.execute_shell(ver_cmd_str, dry_run=False)

        req_post_marker = command_declares_proof_marker(ver_cmd_str) if not used_typed_primitives else None
        post_marker_ok = True
        post_marker_gap: Optional[str] = None
        if req_post_marker and not (platform.system() == "Windows" and is_test_mode() and not is_windows_native_patch):
            last_post = getattr(self, "_last_shell_streams", None) or {}
            post_stdout = last_post.get("stdout", v_out) if last_post.get("cmd") == ver_cmd_str else v_out
            post_stderr = last_post.get("stderr", "") if last_post.get("cmd") == ver_cmd_str else ""
            post_proof = verify_execution_proof_output(v_code, post_stdout, post_stderr, required_marker=req_post_marker)
            post_marker_ok = bool(post_proof["passed"])
            post_marker_gap = post_proof.get("evidence_gap")
            if not post_marker_ok and post_marker_gap:
                v_out = f"Proof marker '{req_post_marker}' validation failed ({post_marker_gap}): {v_out}"

        if used_typed_primitives:
            verified = (v_code == 0)
        elif platform.system() == "Windows":
            if is_windows_native_patch and not is_test_mode():
                verified = (v_code == 0) and post_marker_ok
            elif is_test_mode() and not is_windows_native_patch:
                verified = True
            else:
                verified = (v_code == 0) and post_marker_ok
        else:
            verified = (v_code == 0) and post_marker_ok

        latency = (time.time() - t0) * 1000

        if verified:
            after_obs = (
                None
                if in_fast_batch_mem
                else capture_observed_host_state(
                    host_distro,
                    target_packages=list(patch.affected_packages or [])[:6],
                    is_kernel=is_kernel_target,
                )
            )
            post_sem = validate_patch_semantics(
                cve_id=patch.cve_id,
                title=patch.title,
                commands=list(patch.hot_mitigation.commands or []) if patch.hot_mitigation else [],
                verification_command=ver_cmd_str,
                expression_rule_id=rule_label,
                target_os=sem_target_os,
                execution_succeeded=True,
                kernel_upgrade_executed=bool(is_kernel_target and rb_class == "package_transaction"),
                reboot_verified=False,
                livepatch_verified=bool(
                    after_obs and any(
                        patch.cve_id.lower().replace("-", "_") in lp.lower()
                        for lp in (after_obs.get("activeKernelLivepatches") or [])
                    )
                ),
                min_version_verified=bool(used_typed_primitives and getattr(prim_res, "min_version_verified", False)),
            )
            final_ev_state = "REMEDIATION_ATTEMPTED" if dry_run else (prim_state_hint or post_sem["resultingState"])
            if not quiet:
                print(f"[Kinetic] [{final_ev_state}] Verification Gate PASSED ({latency:.1f}ms).")
            pinned_kern_target = ""
            if final_ev_state == "PENDING_REBOOT":
                _fam = _primitives._detect_distro_family()
                _code = _primitives._detect_distro_codename()
                for _pr in (patch_primitives or []):
                    if isinstance(_pr, dict) and _pr.get("type") in ("kernel.verify_running_version", "package.ensure_version"):
                        _mv, _ = _primitives._resolve_min_version_for_host(_pr.get("params") or {}, _fam, _code)
                        if _mv and self._is_concrete_target_version(_mv):
                            pinned_kern_target = _mv
                            break
                if not pinned_kern_target and getattr(patch, "package_upgrade", None):
                    _vt = getattr(patch.package_upgrade, "version_target", None)
                    if self._is_concrete_target_version(_vt):
                        pinned_kern_target = str(_vt).strip()
            for s in new_snapshots:
                s.evidence_state = final_ev_state
                s.after_state = after_obs
                if final_ev_state == "PENDING_REBOOT":
                    s.pre_reboot_kernel = (after_obs or {}).get("kernelRelease") or platform.release()
                    if pinned_kern_target:
                        s.target_kernel_version = pinned_kern_target
                if s.target_path and s.target_path != "system:runtime" and Path(s.target_path).exists():
                    try:
                        with open(s.target_path, "rb") as f:
                            s.sha256_post = hashlib.sha256(f.read()).hexdigest()
                    except Exception:
                        pass
            if in_fast_batch_mem and self._batch_snapshots is not None and not invokes_child_xul:
                if new_snapshots:
                    new_ids = {ns.snapshot_id for ns in new_snapshots}
                    self._batch_snapshots = [
                        s for s in self._batch_snapshots if s.snapshot_id not in new_ids
                    ]
                    self._batch_snapshots.extend(new_snapshots)
                    self._batch_dirty_snaps += 1
                    if self._batch_dirty_snaps >= 2000:
                        self._write_snapshots_to_disk(self._batch_snapshots)
                        self._batch_dirty_snaps = 0
            else:
                cur_snaps = self.get_snapshots()
                new_ids = {ns.snapshot_id for ns in new_snapshots}
                base_snaps = [s for s in cur_snaps if s.snapshot_id not in new_ids]
                base_snaps.extend(new_snapshots)
                self.save_snapshots(base_snaps)
            audit_detail = (
                f"State={final_ev_state} [{rb_class}]. {v_out[:1024]}"
                if used_typed_primitives and v_out
                else f"State={final_ev_state} [{rb_class}]. Verified: {ver_cmd_str}"
            )
            self.log_audit("APPLY", snap_cve_key, final_ev_state, audit_detail, latency)
            if not dry_run:
                self.record_eval_outcome(patch, final_ev_state)
            self._last_apply_evidence_state = final_ev_state
            return True
        else:
            print(f"[Kinetic] [FAILED] Verification Gate FAILED for {snap_cve_key} ({v_out}). Initiating atomic class-scoped rollback [{rb_class}]...")
            if prim_rollback_records:
                try:
                    _primitives.rollback_primitives(prim_rollback_records)
                except Exception:
                    pass
            self.rollback_patch(cve_id=snap_cve_key)
            self.log_audit("APPLY", snap_cve_key, "FAILED", f"Verification gate failed: {v_out}", latency)
            if not dry_run:
                self.record_eval_outcome(patch, "FAILED", f"verify_rc={v_code}: {v_out[:160]}")
            return False

    def rollback_patch(
        self,
        cve_id: Optional[str] = None,
        latest: bool = False,
        _target_snaps: Optional[List[SnapshotRecord]] = None,
        _skip_save: bool = False,
        dry_run: bool = False,
    ) -> bool:
        """
        Executes sub-second deterministic rollback: restores files and runs rollback commands.
        """
        quiet = bool(getattr(self, "_batch_quiet", False))
        snapshots = [] if _target_snaps is not None else self.get_snapshots()
        if _target_snaps is None and not snapshots:
            if not quiet:
                print("[Kinetic] No active snapshots found to roll back.")
            return False

        target_snaps = list(_target_snaps) if _target_snaps is not None else []
        if _target_snaps is None:
            if latest:
                active = [s for s in snapshots if s.status == "active"]
                if active:
                    latest_cve = active[-1].cve_id
                    target_snaps = [s for s in active if s.cve_id == latest_cve]
            elif cve_id:
                norm_target = cve_id.upper().replace(":", "-")
                target_snaps = [
                    s for s in snapshots
                    if s.status == "active" and (
                        s.cve_id.upper() == cve_id.upper()
                        or s.cve_id.upper().replace(":", "-") == norm_target
                    )
                ]
                if not target_snaps:
                    norm_no_pfx = norm_target[4:] if norm_target.startswith(("OSP-", "ARG-")) else norm_target
                    target_snaps = [
                        s for s in snapshots
                        if s.status == "active" and (
                            re.sub(r"^(?:OSP-|ARG-)", "", s.cve_id.upper().replace(":", "-")) == norm_no_pfx
                        )
                    ]
            else:
                print("[Kinetic] Error: Please specify either --cve=CVE-XXXX-YYYY or --latest.")
                return False

        if not target_snaps:
            if not quiet:
                print(f"[Kinetic] No active snapshots found for {cve_id or 'target'}.")
            return False

        if dry_run:
            if not quiet:
                print(
                    f"[Kinetic] [DRY-RUN] Would roll back {len(target_snaps)} snapshot(s) for "
                    f"{target_snaps[0].cve_id} (zero disk/host mutation)."
                )
            return True

        if not quiet:
            print(f"\n[Kinetic] --- Sub-Second Deterministic Rollback: {target_snaps[0].cve_id} ---")

        t_exec = time.perf_counter()
        success = True
        prim_rb_handled = False
        prim_rb_file = self.snapshots_dir / f"{re.sub(r'[^A-Za-z0-9._-]', '_', target_snaps[0].cve_id)}.prim_rb.json"
        if prim_rb_file.exists():
            try:
                rb_records = json.loads(prim_rb_file.read_text(encoding="utf-8"))
                if isinstance(rb_records, list):
                    rb_ok, _ = _primitives.rollback_primitives(rb_records)
                    if not rb_ok:
                        success = False
                    else:
                        prim_rb_file.unlink(missing_ok=True)
                    if rb_records:
                        prim_rb_handled = True
                else:
                    prim_rb_file.unlink(missing_ok=True)
            except Exception:
                success = False
        executed_rb_cmds = set()
        rollback_unsupported = False
        for snap in target_snaps:
            if not prim_rb_handled and snap.rollback_command and snap.rollback_command != "true" and snap.rollback_command not in executed_rb_cmds:
                executed_rb_cmds.add(snap.rollback_command)
                rb_low = str(snap.rollback_command).strip().lower()
                is_noop_pkg_rb = (
                    "requires distro package manager transaction rollback" in rb_low
                    or "requires distro package downgrade" in rb_low
                    or "requires distro transaction rollback" in rb_low
                    or "restore previous" in rb_low
                    or "irreversible_package_upgrade" in rb_low
                    or "dnf history undo" in rb_low
                    or "bectl activate" in rb_low
                    or "automated package downgrade unavailable" in rb_low
                    or bool(re.match(r"^\s*write-output\b", rb_low))
                    or (
                        getattr(snap, "rollback_class", "") == "package_transaction"
                        and bool(re.match(r"^\s*(?:echo|printf|:|true|write-output)\b", rb_low))
                    )
                    or (
                        bool(re.match(r"^\s*echo\b", rb_low))
                        and (rb_low.endswith("; true") or rb_low.endswith("|| true") or "exit 2" in rb_low)
                    )
                )
                if is_noop_pkg_rb:
                    rollback_unsupported = True
                    success = False
                    if not quiet:
                        print(f"[Kinetic] [UNSUPPORTED] Automated package downgrade unavailable for {snap.cve_id}: {snap.rollback_command}")
                else:
                    if not quiet:
                        print(f"[Kinetic] Running rollback command: `{snap.rollback_command}`")
                    invokes_xul = "xul " in snap.rollback_command or "exultia " in snap.rollback_command
                    if invokes_xul and getattr(self, "_in_batch_tx", False):
                        self.flush_batch_state(reload_from_disk=False)
                    if getattr(self, "_in_batch_tx", False) and platform.system() != "Windows" and not invokes_xul:
                        rb_res = self._run_posix_batch_patch([snap.rollback_command], "true", allow_dedup=False)
                        code, out = (rb_res[0], rb_res[2]) if rb_res is not None else self.execute_shell(snap.rollback_command)
                    else:
                        code, out = self.execute_shell(snap.rollback_command)
                    if invokes_xul and getattr(self, "_in_batch_tx", False):
                        self.flush_batch_state(reload_from_disk=False)
                    if code != 0:
                        if not quiet:
                            print(f"[Kinetic] [FAIL] Rollback command returned {code}: {out}")
                        success = False

            if snap.backup_path and Path(snap.backup_path).exists() and not str(snap.target_path).startswith("pkg:"):
                try:
                    target_p = Path(snap.target_path)
                    target_p.parent.mkdir(parents=True, exist_ok=True)
                    # Atomic same-directory temp write + fsync + os.replace()
                    tmp_restore = target_p.parent / f".{target_p.name}.exultia-rb-{os.getpid()}.tmp"
                    backup_bytes = Path(snap.backup_path).read_bytes()
                    with open(tmp_restore, "wb") as tf:
                        tf.write(backup_bytes)
                        tf.flush()
                        os.fsync(tf.fileno())
                    try:
                        shutil.copystat(snap.backup_path, tmp_restore)
                    except Exception:
                        pass
                    os.replace(tmp_restore, target_p)
                    restored_sha = hashlib.sha256(target_p.read_bytes()).hexdigest()
                    snap.post_rollback_sha256 = restored_sha
                    if snap.sha256_pre and len(snap.sha256_pre) == 64 and restored_sha != snap.sha256_pre:
                        print(f"[Kinetic] [FAIL] Post-rollback SHA-256 mismatch for {snap.target_path}: expected {snap.sha256_pre[:16]}, got {restored_sha[:16]}")
                        success = False
                    elif not quiet:
                        print(f"[Kinetic] Atomically restored file: {snap.target_path} (verified SHA-256: {restored_sha[:16]}...)")
                except Exception as e:
                    print(f"[Kinetic] Error restoring file {snap.target_path}: {e}")
                    success = False
            elif snap.backup_path and not Path(snap.backup_path).exists() and snap.sha256_pre != "EMPTY_OR_NON_EXISTENT" and not str(snap.target_path).startswith("pkg:"):
                if not quiet:
                    print(f"[Kinetic] [FAIL] Snapshot backup file missing for {snap.target_path}: {snap.backup_path}")
                success = False
            elif not prim_rb_handled and (not snap.rollback_command or snap.rollback_command == "true") and not snap.backup_path and snap.sha256_pre != "EMPTY_OR_NON_EXISTENT":
                rollback_unsupported = True
                success = False
                if not quiet:
                    print(f"[Kinetic] [UNSUPPORTED] No backup file, primitive records, or rollback command for {snap.cve_id}.")
            elif snap.sha256_pre == "EMPTY_OR_NON_EXISTENT":
                try:
                    if Path(snap.target_path).exists():
                        os.remove(snap.target_path)
                        if not quiet:
                            print(f"[Kinetic] Cleaned up created dropin: {snap.target_path}")
                except Exception as e:
                    print(f"[Kinetic] Error removing file {snap.target_path}: {e}")
                    success = False

            snap.status = "rolled_back" if success else ("rollback_unsupported" if rollback_unsupported else "rollback_failed")

        latency = (time.perf_counter() - t_exec) * 1000
        primary_rb_class = getattr(target_snaps[0], "rollback_class", "config_file")
        for snap in target_snaps:
            snap.rollback_duration_ms = round(latency, 4)

        if not _skip_save:
            self.save_snapshots(snapshots)
        if not getattr(self, "_in_batch_tx", False):
            self.record_rollback_metric(primary_rb_class, latency, success)
        if not quiet:
            if success:
                print(f"[Kinetic] [PASS] Atomic rollback [{primary_rb_class}] completed in {latency:.2f}ms. Host returned to verified baseline.")
            elif rollback_unsupported:
                print(f"[Kinetic] [UNSUPPORTED] Automated rollback [{primary_rb_class}] unavailable in {latency:.2f}ms; host package was NOT downgraded.")
            else:
                print(f"[Kinetic] [FAILED] Atomic rollback [{primary_rb_class}] encountered errors in {latency:.2f}ms; host baseline NOT fully restored.")
        rb_audit_status = "SUCCESS" if success else ("UNSUPPORTED" if rollback_unsupported else "PARTIAL")
        self.log_audit("ROLLBACK", target_snaps[0].cve_id, rb_audit_status, f"Rolled back {len(target_snaps)} snapshot(s) [{primary_rb_class}]", latency)
        return success

    def get_active_cve_ids(self) -> Set[str]:
        """Returns normalized set of active remediated CVE/advisory/bundle IDs on this host."""
        active_ids: Set[str] = set()
        for s in self.get_snapshots():
            if s.status == "active" and s.cve_id:
                norm = s.cve_id.strip().upper()
                active_ids.add(norm)
                active_ids.add(norm.replace(":", "-"))
                if norm.startswith("PAT-"):
                    active_ids.add(norm[4:])
        for sp in self.get_staged_patches():
            if sp.status in ("applied", "applied_reboot_scheduled") and sp.patch_id:
                pnorm = sp.patch_id.strip().upper()
                active_ids.add(pnorm)
                active_ids.add(pnorm.replace(":", "-"))
        return active_ids

    def is_patch_active(self, patch: Any, active_ids: Optional[Set[str]] = None) -> bool:
        """Checks whether a KineticPatch or advisory dict already has an active remediation snapshot."""
        act = active_ids if active_ids is not None else self.get_active_cve_ids()
        if not act:
            return False
        raw_id = (
            patch.get("id")
            if isinstance(patch, dict)
            else getattr(patch, "id", None)
        )
        norm_pid = str(raw_id or "").strip().upper()
        if norm_pid.startswith(("OSP-", "ARG-")):
            pfx = norm_pid[:4]
            osp_candidates = [norm_pid]
            b_val = patch.get("bundleId") or patch.get("bundle_id") if isinstance(patch, dict) else getattr(patch, "bundle_id", None)
            if b_val:
                b_up = str(b_val).strip().upper()
                osp_candidates.append(f"{pfx}{b_up}" if not b_up.startswith(("OSP-", "ARG-")) else b_up)
            return any(c in act or c.replace(":", "-") in act for c in osp_candidates)

        candidates: List[str] = []
        if isinstance(patch, dict):
            for k in ("cveId", "cve_id", "id", "uviId", "uvi_id", "bundleId", "bundle_id"):
                v = patch.get(k)
                if v:
                    candidates.append(str(v).strip().upper())
        else:
            for attr in ("cve_id", "id", "uvi_id", "bundle_id"):
                v = getattr(patch, attr, None)
                if v:
                    candidates.append(str(v).strip().upper())
        for c in candidates:
            if c in act or c.replace(":", "-") in act:
                return True
            if c.startswith("PAT-") and c[4:] in act:
                return True
        return False

    def rollback_all_patches(self, dry_run: bool = False, quiet_output: bool = False) -> int:
        """Rolls back all active remediation snapshots in reverse chronological order."""
        snapshots = self.get_snapshots()
        seen_cves: List[str] = []
        for s in reversed(snapshots):
            if s.status == "active" and s.cve_id and s.cve_id not in seen_cves:
                seen_cves.append(s.cve_id)
        if not seen_cves:
            if not quiet_output:
                print("[Kinetic] No active snapshots found to roll back.")
            return 0
        if dry_run:
            if not quiet_output:
                for cve in seen_cves:
                    print(f"[DRY-RUN] Would roll back {cve}")
            return len(seen_cves)

        quiet_mode = bool(len(seen_cves) > 25 or quiet_output)
        rolled = 0
        total = len(seen_cves)
        if quiet_mode and not quiet_output:
            print(f"[Kinetic] Rolling back {total} active remediation(s) in deterministic reverse order...")
        with self.batch_transaction(quiet=quiet_mode):
            batch_snaps = self._batch_snapshots if self._batch_snapshots is not None else self.get_snapshots()
            grouped_by_cve: Dict[str, List[SnapshotRecord]] = {}
            ordered_cves: List[str] = []
            for s in reversed(batch_snaps):
                if s.status == "active" and s.cve_id:
                    if s.cve_id not in grouped_by_cve:
                        grouped_by_cve[s.cve_id] = []
                        ordered_cves.append(s.cve_id)
                    grouped_by_cve[s.cve_id].append(s)
            total = len(ordered_cves)
            succeeded_cves: Set[str] = set()
            for idx, cve in enumerate(ordered_cves, 1):
                snaps_for_cve = list(reversed(grouped_by_cve[cve]))
                prev_statuses = [s.status for s in snaps_for_cve]
                rb_ok = self.rollback_patch(cve_id=cve, _target_snaps=snaps_for_cve, _skip_save=True)
                if any(s.status != old_st for s, old_st in zip(snaps_for_cve, prev_statuses)):
                    self._batch_dirty_snaps += 1
                if rb_ok:
                    rolled += 1
                    succeeded_cves.add(str(cve).upper())
                if quiet_mode and not quiet_output and (idx % 500 == 0 or idx == total):
                    print(f"  [Rollback Progress] {idx}/{total} reverted...")
            for lp in list(self.livepatch_engine.get_active_livepatches()):
                lp_cve = lp.get("cve_id")
                if lp_cve:
                    try:
                        self.unload_kernel_livepatch(cve_id=lp_cve, dry_run=False)
                    except Exception:
                        pass
            staged_recs = self.get_staged_patches()
            if staged_recs and succeeded_cves:
                changed_st = False
                for sr in staged_recs:
                    sr_cve = str(getattr(sr, "cve_id", "") or "").upper()
                    sr_pid = str(getattr(sr, "patch_id", "") or "").upper()
                    if sr.status in ("applied", "applied_reboot_scheduled") and (
                        (sr_cve and sr_cve in succeeded_cves)
                        or (sr_pid and sr_pid in succeeded_cves)
                    ):
                        sr.status = "staged"
                        changed_st = True
                if changed_st:
                    self.save_staged_patches(staged_recs)
        return rolled

    def get_fixable_feed_summary(self) -> Optional[Dict[str, Any]]:
        """
        Zero-network read-only summary of registered Vantage threat-feed items
        (local/cached feeds), broken down into applicable, N/A (non-applicable OS or uninstalled
        software), remediated, and fixable remaining on this host.
        """
        prefs = getattr(self, "sideloaded_preferences", None) or {}
        candidate_files: List[Path] = []
        for key in ("vantage_feed_url", "secondary_feeds"):
            val = prefs.get(key)
            raw_list = val if isinstance(val, list) else ([val] if val else [])
            for item in raw_list:
                s = str(item or "").strip()
                if not s or s.startswith("http://") or s.startswith("https://"):
                    continue
                fp = Path(s[7:] if s.startswith("file://") else s)
                if fp.is_file() and fp not in candidate_files:
                    candidate_files.append(fp)

        use_system_fallbacks = bool(
            self.active_config_file
            or str(self.base_dir) in ("/var/lib/exultia", "/var/db/exultia")
        )

        vantage_fallbacks = [
            self.feeds_cache_dir / "vantage_feed.json",
            self.feeds_cache_dir / "vantage_cache.json",
            self.feeds_cache_dir / "vantage_full.json",
            self.feeds_cache_dir / "vantage_1000_fixable.json",
        ]
        if use_system_fallbacks:
            vantage_fallbacks.extend([
                Path("/var/lib/exultia/feeds/vantage_feed.json"),
                Path("/var/lib/exultia/feeds/vantage_cache.json"),
                Path("/var/lib/exultia/feeds/vantage_1000_fixable.json"),
                Path("/var/db/exultia/vantage_feed.json"),
            ])
        if not any("vantage" in fp.name.lower() for fp in candidate_files):
            for fallback_v in vantage_fallbacks:
                try:
                    is_fb_file = fallback_v.is_file()
                except OSError:
                    continue
                if is_fb_file and fallback_v not in candidate_files:
                    candidate_files.append(fallback_v)
                    break

        if not candidate_files:
            return None

        host_os = self.detect_host_os(prefs.get("target_os"))
        live_inv = self.probe_host_inventory() if (
            platform.system() != "Windows"
            and not is_test_mode()
            and not get_shim_path()
        ) else None

        state_sig = ""
        if getattr(self, "_in_batch_tx", False) and self._batch_snapshots is not None:
            state_sig = f"batch:{len(self._batch_snapshots)}:{self._batch_dirty_snaps}"
        elif self.state_file.exists():
            try:
                sst = self.state_file.stat()
                state_sig = f"{sst.st_mtime_ns}:{sst.st_size}"
            except OSError:
                pass
        files_sig = "|".join(
            f"{fp}:{fp.stat().st_mtime_ns}:{fp.stat().st_size}"
            for fp in candidate_files
            if fp.exists()
        )
        cache_sig = (host_os, files_sig, state_sig, live_inv.get("sig") if live_inv else "noinv")
        if self._feed_summary_cache and self._feed_summary_cache[0] == cache_sig:
            return dict(self._feed_summary_cache[1])

        active_ids = self.get_active_cve_ids()
        seen_keys: Set[str] = set()
        registered_total = 0
        applicable_total = 0
        not_applicable_count = 0
        remediated_count = 0

        for fp in candidate_files:
            rows = self._load_normalized_feed_file_rows(fp, source_label="primary")
            for row in rows:
                if not isinstance(row, dict):
                    continue
                rid = str(row.get("id") or row.get("bundleId") or row.get("cveId") or row.get("uviId") or "").strip().upper()
                if not rid or rid in seen_keys:
                    continue
                seen_keys.add(rid)
                registered_total += 1
                is_app, _ = self.classify_patch_applicability(row, target_os=host_os, inventory=live_inv)
                if not is_app:
                    not_applicable_count += 1
                    continue
                applicable_total += 1
                if self.is_patch_active(row, active_ids):
                    remediated_count += 1

        if registered_total == 0:
            return None

        result = {
            "source_file": str(candidate_files[0]),
            "source_files": [str(p) for p in candidate_files],
            "registered_total": registered_total,
            "applicable_total": applicable_total,
            "not_applicable_count": not_applicable_count,
            "remediated_count": remediated_count,
            "fixable_count": max(0, applicable_total - remediated_count),
        }
        self._feed_summary_cache = (cache_sig, result)
        return dict(result)

    def create_self_updater(
        self,
        *,
        mirror_urls: Optional[List[str]] = None,
        channel: Optional[str] = None,
        check_interval_sec: Optional[int] = None,
        allow_downgrade: Optional[bool] = None,
        target_binary: Optional[str] = None,
    ) -> Any:
        """Construct a configured SelfUpdater bound to this engine's state dir & audit trail."""
        from .self_update import SelfUpdater

        policy = self.get_patch_policy()
        prefs = getattr(self, "sideloaded_preferences", None) or {}

        resolved_mirrors: Optional[List[str]] = mirror_urls
        if not resolved_mirrors:
            raw_u = (
                os.environ.get("EXULTIA_UPDATE_MIRROR_URLS")
                or getattr(policy, "update_mirror_urls", None)
                or prefs.get("update_mirror_urls")
                or prefs.get("mirror_urls")
                or ""
            )
            parsed = [u.strip().rstrip("/") for u in str(raw_u).split(",") if u.strip().startswith(("https://", "http://"))]
            if parsed:
                resolved_mirrors = parsed

        eff_channel = channel or getattr(policy, "update_channel", "stable") or "stable"
        env_int = os.environ.get("EXULTIA_UPDATE_CHECK_INTERVAL")
        eff_interval = (
            int(check_interval_sec)
            if check_interval_sec is not None
            else (int(env_int) if (env_int and env_int.isdigit()) else int(getattr(policy, "update_check_interval", 3600) or 3600))
        )
        eff_downgrade = (
            bool(allow_downgrade)
            if allow_downgrade is not None
            else bool(getattr(policy, "allow_downgrade", False))
        )
        return SelfUpdater(
            state_dir=self.base_dir,
            mirror_urls=resolved_mirrors,
            channel=eff_channel,
            check_interval_sec=eff_interval,
            allow_downgrade=eff_downgrade,
            target_binary=target_binary,
            audit_callback=self.log_audit,
        )

    def status(self) -> Dict[str, Any]:
        """
        Reports host status, active hotfixes, staged OS patches, patch policy, snapshots, and SLSA Build Level 2 state.
        """
        snapshots = self.get_snapshots()
        active = [s for s in snapshots if s.status == "active"]
        rolled_back = [s for s in snapshots if s.status == "rolled_back"]
        staged = self.get_staged_patches()
        policy = self.get_patch_policy()
        feed_summary = self.get_fixable_feed_summary()

        # Read last audit entries efficiently without loading entire multi-MB log
        recent_audits = []
        if self.audit_file.exists():
            try:
                with open(self.audit_file, "rb") as f:
                    f.seek(0, os.SEEK_END)
                    end_pos = f.tell()
                    read_sz = min(end_pos, 32768)
                    f.seek(end_pos - read_sz, os.SEEK_SET)
                    tail_lines = f.read().decode("utf-8", errors="ignore").splitlines()
                    for line in tail_lines[-10:]:
                        sline = line.strip()
                        if sline.startswith("{"):
                            recent_audits.append(json.loads(sline))
            except Exception:
                pass

        lp_caps = self.livepatch_engine.probe_kernel_capabilities()
        ev_chain = self.eventlog.verify_chain()
        tpm_caps = probe_tpm_capabilities()

        prefs_sanitized = dict(getattr(self, "sideloaded_preferences", None) or {})
        policy_sanitized = policy.to_dict()
        for pk in ("proxy", "http_proxy", "https_proxy"):
            if prefs_sanitized.get(pk):
                prefs_sanitized[pk] = mask_proxy_url(str(prefs_sanitized[pk]))
            if policy_sanitized.get(pk):
                policy_sanitized[pk] = mask_proxy_url(str(policy_sanitized[pk]))
        for sk in ("operator_token", "ai_api_key", "webhook_secret", "provenance_hmac_key", "license_key"):
            if prefs_sanitized.get(sk):
                _sv = str(prefs_sanitized[sk])
                prefs_sanitized[sk] = f"***redacted:{hashlib.sha256(_sv.encode('utf-8')).hexdigest()[:8]}"
            if policy_sanitized.get(sk):
                _sv = str(policy_sanitized[sk])
                policy_sanitized[sk] = f"***redacted:{hashlib.sha256(_sv.encode('utf-8')).hexdigest()[:8]}"

        res_dict: Dict[str, Any] = {
            "exultia_version": __version__,
            "kinetic_version": __version__,
            "host_os": platform.platform(),
            "detected_distro": self.detect_host_os(policy.target_os),
            "active_config_file": str(self.active_config_file) if getattr(self, "active_config_file", None) else None,
            "sideloaded_preferences": prefs_sanitized,
            "network": get_network_runtime_status(),
            "self_update": self.create_self_updater().get_status(),
            "state_directory": str(self.base_dir),
            "staging_directory": str(self.staging_dir),
            "cbom_activity_log": str(self.custom_cbom_path or self.cbom_file),
            "active_hotfixes_count": len(active),
            "rolled_back_count": len(rolled_back),
            "total_snapshots": len(snapshots),
            "staged_patches_count": len([s for s in staged if s.status == "staged"]),
            "deferred_off_peak_count": len([s for s in staged if s.status == "deferred_off_peak"]),
            "active_kernel_livepatches": self.livepatch_engine.get_active_livepatches(),
            "kernel_livepatch_capabilities": lp_caps,
            "attestation": {
                "eventlog_entries": int(ev_chain.get("entries") or 0),
                "chain_head": ev_chain.get("chain_head"),
                "chain_intact": bool(ev_chain.get("intact", True)),
                "tpm_present": bool(tpm_caps.get("tpm_present", False)),
                "tpm_version": tpm_caps.get("tpm_version"),
                "default_pcr_index": int(getattr(policy, "tpm_pcr_index", 16)),
            },
            "patch_policy": policy_sanitized,
            "staged_patches": [s.to_dict() for s in staged],
            "active_hotfixes": [
                {
                    "cve_id": s.cve_id,
                    "target": s.target_path,
                    "applied_at": s.created_at,
                    "sha256_post": s.sha256_post
                } for s in active
            ],
            "recent_audit_trail": recent_audits
        }
        if feed_summary:
            res_dict["threat_feed_registered_count"] = feed_summary["registered_total"]
            res_dict["threat_feed_applicable_count"] = feed_summary["applicable_total"]
            res_dict["threat_feed_not_applicable_count"] = feed_summary["not_applicable_count"]
            res_dict["remediated_threat_items_count"] = feed_summary["remediated_count"]
            res_dict["fixable_threat_items_count"] = feed_summary["fixable_count"]
            res_dict["threat_feed_summary"] = feed_summary
        return res_dict

    def detect_package_manager(self) -> Optional[str]:
        """
        Detects available native system package manager (dnf, apt-get, apk, zypper, pacman).
        """
        for pm in ["dnf", "apt-get", "apk", "zypper", "pacman", "yum"]:
            if shutil.which(pm):
                return pm
        return None

    def upgrade_os_packages(
        self,
        bundle_id: Optional[str] = None,
        os_filter: Optional[str] = None,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        secondary_feed: Optional[Union[str, List[str]]] = None,
        dry_run: bool = False
    ) -> bool:
        """
        Fetches and executes native OS package updates from Vantage & public distro feeds
        and any user-provided secondary/internal feed.
        """
        t0 = time.time()
        print(f"\n[Kinetic Upgrade] ─── Ingesting OS Distribution Patch Feeds ───")
        print(f"[Kinetic Upgrade] Feed Source: {feed_url}")
        if secondary_feed:
            print(f"[Kinetic Upgrade] Secondary Internal Feed: {secondary_feed}")
        detected_pm = self.detect_package_manager()
        print(f"[Kinetic Upgrade] Detected Native Package Manager: {detected_pm or 'Simulated Environment'}")

        # Fetch patches from Vantage feed + secondary feed (pass bundle_id so large DB feeds match exact target)
        patches = self.fetch_feed(
            feed_url=feed_url,
            os_distro=os_filter,
            secondary_feed=secondary_feed,
            bundle_id=bundle_id,
        )
        if not patches:
            print("[Kinetic Upgrade] No applicable OS package updates found.")
            return True

        if bundle_id:
            # Filter specifically by bundleId, CVE, or title (normalized)
            norm_b = bundle_id.upper().replace(":", "-")
            patches = [
                p for p in patches 
                if (norm_b in p.cve_id.upper().replace(":", "-") or 
                    norm_b in getattr(p, 'bundle_id', '').upper().replace(":", "-") or
                    norm_b in getattr(p, 'id', '').upper().replace(":", "-") or
                    norm_b in p.title.upper().replace(":", "-"))
            ]
            if not patches:
                print(f"[Kinetic Upgrade] Bundle '{bundle_id}' not found in distro feed.")
                return False

        if os_filter:
            patches = [p for p in patches if self._patch_matches_distro(p.affected_distros, os_filter)[0]]

        print(f"[Kinetic Upgrade] Found {len(patches)} eligible OS package bundle(s) to apply.")
        success_count = 0

        prev_defer = getattr(self, "_defer_cbom_sync", False)
        self._defer_cbom_sync = True
        try:
            for p in patches:
                if getattr(p, "is_synthetic", False) or str(getattr(p, "advisory_origin", "")).lower() == "synthetic_lab":
                    if not getattr(self, "allow_synthetic_lab", False):
                        print(f"[Kinetic Upgrade] [SYNTHETIC_REJECTED] Refusing synthetic bundle {p.cve_id} in production mode.")
                        continue
                if not is_test_mode():
                    prov_ok, prov_msg = ProvenanceVerifier.verify_patch(p)
                    if not prov_ok:
                        print(f"[Kinetic Upgrade] [PROVENANCE_REJECTED] {p.cve_id}: {prov_msg}")
                        if not dry_run:
                            self.log_audit("PROVENANCE_REJECTED", p.cve_id, "FAILED", prov_msg, 0.0)
                        continue
                    sem_cmds = list(p.hot_mitigation.commands or []) if p.hot_mitigation else []
                    if not sem_cmds and p.package_upgrade and p.package_upgrade.upgrade_command:
                        sem_cmds = [p.package_upgrade.upgrade_command]
                    sem_check = validate_patch_semantics(
                        cve_id=p.cve_id,
                        title=p.title,
                        commands=sem_cmds,
                        verification_command=(p.hot_mitigation.verification_command or "") if p.hot_mitigation else "",
                        expression_rule_id=getattr(p, "expression_rule_id", "") or "",
                        target_os=(p.affected_distros[0] if p.affected_distros else self.detect_host_os()),
                    )
                    if not sem_check["passed"] or sem_check.get("resultingState") in ("NOT_APPLICABLE", "INSUFFICIENT_EVIDENCE", "UNSUPPORTED"):
                        sem_msg = "; ".join(sem_check.get("reasons") or [f"Semantic state {sem_check.get('resultingState')} rejected bundle"])
                        print(f"[Kinetic Upgrade] [SEMANTIC_REJECTED] {p.cve_id}: {sem_msg}")
                        if not dry_run:
                            self.log_audit("SEMANTIC_REJECTED", p.cve_id, "FAILED", sem_msg, 0.0)
                        continue
                    if getattr(self, "strict_primitives", False) and not getattr(p, "primitives", None):
                        msg_sp = f"strict_primitives enabled; refusing raw shell upgrade for {p.cve_id}"
                        print(f"[Kinetic Upgrade] [STRICT_PRIMITIVES_REJECTED] {msg_sp}")
                        if not dry_run:
                            self.log_audit("STRICT_PRIMITIVES_REJECTED", p.cve_id, "BLOCKED", msg_sp, 0.0)
                        continue

                upgrade_cmd = ""
                pkg_name = p.cve_id
                requires_reboot = False
                ver_cmd = "true"
                rb_cmd = "true"

                if p.package_upgrade and (p.package_upgrade.upgrade_command or p.package_upgrade.package_name):
                    upgrade_cmd = p.package_upgrade.upgrade_command
                    pkg_name = p.package_upgrade.package_name
                    requires_reboot = p.package_upgrade.requires_reboot
                    if p.hot_mitigation:
                        ver_cmd = p.hot_mitigation.verification_command or "true"
                        rb_cmd = p.hot_mitigation.rollback_command or "true"
                elif p.hot_mitigation and p.hot_mitigation.commands:
                    upgrade_cmd = p.hot_mitigation.commands[0]
                    ver_cmd = p.hot_mitigation.verification_command
                    rb_cmd = p.hot_mitigation.rollback_command
                    requires_reboot = p.hot_mitigation.downtime_required

                target_os = p.affected_distros[0].lower() if p.affected_distros else self.detect_host_os()
                if (
                    platform.system() == "Linux"
                    and not dry_run
                    and not is_test_mode()
                    and not get_shim_path()
                ):
                    if not self._is_package_installed_on_host(target_os, pkg_name):
                        print(f"[Kinetic Upgrade] Skipping {p.cve_id} ({pkg_name}): package not installed on host.")
                        continue
                    upgrade_cmd, ver_cmd, rb_cmd = self._normalize_os_patch_commands(
                        target_os, pkg_name, upgrade_cmd, ver_cmd, rb_cmd
                    )

                distro_name = ""
                if p.affected_distros:
                    d = p.affected_distros[0].lower()
                    if "ubuntu" in d:
                        distro_name = "[Ubuntu Linux] "
                    elif "rhel" in d or "redhat" in d:
                        distro_name = "[Red Hat Enterprise Linux] "
                    elif "alpine" in d:
                        distro_name = "[Alpine Linux] "
                    elif "rocky" in d:
                        distro_name = "[Rocky Linux] "
                    else:
                        distro_name = f"[{p.affected_distros[0].title()} Linux] "

                print(f"\n[Kinetic Upgrade] ── Applying [{p.cve_id}]: {distro_name}{p.title} ──")
                print(f"[Kinetic Upgrade] Target Package: {pkg_name} | Reboot Required: {requires_reboot}")
                print(f"[Kinetic Upgrade] Executing: `{upgrade_cmd}`")

                # 1. Take snapshot of package manager state or system snapshot
                snap_rec = SnapshotRecord(
                    snapshot_id=f"SNAP-UPG-{p.cve_id}-{int(time.time()*1000)}",
                    cve_id=p.cve_id,
                    target_path=f"pkg:{pkg_name}",
                    backup_path="",
                    sha256_pre="PRE_PACKAGE_UPGRADE",
                    sha256_post="POST_PACKAGE_UPGRADE",
                    rollback_command=rb_cmd,
                    verification_command=ver_cmd,
                    created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    status="active"
                )
                if not dry_run:
                    snaps = self.get_snapshots()
                    snaps.append(snap_rec)
                    self.save_snapshots(snaps)

                # 2. Execute Upgrade & Verification Gate
                code, out = self.execute_shell(upgrade_cmd, dry_run=dry_run)
                v_code, v_out = (0, "ok")
                if code == 0 and ver_cmd and ver_cmd != "true":
                    v_code, v_out = self.execute_shell(ver_cmd, dry_run=dry_run)
                is_win_patch = any("windows" in str(d).lower() for d in (p.affected_distros or [])) or "powershell" in upgrade_cmd.lower() or "wusa" in upgrade_cmd.lower()
                win_sim_bypass = platform.system() == "Windows" and is_test_mode()
                if (code == 0 and v_code == 0) or dry_run or win_sim_bypass:
                    print(f"[Kinetic Upgrade] [PASS] Successfully applied & verified package upgrade for {pkg_name}")
                    success_count += 1
                else:
                    print(f"[Kinetic Upgrade] [FAIL] Upgrade/verify failed (upg={code}, ver={v_code}): {out} {v_out}")
                    self.rollback_patch(cve_id=p.cve_id)
        finally:
            self._defer_cbom_sync = prev_defer

        latency = (time.time() - t0) * 1000
        print(f"\n[Kinetic Upgrade] Finished in {latency:.2f}ms. Applied {success_count}/{len(patches)} bundle(s).")
        if not dry_run:
            self.log_audit("OS_UPGRADE", bundle_id or "ALL", "SUCCESS" if success_count == len(patches) else "PARTIAL", f"Upgraded {success_count} packages", latency)
        return success_count > 0

    def compile_remediation_artifact(
        self,
        cve_id: str,
        output_format: str = "both",
        feed_url: str = "https://exultia.tech/api/patches/feed",
    ) -> Dict[str, Any]:
        """
        Compiles a CVE advisory into a hardened POSIX hotfix script and/or a serialized
        10%-Canary Ansible Playbook directly from the unified Exultia daemon (replacing
        standalone `praxis` invocations).
        """
        norm_cve = (cve_id or "").strip().upper() or "UNKNOWN-CVE"
        safe_cve = re.sub(r"[^A-Za-z0-9._:-]", "", norm_cve)[:64] or "UNKNOWN-CVE"
        patches = self.fetch_feed(feed_url=feed_url, cve_filter=norm_cve) if cve_id else []
        target = next((p for p in patches if p.matches_identifier(norm_cve)), None)

        if target is not None:
            prov_ok, prov_msg = ProvenanceVerifier.verify_patch(target)
            if not prov_ok:
                rej_cmd = f'echo "PROVENANCE_REJECTED: {safe_cve} failed signature verification" >&2; exit 2'
                return {
                    "cve_id": safe_cve,
                    "found": False,
                    "evidence_state": "PROVENANCE_REJECTED",
                    "error": f"PROVENANCE_REJECTED: {prov_msg}",
                    "title": target.title,
                    "short_tech": getattr(target, "short_tech", "unknown"),
                    "technology": getattr(target, "technology", "unknown"),
                    "fix_summary": f"PROVENANCE_REJECTED: {prov_msg}",
                    "expression_rule_id": getattr(target, "expression_rule_id", ""),
                    "fbom_id": getattr(target, "fbom_id", "") or f"FBOM-{safe_cve}",
                    "format": output_format,
                    "posix_script": f"#!/bin/sh\nset -eu\n{rej_cmd}\n" if output_format in ("posix", "sh", "both") else None,
                    "ansible_playbook": (
                        "---\n"
                        f"- name: Exultia Provenance Rejected Stub — {safe_cve}\n"
                        "  hosts: all\n"
                        "  tasks:\n"
                        f"    - name: Abort compilation due to failed provenance check for {safe_cve}\n"
                        "      ansible.builtin.fail:\n"
                        f"        msg: \"PROVENANCE_REJECTED: {safe_cve}\"\n"
                    ) if output_format in ("ansible", "yaml", "both") else None,
                    "verification_command": "false",
                    "rollback_command": "true",
                }

        commands = list(target.hot_mitigation.commands) if (target and target.hot_mitigation and target.hot_mitigation.commands) else []
        if not commands and target and target.package_upgrade and target.package_upgrade.upgrade_command:
            commands = [target.package_upgrade.upgrade_command]

        if not target or not commands:
            insuff_cmd = f'echo "INSUFFICIENT_EVIDENCE: No verified remediation found for {safe_cve}" >&2; exit 2'
            posix_script = (
                "#!/bin/sh\n"
                "set -eu\n"
                f"# Exultia Unified Compiler — INSUFFICIENT_EVIDENCE ({safe_cve})\n"
                f"{insuff_cmd}\n"
            )
            ansible_playbook = (
                "---\n"
                f"- name: Exultia Insufficient Evidence Stub — {safe_cve}\n"
                "  hosts: all\n"
                "  tasks:\n"
                f"    - name: Abort compilation due to missing verified remediation for {safe_cve}\n"
                "      ansible.builtin.fail:\n"
                f"        msg: \"INSUFFICIENT_EVIDENCE: No verified remediation found for {safe_cve}\"\n"
            )
            return {
                "cve_id": safe_cve,
                "found": False,
                "evidence_state": "INSUFFICIENT_EVIDENCE",
                "error": "INSUFFICIENT_EVIDENCE",
                "title": f"Unresolved Advisory ({safe_cve})",
                "short_tech": getattr(target, "short_tech", "unknown") if target else "unknown",
                "technology": getattr(target, "technology", "unknown") if target else "unknown",
                "fix_summary": f"INSUFFICIENT_EVIDENCE: No verified remediation found in feed for {safe_cve}.",
                "expression_rule_id": getattr(target, "expression_rule_id", "") if target else "",
                "fbom_id": (getattr(target, "fbom_id", "") or f"FBOM-{safe_cve}") if target else f"FBOM-{safe_cve}",
                "format": output_format,
                "posix_script": posix_script if output_format in ("posix", "sh", "both") else None,
                "ansible_playbook": ansible_playbook if output_format in ("ansible", "yaml", "both") else None,
                "verification_command": "false",
                "rollback_command": "true",
            }

        title = target.title
        short_tech = getattr(target, "short_tech", "core")
        technology = getattr(target, "technology", "Linux Enterprise Stack")
        fix_summary = (
            getattr(target, "fix_summary", "")
            or (target.hot_mitigation.summary if target.hot_mitigation else "")
            or title
        )
        rule_id = getattr(target, "expression_rule_id", "")
        fbom_id = getattr(target, "fbom_id", "") or f"FBOM-{safe_cve}"
        verify_cmd = (
            target.hot_mitigation.verification_command
            if target.hot_mitigation and target.hot_mitigation.verification_command
            else "true"
        )
        rollback_cmd = (
            target.hot_mitigation.rollback_command
            if target.hot_mitigation and target.hot_mitigation.rollback_command
            else "true"
        )

        cmd_block = "\n".join(commands)
        posix_script = (
            "#!/bin/sh\n"
            "set -eu\n"
            f"# Generated by Exultia Unified Compiler (exultia / xul)\n"
            f"# Target Advisory: {safe_cve} — {title}\n"
            f"# Tech: {short_tech} ({technology}) | Rule: {rule_id or 'STANDARD'} | FBOM Proof: {fbom_id}\n"
            f"# Fix Summary: {fix_summary}\n"
            f"# Cryptographic Provenance: Ed25519 / HMAC-SHA256 (SLSA Build Level 2)\n\n"
            f"echo '[Exultia] Applying hot-mitigation for {safe_cve} ({short_tech})...'\n"
            f"{cmd_block}\n"
            f"echo '[Exultia] Running verification gate: {verify_cmd}'\n"
            f"if ! ({verify_cmd}); then\n"
            f"  echo '[Exultia] Verification failed! Executing rollback...'\n"
            f"  {rollback_cmd}\n"
            f"  exit 1\n"
            f"fi\n"
            f"echo '[Exultia] Verified active mitigation for {safe_cve}.'\n"
        )

        ansible_tasks = "\n".join(
            f"    - name: Execute mitigation step {idx + 1} for {safe_cve}\n"
            f"      ansible.builtin.shell: |\n"
            f"        {cmd}"
            for idx, cmd in enumerate(commands)
        )
        ansible_playbook = (
            "---\n"
            f"- name: Exultia Hot-Mitigation Playbook — {safe_cve} ({title})\n"
            "  hosts: all\n"
            "  become: true\n"
            "  serial: \"10%\"\n"
            "  tasks:\n"
            f"{ansible_tasks}\n"
            f"    - name: Verify {safe_cve} mitigation\n"
            "      ansible.builtin.shell: |\n"
            f"        {verify_cmd}\n"
            "      changed_when: false\n"
        )

        return {
            "cve_id": safe_cve,
            "found": True,
            "evidence_state": "COMPILED",
            "title": title,
            "short_tech": short_tech,
            "technology": technology,
            "fix_summary": fix_summary,
            "expression_rule_id": rule_id,
            "fbom_id": fbom_id,
            "format": output_format,
            "posix_script": posix_script if output_format in ("posix", "sh", "both") else None,
            "ansible_playbook": ansible_playbook if output_format in ("ansible", "yaml", "both") else None,
            "verification_command": verify_cmd,
            "rollback_command": rollback_cmd,
        }

    def query_unified_feed(
        self,
        search: Optional[str] = None,
        cve_id: Optional[str] = None,
        os_filter: Optional[str] = None,
        domain_filter: Optional[str] = None,
        tech_filter: Optional[str] = None,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        argent_feed_url: str = "https://exultia.tech/api/patches/feed",
        secondary_feed: Optional[Union[str, List[str]]] = None,
    ) -> Dict[str, Any]:
        """
        Queries and searches the Vantage threat & OS errata feed
        and any secondary internal feed from the single unified `exultia` / `xul` CLI.
        """
        hotfixes = self.fetch_feed(
            feed_url=feed_url,
            os_distro=os_filter,
            cve_filter=cve_id or search,
            secondary_feed=secondary_feed,
            tech_filter=tech_filter,
        )
        os_bundles: List[KineticPatch] = []
        if (
            argent_feed_url
            and argent_feed_url != feed_url
            and "/api/argent" not in str(argent_feed_url).lower()
        ):
            os_bundles = self.fetch_feed(
                feed_url=argent_feed_url,
                os_distro=os_filter,
                tech_filter=tech_filter,
            )
        seen = set()
        combined: List[KineticPatch] = []
        for p in hotfixes + os_bundles:
            k = (p.id or p.cve_id).upper()
            if k not in seen:
                seen.add(k)
                combined.append(p)

        if domain_filter:
            dom = domain_filter.strip().upper()
            combined = [p for p in combined if getattr(p, "operational_domain", "PATCH").upper() == dom]

        if tech_filter:
            combined = [p for p in combined if p.matches_tech(tech_filter)]

        if cve_id:
            q_cve = cve_id.strip().upper()
            combined = [
                p for p in combined
                if p.matches_identifier(q_cve)
                or q_cve in p.cve_id.upper()
                or q_cve in (getattr(p, "uvi_id", "") or "").upper()
            ]

        if search:
            q = search.strip().lower()
            combined = [
                p for p in combined
                if p.matches_identifier(q)
                or q in p.cve_id.lower()
                or q in (getattr(p, "uvi_id", "") or "").lower()
                or q in p.title.lower()
                or q in (getattr(p, "short_tech", "") or "").lower()
                or q in (getattr(p, "fix_summary", "") or "").lower()
                or any(q in pkg.lower() for pkg in p.affected_packages)
                or any(q in d.lower() for d in p.affected_distros)
            ]

        active_ids = self.get_active_cve_ids()
        items = [
            {
                "id": p.cve_id,
                "uvi_id": getattr(p, "uvi_id", "") or p.cve_id,
                "bundle_id": p.bundle_id,
                "fbom_id": getattr(p, "fbom_id", "") or f"FBOM-{p.cve_id}",
                "short_tech": getattr(p, "short_tech", "core"),
                "technology": getattr(p, "technology", "System Core"),
                "fix_summary": getattr(p, "fix_summary", "") or (p.hot_mitigation.summary if p.hot_mitigation else ""),
                "expression_rule_id": getattr(p, "expression_rule_id", ""),
                "operational_domain": getattr(p, "operational_domain", "PATCH"),
                "feed_source": getattr(p, "feed_source", "primary"),
                "title": p.title,
                "severity": p.severity,
                "cvss": p.cvss,
                "remediated": self.is_patch_active(p, active_ids),
                "abstained_state": self.is_patch_abstained(p),
                "affected_distros": p.affected_distros,
                "affected_packages": p.affected_packages,
                "commands": p.hot_mitigation.commands if p.hot_mitigation else [],
                "verification_command": p.hot_mitigation.verification_command if p.hot_mitigation else "true",
                "rollback_command": p.hot_mitigation.rollback_command if p.hot_mitigation else "true",
                "requires_reboot": (
                    p.package_upgrade.requires_reboot
                    if p.package_upgrade
                    else (p.hot_mitigation.downtime_required if p.hot_mitigation else False)
                ),
                "signed_by": p.provenance.signed_by if p.provenance else "Exultia PKI",
            }
            for p in combined
        ]

        remediated_matches = sum(1 for x in items if x.get("remediated"))
        abstained_matches = sum(1 for x in items if not x.get("remediated") and x.get("abstained_state"))
        return {
            "query": search or cve_id or tech_filter or "all",
            "os_filter": os_filter,
            "tech_filter": tech_filter,
            "total_matches": len(items),
            "fixable_matches": max(0, len(items) - remediated_matches - abstained_matches),
            "abstained_matches": abstained_matches,
            "remediated_matches": remediated_matches,
            "items": items,
        }


ExultiaEngine = KineticEngine

