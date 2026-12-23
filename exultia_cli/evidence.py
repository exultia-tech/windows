"""
Canonical 11-State Evidence Model, Semantic Remediation Validation Gate,
Vendor-Aware Observed Host State Collector, and Class-Scoped Rollback Telemetry
for the Exultia Unified Autonomous Daemon (`exultia` / `xul`).

Enforces the invariant:
  COMMAND GENERATED != COMMAND EXECUTED != STATE CHANGED
  != VULNERABILITY MITIGATED != VULNERABILITY REMEDIATED != REMEDIATION VERIFIED
"""

import os
import platform
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .runtime_env import clean_host_env


REMEDIATION_STATES = (
    "DISCOVERED",
    "APPLICABLE",
    "REMEDIATION_ATTEMPTED",
    "REMEDIATION_APPLIED",
    "MITIGATED",
    "PENDING_REBOOT",
    "REMEDIATION_VERIFIED",
    "FAILED",
    "NOT_APPLICABLE",
    "UNSUPPORTED",
    "INSUFFICIENT_EVIDENCE",
)

# Deterministic Tri-State Epistemic Signal States (absent measurement != clean verdict)
SIGNAL_CLEAN = "assessed_clean"
SIGNAL_FLAGGED = "assessed_flagged"
SIGNAL_UNASSESSABLE = "unassessable"
SIGNAL_NOT_APPLICABLE = "not_applicable"

# Execution-Proof Stdout Markers (proving an assertion harness actually reached its check on stdout)
EXECUTION_PROOF_MARKERS = ("EXULTIA_REACHED", "PPV_REACHED", "PATCH_REACHED")


class ProbeSignal:
    """
    Deterministic tri-state measurement record enforcing epistemic honesty:
      - `clean` REQUIRES both a non-empty detail and a non-None measured datum (`value`).
        An absent measurement can never produce a clean verdict.
      - `flagged` REQUIRES a non-empty detail describing what violated the invariant.
      - `unassessable` REQUIRES a non-empty reason why measurement could not complete.
      - `not_applicable` REQUIRES a non-empty applicability exclusion reason.
    """

    def __init__(self, state: str, detail: str, value: Any = None):
        self.state = state
        self.detail = detail
        self.value = value

    @classmethod
    def clean(cls, detail: str, value: Any) -> "ProbeSignal":
        if not detail or not str(detail).strip():
            raise ValueError("ProbeSignal.clean requires a non-empty measurement detail")
        if value is None:
            raise ValueError(
                f"ProbeSignal.clean requires a non-None measured datum ({detail!r} carried None); "
                "use ProbeSignal.unassessable when nothing was measured"
            )
        return cls(SIGNAL_CLEAN, str(detail).strip(), value)

    @classmethod
    def flagged(cls, detail: str, value: Any = None) -> "ProbeSignal":
        if not detail or not str(detail).strip():
            raise ValueError("ProbeSignal.flagged requires a non-empty finding detail")
        return cls(SIGNAL_FLAGGED, str(detail).strip(), value)

    @classmethod
    def unassessable(cls, reason: str, value: Any = None) -> "ProbeSignal":
        if not reason or not str(reason).strip():
            raise ValueError("ProbeSignal.unassessable requires a non-empty reason")
        return cls(SIGNAL_UNASSESSABLE, str(reason).strip(), value)

    @classmethod
    def not_applicable(cls, reason: str) -> "ProbeSignal":
        if not reason or not str(reason).strip():
            raise ValueError("ProbeSignal.not_applicable requires a non-empty applicability reason")
        return cls(SIGNAL_NOT_APPLICABLE, str(reason).strip(), None)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "state": self.state,
            "detail": self.detail,
            "value": self.value,
        }


def summarize_probe_signals(signals: Dict[str, ProbeSignal]) -> Dict[str, Any]:
    """Aggregates tri-state probe signals into an explicit coverage boundary manifest."""
    counts = {
        SIGNAL_CLEAN: 0,
        SIGNAL_FLAGGED: 0,
        SIGNAL_UNASSESSABLE: 0,
        SIGNAL_NOT_APPLICABLE: 0,
    }
    unassessable_keys: List[str] = []
    flagged_keys: List[str] = []
    for key, sig in (signals or {}).items():
        st = sig.state if isinstance(sig, ProbeSignal) else str((sig or {}).get("state") or SIGNAL_UNASSESSABLE)
        if st in counts:
            counts[st] += 1
        else:
            counts[SIGNAL_UNASSESSABLE] += 1
        if st == SIGNAL_UNASSESSABLE:
            unassessable_keys.append(str(key))
        elif st == SIGNAL_FLAGGED:
            flagged_keys.append(str(key))
    assessed_total = counts[SIGNAL_CLEAN] + counts[SIGNAL_FLAGGED]
    return {
        "total_criteria": len(signals or {}),
        "assessed_total": assessed_total,
        "assessed_clean": counts[SIGNAL_CLEAN],
        "assessed_flagged": counts[SIGNAL_FLAGGED],
        "unassessable": counts[SIGNAL_UNASSESSABLE],
        "not_applicable": counts[SIGNAL_NOT_APPLICABLE],
        "unassessable_keys": sorted(unassessable_keys),
        "flagged_keys": sorted(flagged_keys),
        "complete_coverage": counts[SIGNAL_UNASSESSABLE] == 0,
    }


def command_declares_proof_marker(command_text: str) -> Optional[str]:
    """Returns the declared execution-proof stdout marker if referenced by `command_text`."""
    raw = str(command_text or "")
    if not raw:
        return None
    for marker in EXECUTION_PROOF_MARKERS:
        if marker in raw:
            return marker
    return None


def verify_execution_proof_output(
    rc: int,
    stdout: str,
    stderr: str = "",
    required_marker: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validates command execution evidence with optional stdout-only execution-proof marker:
      - Marker MUST appear on `stdout` as its own stripped line.
      - `stderr` is NEVER accepted for marker satisfaction (blocks syntax-error/traceback echo traps).
    """
    marker = str(required_marker).strip() if required_marker else None
    out_lines = [ln.strip() for ln in str(stdout or "").splitlines()]
    err_text = str(stderr or "")

    if not marker:
        return {
            "passed": rc == 0,
            "rc": int(rc),
            "marker_required": None,
            "marker_reached": None,
            "stderr_echo_trap_detected": False,
            "evidence_gap": None,
            "verdict": "VERIFIED" if rc == 0 else "ASSERTION_FAILED",
        }

    marker_on_stdout = marker in out_lines
    stderr_echo_only = (not marker_on_stdout) and (marker in err_text)
    if not marker_on_stdout:
        return {
            "passed": False,
            "rc": int(rc),
            "marker_required": marker,
            "marker_reached": False,
            "stderr_echo_trap_detected": stderr_echo_only,
            "evidence_gap": "stderr_traceback_echo" if stderr_echo_only else "marker_missing",
            "verdict": "INSUFFICIENT_EVIDENCE",
        }

    return {
        "passed": rc == 0,
        "rc": int(rc),
        "marker_required": marker,
        "marker_reached": True,
        "stderr_echo_trap_detected": False,
        "evidence_gap": None,
        "verdict": "VERIFIED" if rc == 0 else "REPRODUCED_FAILURE",
    }


def evaluate_baseline_vs_post_evidence(
    pre_rc: Optional[int],
    post_rc: int,
    pre_stdout: str = "",
    pre_stderr: str = "",
    post_stdout: str = "",
    post_stderr: str = "",
    required_marker: Optional[str] = None,
    control_rc: Optional[int] = None,
    behavior_identical: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Evaluates multi-arm baseline-versus-post remediation evidence:
      1. Optional `control` arm must exit 0 (broken harness withholds dependent conclusions).
      2. Optional `pre` baseline check distinguishes genuine remediation (`pre_rc != 0 -> post_rc == 0`)
         from pre-existing compliance (`pre_rc == 0 -> ALREADY_COMPLIANT`) or missing marker gaps.
      3. Optional `behavior` preservation check ensures unaffected outputs remain unchanged.
    """
    gaps: List[str] = []
    if control_rc is not None and int(control_rc) != 0:
        gaps.append("control_harness_failed")
        return {
            "passed": False,
            "status": "INSUFFICIENT_EVIDENCE",
            "baseline_already_satisfied": False,
            "gaps": gaps,
            "post_proof": None,
        }

    pre_proof = (
        verify_execution_proof_output(int(pre_rc), pre_stdout, pre_stderr, required_marker=required_marker)
        if pre_rc is not None
        else None
    )
    if pre_proof is not None and required_marker and not pre_proof["marker_reached"]:
        gaps.append(f"baseline_{pre_proof['evidence_gap']}")

    post_proof = verify_execution_proof_output(
        int(post_rc), post_stdout, post_stderr, required_marker=required_marker
    )
    if not post_proof["passed"] and post_proof["evidence_gap"]:
        gaps.append(f"post_{post_proof['evidence_gap']}")

    if behavior_identical is False:
        return {
            "passed": False,
            "status": "BEHAVIOR_REGRESSION",
            "baseline_already_satisfied": bool(pre_rc == 0),
            "gaps": gaps,
            "pre_proof": pre_proof,
            "post_proof": post_proof,
        }

    if gaps:
        return {
            "passed": False,
            "status": "INSUFFICIENT_EVIDENCE",
            "baseline_already_satisfied": False,
            "gaps": gaps,
            "pre_proof": pre_proof,
            "post_proof": post_proof,
        }

    already_ok = bool(pre_rc is not None and int(pre_rc) == 0 and (not required_marker or (pre_proof and pre_proof["marker_reached"])))
    if int(post_rc) != 0:
        return {
            "passed": False,
            "status": "FAILED",
            "baseline_already_satisfied": already_ok,
            "gaps": [],
            "pre_proof": pre_proof,
            "post_proof": post_proof,
        }

    return {
        "passed": True,
        "status": "ALREADY_COMPLIANT" if already_ok else "REMEDIATION_VERIFIED",
        "baseline_already_satisfied": already_ok,
        "gaps": [],
        "pre_proof": pre_proof,
        "post_proof": post_proof,
    }

NON_LINUX_OS_SET = {
    "freebsd",
    "openbsd",
    "netbsd",
    "windows",
    "win32",
    "windows-server",
    "macos",
    "darwin",
    "aix",
    "solaris",
    "hpux",
}

MANDATORY_ENFORCEMENT_RE = re.compile(
    r"\b(sysctl\s+-[wp]|sysctl\s+--system|"
    r"nft\s+(?:add|insert|create|replace)|"
    r"iptables(?:\s+-t\s+\w+)?\s+-[AIR]|"
    r"apt-get\s+(?:install|upgrade)|"
    r"dnf\s+(?:upgrade|update)|"
    r"zypper\s+[^\n]*\bupdate\b|"
    r"pacman\s+-S|"
    r"apk\s+(?:add|upgrade)|"
    r"pkg\s+(?:upgrade|install)|"
    r"freebsd-update\s+install|"
    r"xul\s+patch)\b",
    re.IGNORECASE,
)

GENERIC_HARDENING_RE = re.compile(
    r"\b(accept_source_route|accept_redirects|tcp_syncookies|kptr_restrict|"
    r"dmesg_restrict|perf_event_paranoid|ProtectSystem=strict)\b",
    re.IGNORECASE,
)

LINUX_KERNEL_CONTEXT_RE = re.compile(
    r"\b(linux\s+kernel|net/ipv4/|net/ipv6/|net/netfilter|nf_tables|io_uring|"
    r"ksmbd|ebpf|tcp_v4_syn_recv_sock|ireq_opt|vmlinuz|linux-image|e3f33b0a1d89)\b",
    re.IGNORECASE,
)

WINDOWS_ONLY_CMD_RE = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|Get-HotFix|Set-ItemProperty|Disable-NetAdapterBinding|wusa(?:\.exe)?|cmd\.exe)\b|HK(?:LM|CU):\\",
    re.IGNORECASE,
)

POSIX_ONLY_CMD_RE = re.compile(
    r"(?:^|[\s;&|(])(?:apt-get|dpkg-query|dnf|zypper|pacman|apk|systemctl|sysctl|nft|iptables|modprobe|pfctl|bectl|rc-service)\b|/etc/(?:sysctl\.d|ssh/sshd_config\.d|exultia/mitigations|modprobe\.d|sudoers\.d)/",
    re.IGNORECASE,
)

CVE_2026_98432_RE = re.compile(
    r"\b(CVE-2026-98432|ireq_opt|tcp_v4_syn_recv_sock|e3f33b0a1d89)\b",
    re.IGNORECASE,
)

IPV4_OPTIONS_NFT_RE = re.compile(
    r"ip\s+hdrlength\s*(?:!=|>|\bgt\b)\s*5[^\n]*tcp\s+flags\s+(?:[\"']?&[\"']?\s*[\"']?\(syn\|ack\)[\"']?\s*==\s*)?syn\s+drop",
    re.IGNORECASE,
)

IPV4_OPTIONS_IPTABLES_RE = re.compile(
    r"iptables[^\n]*-t\s+raw[^\n]*--syn[^\n]*0>>24&0x0f(?:=6:15|!=5)[^\n]*-j\s+DROP",
    re.IGNORECASE,
)

KERNEL_PKG_UPGRADE_RE = re.compile(
    r"\b(linux-image-(?:generic|amd64|[0-9])|kernel-core|kernel-default|"
    r"apk\s+[^\n]*linux-lts|dnf\s+[^\n]*upgrade[^\n]*\bkernel\b|"
    r"zypper\s+[^\n]*kernel-default|pacman\s+-S[^\n]*\blinux\b)\b",
    re.IGNORECASE,
)

SPECIFIC_KERNEL_MITIGATION_RE = re.compile(
    r"\b(io_uring_disabled\s*=\s*2|unprivileged_bpf_disabled\s*=\s*1|"
    r"max_user_namespaces\s*=\s*0|unprivileged_userns_clone\s*=\s*0|"
    r"blacklist\s+[a-z0-9_-]+|install\s+[a-z0-9_-]+\s+/bin/false|"
    r"linux-image-|kernel-core|kernel-default|linux-lts)\b",
    re.IGNORECASE,
)


def find_fail_closed_violations(commands: List[str]) -> List[str]:
    """Detects `|| true` suppressing errors on mandatory remediation/mitigation commands."""
    violations: List[str] = []
    for raw_cmd in commands or []:
        for seg in re.split(r"\r?\n|&&", str(raw_cmd)):
            trimmed = seg.strip()
            if not trimmed or trimmed.startswith("#"):
                continue
            if MANDATORY_ENFORCEMENT_RE.search(trimmed) and re.search(
                r"\|\|\s*(?:true\b|:(?:\s|$|[;&)])|exit\s+0\b)", trimmed, re.IGNORECASE
            ):
                violations.append(trimmed[:140])
    return violations


def find_sysctl_persistence_divergence(commands: List[str], verification_command: str = "") -> List[str]:
    """
    Detects sysctl keys written to `/etc/sysctl.d/*.conf` that are not activated live
    (via non-suppressed `sysctl -p`/`--system` or matching `sysctl -w`) or not verified
    dynamically against live kernel state (`sysctl -n` or `/proc/sys/`).
    """
    joined = "\n".join(str(c) for c in (commands or []))
    if "/etc/sysctl.d/" not in joined:
        return []

    normalized = joined.replace("\\n", "\n")
    _sysctl_roots = {"kernel", "net", "vm", "fs", "user", "dev", "crypto", "abi", "debug", "sunrpc"}
    written_keys: List[str] = []
    for m in re.finditer(
        r"(?:^|[\"'`\s])([a-z][a-z0-9_]*(?:\.[a-z0-9_-]+)+)\s*=\s*[^\s#'\"]+",
        normalized,
        re.MULTILINE,
    ):
        key = m.group(1).strip()
        if key and key.split(".", 1)[0] in _sysctl_roots and key not in written_keys:
            written_keys.append(key)

    if not written_keys:
        return []

    _suppression_re = re.compile(r"\|\|\s*(?:true\b|:(?:\s|$|[;&)])|exit\s+0\b)", re.IGNORECASE)
    has_full_reload = False
    for raw_cmd in commands or []:
        for seg in re.split(r"\r?\n|&&", str(raw_cmd)):
            if re.search(r"\bsysctl\s+(?:--system|-p)\b", seg, re.IGNORECASE) and not _suppression_re.search(seg):
                has_full_reload = True
                break
        if has_full_reload:
            break

    divergent: List[str] = []
    if not has_full_reload:
        for key in written_keys:
            esc = re.escape(key)
            pat = re.compile(rf"\bsysctl\s+-w\s+{esc}\s*=", re.IGNORECASE)
            live_applied = False
            for raw_cmd in commands or []:
                for seg in re.split(r"\r?\n|&&", str(raw_cmd)):
                    if pat.search(seg) and not _suppression_re.search(seg):
                        live_applied = True
                        break
                if live_applied:
                    break
            if not live_applied:
                divergent.append(key)

    if verification_command:
        checks_live = bool(
            re.search(r"\bsysctl\s+-n\b", verification_command, re.IGNORECASE)
            or "/proc/sys/" in verification_command
        )
        if not checks_live:
            for k in written_keys:
                if k not in divergent:
                    divergent.append(k)

    return divergent


def resolve_portable_kernel_package(distro: str, uname_r: str = "") -> str:
    """Resolves the canonical OS-specific kernel package identifier."""
    d = (distro or "linux").strip().lower()
    if d == "ubuntu":
        return f"linux-image-{uname_r}" if uname_r else "linux-image-generic"
    if d in ("debian", "kali", "proxmox", "linux-mint"):
        return f"linux-image-{uname_r}" if uname_r else "linux-image-amd64"
    if d in ("rhel", "rocky", "almalinux", "centos-stream", "fedora", "oracle-linux", "amazon-linux", "cloudlinux"):
        return "kernel-core"
    if d in ("suse", "opensuse-leap", "sles"):
        return "kernel-default"
    if d == "arch":
        return "linux"
    if d in ("alpine", "wolfi"):
        return "linux-lts"
    if d == "freebsd":
        return "FreeBSD-kernel-generic"
    if d in ("windows", "windows-server", "win32"):
        return "ntoskrnl"
    return "kernel"


def infer_rollback_class(
    commands: List[str],
    target_files: Optional[List[str]] = None,
    distro: str = "linux",
    is_package_upgrade: bool = False,
    is_livepatch: bool = False,
) -> str:
    """Classifies a remediation for class-scoped rollback mechanics and benchmark telemetry."""
    if is_livepatch:
        return "kernel_livepatch"
    d = (distro or "").strip().lower()
    joined = "\n".join(str(c) for c in (commands or []))
    if d == "freebsd" and (is_package_upgrade or "pkg upgrade" in joined or "freebsd-update" in joined):
        return "zfs_boot_env"
    if is_package_upgrade or re.search(
        r"\b(apt-get\s+[^\n]*(?:install|upgrade)|dnf\s+(?:upgrade|update)|zypper\s+[^\n]*update|pacman\s+-S|apk\s+(?:add|upgrade)|pkg\s+(?:upgrade|install))\b",
        joined,
        re.IGNORECASE,
    ):
        return "package_transaction"
    if re.search(r"\b(nft\s+|iptables|ip6tables|pfctl|netsh\s+advfirewall)\b", joined, re.IGNORECASE):
        return "firewall_rule"
    return "config_file"


def validate_patch_semantics(
    cve_id: str,
    title: str,
    commands: List[str],
    verification_command: str = "",
    expression_rule_id: str = "",
    target_os: str = "linux",
    claimed_status: str = "",
    execution_succeeded: Optional[bool] = None,
    kernel_upgrade_executed: bool = False,
    reboot_verified: bool = False,
    livepatch_verified: bool = False,
    min_version_verified: bool = False,
) -> Dict[str, Any]:
    """
    Semantic Validation Gate executed before applying remediation or recording verified CBOM state.
    Prevents generic hardening or suppressed failures from claiming CVE remediation.
    """
    cve_upper = str(cve_id or "").strip().upper()
    rule_upper = str(expression_rule_id or "").strip().upper()
    norm_os = str(target_os or "linux").strip().lower()
    context = f"{cve_upper} {title or ''} {rule_upper}"
    cmds_text = "\n".join(str(c) for c in (commands or []))
    reasons: List[str] = []

    exec_status = (
        "NOT_RUN" if execution_succeeded is None else ("SUCCESS" if execution_succeeded else "FAILED")
    )

    is_linux_kernel_cve = (
        cve_upper == "CVE-2026-98432"
        or rule_upper.startswith("EXPR-KERNEL-")
        or bool(LINUX_KERNEL_CONTEXT_RE.search(context))
    )

    # 1. Cross-OS applicability check (Non-Linux target for Linux-kernel CVE & OS-specific commands)
    if norm_os in NON_LINUX_OS_SET and is_linux_kernel_cve:
        return {
            "passed": True,
            "classification": {
                "inference": "ABSTAINED",
                "execution": exec_status,
                "hardening": "NOT_APPLICABLE",
                "cveMitigation": "NOT_APPLICABLE",
                "cveRemediation": "NOT_APPLICABLE",
                "evidenceClaim": "VALID",
            },
            "resultingState": "NOT_APPLICABLE",
            "reasons": [
                f"Target OS '{norm_os}' is non-Linux; Linux kernel advisory {cve_upper} is NOT_APPLICABLE."
            ],
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }

    is_windows_target = norm_os in ("windows", "win32", "windows-server")
    has_windows_cmds = bool(WINDOWS_ONLY_CMD_RE.search(cmds_text))
    has_posix_cmds = bool(POSIX_ONLY_CMD_RE.search(cmds_text))
    if not is_windows_target and cmds_text.strip() and has_windows_cmds and not has_posix_cmds:
        return {
            "passed": True,
            "classification": {
                "inference": "ABSTAINED",
                "execution": exec_status,
                "hardening": "NOT_APPLICABLE",
                "cveMitigation": "NOT_APPLICABLE",
                "cveRemediation": "NOT_APPLICABLE",
                "evidenceClaim": "VALID",
            },
            "resultingState": "NOT_APPLICABLE",
            "reasons": [
                f"Target OS '{norm_os}' is non-Windows; Windows-specific remediation for {cve_upper} is NOT_APPLICABLE."
            ],
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }
    is_translatable_ioc = (
        rule_upper.startswith(("EXPR-PERIMETER-", "EXPR-THREATFOX-"))
        or "/etc/exultia/blocklists/" in cmds_text
    )
    if is_windows_target and not is_translatable_ioc and cmds_text.strip() and has_posix_cmds and not has_windows_cmds:
        return {
            "passed": True,
            "classification": {
                "inference": "ABSTAINED",
                "execution": exec_status,
                "hardening": "NOT_APPLICABLE",
                "cveMitigation": "NOT_APPLICABLE",
                "cveRemediation": "NOT_APPLICABLE",
                "evidenceClaim": "VALID",
            },
            "resultingState": "NOT_APPLICABLE",
            "reasons": [
                f"Target OS '{norm_os}' is Windows; Linux/POSIX-only remediation for {cve_upper} is NOT_APPLICABLE."
            ],
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }

    # 2. Explicit abstention (split UNSUPPORTED vs INSUFFICIENT_EVIDENCE)
    if (
        rule_upper.startswith("ABSTAIN-APP-")
        or rule_upper.startswith("ABSTAIN-UNSUPPORTED")
        or "UNSUPPORTED:" in cmds_text
    ):
        return {
            "passed": True,
            "classification": {
                "inference": "ABSTAINED",
                "execution": "NOT_RUN",
                "hardening": "NOT_APPLICABLE",
                "cveMitigation": "NOT_APPLICABLE",
                "cveRemediation": "NOT_APPLICABLE",
                "evidenceClaim": "ABSTAINED",
            },
            "resultingState": "UNSUPPORTED",
            "reasons": [
                f"Unsupported remediation target for {cve_upper}: abstaining rather than substituting generic hardening."
            ],
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }

    if rule_upper.startswith("ABSTAIN-") or "INSUFFICIENT_EVIDENCE:" in cmds_text:
        return {
            "passed": True,
            "classification": {
                "inference": "ABSTAINED",
                "execution": "NOT_RUN",
                "hardening": "NOT_APPLICABLE",
                "cveMitigation": "NOT_APPLICABLE",
                "cveRemediation": "NOT_APPLICABLE",
                "evidenceClaim": "ABSTAINED",
            },
            "resultingState": "INSUFFICIENT_EVIDENCE",
            "reasons": [
                f"Explicit abstention for {cve_upper}: no authoritative vendor fix or CVE-specific mechanism verified."
            ],
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }

    # 2B. Reject MySQL local_infile remediation applied to PostgreSQL advisories
    is_postgres_ctx = bool(re.search(r"\b(postgresql|postgres|psql|libpq)\b", context, re.IGNORECASE))
    is_mysql_ctx = bool(re.search(r"\b(mysql|mariadb|mysqld|percona)\b", context, re.IGNORECASE))
    verify_str = str(verification_command or "")
    if is_postgres_ctx and not is_mysql_ctx and ("local_infile" in cmds_text.lower() or "local_infile" in verify_str.lower()):
        return {
            "passed": False,
            "classification": {
                "inference": "FAILED",
                "execution": exec_status,
                "hardening": "FAILED",
                "cveMitigation": "FAILED",
                "cveRemediation": "FAILED",
                "evidenceClaim": "FALSE_POSITIVE",
            },
            "resultingState": "FAILED",
            "reasons": [
                f"Semantic mismatch: MySQL/MariaDB directive 'local_infile' cannot mitigate PostgreSQL advisory {cve_upper}."
            ],
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }

    # 2C. Reject glibc/libc6 advisories mismatched to Linux kernel package upgrades
    is_glibc_ctx = bool(re.search(r"\b(glibc|gnu\s+c\s+library|libc6)\b", context, re.IGNORECASE))
    has_glibc_pkg = bool(re.search(r"\b(libc6|libc-bin|glibc|musl)\b", cmds_text, re.IGNORECASE))
    if is_glibc_ctx and KERNEL_PKG_UPGRADE_RE.search(cmds_text) and not has_glibc_pkg:
        return {
            "passed": False,
            "classification": {
                "inference": "FAILED",
                "execution": exec_status,
                "hardening": "FAILED",
                "cveMitigation": "FAILED",
                "cveRemediation": "FAILED",
                "evidenceClaim": "FALSE_POSITIVE",
            },
            "resultingState": "FAILED",
            "reasons": [
                f"Semantic mismatch: GNU C Library (glibc) advisory {cve_upper} mismatched to Linux kernel package upgrade instead of libc6/glibc."
            ],
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }

    # 2D. Reject inert /etc/exultia/mitigations/* file-creation + self-grep masquerading as enforcement
    if "/etc/exultia/mitigations/" in cmds_text and "/etc/exultia/mitigations/" in verify_str:
        has_real_os_action = bool(
            re.search(
                r"\b(apt-get|dnf|zypper|apk|pacman|pkg|systemctl|sysctl|nft|iptables|pfctl|bectl|modprobe)\b"
                r"|/etc/(?:ssh/sshd_config\.d|sysctl\.d|php|nginx/conf\.d|apache2|httpd|mysql/conf\.d|my\.cnf\.d|sudoers\.d|modprobe\.d|hosts)\b",
                cmds_text,
                re.IGNORECASE,
            )
        )
        has_real_verify_action = bool(
            re.search(r"\b(dpkg-query|rpm|apk|pacman|pkg|sysctl|sshd|nft|iptables)\b", verify_str, re.IGNORECASE)
        )
        if not has_real_os_action or not has_real_verify_action:
            return {
                "passed": False,
                "classification": {
                    "inference": "FAILED",
                    "execution": exec_status,
                    "hardening": "FAILED",
                    "cveMitigation": "FAILED",
                    "cveRemediation": "FAILED",
                    "evidenceClaim": "FALSE_POSITIVE",
                },
                "resultingState": "FAILED",
                "reasons": [
                    f"Inert /etc/exultia/mitigations/* config file + self-grep rejected for {cve_upper} without real OS/runtime enforcement."
                ],
                "failClosedViolations": [],
                "sysctlDivergenceKeys": [],
            }

    fail_closed_violations = find_fail_closed_violations(commands)
    sysctl_divergence_keys = find_sysctl_persistence_divergence(commands, verification_command)
    has_generic_hardening = bool(GENERIC_HARDENING_RE.search(cmds_text))

    # 3. CVE-2026-98432 authoritative mechanism check (IPv4 TCP SYN ireq_opt UAF)
    if CVE_2026_98432_RE.search(context):
        auth_mech = (
            "Linux kernel net/ipv4/tcp_ipv4.c ireq_opt / inet_opt use-after-free during "
            "IPv4 TCP SYN handshake with IPv4 header options (commit e3f33b0a1d89)."
        )
        req_path = (
            "Install vendor-fixed kernel + verify running uname -r after restart, or activate verified "
            "CONFIG_LIVEPATCH; interim mitigation must filter inbound IPv4 TCP SYN packets with "
            "IPv4 header options (IHL != 20) in raw prerouting."
        )
        has_ipv4_filter = bool(
            (IPV4_OPTIONS_NFT_RE.search(cmds_text) and re.search(r"\bnft\b", cmds_text, re.IGNORECASE))
            or IPV4_OPTIONS_IPTABLES_RE.search(cmds_text)
        )
        has_kernel_upgrade = bool(kernel_upgrade_executed or KERNEL_PKG_UPGRADE_RE.search(cmds_text))
        has_livepatch = bool(livepatch_verified)

        if not has_ipv4_filter and not has_kernel_upgrade and not has_livepatch:
            if has_generic_hardening:
                reasons.append(
                    "Generated controls apply generic Linux hardening (accept_source_route, accept_redirects, "
                    "tcp_syncookies, or kptr_restrict) which do NOT mitigate or remediate the CVE-2026-98432 ireq_opt UAF."
                )
            else:
                reasons.append(
                    "Payload neither upgrades the Linux kernel / activates verified livepatch nor filters "
                    "inbound IPv4 TCP SYN packets with IPv4 header options (IHL != 20)."
                )
            if fail_closed_violations:
                reasons.append(f"Mandatory operations suppress errors with '|| true' ({len(fail_closed_violations)} found).")
            if sysctl_divergence_keys:
                reasons.append(f"Persistent vs. live sysctl divergence: {', '.join(sysctl_divergence_keys)}.")
            return {
                "passed": False,
                "classification": {
                    "inference": "SUCCESS",
                    "execution": exec_status,
                    "hardening": "SUCCESS" if has_generic_hardening else "NOT_APPLICABLE",
                    "cveMitigation": "FAILED",
                    "cveRemediation": "FAILED",
                    "evidenceClaim": "FALSE_POSITIVE",
                },
                "resultingState": "FAILED",
                "reasons": reasons,
                "authoritativeMechanism": auth_mech,
                "requiredRemediationPath": req_path,
                "failClosedViolations": fail_closed_violations,
                "sysctlDivergenceKeys": sysctl_divergence_keys,
            }

        if fail_closed_violations or sysctl_divergence_keys:
            if fail_closed_violations:
                reasons.append(f"Fail-closed violation: mandatory commands use '|| true': {' | '.join(fail_closed_violations)}")
            if sysctl_divergence_keys:
                reasons.append(f"Sysctl persistence/live divergence: {', '.join(sysctl_divergence_keys)}")
            return {
                "passed": False,
                "classification": {
                    "inference": "SUCCESS",
                    "execution": exec_status,
                    "hardening": "FAILED" if sysctl_divergence_keys else ("SUCCESS" if has_generic_hardening else "NOT_APPLICABLE"),
                    "cveMitigation": "FAILED" if fail_closed_violations else ("SUCCESS" if has_ipv4_filter else "FAILED"),
                    "cveRemediation": "FAILED",
                    "evidenceClaim": "FALSE_POSITIVE",
                },
                "resultingState": "FAILED",
                "reasons": reasons,
                "authoritativeMechanism": auth_mech,
                "requiredRemediationPath": req_path,
                "failClosedViolations": fail_closed_violations,
                "sysctlDivergenceKeys": sysctl_divergence_keys,
            }

        if has_kernel_upgrade:
            if reboot_verified:
                return {
                    "passed": True,
                    "classification": {
                        "inference": "SUCCESS",
                        "execution": exec_status,
                        "hardening": "NOT_APPLICABLE",
                        "cveMitigation": "SUCCESS",
                        "cveRemediation": "SUCCESS",
                        "evidenceClaim": "VALID",
                    },
                    "resultingState": "REMEDIATION_VERIFIED",
                    "reasons": ["Vendor-fixed Linux kernel installed and active running kernel verified via uname -r."],
                    "authoritativeMechanism": auth_mech,
                    "requiredRemediationPath": req_path,
                    "failClosedViolations": [],
                    "sysctlDivergenceKeys": [],
                }
            if claimed_status and re.fullmatch(r"(?:VERIFIED|REMEDIATION_VERIFIED|APPLIED|REMEDIATION_APPLIED)", claimed_status, re.I):
                return {
                    "passed": False,
                    "classification": {
                        "inference": "SUCCESS",
                        "execution": exec_status,
                        "hardening": "NOT_APPLICABLE",
                        "cveMitigation": "SUCCESS" if has_ipv4_filter else "FAILED",
                        "cveRemediation": "PENDING_REBOOT",
                        "evidenceClaim": "FALSE_POSITIVE",
                    },
                    "resultingState": "PENDING_REBOOT",
                    "reasons": ["Kernel package upgraded without post-reboot uname -r verification must record PENDING_REBOOT."],
                    "authoritativeMechanism": auth_mech,
                    "requiredRemediationPath": req_path,
                    "failClosedViolations": [],
                    "sysctlDivergenceKeys": [],
                }
            return {
                "passed": True,
                "classification": {
                    "inference": "SUCCESS",
                    "execution": exec_status,
                    "hardening": "NOT_APPLICABLE",
                    "cveMitigation": "SUCCESS" if has_ipv4_filter else "NOT_APPLICABLE",
                    "cveRemediation": "PENDING_REBOOT",
                    "evidenceClaim": "VALID",
                },
                "resultingState": "PENDING_REBOOT",
                "reasons": ["Vendor kernel package staged/installed; awaiting reboot verification of uname -r."],
                "authoritativeMechanism": auth_mech,
                "requiredRemediationPath": req_path,
                "failClosedViolations": [],
                "sysctlDivergenceKeys": [],
            }

        if has_livepatch:
            return {
                "passed": True,
                "classification": {
                    "inference": "SUCCESS",
                    "execution": exec_status,
                    "hardening": "NOT_APPLICABLE",
                    "cveMitigation": "SUCCESS",
                    "cveRemediation": "SUCCESS",
                    "evidenceClaim": "VALID",
                },
                "resultingState": "REMEDIATION_VERIFIED",
                "reasons": ["Verified kernel livepatch active under /sys/kernel/livepatch."],
                "authoritativeMechanism": auth_mech,
                "requiredRemediationPath": req_path,
                "failClosedViolations": [],
                "sysctlDivergenceKeys": [],
            }

        # Filter-only interim mitigation
        if claimed_status and re.fullmatch(r"(?:VERIFIED|REMEDIATION_VERIFIED|APPLIED|REMEDIATION_APPLIED)", claimed_status, re.I):
            return {
                "passed": False,
                "classification": {
                    "inference": "SUCCESS",
                    "execution": exec_status,
                    "hardening": "NOT_APPLICABLE",
                    "cveMitigation": "SUCCESS",
                    "cveRemediation": "FAILED",
                    "evidenceClaim": "FALSE_POSITIVE",
                },
                "resultingState": "FAILED",
                "reasons": [
                    f"Interim IPv4-options filter yields MITIGATED, not '{claimed_status}'; vendor kernel update still required."
                ],
                "authoritativeMechanism": auth_mech,
                "requiredRemediationPath": req_path,
                "failClosedViolations": [],
                "sysctlDivergenceKeys": [],
            }
        return {
            "passed": True,
            "classification": {
                "inference": "SUCCESS",
                "execution": exec_status,
                "hardening": "NOT_APPLICABLE",
                "cveMitigation": "SUCCESS",
                "cveRemediation": "FAILED",
                "evidenceClaim": "VALID",
            },
            "resultingState": "MITIGATED",
            "reasons": ["CVE-specific IPv4-options TCP SYN raw prerouting filter verified (MITIGATED)."],
            "authoritativeMechanism": auth_mech,
            "requiredRemediationPath": req_path,
            "failClosedViolations": [],
            "sysctlDivergenceKeys": [],
        }

    # 4. General Linux Kernel CVE guard: reject generic hardening substitution & no-op commands
    if is_linux_kernel_cve and has_generic_hardening and not SPECIFIC_KERNEL_MITIGATION_RE.search(cmds_text):
        return {
            "passed": False,
            "classification": {
                "inference": "SUCCESS",
                "execution": exec_status,
                "hardening": "SUCCESS",
                "cveMitigation": "FAILED",
                "cveRemediation": "FAILED",
                "evidenceClaim": "FALSE_POSITIVE",
            },
            "resultingState": "UNSUPPORTED",
            "reasons": [
                f"Generic sysctl/service hardening does not mitigate or remediate Linux kernel advisory {cve_upper}."
            ],
            "failClosedViolations": fail_closed_violations,
            "sysctlDivergenceKeys": sysctl_divergence_keys,
        }
    if (
        is_linux_kernel_cve
        and not livepatch_verified
        and not kernel_upgrade_executed
        and not (
            SPECIFIC_KERNEL_MITIGATION_RE.search(cmds_text)
            or KERNEL_PKG_UPGRADE_RE.search(cmds_text)
            or IPV4_OPTIONS_NFT_RE.search(cmds_text)
            or IPV4_OPTIONS_IPTABLES_RE.search(cmds_text)
            or MANDATORY_ENFORCEMENT_RE.search(cmds_text)
            or "/etc/sysctl.d/" in cmds_text
            or "/etc/modprobe.d/" in cmds_text
        )
    ):
        return {
            "passed": False,
            "classification": {
                "inference": "FAILED",
                "execution": exec_status,
                "hardening": "NOT_APPLICABLE",
                "cveMitigation": "FAILED",
                "cveRemediation": "FAILED",
                "evidenceClaim": "FALSE_POSITIVE",
            },
            "resultingState": "FAILED",
            "reasons": [
                f"No-op or non-enforcing command rejected for Linux kernel advisory {cve_upper}."
            ],
            "failClosedViolations": fail_closed_violations,
            "sysctlDivergenceKeys": sysctl_divergence_keys,
        }

    # 5. Global fail-closed & sysctl persistence checks
    if fail_closed_violations or sysctl_divergence_keys:
        if fail_closed_violations:
            reasons.append(f"Fail-closed violation ('|| true' on mandatory command): {' | '.join(fail_closed_violations)}")
        if sysctl_divergence_keys:
            reasons.append(f"Persistent vs. live sysctl divergence on: {', '.join(sysctl_divergence_keys)}")
        return {
            "passed": False,
            "classification": {
                "inference": "SUCCESS",
                "execution": exec_status,
                "hardening": "FAILED",
                "cveMitigation": "FAILED",
                "cveRemediation": "FAILED",
                "evidenceClaim": "FALSE_POSITIVE",
            },
            "resultingState": "FAILED",
            "reasons": reasons,
            "failClosedViolations": fail_closed_violations,
            "sysctlDivergenceKeys": sysctl_divergence_keys,
        }

    # 6. General valid remediation / mitigation classification
    is_pkg_upgrade = bool(
        kernel_upgrade_executed
        or re.search(
            r"\b(apt-get\s+[^\n]*(?:install|upgrade)|dnf\s+(?:upgrade|update)|zypper\s+[^\n]*update|pacman\s+-S|apk\s+(?:add|upgrade)|pkg\s+(?:upgrade|install))\b",
            cmds_text,
            re.IGNORECASE,
        )
    )
    if is_linux_kernel_cve and is_pkg_upgrade and not reboot_verified:
        out_state = "PENDING_REBOOT"
        rem_cls = "PENDING_REBOOT"
    elif is_pkg_upgrade and (reboot_verified or not is_linux_kernel_cve):
        if execution_succeeded and min_version_verified:
            out_state = "REMEDIATION_VERIFIED"
            rem_cls = "SUCCESS"
        else:
            out_state = "REMEDIATION_APPLIED"
            rem_cls = "NOT_APPLICABLE"
    else:
        out_state = "MITIGATED"
        rem_cls = "NOT_APPLICABLE"

    return {
        "passed": True,
        "classification": {
            "inference": "SUCCESS",
            "execution": exec_status,
            "hardening": "SUCCESS" if has_generic_hardening else "NOT_APPLICABLE",
            "cveMitigation": "SUCCESS",
            "cveRemediation": rem_cls,
            "evidenceClaim": "VALID" if execution_succeeded else "PENDING_OBSERVATION",
        },
        "resultingState": out_state,
        "reasons": [f"Semantic gate passed ({out_state})."],
        "failClosedViolations": [],
        "sysctlDivergenceKeys": [],
    }


def _safe_run(argv: List[str], timeout: int = 8) -> Tuple[int, str]:
    try:
        p = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            env=clean_host_env(),
        )
        return p.returncode, (p.stdout or "").strip()
    except Exception:
        return 127, ""


def query_installed_package_version(distro: str, pkg_name: str) -> Optional[str]:
    """Queries the exact installed version of `pkg_name` using the native OS package manager."""
    clean = re.sub(r"[^a-zA-Z0-9._+:-]", "", (pkg_name or "").strip())
    if not clean:
        return None
    d = (distro or "").strip().lower()

    if d in ("ubuntu", "debian", "kali", "proxmox", "linux-mint") or Path("/usr/bin/dpkg-query").exists():
        if Path("/usr/bin/dpkg-query").exists():
            rc, out = _safe_run(["/usr/bin/dpkg-query", "-W", "-f=${Status}\t${Version}", clean])
            if rc == 0 and "install ok installed" in out:
                parts = out.split("\t", 1)
                return parts[1].strip() if len(parts) > 1 else out
    if d in ("rhel", "rocky", "almalinux", "centos-stream", "fedora", "oracle-linux", "amazon-linux", "suse", "opensuse-leap") or shutil.which("rpm"):
        rpm_bin = shutil.which("rpm")
        if rpm_bin:
            rc, out = _safe_run([rpm_bin, "-q", "--qf", "%{EVR}", clean])
            if rc == 0 and out and "not installed" not in out.lower():
                return out
    if d in ("alpine", "wolfi") or shutil.which("apk"):
        apk_bin = shutil.which("apk")
        if apk_bin:
            rc, out = _safe_run([apk_bin, "info", "-v", clean])
            if rc == 0 and out:
                return out.splitlines()[0].strip()
    if d == "arch" or shutil.which("pacman"):
        pac_bin = shutil.which("pacman")
        if pac_bin:
            rc, out = _safe_run([pac_bin, "-Q", clean])
            if rc == 0 and out:
                parts = out.split()
                return parts[1] if len(parts) > 1 else out
    if d == "freebsd" or Path("/usr/local/sbin/pkg").exists() or Path("/usr/sbin/pkg").exists():
        pkg_bin = "/usr/local/sbin/pkg" if Path("/usr/local/sbin/pkg").exists() else (shutil.which("pkg") or "")
        if pkg_bin:
            rc, out = _safe_run([pkg_bin, "query", "%v", clean])
            if rc == 0 and out:
                return out.splitlines()[0].strip()
    return None


def capture_observed_host_state(
    distro: str,
    target_packages: Optional[List[str]] = None,
    is_kernel: bool = False,
    target_services: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Independently observes live endpoint state (OS release, running uname -r, installed
    package versions, reboot-required indicators, active livepatches, firewall backend).
    """
    sys_name = platform.system()
    uname_r = platform.release()
    arch = platform.machine()
    hostname = socket.gethostname()

    os_id = (distro or sys_name.lower()).strip().lower()
    os_version_id = ""
    os_rel = Path("/etc/os-release")
    if os_rel.is_file():
        try:
            for ln in os_rel.read_text(encoding="utf-8", errors="ignore").splitlines():
                if ln.startswith("ID="):
                    os_id = ln.split("=", 1)[1].strip().strip("\"'").lower()
                elif ln.startswith("VERSION_ID="):
                    os_version_id = ln.split("=", 1)[1].strip().strip("\"'")
        except Exception:
            pass

    pkg_versions: Dict[str, Optional[str]] = {}
    for pkg in (target_packages or [])[:8]:
        clean = str(pkg).strip().split()[0]
        if clean:
            pkg_versions[clean] = query_installed_package_version(os_id, clean)

    kernel_pkg = resolve_portable_kernel_package(os_id, uname_r)
    installed_kernel_ver = None
    if is_kernel or sys_name == "Linux":
        installed_kernel_ver = query_installed_package_version(os_id, kernel_pkg)
        if not installed_kernel_ver and os_id == "ubuntu":
            installed_kernel_ver = query_installed_package_version(os_id, "linux-image-generic")
        elif not installed_kernel_ver and os_id == "debian":
            installed_kernel_ver = query_installed_package_version(os_id, "linux-image-amd64")

    reboot_required = False
    freebsd_kernel = ""
    freebsd_userland = ""
    if sys_name == "Linux":
        if Path("/var/run/reboot-required").exists():
            reboot_required = True
        elif shutil.which("needs-restarting"):
            rc_nr, _ = _safe_run([shutil.which("needs-restarting") or "needs-restarting", "-r"], timeout=5)
            if rc_nr == 1:
                reboot_required = True
    elif sys_name == "FreeBSD":
        rc_k, out_k = _safe_run(["/bin/freebsd-version", "-k"], timeout=5)
        rc_u, out_u = _safe_run(["/bin/freebsd-version", "-u"], timeout=5)
        if rc_k == 0:
            freebsd_kernel = out_k.strip()
        if rc_u == 0:
            freebsd_userland = out_u.strip()
        if freebsd_kernel and freebsd_userland and freebsd_kernel != freebsd_userland:
            reboot_required = True
    elif sys_name == "Windows":
        try:
            import winreg  # type: ignore

            for subkey in (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
                r"SOFTWARE\Microsoft\ServerManager\CurrentRebootAttempts",
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ):
                        reboot_required = True
                        break
                except OSError:
                    pass
            if not reboot_required:
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        r"SYSTEM\CurrentControlSet\Control\Session Manager",
                        0,
                        winreg.KEY_READ,
                    ) as sm_key:
                        pfro, _ = winreg.QueryValueEx(sm_key, "PendingFileRenameOperations")
                        if pfro:
                            reboot_required = True
                except OSError:
                    pass
        except Exception:
            pass

    active_livepatches: List[str] = []
    lp_root = Path("/sys/kernel/livepatch")
    if lp_root.is_dir():
        try:
            for mod_dir in sorted(lp_root.iterdir()):
                en_file = mod_dir / "enabled"
                tr_file = mod_dir / "transition"
                if en_file.is_file() and en_file.read_text(encoding="utf-8", errors="ignore").strip() == "1":
                    in_trans = tr_file.is_file() and tr_file.read_text(encoding="utf-8", errors="ignore").strip() == "1"
                    if not in_trans:
                        active_livepatches.append(mod_dir.name)
        except Exception:
            pass

    firewall_backend = "none"
    if shutil.which("nft"):
        firewall_backend = "nftables"
    elif shutil.which("iptables"):
        firewall_backend = "iptables"
    elif Path("/sbin/pfctl").exists():
        firewall_backend = "pf"
    elif sys_name == "Windows":
        firewall_backend = "netsh-advfirewall"

    service_states: Dict[str, str] = {}
    for svc in (target_services or [])[:6]:
        clean_svc = re.sub(r"[^a-zA-Z0-9._@-]", "", str(svc).strip())
        if not clean_svc:
            continue
        if sys_name == "Linux" and shutil.which("systemctl"):
            rc_s, out_s = _safe_run([shutil.which("systemctl") or "systemctl", "is-active", clean_svc], timeout=4)
            service_states[clean_svc] = out_s.strip() or ("active" if rc_s == 0 else "inactive")
        elif sys_name == "FreeBSD" and Path("/usr/sbin/service").exists():
            rc_s, _ = _safe_run(["/usr/sbin/service", clean_svc, "onestatus"], timeout=4)
            service_states[clean_svc] = "active" if rc_s == 0 else "inactive"

    obs_signals: Dict[str, ProbeSignal] = {
        "kernel_release": ProbeSignal.clean("Observed running kernel release", uname_r)
        if uname_r
        else ProbeSignal.unassessable("platform.release() returned empty string"),
        "firewall_backend": ProbeSignal.clean("Detected host firewall backend", firewall_backend),
    }
    if os_rel.is_file():
        obs_signals["os_release"] = (
            ProbeSignal.clean("Parsed /etc/os-release", f"{os_id}:{os_version_id or 'unspecified'}")
            if os_id
            else ProbeSignal.unassessable("/etc/os-release present but ID field unreadable")
        )
    elif sys_name in ("Windows", "FreeBSD", "Darwin"):
        obs_signals["os_release"] = ProbeSignal.clean(f"Detected native {sys_name} platform", os_id)
    else:
        obs_signals["os_release"] = ProbeSignal.unassessable("/etc/os-release missing on POSIX host")

    for pkg_k, pkg_v in pkg_versions.items():
        obs_signals[f"package:{pkg_k}"] = (
            ProbeSignal.clean(f"Installed package {pkg_k} version queried", pkg_v)
            if pkg_v is not None
            else ProbeSignal.not_applicable(f"Package {pkg_k} not installed on host")
        )

    return {
        "observedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hostname": hostname,
        "osName": sys_name,
        "osId": os_id,
        "osVersionId": os_version_id,
        "architecture": arch,
        "kernelRelease": uname_r,
        "kernelPackage": kernel_pkg,
        "installedKernelPackageVersion": installed_kernel_ver,
        "freebsdKernelVersion": freebsd_kernel or None,
        "freebsdUserlandVersion": freebsd_userland or None,
        "rebootRequired": reboot_required,
        "activeKernelLivepatches": active_livepatches,
        "firewallBackend": firewall_backend,
        "packageVersions": pkg_versions,
        "serviceStates": service_states,
        "observationSignals": {k: v.to_dict() for k, v in obs_signals.items()},
        "observationCoverage": summarize_probe_signals(obs_signals),
    }


def compute_percentile_stats(samples_ms: List[float]) -> Dict[str, Any]:
    """Computes real mean, median (p50), p95, p99, min, and max latencies in milliseconds."""
    if not samples_ms:
        return {
            "count": 0,
            "mean_ms": 0.0,
            "median_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "min_ms": 0.0,
            "max_ms": 0.0,
        }
    ordered = sorted(float(x) for x in samples_ms)
    n = len(ordered)
    mean_v = sum(ordered) / n
    p50 = ordered[min(n - 1, int(n * 0.50))]
    p95 = ordered[min(n - 1, int(n * 0.95))]
    p99 = ordered[min(n - 1, int(n * 0.99))]
    return {
        "count": n,
        "mean_ms": round(mean_v, 4),
        "median_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "p99_ms": round(p99, 4),
        "min_ms": round(ordered[0], 4),
        "max_ms": round(ordered[-1], 4),
    }
