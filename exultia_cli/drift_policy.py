"""
Exultia Industry-Standard 78-Control Compliance Drift Policy Specification.

Canonical enforcement specification defining:
- Automation levels: AUTO, GATED, REVIEW
- Evaluation states: COMPLIANT, DRIFT, UNKNOWN, NOT_APPLICABLE, REMEDIATED, ROLLBACK_REQUIRED, REVIEW_REQUIRED
- Centrally supplied DriftPolicyInputs (zero hardcoded internal domains/accounts/vendor endpoints)
- All 78 canonical controls (STD-001 through STD-078) across 6 domains
- Exclusion traceability metadata
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional


class AutomationLevel(str, Enum):
    AUTO = "AUTO"
    GATED = "GATED"
    REVIEW = "REVIEW"


class ControlState(str, Enum):
    COMPLIANT = "COMPLIANT"
    DRIFT = "DRIFT"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    REMEDIATED = "REMEDIATED"
    ROLLBACK_REQUIRED = "ROLLBACK_REQUIRED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


class ControlDomain(str, Enum):
    FOUNDATION_PATCHING_MONITORING = "Foundation, Patching, and Monitoring"
    IDENTITY_AUTH_PRIVILEGE = "Identity, Authentication, and Privilege"
    SSH_REMOTE_ACCESS = "SSH and Remote Access"
    FILESYSTEM_PERMISSIONS_PERSISTENCE = "Filesystem, Permissions, and Persistence"
    NETWORK_SERVICE_EXPOSURE = "Network and Service Exposure"
    KERNEL_PLATFORM_CONTAINERS_CRYPTO = "Kernel, Platform, Containers, and Cryptography"


REMEDIATION_STATES: Dict[str, str] = {
    ControlState.COMPLIANT.value: "The drift trigger is false and the required state is verified.",
    ControlState.DRIFT.value: "The trigger is true and remediation is required.",
    ControlState.UNKNOWN.value: "Evidence was incomplete or prerequisites were unavailable; do not treat as compliant.",
    ControlState.NOT_APPLICABLE.value: "The host role/platform makes the control inapplicable and an approved applicability rule records why.",
    ControlState.REMEDIATED.value: "A change was applied and the same control now evaluates COMPLIANT.",
    ControlState.ROLLBACK_REQUIRED.value: "Validation failed after mutation; restore the pre-change state and escalate.",
    ControlState.REVIEW_REQUIRED.value: "A REVIEW control needs owner or exception approval before mutation.",
}

EXCLUSION_TRACEABILITY: List[Dict[str, str]] = [
    {
        "sourceClass": "Internal identities, domains, paths, allowlists, and test mechanisms",
        "treatment": "Replaced by centrally supplied role policy and generic identity/permission controls.",
    },
    {
        "sourceClass": "Internal or product-specific monitoring, backup, endpoint, log-forwarding, antivirus, and identity-provider checks",
        "treatment": "Represented by generic service-health, patch, logging, endpoint-agent, and strong-auth controls.",
    },
    {
        "sourceClass": "Brand- and version-specific checks",
        "treatment": "Replaced by supported-release, approved-version, patch-SLA, and package-integrity controls.",
    },
    {
        "sourceClass": "Observation-only inventories with no approved baseline",
        "treatment": "Omitted as drift controls; collectors may retain them as evidence outside this policy.",
    },
    {
        "sourceClass": "Inactive embedded checks",
        "treatment": "Not adopted. Equivalent generic controls are STD-001, STD-002, and STD-005 where applicable.",
    },
]


@dataclass(frozen=True)
class CanonicalControlSpec:
    control_id: str
    domain: ControlDomain
    title: str
    drift_trigger: str
    required_state: str
    automation_level: AutomationLevel
    canonical_policy_keys: List[str]
    standards: List[str]
    legacy_aliases: List[str] = field(default_factory=list)
    requires_maintenance_window: bool = False
    requires_reboot: bool = False
    requires_owner_gate: bool = False
    protected_services: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.control_id,
            "domain": self.domain.value,
            "title": self.title,
            "driftTrigger": self.drift_trigger,
            "requiredState": self.required_state,
            "automationLevel": self.automation_level.value,
            "canonicalPolicyKeys": list(self.canonical_policy_keys),
            "standards": list(self.standards),
            "legacyAliases": list(self.legacy_aliases),
            "requiresMaintenanceWindow": self.requires_maintenance_window,
            "requiresReboot": self.requires_reboot,
            "requiresOwnerGate": self.requires_owner_gate,
            "protectedServices": list(self.protected_services),
        }


@dataclass
class ReviewRequest:
    control_id: str
    title: str
    required_target_state: str
    evidence: Dict[str, Any]
    detected_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    status: str = "PENDING_OWNER_REVIEW"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "controlId": self.control_id,
            "title": self.title,
            "requiredTargetState": self.required_target_state,
            "evidence": self.evidence,
            "detectedAt": self.detected_at,
            "status": self.status,
        }


@dataclass
class ControlEvaluation:
    control: CanonicalControlSpec
    state: ControlState
    current_value: str
    expected_value: str
    applicability_reason: str = "Applicable to host role and platform"
    automation_level: AutomationLevel = AutomationLevel.GATED
    gate_status: str = "NOT_NEEDED"  # NOT_NEEDED | APPROVED | BLOCKED | REVIEW_ONLY
    message: str = ""
    pre_change_evidence: Dict[str, Any] = field(default_factory=dict)
    post_change_evidence: Dict[str, Any] = field(default_factory=dict)
    modified_paths: List[str] = field(default_factory=list)
    rollback_performed: bool = False
    snapshot_id: Optional[str] = None
    review_request: Optional[ReviewRequest] = None
    evaluated_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "controlId": self.control.control_id,
            "title": self.control.title,
            "domain": self.control.domain.value,
            "automationLevel": self.automation_level.value,
            "state": self.state.value,
            "currentValue": self.current_value,
            "expectedValue": self.expected_value,
            "applicabilityReason": self.applicability_reason,
            "gateStatus": self.gate_status,
            "message": self.message,
            "preChangeEvidence": self.pre_change_evidence,
            "postChangeEvidence": self.post_change_evidence,
            "modifiedPaths": list(self.modified_paths),
            "rollbackPerformed": self.rollback_performed,
            "snapshotId": self.snapshot_id,
            "reviewRequest": self.review_request.to_dict() if self.review_request else None,
            "standards": list(self.control.standards),
            "evaluatedAt": self.evaluated_at,
        }


@dataclass
class DriftPolicyInputs:
    """
    Centrally supplied canonical baseline inputs.
    No adapter may infer internal domains, internal user accounts, or vendor endpoints at runtime.
    """

    host_role: str = "server"
    supported_operating_systems: List[Dict[str, str]] = field(default_factory=list)
    patch_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "security_sla_days": 30,
            "maintenance_windows": [],
            "in_maintenance_window": False,
            "reboot_approved": False,
        }
    )
    approved_agents: Dict[str, Any] = field(
        default_factory=lambda: {
            "config_management": None,
            "endpoint_security": [],
            "vulnerability_scanner": [],
            "monitoring": [],
            "file_integrity": None,
        }
    )
    approved_time_sources: Dict[str, Any] = field(
        default_factory=lambda: {
            "service_name": None,
            "sources": [],
            "min_reachable": 2,
            "require_auth": False,
        }
    )
    approved_log_forwarding: Dict[str, Any] = field(
        default_factory=lambda: {
            "required": False,
            "destination": None,
            "protocol": "tls",
            "port": 6514,
        }
    )
    approved_interactive_accounts: List[str] = field(default_factory=list)
    password_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "min_length": 14,
            "minclass": 3,
            "min_age_days": 1,
            "max_age_days": 365,
            "warn_age_days": 7,
            "history": 5,
            "hash_algorithms": ["yescrypt", "sha512", "sha256"],
        }
    )
    login_lockout: Dict[str, Any] = field(
        default_factory=lambda: {
            "deny": 5,
            "unlock_time": 900,
        }
    )
    ssh_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "required": True,
            "protocol": 2,
            "permit_root_login": "no",
            "password_authentication": "no",
            "permit_empty_passwords": "no",
            "hostbased_authentication": "no",
            "x11_forwarding": "no",
            "max_auth_tries": 4,
            "login_grace_time": 60,
            "client_alive_interval": 900,
            "client_alive_count_max": 0,
            "log_level": "INFO",
            "prohibited_ciphers": [
                "3des-cbc",
                "aes128-cbc",
                "aes192-cbc",
                "aes256-cbc",
                "arcfour",
                "arcfour128",
                "arcfour256",
                "blowfish-cbc",
                "cast128-cbc",
            ],
            "prohibited_macs": [
                "hmac-sha1",
                "hmac-sha1-96",
                "hmac-md5",
                "hmac-md5-96",
                "hmac-sha1-etm@openssh.com",
            ],
            "prohibited_kex": [
                "diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group-exchange-sha1",
            ],
            "exceptions": [],
        }
    )
    privileged_shell_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "umask": "027",
            "tmout_max": 900,
            "allow_protected_core_service": False,
        }
    )
    login_banner: Optional[str] = None
    sudo_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "approved_exceptions": [],
            "require_use_pty": True,
            "require_logfile": True,
            "require_iolog": False,
        }
    )
    file_protection: Dict[str, Any] = field(
        default_factory=lambda: {
            "shadow_max_mode": 0o640,
            "passwd_max_mode": 0o644,
            "sudoers_max_mode": 0o440,
            "critical_config_paths": [
                "/etc/ssh/sshd_config",
                "/etc/sudoers",
                "/etc/sysctl.conf",
                "/etc/crontab",
                "/etc/hosts",
                "/etc/resolv.conf",
            ],
            "in_scope_paths": [],
            "approved_suid": [],
            "approved_sgid": [],
            "approved_capabilities": [],
            "shared_writable_dirs": ["/tmp", "/var/tmp"],
            "require_separate_tmp": True,
        }
    )
    network_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "firewall_required": True,
            "default_inbound_deny": True,
            "approved_services": [],
            "approved_listeners": [],
            "approved_firewall_rules": [],
            "approved_dns_sources": [],
            "is_router": False,
            "disable_ipv6": False,
            "nfs_approved_exports": [],
            "snmp_required": False,
            "ftp_required": False,
            "prohibited_legacy_services": [
                "telnet",
                "rsh",
                "rlogin",
                "rexec",
                "tftp",
                "talk",
                "finger",
            ],
        }
    )
    crypto_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "prohibit_tls_10_11": True,
            "prohibit_sha1": True,
            "fips_required": False,
            "required_certificates": [],
            "renewal_window_days": 30,
        }
    )
    kernel_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "aslr": 2,
            "dmesg_restrict": 1,
            "kptr_restrict": 2,
            "protected_hardlinks": 1,
            "protected_symlinks": 1,
            "suid_dumpable": 0,
            "require_mac": True,
            "require_secure_boot": False,
            "blacklisted_modules": [
                "usb-storage",
                "cramfs",
                "freevxfs",
                "jffs2",
                "hfs",
                "hfsplus",
                "squashfs",
                "udf",
            ],
        }
    )
    container_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "in_scope": None,
            "allowed_privileged_containers": [],
            "allowed_host_network_containers": [],
        }
    )
    identity_policy: Dict[str, Any] = field(
        default_factory=lambda: {
            "strong_auth_required": False,
            "approved_identity_provider": None,
            "recovery_accounts_approved": [],
            "service_account_exceptions": [],
        }
    )
    gate_approvals: Dict[str, Any] = field(
        default_factory=lambda: {
            "approved_gated_controls": [],
            "owner_role_approved": False,
            "in_maintenance_window": False,
            "reboot_approved": False,
            "allow_destructive_removals": False,
        }
    )

    @classmethod
    def default_canonical(cls) -> "DriftPolicyInputs":
        return cls()

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "DriftPolicyInputs":
        base = cls.default_canonical()
        if not data or not isinstance(data, dict):
            return base
        for fld in (
            "supported_operating_systems",
            "approved_interactive_accounts",
        ):
            if fld in data and isinstance(data[fld], list):
                setattr(base, fld, list(data[fld]))
        if "host_role" in data and isinstance(data["host_role"], str):
            base.host_role = data["host_role"].strip() or "server"
        if "login_banner" in data:
            base.login_banner = data["login_banner"]
        dict_fields = (
            "patch_policy",
            "approved_agents",
            "approved_time_sources",
            "approved_log_forwarding",
            "password_policy",
            "login_lockout",
            "ssh_policy",
            "privileged_shell_policy",
            "sudo_policy",
            "file_protection",
            "network_policy",
            "crypto_policy",
            "kernel_policy",
            "container_policy",
            "identity_policy",
            "gate_approvals",
        )
        for df in dict_fields:
            if df in data and isinstance(data[df], dict):
                merged = dict(getattr(base, df))
                merged.update(data[df])
                setattr(base, df, merged)
        return base

    @classmethod
    def from_file(cls, path: str) -> "DriftPolicyInputs":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _c(
    cid: str,
    domain: ControlDomain,
    title: str,
    trigger: str,
    required: str,
    level: AutomationLevel,
    policy_keys: List[str],
    standards: List[str],
    *,
    legacy_aliases: Optional[List[str]] = None,
    maint: bool = False,
    reboot: bool = False,
    owner: bool = False,
    services: Optional[List[str]] = None,
) -> CanonicalControlSpec:
    return CanonicalControlSpec(
        control_id=cid,
        domain=domain,
        title=title,
        drift_trigger=trigger,
        required_state=required,
        automation_level=level,
        canonical_policy_keys=policy_keys,
        standards=standards,
        legacy_aliases=legacy_aliases or [],
        requires_maintenance_window=maint,
        requires_reboot=reboot,
        requires_owner_gate=owner,
        protected_services=services or [],
    )


D1 = ControlDomain.FOUNDATION_PATCHING_MONITORING
D2 = ControlDomain.IDENTITY_AUTH_PRIVILEGE
D3 = ControlDomain.SSH_REMOTE_ACCESS
D4 = ControlDomain.FILESYSTEM_PERMISSIONS_PERSISTENCE
D5 = ControlDomain.NETWORK_SERVICE_EXPOSURE
D6 = ControlDomain.KERNEL_PLATFORM_CONTAINERS_CRYPTO

AUTO = AutomationLevel.AUTO
GATED = AutomationLevel.GATED
REVIEW = AutomationLevel.REVIEW


CANONICAL_78_CONTROLS: List[CanonicalControlSpec] = [
    # ── Domain 1: Foundation, Patching, and Monitoring (STD-001 .. STD-017) ─────────
    _c(
        "STD-001",
        D1,
        "Supported OS Release and Lifecycle Compliance",
        "Drift when the installed OS release is absent from the supported-release policy or beyond its support date.",
        "Upgrade, rebuild, or migrate to a supported release; re-check lifecycle status and service health.",
        GATED,
        ["supported_operating_systems"],
        ["CIS-Controls-v8-2.2", "PCI-DSS-v4.0-2.2.1", "NIST-800-53-SA-22"],
        maint=True,
        reboot=True,
    ),
    _c(
        "STD-002",
        D1,
        "Security Patch SLA Compliance",
        "Drift when applicable security updates are available beyond the approved patch SLA.",
        "Install approved updates in a maintenance window, reboot when required, and verify vulnerability status.",
        GATED,
        ["patch_policy"],
        ["CIS-Controls-v8-7.3", "PCI-DSS-v4.0-6.3.3", "NIST-800-53-SI-2"],
        maint=True,
        reboot=True,
    ),
    _c(
        "STD-003",
        D1,
        "Package Repository Signature Validation and Transport Security",
        "Drift when repository signature validation is disabled, an insecure trust override exists, or an endpoint uses unapproved cleartext transport.",
        "Restore signature verification and approved secure endpoints; validate metadata and package resolution.",
        GATED,
        ["patch_policy"],
        ["CIS-Linux-1.2", "PCI-DSS-v4.0-6.3.2", "NIST-800-53-SI-7"],
    ),
    _c(
        "STD-004",
        D1,
        "Installed Package Cryptographic Integrity Verification",
        "Drift when package verification reports an unexplained integrity mismatch.",
        "Validate the mismatch against package/configuration ownership; restore trusted content or record an approved exception.",
        REVIEW,
        ["file_protection"],
        ["CIS-Linux-1.2", "PCI-DSS-v4.0-11.5.2", "NIST-800-53-SI-7"],
        owner=True,
    ),
    _c(
        "STD-005",
        D1,
        "Approved Configuration Management Agent Health",
        "Drift when the approved configuration-management agent is absent, inactive, stale, or not reporting successful convergence.",
        "Install, register, start, and reconnect the approved agent; require a clean convergence cycle.",
        GATED,
        ["approved_agents", "host_role"],
        ["CIS-Controls-v8-4.1", "NIST-800-53-CM-2", "SOX-ITGC-ChangeManagement"],
    ),
    _c(
        "STD-006",
        D1,
        "Required Security, Vulnerability, and Monitoring Agents Health",
        "Drift when a required endpoint-security, vulnerability-scanning, or monitoring agent class is absent or unhealthy for the host role.",
        "Install or repair the approved agent, verify enrollment/service health, and confirm reporting.",
        GATED,
        ["approved_agents", "host_role"],
        ["CIS-Controls-v8-10.1", "PCI-DSS-v4.0-5.2.1", "NIST-800-53-SI-3"],
    ),
    _c(
        "STD-007",
        D1,
        "Time Synchronization Service Activity and Clock Sync",
        "Drift when the approved time service is inactive or the system clock is not synchronized.",
        "Enable/start the approved service and require synchronized clock state.",
        GATED,
        ["approved_time_sources"],
        ["CIS-Linux-2.1.1", "PCI-DSS-v4.0-10.6.1", "NIST-800-53-AU-8"],
    ),
    _c(
        "STD-008",
        D1,
        "Approved Redundant Time Sources Configuration",
        "Drift when time sources are unapproved or the required minimum of two reachable sources is not met.",
        "Replace sources from the approved list and verify multiple usable sources.",
        GATED,
        ["approved_time_sources"],
        ["CIS-Linux-2.1.2", "PCI-DSS-v4.0-10.6.2", "NIST-800-53-AU-8"],
    ),
    _c(
        "STD-009",
        D1,
        "Local System and Security Logging Service Activity",
        "Drift when required local security, system, journal, or audit logging is inactive.",
        "Enable/start the platform logging stack and prove that a test security event is recorded.",
        GATED,
        ["approved_log_forwarding"],
        ["CIS-Linux-6.2.1", "PCI-DSS-v4.0-10.2.1", "NIST-800-53-AU-4"],
    ),
    _c(
        "STD-010",
        D1,
        "Approved Encrypted Remote Log Forwarding",
        "Drift when a host required to forward logs has no valid approved remote destination or the destination is unreachable.",
        "Configure the approved encrypted destination, validate syntax, reload, and verify receipt.",
        GATED,
        ["approved_log_forwarding"],
        ["CIS-Linux-6.2.2", "PCI-DSS-v4.0-10.5.1", "NIST-800-53-AU-9"],
    ),
    _c(
        "STD-011",
        D1,
        "Kernel Audit Subsystem and Baseline Ruleset",
        "Drift when the audit subsystem is absent/inactive or loads no approved audit rules.",
        "Install/start the platform audit service, load the role baseline, and verify active rules.",
        GATED,
        ["host_role"],
        ["CIS-Linux-6.3.1", "PCI-DSS-v4.0-10.2.2", "NIST-800-53-AU-12"],
    ),
    _c(
        "STD-012",
        D1,
        "Log File Ownership, Permissions, and Rotation Policy",
        "Drift when security/system logs are unowned, group/world accessible beyond policy, or rotation/retention is not configured.",
        "Restore owner/mode, update rotation, and verify newly created logs inherit the protected state.",
        GATED,
        ["file_protection"],
        ["CIS-Linux-6.2.4", "PCI-DSS-v4.0-10.3.2", "NIST-800-53-AU-9"],
    ),
    _c(
        "STD-013",
        D1,
        "File Integrity Monitoring Service Initialization and Schedule",
        "Drift when the required file-integrity service is absent, uninitialized, or not running on the policy-defined schedule.",
        "Install and initialize the integrity database, schedule the check, and require a clean baseline update.",
        GATED,
        ["approved_agents"],
        ["CIS-Linux-6.1.1", "PCI-DSS-v4.0-11.5.2", "NIST-800-53-SI-7"],
    ),
    _c(
        "STD-014",
        D1,
        "Restrictive Global Shell and Service Umask",
        "Drift when configured or effective umask is more permissive than 027.",
        "Set umask 027 or stricter in global shell and service contexts; validate with a fresh process.",
        GATED,
        ["privileged_shell_policy"],
        ["CIS-Linux-5.4.3", "NIST-800-53-CM-6"],
    ),
    _c(
        "STD-015",
        D1,
        "Core Dump Restrictions for Privileged Shells and Services",
        "Drift when production services or privileged shells permit core dumps.",
        "Set the approved core-dump limit to zero or route dumps to a protected approved service, then verify effective limits.",
        GATED,
        ["privileged_shell_policy", "kernel_policy"],
        ["CIS-Linux-1.5.1", "PCI-DSS-v4.0-10.2.1", "NIST-800-53-SC-28"],
        legacy_aliases=["SOX-PCI-SYSCTL-06"],
    ),
    _c(
        "STD-016",
        D1,
        "Privileged Shell PATH Integrity and Session Timeout",
        "Drift when privileged PATH contains an empty/relative or world-writable entry, or TMOUT is absent, zero, or greater than 900.",
        "Remove unsafe PATH entries and set a read-only/exported TMOUT <= 900; test a fresh privileged shell.",
        GATED,
        ["privileged_shell_policy"],
        ["CIS-Linux-5.4.2.5", "CIS-Linux-5.4.3.2", "PCI-DSS-v4.0-8.2.8"],
    ),
    _c(
        "STD-017",
        D1,
        "Centrally Approved Login Security Banner",
        "Drift when the approved legal/security login banner is absent from required login surfaces.",
        "Deploy the centrally approved banner without local variants and validate each required login path.",
        GATED,
        ["login_banner"],
        ["CIS-Linux-1.7.1", "NIST-800-53-AC-8"],
    ),

    # ── Domain 2: Identity, Authentication, and Privilege (STD-018 .. STD-032) ────
    _c(
        "STD-018",
        D2,
        "Exclusive UID 0 Root Principal",
        "Drift when any account other than the designated root principal has UID 0.",
        "Assign or remove the conflicting UID through the identity owner after dependency and ownership review.",
        REVIEW,
        ["approved_interactive_accounts"],
        ["CIS-Linux-5.4.2.1", "PCI-DSS-v4.0-8.2.1", "NIST-800-53-IA-2"],
        owner=True,
    ),
    _c(
        "STD-019",
        D2,
        "Unique Account Names, Group Names, UIDs, and GIDs",
        "Drift when duplicate usernames, group names, UIDs, or GIDs exist.",
        "Resolve ownership and references, assign unique identifiers, and re-run identity consistency checks.",
        REVIEW,
        ["file_protection"],
        ["CIS-Linux-7.2.4", "PCI-DSS-v4.0-8.2.1", "NIST-800-53-IA-4"],
        owner=True,
    ),
    _c(
        "STD-020",
        D2,
        "Elimination of Guest or Unapproved Default-Emergency Accounts",
        "Drift when an active guest or equivalent default-emergency account exists.",
        "Disable and remove the account only after confirming no approved recovery dependency.",
        GATED,
        ["identity_policy"],
        ["CIS-Controls-v8-5.1", "PCI-DSS-v4.0-8.2.1", "NIST-800-53-AC-2"],
        owner=True,
    ),
    _c(
        "STD-021",
        D2,
        "Locked System and Service Account Shells",
        "Drift when a system/service account is unlocked, has an interactive shell, or has unapproved network login capability.",
        "Lock the account and assign the platform non-login shell; retain only an approved documented exception.",
        GATED,
        ["identity_policy"],
        ["CIS-Linux-5.4.2.7", "PCI-DSS-v4.0-8.2.2", "NIST-800-53-AC-2"],
    ),
    _c(
        "STD-022",
        D2,
        "Interactive Shell Account Role Allowlist Compliance",
        "Drift when an interactive shell account is absent from the host-role allowlist.",
        "Validate ownership; disable, convert to non-interactive, or approve the account.",
        REVIEW,
        ["approved_interactive_accounts", "host_role"],
        ["CIS-Controls-v8-5.3", "PCI-DSS-v4.0-8.2.6", "SOX-ITGC-LogicalAccess"],
        owner=True,
    ),
    _c(
        "STD-023",
        D2,
        "User Home Directory Existence, Ownership, and Mode",
        "Drift when a required configured home directory is missing, unowned, or group/world writable beyond policy.",
        "Create/repair the home, assign the account owner, restrict access, and verify login/application behavior.",
        GATED,
        ["file_protection"],
        ["CIS-Linux-7.2.9", "NIST-800-53-AC-6"],
    ),
    _c(
        "STD-024",
        D2,
        "Shadowed Password Material Storage",
        "Drift when password material appears in the primary account database instead of shadow-protected storage.",
        "Migrate the credential through the platform account mechanism; never copy or transmit the exposed value.",
        REVIEW,
        ["file_protection"],
        ["CIS-Linux-7.2.1", "PCI-DSS-v4.0-8.3.2", "NIST-800-53-IA-5"],
        owner=True,
    ),
    _c(
        "STD-025",
        D2,
        "Modern Password Hashing Algorithm Enforcement",
        "Drift when the password-hash algorithm is not an approved modern SHA-256/SHA-512/yescrypt-equivalent scheme.",
        "Configure the approved hash method and force a controlled password rehash at the approved transition point.",
        GATED,
        ["password_policy"],
        ["CIS-Linux-5.3.3.4", "PCI-DSS-v4.0-8.3.2", "NIST-800-53-IA-5"],
    ),
    _c(
        "STD-026",
        D2,
        "Password Minimum Length (>= 14) and Complexity (minclass >= 3)",
        "Drift when password minimum length is below 14 or configured character-class complexity is below 3.",
        "Update PAM/password policy, validate syntax, and run a non-destructive policy test.",
        GATED,
        ["password_policy"],
        ["CIS-Linux-5.3.3.2", "PCI-DSS-v4.0-8.3.6", "NIST-800-53-IA-5"],
    ),
    _c(
        "STD-027",
        D2,
        "Password Aging and Reuse History Policy",
        "Drift when password minimum age is below 1 day, maximum age exceeds 365 days, warning is below 7 days, or history is below 5.",
        "Apply the canonical aging/history values to new and existing accounts according to platform capabilities.",
        GATED,
        ["password_policy"],
        ["CIS-Linux-5.4.1", "PCI-DSS-v4.0-8.3.7", "SOX-ITGC-PasswordPolicy"],
        legacy_aliases=["SOX-PCI-ACCT-02"],
    ),
    _c(
        "STD-028",
        D2,
        "Failed Login Account Lockout (<= 5 Failures)",
        "Drift when failed-login lockout is absent or permits more than 5 failures without an approved stricter value.",
        "Configure PAM/account lockout, preserve an approved recovery path, and validate one controlled failure test.",
        GATED,
        ["login_lockout"],
        ["CIS-Linux-5.3.3.1", "PCI-DSS-v4.0-8.3.4", "SOX-ITGC-LogicalAccess"],
        legacy_aliases=["SOX-PCI-ACCT-01"],
    ),
    _c(
        "STD-029",
        D2,
        "Role-Required Strong Authentication or Federated Identity Health",
        "Drift when strong authentication or federated identity is required by role but approved integration is absent or unhealthy.",
        "Enroll the identity population with the approved provider and verify break-glass access before enforcing.",
        REVIEW,
        ["identity_policy", "host_role"],
        ["PCI-DSS-v4.0-8.4.2", "NIST-800-53-IA-2", "SOX-ITGC-LogicalAccess"],
        owner=True,
    ),
    _c(
        "STD-030",
        D2,
        "Sudoers Configuration Syntax, Ownership, and Mode (<= 0440)",
        "Drift when sudoers syntax is invalid, sudo configuration is not root-owned, or mode is more permissive than 0440.",
        "Restore ownership/mode and validate the complete policy before reload; never save invalid sudo configuration.",
        GATED,
        ["file_protection"],
        ["CIS-Linux-5.2.1", "PCI-DSS-v4.0-10.2.1", "SOX-ITGC-PrivilegedAccess"],
        legacy_aliases=["SOX-PCI-PERM-04"],
    ),
    _c(
        "STD-031",
        D2,
        "Least-Privilege Sudo Grants Review",
        "Drift when NOPASSWD, unrestricted ALL, or broad run-as/command grants are outside the approved exceptions.",
        "Reduce each grant to the minimum principal, run-as identity, and command list or record approval.",
        REVIEW,
        ["sudo_policy"],
        ["CIS-Linux-5.2.4", "PCI-DSS-v4.0-7.2.2", "SOX-ITGC-PrivilegedAccess"],
        owner=True,
    ),
    _c(
        "STD-032",
        D2,
        "Sudo Audit Logging, Command Logging, and PTY Enforcement",
        "Drift when sudo audit logging, command/I-O logging, or use_pty is absent from the platform policy.",
        "Add the approved logging Defaults, validate syntax, and prove a test command is captured.",
        GATED,
        ["sudo_policy"],
        ["CIS-Linux-5.2.2", "CIS-Linux-5.2.3", "PCI-DSS-v4.0-10.2.2"],
    ),

    # ── Domain 3: SSH and Remote Access (STD-033 .. STD-042) ────────────────────────
    _c(
        "STD-033",
        D3,
        "SSH Protocol 2 Enforcement",
        "Drift when SSH protocol 1 is explicitly or effectively enabled.",
        "Remove protocol-1 support, validate effective configuration, and reload SSH.",
        GATED,
        ["ssh_policy"],
        ["CIS-Linux-5.1", "NIST-800-53-SC-13"],
        services=["sshd", "ssh"],
    ),
    _c(
        "STD-034",
        D3,
        "Disable Direct Root Login over SSH",
        "Drift when effective/default PermitRootLogin is not no.",
        "Set it to no, validate effective policy and recovery access, reload, and confirm a remote login for an approved non-root account.",
        GATED,
        ["ssh_policy"],
        ["CIS-Linux-5.1.20", "PCI-DSS-v4.0-2.2.4", "SOX-ITGC-LogicalAccess"],
        legacy_aliases=["SOX-PCI-SSH-01"],
        services=["sshd", "ssh"],
    ),
    _c(
        "STD-035",
        D3,
        "Disable SSH Password and Empty-Password Authentication",
        "Drift when password authentication or empty-password authentication is enabled.",
        "Disable both, validate key/strong-auth access, reload, and perform a controlled login test.",
        GATED,
        ["ssh_policy"],
        ["CIS-Linux-5.1.18", "PCI-DSS-v4.0-8.3.6", "SOX-ITGC-LogicalAccess"],
        legacy_aliases=["SOX-PCI-SSH-02"],
        services=["sshd", "ssh"],
    ),
    _c(
        "STD-036",
        D3,
        "Disable SSH Host-Based Authentication and X11 Forwarding",
        "Drift when host-based authentication or X11 forwarding is enabled without an approved exception.",
        "Disable the directive, validate/reload SSH, and record any approved exception in the host role.",
        GATED,
        ["ssh_policy", "host_role"],
        ["CIS-Linux-5.1.12", "CIS-Linux-5.1.22", "PCI-DSS-v4.0-2.2.4"],
        legacy_aliases=["SOX-PCI-SSH-03"],
        services=["sshd", "ssh"],
    ),
    _c(
        "STD-037",
        D3,
        "SSH Auth Retry, Grace Time, and Idle Timeout Limits",
        "Drift when MaxAuthTries > 4, LoginGraceTime > 60, or ClientAliveInterval > 900.",
        "Set values to the canonical limits, validate effective configuration, and reload SSH.",
        GATED,
        ["ssh_policy"],
        ["CIS-Linux-5.1.16", "PCI-DSS-v4.0-8.2.8", "PCI-DSS-v4.0-8.3.4"],
        legacy_aliases=["SOX-PCI-SSH-04", "SOX-PCI-SSH-05"],
        services=["sshd", "ssh"],
    ),
    _c(
        "STD-038",
        D3,
        "SSH Verbose Security Logging (LogLevel >= INFO)",
        "Drift when SSH LogLevel is absent or below INFO.",
        "Set LogLevel INFO or stricter, validate, reload, and verify an SSH event is logged.",
        GATED,
        ["ssh_policy"],
        ["CIS-Linux-5.1.14", "PCI-DSS-v4.0-10.2.1"],
        services=["sshd", "ssh"],
    ),
    _c(
        "STD-039",
        D3,
        "Prohibit Weak SSH Ciphers, MACs, and Key Exchange Algorithms",
        "Drift when effective SSH ciphers, MACs, or key exchanges include CBC/3DES/Arcfour, weak SHA-1, or another centrally prohibited algorithm.",
        "Remove prohibited algorithms, confirm client compatibility, validate, and reload.",
        GATED,
        ["ssh_policy", "crypto_policy"],
        ["CIS-Linux-5.1.4", "PCI-DSS-v4.0-2.2.7", "NIST-800-53-SC-13"],
        services=["sshd", "ssh"],
    ),
    _c(
        "STD-040",
        D3,
        "SSH authorized_keys Ownership and Non-Writable Permissions",
        "Drift when an authorized_keys file is group/world writable.",
        "Restore owner-only control and approved mode, then verify SSH key access and ownership.",
        GATED,
        ["file_protection"],
        ["CIS-Linux-5.1", "NIST-800-53-AC-6"],
    ),
    _c(
        "STD-041",
        D3,
        "SSH and Service Private Key Confidentiality",
        "Drift when an SSH or service private key is group/world readable or writable.",
        "Restrict owner/service access; rotate the key if unauthorized exposure cannot be ruled out.",
        GATED,
        ["file_protection"],
        ["CIS-Linux-5.1.2", "PCI-DSS-v4.0-3.6.1", "NIST-800-53-SC-12"],
    ),
    _c(
        "STD-042",
        D3,
        "SSH Service Enablement vs Host-Role Requirement",
        "Drift when SSH is active on a role that prohibits it, or disabled on a role that requires it.",
        "Reconcile the host role, then enable or disable/mask the service and verify the approved management path.",
        REVIEW,
        ["ssh_policy", "host_role"],
        ["CIS-Controls-v8-4.8", "NIST-800-53-CM-7"],
        owner=True,
    ),

    # ── Domain 4: Filesystem, Permissions, and Persistence (STD-043 .. STD-055) ────
    _c(
        "STD-043",
        D4,
        "Account Database Ownership and Shadow Protection",
        "Drift when account databases are not root-owned, passwd/group permits unauthorized write, or shadow/group-shadow exceeds mode 0640.",
        "Restore approved owner/group and modes, then re-run identity parsing.",
        AUTO,
        ["file_protection"],
        ["CIS-Linux-7.1.1", "PCI-DSS-v4.0-10.2.1", "SOX-ITGC-LogicalAccess"],
        legacy_aliases=["SOX-PCI-PERM-01", "SOX-PCI-PERM-02", "SOX-PCI-PERM-03"],
    ),
    _c(
        "STD-044",
        D4,
        "Critical Configuration File Ownership and Write Protection",
        "Drift when critical configuration files or directories are world-writable or owned by an unapproved principal.",
        "Restore package/policy owner and mode while preserving required service-group access; verify the service.",
        AUTO,
        ["file_protection"],
        ["CIS-Controls-v8-3.3", "NIST-800-53-AC-6", "SOX-ITGC-SystemIntegrity"],
    ),
    _c(
        "STD-045",
        D4,
        "Eliminate Unauthorized World-Writable Files",
        "Drift when any file in the in-scope filesystem is world-writable.",
        "Remove world write or place the file in an approved owner-controlled write path; verify package integrity.",
        AUTO,
        ["file_protection"],
        ["CIS-Linux-7.1.11", "NIST-800-53-AC-6"],
    ),
    _c(
        "STD-046",
        D4,
        "Eliminate Unowned Files and Directories",
        "Drift when in-scope files or directories have unknown UID/GID ownership.",
        "Determine the intended owner, map it to the approved identity source, and reassign or remove the object.",
        REVIEW,
        ["file_protection"],
        ["CIS-Linux-7.1.12", "NIST-800-53-AC-6"],
        owner=True,
    ),
    _c(
        "STD-047",
        D4,
        "Sticky Bit Protection on Shared World-Writable Directories",
        "Drift when a world-writable directory lacks the sticky bit or an explicit policy exception.",
        "Add the sticky bit for a shared-write directory; otherwise remove world write and validate application behavior.",
        GATED,
        ["file_protection"],
        ["CIS-Linux-1.1.2.1", "NIST-800-53-AC-6"],
    ),
    _c(
        "STD-048",
        D4,
        "SUID Executable Allowlist Audit",
        "Drift when an SUID file is absent from the approved SUID allowlist.",
        "Verify package ownership and business need; remove the bit or add a time-bounded exception.",
        REVIEW,
        ["file_protection"],
        ["CIS-Linux-7.1.13", "PCI-DSS-v4.0-2.2.4", "NIST-800-53-CM-7"],
        owner=True,
    ),
    _c(
        "STD-049",
        D4,
        "SGID Executable Allowlist Audit",
        "Drift when an SGID file is absent from the approved SGID allowlist.",
        "Verify package ownership and business need; remove the bit or add a time-bounded exception.",
        REVIEW,
        ["file_protection"],
        ["CIS-Linux-7.1.13", "PCI-DSS-v4.0-2.2.4", "NIST-800-53-CM-7"],
        owner=True,
    ),
    _c(
        "STD-050",
        D4,
        "Cron/At Scheduler Directories and Access Files Protection",
        "Drift when cron/at directories or allow/deny files are not root-owned and protected from group/world write.",
        "Restore approved owner/mode while preserving authorized job/account entries.",
        AUTO,
        ["file_protection"],
        ["CIS-Linux-2.4.1", "NIST-800-53-CM-7"],
    ),
    _c(
        "STD-051",
        D4,
        "Scheduled Job and Init Persistence File Integrity",
        "Drift when cron jobs or systemd/init persistence files are world-writable or not owned by an approved principal.",
        "Restore owner/mode, reload the job/service manager, and verify the intended unit still runs.",
        GATED,
        ["file_protection"],
        ["CIS-Linux-2.4.1", "SOX-ITGC-SystemIntegrity"],
    ),
    _c(
        "STD-052",
        D4,
        "Global Shell Profiles and User Startup File Protection",
        "Drift when global shell/profile files or user startup files permit group/world write.",
        "Restore approved owner and protected mode; test a fresh login shell.",
        AUTO,
        ["file_protection"],
        ["CIS-Linux-7.2.10", "NIST-800-53-AC-6"],
    ),
    _c(
        "STD-053",
        D4,
        "/tmp Separate Mount and Restricted Mount Options",
        "Drift when /tmp is not on an approved separate filesystem or lacks required nodev, nosuid, and noexec options.",
        "Update persistent mount configuration, remount in a maintenance window, and verify options and application compatibility.",
        GATED,
        ["file_protection", "patch_policy"],
        ["CIS-Linux-1.1.2.1", "NIST-800-53-CM-6"],
        maint=True,
    ),
    _c(
        "STD-054",
        D4,
        "Kernel Memory Device Node Restrictions",
        "Drift when kernel-memory device nodes exist and are not strictly restricted by the platform baseline.",
        "Remove unused nodes or restrict ownership/mode through device policy; verify boot persistence.",
        GATED,
        ["file_protection"],
        ["NIST-800-53-SI-7", "PCI-DSS-v4.0-2.2.4"],
    ),
    _c(
        "STD-055",
        D4,
        "POSIX File Capability Allowlist Audit",
        "Drift when a file capability is outside the approved capability allowlist.",
        "Confirm package/role need; remove the capability or record a time-bounded exception.",
        REVIEW,
        ["file_protection"],
        ["CIS-Controls-v8-4.7", "NIST-800-53-CM-7"],
        owner=True,
    ),

    # ── Domain 5: Network and Service Exposure (STD-056 .. STD-069) ────────────────
    _c(
        "STD-056",
        D5,
        "Host Firewall Active and Enabled at Boot",
        "Drift when the approved host firewall is inactive or disabled at startup.",
        "Enable/start the platform firewall and verify existing approved connectivity.",
        GATED,
        ["network_policy"],
        ["CIS-Linux-4.1", "PCI-DSS-v4.0-1.2.1", "NIST-800-53-SC-7"],
    ),
    _c(
        "STD-057",
        D5,
        "Firewall Default Inbound Deny Policy and Rule Conformance",
        "Drift when the default inbound zone/chain target is not deny/reject or approved rules expose an unapproved service/source.",
        "Apply the role firewall policy, validate the ruleset, and verify management and application reachability.",
        GATED,
        ["network_policy", "host_role"],
        ["CIS-Linux-4.2", "PCI-DSS-v4.0-1.3.1", "NIST-800-53-SC-7"],
    ),
    _c(
        "STD-058",
        D5,
        "Prohibit Legacy Cleartext and Insecure Network Services",
        "Drift when Telnet, rsh/rlogin/rexec, TFTP, Talk, Finger, or another explicitly prohibited legacy service is active, enabled, or listening.",
        "Disable/mask the service, remove activation entries, close the listener, and uninstall only after role approval.",
        GATED,
        ["network_policy", "host_role"],
        ["CIS-Linux-2.1", "PCI-DSS-v4.0-2.2.2", "NIST-800-53-CM-7"],
    ),
    _c(
        "STD-059",
        D5,
        "Remove Legacy NIS Identity Lookup and Packages",
        "Drift when NIS-style identity lookup is installed, active, or referenced by identity resolution.",
        "Remove NIS lookup and packages after validating the replacement identity provider and login paths.",
        GATED,
        ["network_policy", "identity_policy"],
        ["CIS-Linux-2.1.10", "PCI-DSS-v4.0-2.2.2", "NIST-800-53-CM-7"],
    ),
    _c(
        "STD-060",
        D5,
        "Remove .rhosts, hosts.equiv, and hosts.lpd Trust Files",
        "Drift when .rhosts, hosts.equiv, or hosts.lpd contains an unauthorized trust relationship.",
        "Remove the trust entry/file after owner validation and verify no dependent administrative workflow is broken.",
        GATED,
        ["file_protection", "network_policy"],
        ["PCI-DSS-v4.0-2.2.4", "NIST-800-53-IA-2"],
        owner=True,
    ),
    _c(
        "STD-061",
        D5,
        "Prohibit Persistent Interface Promiscuous Mode",
        "Drift when any network interface is persistently in promiscuous mode.",
        "Stop unapproved capture tooling or clear the mode; verify all interface flags.",
        GATED,
        ["network_policy"],
        ["PCI-DSS-v4.0-11.4", "NIST-800-53-SI-4"],
    ),
    _c(
        "STD-062",
        D5,
        "Disable IP Packet Forwarding on Non-Router Hosts",
        "Drift when IP forwarding is enabled on a non-router role.",
        "Set runtime and persistent forwarding to 0; require explicit role approval for any router exception.",
        GATED,
        ["network_policy", "host_role"],
        ["CIS-Linux-3.3.1", "PCI-DSS-v4.0-2.2.5", "SOX-ITGC-BoundaryProtection"],
        legacy_aliases=["SOX-PCI-SYSCTL-01"],
    ),
    _c(
        "STD-063",
        D5,
        "Disable IPv4 Source Routing and ICMP Redirects",
        "Drift when IPv4 source routing or ICMP/send redirect acceptance is enabled contrary to policy.",
        "Set all/default interface values to 0 persistently and verify active kernel values.",
        GATED,
        ["network_policy"],
        ["CIS-Linux-3.3.3", "CIS-Linux-3.3.4", "PCI-DSS-v4.0-2.2.5"],
        legacy_aliases=["SOX-PCI-SYSCTL-02", "SOX-PCI-SYSCTL-03"],
    ),
    _c(
        "STD-064",
        D5,
        "Enable Reverse-Path Filtering and TCP SYN Cookies",
        "Drift when reverse-path filtering is below the approved value or TCP SYN cookies are disabled.",
        "Set reverse-path filtering to 1 or stricter role policy and SYN cookies to 1; verify runtime and persistence.",
        GATED,
        ["network_policy"],
        ["CIS-Linux-3.3.7", "CIS-Linux-3.3.8", "PCI-DSS-v4.0-2.2.5"],
        legacy_aliases=["SOX-PCI-SYSCTL-04"],
    ),
    _c(
        "STD-065",
        D5,
        "Role-Driven IPv6 Disablement or Firewall Governance",
        "Drift when IPv6 is enabled on a host whose approved role explicitly requires it disabled.",
        "Disable runtime and persistent IPv6 only after dependency review; otherwise apply the approved IPv6 firewall policy.",
        GATED,
        ["network_policy", "host_role"],
        ["CIS-Linux-3.1.1", "NIST-800-53-CM-6"],
        owner=True,
    ),
    _c(
        "STD-066",
        D5,
        "Approved Network Listeners Allowlist Audit",
        "Drift when a listener is unapproved, unexpected, or wildcard-bound outside an approved exception.",
        "Identify the owning process/service; disable it, bind to an approved interface, or record an exception.",
        REVIEW,
        ["network_policy", "host_role"],
        ["CIS-Controls-v8-4.8", "PCI-DSS-v4.0-2.2.2", "NIST-800-53-CM-7"],
        owner=True,
    ),
    _c(
        "STD-067",
        D5,
        "NFS Export Client Scoping and Root Squashing",
        "Drift when an NFS export uses no_root_squash, broad/wildcard clients, or another prohibited export option.",
        "Restrict clients and enable root squashing; re-export and verify mounted-client access.",
        GATED,
        ["network_policy"],
        ["PCI-DSS-v4.0-2.2.4", "NIST-800-53-AC-3"],
    ),
    _c(
        "STD-068",
        D5,
        "SNMP Authentication Hardening (No Default Communities)",
        "Drift when an active SNMP service exposes a default community or other unapproved authentication.",
        "Replace it with approved version/authentication, rotate shared values, and verify monitoring.",
        GATED,
        ["network_policy"],
        ["CIS-Linux-2.1.15", "PCI-DSS-v4.0-2.2.2", "NIST-800-53-IA-5"],
    ),
    _c(
        "STD-069",
        D5,
        "FTP Anonymous Access Disablement and Command Hardening",
        "Drift when an active FTP service permits anonymous access or unsafe file-management commands.",
        "Disable anonymous access and prohibited commands, validate configuration, and reload the service.",
        GATED,
        ["network_policy"],
        ["CIS-Linux-2.1.6", "PCI-DSS-v4.0-2.2.4", "NIST-800-53-AC-3"],
    ),

    # ── Domain 6: Kernel, Platform, Containers, and Cryptography (STD-070 .. STD-078)
    _c(
        "STD-070",
        D6,
        "Mandatory Access Control Enforcement (SELinux / AppArmor)",
        "Drift when required mandatory access control is disabled or not enforcing/protecting workloads.",
        "Enable SELinux/AppArmor or the approved equivalent, load policy, resolve denials, and re-check enforcement.",
        GATED,
        ["kernel_policy"],
        ["CIS-Linux-1.3.1", "PCI-DSS-v4.0-2.2.4", "NIST-800-53-AC-3"],
    ),
    _c(
        "STD-071",
        D6,
        "Secure Boot and Bootloader Integrity Permissions",
        "Drift when Secure Boot is disabled where required, or bootloader configuration lacks approved permissions and integrity protection.",
        "Protect the bootloader and enable Secure Boot where supported; require a successful reboot and boot validation.",
        GATED,
        ["kernel_policy", "file_protection"],
        ["CIS-Linux-1.4", "PCI-DSS-v4.0-2.2.4", "NIST-800-53-SI-7"],
        reboot=True,
    ),
    _c(
        "STD-072",
        D6,
        "Unapproved Filesystem and Removable-Media Kernel Modules",
        "Drift when removable-media or obsolete-filesystem kernel modules are loaded or loadable contrary to host-role policy.",
        "Blacklist/unload unapproved modules, update persistent configuration, and verify required hardware remains functional.",
        GATED,
        ["kernel_policy", "host_role"],
        ["CIS-Linux-1.1.1", "NIST-800-53-CM-7"],
    ),
    _c(
        "STD-073",
        D6,
        "Kernel Memory and Symlink/Hardlink Hardening Sysctls",
        "Drift when kernel hardening differs from policy: ASLR is not 2, dmesg/pointer exposure is not restricted, protected hardlinks/symlinks are disabled, or setuid core dumps are enabled.",
        "Set canonical sysctl values in runtime and persistent configuration, then verify each effective value.",
        GATED,
        ["kernel_policy"],
        ["CIS-Linux-1.5.2", "PCI-DSS-v4.0-2.2.4", "SOX-ITGC-SystemIntegrity"],
        legacy_aliases=["SOX-PCI-SYSCTL-05", "SOX-PCI-SYSCTL-06"],
    ),
    _c(
        "STD-074",
        D6,
        "Container Runtime Privilege, Host Networking, and Socket Exposure",
        "Drift when a container is privileged, uses host networking, mounts a runtime control socket, or makes the runtime socket group/world accessible.",
        "Remove the privilege, network, or socket exposure, or require an approved exception; validate through the orchestration platform.",
        GATED,
        ["container_policy"],
        ["CIS-Docker-5", "CIS-Kubernetes-5.2", "PCI-DSS-v4.0-2.2.4"],
    ),
    _c(
        "STD-075",
        D6,
        "Active System Cryptographic Policy Strength",
        "Drift when active cryptographic policy permits TLS 1.0, TLS 1.1, SHA-1, or equivalent weak protocols/algorithms.",
        "Apply the approved modern crypto policy, test compatibility, restart affected endpoints, and re-scan.",
        GATED,
        ["crypto_policy"],
        ["CIS-Linux-1.6", "PCI-DSS-v4.0-4.2.1", "NIST-800-53-SC-13"],
    ),
    _c(
        "STD-076",
        D6,
        "FIPS 140 Cryptographic Mode Enforcement",
        "Drift when FIPS mode is required by role/contract but is not enabled.",
        "Enable FIPS through the platform process, validate application compatibility, reboot, and verify FIPS state.",
        GATED,
        ["crypto_policy", "host_role"],
        ["NIST-800-53-SC-13", "PCI-DSS-v4.0-3.5.1"],
        reboot=True,
    ),
    _c(
        "STD-077",
        D6,
        "Required TLS Certificate Validity and Renewal Window",
        "Drift when a required certificate is expired or inside the policy-defined renewal window.",
        "Renew/deploy the certificate, reload the service, validate the chain, and confirm expiry is outside the warning window.",
        GATED,
        ["crypto_policy"],
        ["PCI-DSS-v4.0-4.2.1", "NIST-800-53-SC-12"],
    ),
    _c(
        "STD-078",
        D6,
        "Plaintext Cloud Credentials and Kubeconfig Access Protection",
        "Drift when plaintext cloud/service credentials are found in home or standard configuration paths, or kubeconfig access is group/world readable.",
        "Revoke/rotate exposed credentials, move them to the approved secret store, restrict file access, and re-scan.",
        GATED,
        ["file_protection"],
        ["PCI-DSS-v4.0-3.5.1", "NIST-800-53-IA-5", "CIS-Kubernetes-5.1"],
    ),
]

CANONICAL_78_CONTROLS_BY_ID: Dict[str, CanonicalControlSpec] = {
    ctrl.control_id: ctrl for ctrl in CANONICAL_78_CONTROLS
}
