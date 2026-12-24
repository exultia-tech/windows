"""
Exultia (`exultia` / `xul`) Unified Autonomous Daemon & CLI Entry Point.
Consolidates all Exultia capabilities (Vantage threat & OS patch feed, Praxis remediation compiler,
vendor-native security updates, open-source kernel livepatching,
SOX/PCI configuration drift reconciliation, systemd/cron scheduling, enterprise webhook
listener, and dynamic HA --fullauto --confirm patching) into a single binary and daemon.
"""

import sys
import os
import argparse
import json
import time
import tempfile
from pathlib import Path
from typing import List, Optional, Dict, Any

from . import __version__
from .engine import KineticEngine
from .daemon import KineticDaemon
from .webhook import KineticWebhookListener
from .provenance import ProvenanceVerifier
from .runtime_env import (
    configure_network_runtime,
    configure_tls_ca_bundle,
    get_network_runtime_status,
    is_test_mode,
    mask_proxy_url,
    open_url,
)
from .compliance_drift import (
    ComplianceDriftManager,
    audit_insecure_defaults,
    audit_supply_chain_lockfiles,
)
from .tpm_attest import (
    DEFAULT_TPM_PCR_INDEX,
    extend_tpm_pcr_sha256,
    generate_host_attestation,
    probe_tpm_capabilities,
    verify_host_attestation,
)
from .exploit_gate import run_behavioral_exploit_gate
from .self_update import handoff_to_updated_binary, run_runtime_self_check


# Configure UTF-8 encoding and line buffering so systemd/file-redirected logs stream immediately
try:
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        sys.stderr.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    else:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass


KNOWN_SUBCOMMANDS = {
    "run",
    "daemon",
    "start",
    "sync",
    "up",
    "patch",
    "upgrade",
    "apply",
    "livepatch",
    "drift",
    "audit",
    "fix",
    "compile",
    "praxis",
    "feed",
    "search",
    "query",
    "rollback",
    "schedule",
    "webhook",
    "status",
    "cbom",
    "verify",
    "verify-provenance",
    "validate",
    "test",
    "benchmark",
    "self-heal",
    "self-update",
    "selfupdate",
    "config",
    "attest",
}


TOP_LEVEL_MODE_FLAGS = {
    "--run": ["run"],
    "--daemon": ["daemon"],
    "-d": ["daemon"],
    "--start": ["run"],
    "--sync": ["run", "--once", "--non-reboot", "--vendor", "--livepatch"],
    "--up": ["run", "--once", "--non-reboot", "--vendor", "--livepatch"],
    "--validate": ["patch", "--all", "--drift"],
    "--patch": ["patch"],
    "-p": ["patch"],
    "--upgrade": ["patch"],
    "--apply": ["apply"],
    "--livepatch": ["livepatch"],
    "-k": ["livepatch"],
    "--drift": ["drift"],
    "--audit": ["audit"],
    "--fix": ["fix"],
    "--compile": ["compile"],
    "-c": ["compile"],
    "--praxis": ["compile"],
    "--feed": ["feed"],
    "--rollback": ["rollback"],
    "-r": ["rollback"],
    "--schedule": ["schedule"],
    "--webhook": ["webhook"],
    "--status": ["status"],
    "-s": ["status"],
    "--cbom": ["cbom"],
    "--verify": ["verify"],
    "--test": ["test"],
    "--self-heal": ["self-heal"],
    "--self-update": ["self-update"],
    "--config-info": ["config"],
    "--attest": ["attest"],
}


def normalize_cli_argv(argv: List[str]) -> List[str]:
    """
    Normalizes top-level shorthand invocations (e.g. `xul --status`, `xul --daemon ...`,
    `xul --patch --non-reboot --vendor`, `xul --livepatch --cve CVE-2024-1086`,
    `xul --search openssh`, `xul --fullauto --confirm`) into the canonical subcommand
    structure so users can invoke either `exultia <subcommand>` or `xul --<command>`.
    """
    if not argv:
        return argv

    # Check if a known subcommand is already present as the first non-global positional token
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if (
            tok in (
                "--state-dir",
                "--staging-dir",
                "--cbom-out",
                "--config",
                "-f",
                "--token",
                "--license-key",
                "--api-id",
                "--ai-mode",
                "--ai-endpoint",
                "--ai-model",
                "--ai-key",
            )
            and idx + 1 < len(argv)
        ):
            idx += 2
            continue
        if (
            tok.startswith("--state-dir=")
            or tok.startswith("--staging-dir=")
            or tok.startswith("--cbom-out=")
            or tok.startswith("--config=")
            or tok.startswith("--token=")
            or tok.startswith("--license-key=")
            or tok.startswith("--api-id=")
            or tok.startswith("--ai-mode=")
            or tok.startswith("--ai-endpoint=")
            or tok.startswith("--ai-model=")
            or tok.startswith("--ai-key=")
            or tok in ("--json", "--ai-auto", "--ai-manual", "--ai-off", "--allow-synthetic-lab", "--strict-primitives")
        ):
            idx += 1
            continue
        break

    if idx < len(argv) and argv[idx] in KNOWN_SUBCOMMANDS:
        sub = argv[idx]
        # Normalize `exultia search <term>` -> `exultia feed --search <term>`
        if sub == "search":
            rest = argv[:idx] + ["feed"] + argv[idx + 1:]
            if idx + 1 < len(argv) and not argv[idx + 1].startswith("-"):
                rest = argv[:idx] + ["feed", "--search", argv[idx + 1]] + argv[idx + 2:]
            return rest
        # Normalize `exultia query <cve>` -> `exultia feed --cve <cve>`
        if sub == "query":
            rest = argv[:idx] + ["feed"] + argv[idx + 1:]
            if idx + 1 < len(argv) and not argv[idx + 1].startswith("-"):
                rest = argv[:idx] + ["feed", "--cve", argv[idx + 1]] + argv[idx + 2:]
            return rest
        # Normalize `exultia praxis` -> `exultia compile`
        if sub == "praxis":
            return argv[:idx] + ["compile"] + argv[idx + 1:]
        # Normalize `exultia start` -> `exultia daemon`
        if sub == "start":
            return argv[:idx] + ["daemon"] + argv[idx + 1:]
        # Normalize `exultia sync` / `exultia up` -> one-shot autonomous sync & zero-reboot cycle
        if sub in ("sync", "up"):
            return argv[:idx] + ["daemon", "--once", "--non-reboot", "--vendor", "--livepatch"] + argv[idx + 1:]
        # Normalize `exultia validate` / `xul validate` -> one-shot full-feed host validation & compliance sweep
        if sub == "validate":
            return argv[:idx] + ["patch", "--all", "--drift"] + argv[idx + 1:]
        if sub == "selfupdate":
            return argv[:idx] + ["self-update"] + argv[idx + 1:]
        return argv

    # Check for top-level shorthand flags like `xul --daemon ...`, `xul --patch ...`, `xul --search <q>`
    for i, tok in enumerate(argv):
        if tok in TOP_LEVEL_MODE_FLAGS:
            mapped = list(TOP_LEVEL_MODE_FLAGS[tok])
            remaining = argv[:i] + argv[i + 1:]
            if mapped == ["livepatch"]:
                # If no explicit action (`probe`, `apply`, `unload`, `status`) follows, infer `apply` if `--cve` or `--mode` is given
                has_action = any(a in ("probe", "apply", "unload", "rollback", "status") for a in remaining)
                if not has_action:
                    if "--cve" in remaining or any(a.startswith("--cve=") for a in remaining) or "--mode" in remaining:
                        mapped.append("apply")
                    else:
                        mapped.append("status")
            elif mapped == ["compile"]:
                # Allow `xul --compile CVE-2024-6387`
                if i < len(remaining) and not remaining[i].startswith("-"):
                    remaining = remaining[:i] + ["--cve", remaining[i]] + remaining[i + 1:]
            return mapped + remaining

        if tok.startswith("--search="):
            val = tok.split("=", 1)[1]
            return ["feed", "--search", val] + argv[:i] + argv[i + 1:]
        if tok == "--search":
            return ["feed"] + argv

    # If user invokes `xul --fullauto --confirm` or `xul --non-reboot --vendor` directly without `--patch` or `--daemon`
    patch_shorthand_flags = {
        "--all",
        "--fullauto",
        "--non-reboot",
        "--auto-patch-non-reboot",
        "--vendor",
        "--vendor-native",
        "--disruptive",
        "--disruptive-auto-reboot",
        "--stage",
        "--stage-only",
    }
    if any(t in patch_shorthand_flags for t in argv):
        return ["patch"] + argv

    return argv


def _add_shared_patch_and_daemon_flags(p: argparse.ArgumentParser, is_daemon: bool = False) -> None:
    """Adds normalized, simplified patch management flags (alongside backward-compatible aliases)."""
    p.add_argument("--os", help="Target OS distribution (auto-detected from /etc/os-release if omitted)")
    p.add_argument(
        "--tech",
        dest="tech",
        default=None,
        help="Filter by Vantage technology tag (e.g. php, openssh, kernel, openssl, postgres, docker, python, nodejs)",
    )
    p.add_argument(
        "--profile",
        dest="profile",
        choices=["safe", "standard", "autonomous"],
        default=None,
        help="Preset operational profile: 'safe' (stage + non-reboot hotfixes), 'standard' (+ vendor updates + kernel livepatch + drift revert), or 'autonomous' (HA fullauto)",
    )
    p.add_argument(
        "--stage", "--auto-stage",
        dest="auto_stage_patches",
        action="store_true",
        default=True if is_daemon else False,
        help="Automatically stage relevant OS patches in the local staging directory",
    )
    p.add_argument(
        "--no-stage", "--no-auto-stage",
        dest="auto_stage_patches",
        action="store_false",
        help="Disable automatic local staging of OS patches",
    )
    if not is_daemon:
        p.add_argument(
            "--stage-only",
            action="store_true",
            default=False,
            help="Stage relevant OS patches locally without installing",
        )
    p.add_argument(
        "--non-reboot", "--auto-patch-non-reboot",
        dest="auto_patch_non_reboot",
        action="store_true",
        default=False,
        help="Automatically install patches that do not require a system reboot",
    )
    p.add_argument(
        "--vendor", "--vendor-native",
        dest="vendor_native",
        action="store_true",
        default=False,
        help="Natively run OS vendor built-in security patching commands (apt, dnf, zypper, apk, rpm-ostree)",
    )
    p.add_argument(
        "--no-vendor", "--no-vendor-native",
        dest="vendor_native",
        action="store_false",
        help="Disable OS vendor built-in patching commands",
    )
    p.add_argument(
        "--livepatch", "--kernel-livepatch",
        dest="kernel_livepatch",
        action="store_true",
        default=False,
        help="Verify distro CONFIG_LIVEPATCH (/sys/kernel/livepatch) and apply fail-closed runtime kernel mitigation guards",
    )
    p.add_argument(
        "--no-livepatch", "--no-kernel-livepatch",
        dest="kernel_livepatch",
        action="store_false",
        help="Disable open-source kernel livepatching",
    )
    p.add_argument(
        "--livepatch-mode",
        choices=["auto", "klp", "ebpf", "both"],
        default="auto",
        help="Open-source kernel livepatch backend mode (default: auto)",
    )
    p.add_argument(
        "--disruptive", "--disruptive-auto-reboot",
        dest="disruptive_auto_reboot",
        action="store_true",
        default=False,
        help="Enable disruptive (reboot-required) patching with auto-reboot during maintenance window",
    )
    p.add_argument(
        "--window", "--off-peak-window",
        dest="off_peak_window",
        default="02:00-05:00",
        help="Maintenance / off-peak timeframe (e.g. '02:00-05:00' or 'Sat 01:00-05:00, Sun 01:00-05:00')",
    )
    p.add_argument(
        "--deferred-windows",
        dest="deferred_windows",
        default=None,
        help="Comma-separated deferred maintenance windows for disruptive patching",
    )
    p.add_argument(
        "--defer-until",
        dest="defer_until",
        default=None,
        help="Defer all disruptive patching until the specified ISO-8601 timestamp",
    )
    p.add_argument(
        "--fullauto",
        action="store_true",
        default=False,
        help="Dynamically determine when to patch based on host/HA load and gracefully proceed (requires --confirm)",
    )
    p.add_argument(
        "--confirm",
        action="store_true",
        default=False,
        help="Mandatory secondary confirmation argument required with --fullauto",
    )
    p.add_argument(
        "--secondary-feed", "--internal-feed",
        dest="secondary_feed",
        default=None,
        help="Secondary / internal patch feed URL or local JSON file path (comma-separated for multiple feeds)",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Simulate operations without modifying system state",
    )
    p.add_argument(
        "--allow-synthetic-lab",
        dest="allow_synthetic_lab",
        action="store_true",
        default=False,
        help="Explicitly allow synthetic/demo lab advisories in non-production testing environments",
    )
    p.add_argument(
        "--strict-primitives",
        dest="strict_primitives",
        action="store_true",
        default=False,
        help="Refuse shell-only remediations and require typed remediation primitives (shell=False)",
    )


def _build_common_parser(suppress_defaults: bool = False) -> argparse.ArgumentParser:
    d_none = argparse.SUPPRESS if suppress_defaults else None
    d_false = argparse.SUPPRESS if suppress_defaults else False
    cp = argparse.ArgumentParser(add_help=False)
    cp.add_argument(
        "--config", "-f",
        dest="config_file",
        default=d_none,
        help="Path to sideloaded exultia.conf daemon preference file (auto-discovered from ./exultia.conf or /etc/exultia/exultia.conf if omitted)",
    )
    cp.add_argument("--state-dir", help="Custom state and snapshot directory", default=d_none)
    cp.add_argument("--staging-dir", help="Custom local staging directory for OS patches", default=d_none)
    cp.add_argument("--cbom-out", help="Custom file path to export structured CBOM activity log JSON", default=d_none)
    cp.add_argument(
        "--ai-mode",
        dest="ai_mode",
        choices=["off", "manual", "auto"],
        default=d_none,
        help="Neural Self-Heal approval mode: 'off' (air-gapped), 'manual' (require operator approval), or 'auto' (auto-approve redacted AI repair)",
    )
    cp.add_argument("--ai-auto", dest="ai_auto", action="store_true", default=d_false, help="Shorthand for --ai-mode auto (auto-approve redacted Neural Self-Heal)")
    cp.add_argument("--ai-manual", dest="ai_manual", action="store_true", default=d_false, help="Shorthand for --ai-mode manual (require manual approval before AI assist)")
    cp.add_argument("--ai-off", dest="ai_off", action="store_true", default=d_false, help="Shorthand for --ai-mode off (disable outbound AI assist)")
    cp.add_argument(
        "--ai-endpoint",
        dest="ai_endpoint",
        default=d_none,
        help="Custom / corporate internal LLM endpoint URL for the Neural Self-Heal link (e.g. https://llm.corp.internal/v1/chat/completions)",
    )
    cp.add_argument(
        "--ai-model",
        dest="ai_model",
        default=d_none,
        help="Optional model identifier for custom corporate LLM routers (e.g. llama-3.3-70b-instruct)",
    )
    cp.add_argument(
        "--ai-key",
        dest="ai_key",
        default=d_none,
        help="Optional Bearer / API key for custom corporate LLM endpoints",
    )
    cp.add_argument(
        "--token", "--license-key", "--api-id",
        dest="token",
        default=d_none,
        help="Exultia License Key / Account API ID (e.g. ex_ent_<16hex>, ex_free_<16hex>, or exultia_pat_<token>)",
    )
    cp.add_argument(
        "--proxy",
        dest="proxy",
        default=d_none,
        help="Outbound corporate HTTP/HTTPS proxy URL for client requests (e.g. http://proxy.corp.internal:3128)",
    )
    cp.add_argument(
        "--no-proxy",
        dest="no_proxy",
        default=d_none,
        help="Comma-separated hosts, domains, or CIDRs that bypass the outbound proxy (e.g. localhost,127.0.0.1,.corp.internal)",
    )
    cp.add_argument(
        "--ca-cert", "--ca-bundle", "--cacert",
        dest="ca_bundle",
        default=d_none,
        help="Path to custom corporate root CA certificate (PEM/DER file) or certificate directory",
    )
    cp.add_argument(
        "--allow-custom-pubkey",
        dest="allow_custom_pubkey",
        action="store_true",
        default=d_false,
        help="Explicitly allow custom EXULTIA_PROVENANCE_PUBKEY / exultia.conf trust-root override in air-gapped deployments",
    )
    cp.add_argument("--json", action="store_true", default=d_false, help="Output results in JSON format")
    return cp


def build_parser() -> argparse.ArgumentParser:
    root_common = _build_common_parser(suppress_defaults=False)
    common_parser = _build_common_parser(suppress_defaults=True)

    invoked_as = Path(sys.argv[0]).stem.lower() if sys.argv else "exultia"
    prog_name = "xul" if invoked_as == "xul" else "exultia"

    parser = argparse.ArgumentParser(
        prog=prog_name,
        parents=[root_common],
        description=(
            "Exultia (shorthand: `xul`): Unified Autonomous Patching, Vantage Threat Feed Engine, "
            "Exultia Unified Remediation Compiler & SOX/PCI Drift Sentinel.\n\n"
            "5 Core Commands:\n"
            "  xul run                     Run autonomous daemon (--once for single sync, --profile safe|standard|autonomous)\n"
            "  xul patch [ID]              Apply CVE/UVI/OS fix, patch host (--tech, --livepatch, --drift), or --export script\n"
            "  xul rollback [ID]           Sub-second deterministic rollback (defaults to latest applied patch)\n"
            "  xul feed [query]            Search Vantage threat & patch feed (by keyword/CVE, --tech, --os, or --verify SLSA)\n"
            "  xul status                  Host status, compliance (--audit), CBOM (--cbom), config (--set), or --self-heal"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"exultia (xul) {__version__}")

    subparsers = parser.add_subparsers(
        dest="command",
        metavar="{run,patch,rollback,feed,status}",
        help="Core Exultia / xul commands",
    )

    # 1. Core Command: run (plus hidden alias `daemon`)
    for run_cmd, run_help in [
        ("run", "Run the autonomous daemon (continuous loop, --once sync, --schedule timer, or --webhook)"),
        ("daemon", None),
    ]:
        kw = {"parents": [common_parser]}
        if run_help:
            kw["help"] = run_help
        daemon_parser = subparsers.add_parser(run_cmd, **kw)
        _add_shared_patch_and_daemon_flags(daemon_parser, is_daemon=True)
        daemon_parser.add_argument("--once", action="store_true", default=False, help="Run a single synchronization and patching cycle then exit")
        daemon_parser.add_argument("--interval", type=int, default=14400, help="Daemon poll interval in seconds (default: 14400)")
        daemon_parser.add_argument("--feed-url", default="https://exultia.tech/api/patches/feed", help="Vantage threat & OS patch feed URL")
        daemon_parser.add_argument("--argent-feed-url", default=None, help=argparse.SUPPRESS)
        daemon_parser.add_argument("--ring", type=int, choices=[0, 1, 2], default=0, help="Rollout ring (0=Canary, 1=Cautious, 2=Broad)")
        daemon_parser.add_argument(
            "--schedule", "--scheduler", "--enable-scheduler",
            dest="enable_scheduler",
            choices=["auto", "systemd", "cron", "both", "none"],
            nargs="?",
            const="auto",
            default=None,
            help="Configure automatic update scheduling via systemd timers and/or crontabs",
        )
        daemon_parser.add_argument(
            "--cron", "--schedule-cron",
            dest="schedule_cron",
            default="0 */4 * * *",
            help="Cron expression when configuring crontab scheduling (default: '0 */4 * * *')",
        )
        daemon_parser.add_argument(
            "--webhook", "--webhook-listen",
            dest="webhook_listen",
            action="store_true",
            default=False,
            help="Enable enterprise HTTP webhook listener for external patch consoles",
        )
        daemon_parser.add_argument("--webhook-host", default="127.0.0.1", help="Webhook bind address (default: 127.0.0.1)")
        daemon_parser.add_argument("--webhook-port", type=int, default=8765, help="Webhook TCP port (default: 8765)")
        daemon_parser.add_argument("--webhook-secret", default=None, help="Shared Bearer/HMAC secret for webhook authentication")
        daemon_parser.add_argument("--drain-grace-seconds", type=int, default=0, help="Grace period in seconds after HA pre-patch drain hook")
        daemon_parser.add_argument("--pre-patch-hook", default=None, help="Pre-patch drain command for --fullauto HA mode")
        daemon_parser.add_argument("--post-patch-hook", default=None, help="Post-patch uncordon command for --fullauto HA mode")
        daemon_parser.add_argument("--revert-drift", dest="revert_drift", action="store_true", default=True, help="Auto-reconcile configuration drift (default: enabled)")
        daemon_parser.add_argument("--no-revert-drift", dest="revert_drift", action="store_false", help="Disable automatic drift reversion")
        daemon_parser.add_argument("--compliance-mode", choices=["sox_pci", "pci", "sox", "strict", "industry_standard", "std78", "canonical"], default="sox_pci", help="Compliance baseline standard (default: sox_pci)")
        daemon_parser.add_argument("--policy-file", dest="drift_policy_file", default=None, help="Central JSON policy file for canonical 78-control baseline")
        daemon_parser.add_argument("--host-role", dest="host_role", default=None, help="Host role for canonical policy applicability (e.g. server, router)")
        daemon_parser.add_argument("--approve-gated", dest="approve_gated", action="store_true", default=False, help="Approve GATED canonical drift remediations")
        daemon_parser.add_argument("--auto-update", dest="auto_update", action="store_true", default=True, help="Continuously self-update the Exultia binary from signed TUF mirror releases (default: enabled)")
        daemon_parser.add_argument("--no-auto-update", dest="auto_update", action="store_false", help="Disable automatic binary self-updates during daemon cycles")
        daemon_parser.add_argument("--update-interval", dest="update_check_interval", type=int, default=None, help="Seconds between automatic binary self-update checks (default: 3600)")
        daemon_parser.add_argument("--update-channel", dest="update_channel", default=None, help="Release update channel (default: stable)")
        daemon_parser.add_argument("--allow-downgrade", dest="allow_downgrade", action="store_true", default=None, help="Permit self-update downgrades when explicitly forced")

    # 2. Core Command: patch (plus hidden legacy aliases `upgrade` and `apply`)
    for cmd_name, default_feed, cmd_help in [
        ("patch", "https://exultia.tech/api/patches/feed", "Apply a CVE/UVI/OS fix, remediate host (--profile, --tech, --livepatch, --drift), or --export remediation scripts"),
        ("upgrade", "https://exultia.tech/api/patches/feed", None),
        ("apply", "https://exultia.tech/api/patches/feed", None),
    ]:
        kw = {"parents": [common_parser]}
        if cmd_help:
            kw["help"] = cmd_help
        p_parser = subparsers.add_parser(cmd_name, **kw)
        _add_shared_patch_and_daemon_flags(p_parser, is_daemon=False)
        p_parser.add_argument("target_id", nargs="?", default=None, help="Optional CVE, UVI, or OS bundle ID (e.g. CVE-2024-6387 or UVI-2026-000102)")
        p_parser.add_argument("--cve", help="Specific CVE or UVI ID to mitigate (e.g. CVE-2024-3094 or UVI-2026-000102)")
        p_parser.add_argument("--bundle", help="Specific OS advisory bundle ID (e.g. RLSA-2024:4312 or OSP-UBUNTU-UPD-2024-0412)")
        p_parser.add_argument(
            "--export", "--compile", "--format",
            dest="export_format",
            nargs="?",
            const="both",
            choices=["both", "posix", "ansible"],
            default=None,
            help="Export remediation script/Ansible playbook ('posix', 'ansible', or 'both') instead of executing",
        )
        p_parser.add_argument(
            "--drift", "--fix-drift",
            dest="fix_drift",
            action="store_true",
            default=False,
            help="Reconcile SOX/PCI-DSS configuration drift back to compliant baseline",
        )
        p_parser.add_argument("--all", dest="patch_all", action="store_true", default=False, help="Remediate all unapplied threat-feed items applicable to this host")
        p_parser.add_argument("--limit", dest="patch_limit", type=int, default=None, help="Maximum number of unapplied threat-feed items to remediate in this batch")
        p_parser.add_argument("--force", dest="force_reapply", action="store_true", default=False, help="Re-apply hot-mitigations even if an active snapshot already exists")
        p_parser.add_argument("--compliance-mode", choices=["sox_pci", "pci", "sox", "strict", "industry_standard", "std78", "canonical"], default="sox_pci", help="Compliance baseline when using --drift")
        p_parser.add_argument("--feed-url", default=default_feed, help="Patch feed URL")

    # 3. Core Command: rollback
    rollback_parser = subparsers.add_parser(
        "rollback",
        parents=[common_parser],
        help="Sub-second deterministic rollback of a specific CVE/UVI/bundle, the latest patch, or --all",
    )
    rollback_parser.add_argument("target_id", nargs="?", default=None, help="Optional CVE/bundle ID to roll back, 'latest', or 'all' (defaults to latest if omitted)")
    rollback_parser.add_argument("--cve", help="Specific CVE or bundle ID to roll back")
    rollback_parser.add_argument("--latest", action="store_true", help="Roll back the most recently applied patch or livepatch")
    rollback_parser.add_argument("--all", dest="rollback_all", action="store_true", default=False, help="Roll back all active remediation snapshots to baseline")
    rollback_parser.add_argument("--livepatch", action="store_true", help="Unload an active in-memory kernel livepatch for --cve")
    rollback_parser.add_argument("--dry-run", action="store_true", default=False, help="Simulate rollback")

    # 4. Core Command: feed
    feed_parser = subparsers.add_parser(
        "feed",
        parents=[common_parser],
        help="Search and inspect Vantage threat & patch feed (by keyword/CVE, --tech, --os, or --verify SLSA provenance)",
    )
    feed_parser.add_argument("query", nargs="?", default=None, help="Optional search keyword, technology, or CVE/UVI ID (e.g. php or CVE-2024-6387)")
    feed_parser.add_argument("--search", default=None, help="Keyword to search across CVEs, packages, and OS advisories")
    feed_parser.add_argument("--cve", default=None, help="Filter by specific CVE or advisory ID")
    feed_parser.add_argument("--os", default=None, help="Filter by OS distribution")
    feed_parser.add_argument("--tech", default=None, help="Filter by Vantage 1-word technology column (e.g. php, openssh, kernel, openssl, postgres, docker)")
    feed_parser.add_argument("--domain", default=None, help="Filter by operational domain (e.g. DATABASE, KERNEL, STORAGE, CORE, NETWORK)")
    feed_parser.add_argument("--fixable", "--unapplied", dest="only_fixable", action="store_true", default=False, help="Show only unapplied/fixable threat-feed items")
    feed_parser.add_argument("--limit", dest="feed_limit", type=int, default=15, help="Number of matching feed items to display (default: 15)")
    feed_parser.add_argument("--verify", action="store_true", default=False, help="Verify SLSA Build Level 2 cryptographic provenance signatures for matching feed items")
    feed_parser.add_argument("--secondary-feed", "--internal-feed", dest="secondary_feed", default=None, help="Secondary / internal patch feed URL or local file path")
    feed_parser.add_argument("--status", action="store_true", default=False, help="Show upstream feed connectivity and sync status")
    feed_parser.add_argument("--feed-url", default="https://exultia.tech/api/patches/feed", help="Vantage threat & patch feed URL")
    feed_parser.add_argument("--argent-feed-url", default=None, help=argparse.SUPPRESS)

    # 5. Core Command: status
    status_parser = subparsers.add_parser(
        "status",
        parents=[common_parser],
        help="Inspect host status, SOX/PCI compliance (--audit), CBOM (--cbom), config (--set/--init), or self-test (--test)",
    )
    status_parser.add_argument("--audit", "--drift", dest="audit", action="store_true", help="Include recent audit trail and SOX/PCI-DSS configuration drift check")
    status_parser.add_argument("--compliance-mode", choices=["sox_pci", "pci", "sox", "strict", "industry_standard", "std78", "canonical"], default="sox_pci", help="Compliance baseline for --audit")
    status_parser.add_argument("--cbom", nargs="?", const="", default=None, help="Generate and print CycloneDX CBOM JSON (optionally write to file path)")
    status_parser.add_argument("--show-config", action="store_true", help="Display active exultia.conf path and effective daemon preferences")
    status_parser.add_argument("--init-config", "--init", dest="init_config", action="store_true", help="Write a fresh documented exultia.conf template file")
    status_parser.add_argument("--set", dest="set_pairs", action="append", default=None, help="Update a key=value preference inside exultia.conf (e.g. --set ai_self_heal_mode=auto)")
    status_parser.add_argument(
        "--self-heal",
        dest="self_heal_action",
        nargs="?",
        const="status",
        choices=["status", "demo", "list", "clear"],
        default=None,
        help="Inspect or test Neural Self-Healing ('status', 'demo', 'list', or 'clear')",
    )
    status_parser.add_argument("--livepatch", dest="probe_livepatch", action="store_true", help="Include kernel livepatch capability probe and active modules")
    status_parser.add_argument("--test", action="store_true", help="Run self-contained atomic snapshot and sub-second rollback self-test")
    status_parser.add_argument("--behavioral", action="store_true", help="Run deterministic exploit-mitigation & non-breakage behavioral proof gates")
    status_parser.add_argument("--allow-degraded", dest="allow_degraded", action="store_true", default=False, help="Allow skipped/N/A behavioral gates without failing exit code")

    # Hidden backward-compatible subcommands (omitted from `--help` by omitting `help=`)
    lp_parser = subparsers.add_parser("livepatch", parents=[common_parser])
    lp_parser.add_argument("action", choices=["probe", "apply", "unload", "rollback", "status"], default="status", nargs="?")
    lp_parser.add_argument("--cve", default=None)
    lp_parser.add_argument("--mode", choices=["auto", "klp", "ebpf", "both"], default="auto")
    lp_parser.add_argument("--compile-klp", action="store_true", default=False)
    lp_parser.add_argument("--dry-run", action="store_true", default=False)

    def _add_drift_policy_flags(subp):
        subp.add_argument("--compliance-mode", choices=["sox_pci", "pci", "sox", "strict", "industry_standard", "std78", "canonical"], default="sox_pci")
        subp.add_argument("--policy-file", dest="drift_policy_file", default=None, help="Central JSON policy file for canonical 78-control baseline")
        subp.add_argument("--host-role", dest="host_role", default=None, help="Host role for applicability (e.g. server, router)")
        subp.add_argument("--approve-gated", dest="approve_gated", action="store_true", default=False, help="Approve GATED canonical remediations")
        subp.add_argument("--in-maintenance-window", dest="in_maintenance_window", action="store_true", default=False, help="Mark host within approved maintenance window")
        subp.add_argument("--control", dest="control_ids", action="append", default=None, help="Specific control ID (e.g. STD-034) to evaluate/remediate")
        subp.add_argument("--full-report", dest="full_report", action="store_true", default=False, help="Emit all evaluated controls including COMPLIANT and NOT_APPLICABLE")

    drift_parser = subparsers.add_parser("drift", parents=[common_parser])
    drift_parser.add_argument("action", choices=["audit", "revert", "fix"], default="audit", nargs="?")
    _add_drift_policy_flags(drift_parser)
    drift_parser.add_argument("--dry-run", action="store_true", default=False)

    audit_parser = subparsers.add_parser("audit", parents=[common_parser])
    _add_drift_policy_flags(audit_parser)
    audit_parser.add_argument("--insecure-defaults", dest="insecure_defaults", action="store_true", default=False, help="Audit host/service configs for insecure defaults with drop-in refutation")
    audit_parser.add_argument("--supply-chain", dest="supply_chain", action="store_true", default=False, help="Offline supply-chain lockfile, lifecycle hook, and binary artifact audit")
    audit_parser.add_argument("--target-dir", dest="target_dir", default=None, help="Target directory or root path for --supply-chain / --insecure-defaults")

    fix_parser = subparsers.add_parser("fix", parents=[common_parser])
    _add_drift_policy_flags(fix_parser)
    fix_parser.add_argument("--dry-run", action="store_true", default=False)

    compile_parser = subparsers.add_parser("compile", parents=[common_parser])
    compile_parser.add_argument("target_id", nargs="?", default=None)
    compile_parser.add_argument("--cve", default="CVE-2024-6387")
    compile_parser.add_argument("--format", choices=["both", "posix", "ansible"], default="both")
    compile_parser.add_argument("--feed-url", default="https://exultia.tech/api/patches/feed")

    schedule_parser = subparsers.add_parser("schedule", parents=[common_parser])
    schedule_parser.add_argument("--mode", choices=["auto", "systemd", "cron", "both"], default="auto")
    schedule_parser.add_argument("--cron", default="0 */4 * * *")
    schedule_parser.add_argument("--window", "--deferred-window", dest="deferred_window", default="02:00-05:00")
    schedule_parser.add_argument("--os")
    schedule_parser.add_argument("--dry-run", action="store_true", default=False)

    webhook_parser = subparsers.add_parser("webhook", parents=[common_parser])
    webhook_parser.add_argument("--host", default="127.0.0.1")
    webhook_parser.add_argument("--port", type=int, default=8765)
    webhook_parser.add_argument("--secret", default=None)
    webhook_parser.add_argument("--os", default=None)
    webhook_parser.add_argument("--secondary-feed", "--internal-feed", dest="secondary_feed", default=None)
    webhook_parser.add_argument("--dry-run", action="store_true", default=False)

    verify_parser = subparsers.add_parser("verify", parents=[common_parser])
    verify_parser.add_argument("target_id", nargs="?", default=None)
    verify_parser.add_argument("--cve")
    verify_parser.add_argument("--feed-url", default="https://exultia.tech/api/patches/feed")

    cbom_parser = subparsers.add_parser("cbom", parents=[common_parser])
    cbom_parser.add_argument("--out", "--output", dest="output_path", default=None)

    bench_parser = subparsers.add_parser("benchmark", parents=[common_parser])
    bench_parser.add_argument("--iterations", type=int, default=50)

    test_parser = subparsers.add_parser("test", parents=[common_parser])
    test_parser.add_argument("--behavioral", action="store_true", default=False, help="Execute runnable exploit-vs-legitimate-traffic & eventlog tamper gates")
    test_parser.add_argument("--allow-degraded", dest="allow_degraded", action="store_true", default=False, help="Allow skipped/N/A behavioral gates without failing exit code")

    attest_parser = subparsers.add_parser(
        "attest",
        parents=[common_parser],
        help="Generate or verify signed Exultia hash-chain + optional TPM 2.0 host attestation",
    )
    attest_parser.add_argument("--nonce", default=None, help="Caller challenge nonce string/hex for freshness binding")
    attest_parser.add_argument("--pcr", type=int, default=DEFAULT_TPM_PCR_INDEX, help="TPM 2.0 PCR index to read/quote (default: 16)")
    attest_parser.add_argument("--out", "--output", dest="output_path", default=None, help="Write attestation JSON bundle to path")
    attest_parser.add_argument("--verify", dest="verify_bundle", default=None, help="Verify an existing `exultia.attestation.v1` JSON file")
    attest_parser.add_argument("--pubkey", default=None, help="64-hex Ed25519 host public key pin required for `--verify`")
    attest_parser.add_argument("--allow-unpinned", dest="allow_unpinned", action="store_true", default=False, help="Allow unpinned self-signed verification on `attest --verify`")
    attest_parser.add_argument("--ak-context", default=None, help="Optional TPM 2.0 AK context path for `tpm2_quote`")
    attest_parser.add_argument("--extend-test", dest="extend_test", action="store_true", default=False, help="Append a safe verification event (and extend PCR if configured)")

    sh_parser = subparsers.add_parser("self-heal", parents=[common_parser])
    sh_parser.add_argument("--demo", action="store_true")
    sh_parser.add_argument("--mode", dest="set_ai_mode", choices=["off", "manual", "auto"], default=None)
    sh_parser.add_argument("--endpoint", dest="set_ai_endpoint", default=None)
    sh_parser.add_argument("--model", dest="set_ai_model", default=None)
    sh_parser.add_argument("--auto", dest="one_shot_auto", action="store_true")
    sh_parser.add_argument("--manual", dest="one_shot_manual", action="store_true")
    sh_parser.add_argument("--cmd", dest="broken_cmd", default=None)
    sh_parser.add_argument("--list", dest="list_heals", action="store_true")
    sh_parser.add_argument("--status", dest="show_heal_status", action="store_true")
    sh_parser.add_argument("--clear", dest="clear_heals", action="store_true")
    sh_parser.add_argument("--dry-run", action="store_true")

    cfg_parser = subparsers.add_parser("config", parents=[common_parser])
    cfg_parser.add_argument("--init", action="store_true")
    cfg_parser.add_argument("--show", action="store_true")
    cfg_parser.add_argument("--path", action="store_true")
    cfg_parser.add_argument("--validate", action="store_true", default=False, help="Run strict sharp-edge validation on exultia.conf")
    cfg_parser.add_argument("--set", dest="set_pairs", action="append", default=None)
    cfg_parser.add_argument("--out", "--output", dest="output_path", default=None)
    cfg_parser.add_argument("--force", action="store_true")

    vp_parser = subparsers.add_parser("verify-provenance", parents=[common_parser])
    vp_parser.add_argument("--attestation", default=None, help="Local JSON file or HTTPS URL of In-Toto SLSA v1.0 DSSE attestation")
    vp_parser.add_argument("--artifact", default=None, help="Path to local binary/tarball to verify SHA-256 against attested subject")
    vp_parser.add_argument("--artifact-name", default=None, help="Published artifact name for remote lookup (exultia, exultia.exe, exultia-linux.tar.gz)")
    vp_parser.add_argument("--pubkey", default=None, help="Optional 64-hex Ed25519 public key override")

    su_parser = subparsers.add_parser(
        "self-update",
        parents=[common_parser],
        help="Verify and update the Exultia binary via signed TUF mirror + SLSA DSSE provenance",
    )
    su_parser.add_argument("--check", action="store_true", default=False, help="Check for newer signed Exultia releases without modifying disk")
    su_parser.add_argument("--status", action="store_true", default=False, help="Show self-update state, backup binary availability, and pending/blocked versions")
    su_parser.add_argument("--force", action="store_true", default=False, help="Force reinstall even if already on the latest version")
    su_parser.add_argument("--allow-downgrade", action="store_true", default=False, help="Explicitly permit downgrading to an older signed version when used with --force")
    su_parser.add_argument("--rollback", action="store_true", default=False, help="Restore the previous Exultia binary (<exe>.prev)")
    su_parser.add_argument("--verify-runtime", action="store_true", default=False, help="Run fast internal runtime, Ed25519, and TLS self-check")
    su_parser.add_argument("--mirror-url", dest="mirror_url", default=None, help="Override TUF mirror base URL (default: https://mirror.exultia.tech)")
    su_parser.add_argument("--dry-run", action="store_true", default=False, help="Download, verify signatures, and smoke-test without swapping the live binary")
    su_parser.add_argument("--binary", dest="target_binary", default=None, help=argparse.SUPPRESS)

    return parser


def run_self_test(engine: KineticEngine) -> bool:
    """
    Self-contained verification of atomic snapshotting and sub-second deterministic rollback
    in an isolated temporary state directory so production state.json/audit.jsonl stay untouched.
    """
    print("\n[Exultia Test] --- Running End-to-End Self-Validation Suite ---")
    with tempfile.TemporaryDirectory(prefix="exultia-selftest-") as tmp_dir:
        test_engine = KineticEngine(
            state_dir=tmp_dir,
            staging_dir=os.path.join(tmp_dir, "staging"),
        )
        test_file = test_engine.base_dir / "test_target.conf"
        initial_content = "ORIGINAL_PRE_IMAGE_CONFIGURATION_V1=ENABLED\nMAX_CONNS=100\n"
        test_file.write_text(initial_content, encoding="utf-8")
        initial_sha = test_engine.create_file_snapshot(str(test_file), "CVE-TEST-0001")

        print(f"[Exultia Test] 1. Baseline Target Created: {test_file}")
        print(f"[Exultia Test]    Initial SHA-256: {initial_sha[1] if initial_sha else 'ERR'}")

        mutated_content = "ORIGINAL_PRE_IMAGE_CONFIGURATION_V1=ENABLED\nMAX_CONNS=100\n# EXULTIA HOTFIX\nPROTECTION_MODE=STRICT\n"
        test_file.write_text(mutated_content, encoding="utf-8")
        print("[Exultia Test] 2. Applied Synthetic Mitigation Mutation")

        from .models import SnapshotRecord
        snap_rec = SnapshotRecord(
            snapshot_id="SNAP-TEST-001",
            cve_id="CVE-TEST-0001",
            target_path=str(test_file),
            backup_path=initial_sha[0] if initial_sha else "",
            sha256_pre=initial_sha[1] if initial_sha else "",
            sha256_post=None,
            rollback_command="true",
            verification_command="true",
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            status="active"
        )
        snaps = test_engine.get_snapshots()
        snaps.append(snap_rec)
        test_engine.save_snapshots(snaps)

        print("[Exultia Test] 3. Executing Sub-Second Deterministic Rollback...")
        test_engine._defer_cbom_sync = True
        t0 = time.perf_counter()
        rb_success = test_engine.rollback_patch(cve_id="CVE-TEST-0001")
        latency = (time.perf_counter() - t0) * 1000

        restored_content = test_file.read_text(encoding="utf-8")
        matches = (restored_content == initial_content)

    print(f"[Exultia Test] 4. Post-Rollback Content Integrity Match: {'PASS' if matches else 'FAIL'}")
    print(f"[Exultia Test]    Rollback Latency: {latency:.2f}ms (Atomic fsync + os.replace + SHA-256 verified)")

    # 5. Negative Semantic Validation Gate Self-Test (CVE-2026-98432 generic sysctl rejection)
    from .evidence import validate_patch_semantics
    neg_gate = validate_patch_semantics(
        cve_id="CVE-2026-98432",
        title="Linux kernel IPv4 TCP ireq_opt use-after-free",
        commands=[
            "printf 'net.ipv4.conf.all.accept_source_route=0\\nkernel.kptr_restrict=2\\n' > /etc/sysctl.d/99-bad.conf",
            "sysctl -w net.ipv4.conf.all.accept_source_route=0 || true",
        ],
        verification_command="grep -q accept_source_route /etc/sysctl.d/99-bad.conf",
        claimed_status="APPLIED",
        execution_succeeded=True,
    )
    neg_ok = (not neg_gate["passed"]) and neg_gate["classification"]["evidenceClaim"] == "FALSE_POSITIVE"
    print(
        f"[Exultia Test] 5. Negative Semantic Gate (CVE-2026-98432 false-positive rejection): "
        f"{'PASS' if neg_ok else 'FAIL'} (claim={neg_gate['classification']['evidenceClaim']})"
    )

    # 6. RFC 8032 Ed25519 Cryptographic Provenance Self-Test (catches Cython/bignum regressions)
    from .provenance import generate_ed25519_keypair, sign_ed25519_message, verify_ed25519_signature
    _priv_hex, _pub_hex = generate_ed25519_keypair()
    _msg = b"exultia-self-test-ed25519-rfc8032-v1"
    _sig = sign_ed25519_message(bytes.fromhex(_priv_hex), _msg)
    ed_ok = verify_ed25519_signature(bytes.fromhex(_pub_hex), _msg, _sig) and (
        not verify_ed25519_signature(bytes.fromhex(_pub_hex), _msg + b"!", _sig)
    )
    print(f"[Exultia Test] 6. RFC 8032 Ed25519 Cryptographic Self-Test: {'PASS' if ed_ok else 'FAIL'}")

    if rb_success and matches and latency < 1000 and neg_ok and ed_ok:
        print("[Exultia Test] [OK] All Self-Validation Gates Passed Successfully!\n")
        return True
    else:
        print("[Exultia Test] [FAIL] Validation Failed!\n")
        return False


def _print_behavioral_gate_report(beh: Dict[str, Any]) -> None:
    print("\n=== EXULTIA BEHAVIORAL EXPLOIT-VS-NON-BREAKAGE LAB GATE ===")
    print(f"  Platform    : {beh.get('platform')} (root={beh.get('is_root')})")
    print(
        f"  Gates Passed: {beh.get('passed_gates')}/{beh.get('total_gates')} "
        f"(skipped={beh.get('skipped_gates', 0)}, na={beh.get('not_applicable_gates', 0)}, "
        f"failed={beh.get('failed_gates', 0)}, {beh.get('duration_ms')} ms)"
    )
    for g in beh.get("gates") or []:
        tag = str(g.get("status") or ("PASS" if g.get("passed") else "FAIL"))
        print(f"  • [{tag}] {g.get('id')} [{g.get('mode')}] — {g.get('details')}")
        if g.get("error"):
            print(f"           Error: {g.get('error')}")
    print("=============================================================\n")


def _run_drift_command(
    engine: KineticEngine,
    action: str,
    compliance_mode: str,
    dry_run: bool,
    as_json: bool,
    *,
    policy_file: Optional[str] = None,
    host_role: Optional[str] = None,
    approve_gated: bool = False,
    in_maintenance_window: bool = False,
    control_ids: Optional[List[str]] = None,
    full_report: bool = False,
) -> None:
    manager = ComplianceDriftManager(
        state_dir=str(engine.base_dir),
        baseline_mode=compliance_mode,
        policy_file=policy_file,
        host_role=host_role,
        approve_gated=approve_gated,
        in_maintenance_window=in_maintenance_window,
    )
    if manager._is_unsupported_live_windows_legacy():
        msg = "Skipped legacy POSIX compliance baseline on Windows host (use --compliance-mode std78 for Windows audit-only controls; automated drift remediation is Linux-only)."
        if as_json:
            print(json.dumps({"skipped": True, "reason": "UNSUPPORTED_POSIX_BASELINE_ON_WINDOWS", "message": msg}, indent=2))
        else:
            print(f"\n[Exultia Drift Sentinel] {msg}\n")
        return
    if action == "audit":
        if manager.is_canonical_mode() and full_report:
            evals = manager.evaluate_canonical(control_ids=control_ids)
            if as_json:
                print(json.dumps([e.to_dict() for e in evals], indent=2))
            else:
                from collections import Counter
                counts = Counter(e.state.value for e in evals)
                print("\n=================================================")
                print(f"  EXULTIA CANONICAL DRIFT EVALUATION ({len(evals)} CONTROLS)")
                print(f"  Summary: {dict(counts)}")
                print("=================================================")
                for e in evals:
                    print(f"  [{e.state.value:<17}] [{e.automation_level.value:<6}] {e.control.control_id} - {e.control.title}")
                    print(f"      Observed: {e.current_value} | Expected: {e.expected_value}")
            return

        findings = manager.audit(control_ids=control_ids) if manager.is_canonical_mode() else manager.audit()
        if as_json:
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        else:
            print("\n=================================================")
            print(f"  EXULTIA CONFIGURATION DRIFT AUDIT ({compliance_mode.upper()} BASELINE)")
            print("=================================================")
            if not findings:
                print("  [OK] ZERO DRIFT DETECTED across all SOX & PCI-DSS invariants.")
                print("       All monitored system parameters adhere to authoritative best practices.\n")
            else:
                print(f"  WARNING: Detected {len(findings)} configuration drift violations:\n")
                for idx, f in enumerate(findings, 1):
                    standards_label = ", ".join(f.control.standards)
                    print(f"  {idx}. [{f.control.control_id}] {f.control.name} ({f.control.category})")
                    print(f"     Standard:      {standards_label}")
                    print(f"     Target:        {f.control.target_path}")
                    print(f"     Current Value: {f.current_value}")
                    print(f"     Desired Value: {f.control.desired_value}")
                    print("")
                print("  To automatically revert all drifted controls back to best practices, run:")
                print("    exultia fix   (or: xul --fix)\n")
    else:
        if not as_json:
            print(f"\n[Exultia Drift Sentinel] Reconciling configuration drift against {compliance_mode.upper()} baseline...")
        results = manager.revert_drift(
            dry_run=dry_run,
            snapshot_engine=engine,
            control_ids=control_ids,
        ) if manager.is_canonical_mode() else manager.revert_drift(
            dry_run=dry_run,
            snapshot_engine=engine,
        )
        if as_json:
            print(json.dumps([r.to_dict() for r in results], indent=2))
        else:
            if not results:
                print("  [OK] No configuration drift found. Nothing to reconcile.")
            else:
                for r in results:
                    if r.evaluation is not None:
                        tag = r.evaluation.state.value
                        if tag == "DRIFT" and r.evaluation.gate_status == "BLOCKED":
                            tag = "GATED_BLOCKED"
                    else:
                        tag = "REVERTED" if r.success else "FAILED"
                    print(f"  • [{tag}] {r.control.control_id} - {r.control.name}")
                    print(f"    Result: {r.message}")
                reverted_count = sum(1 for r in results if r.success)
                print(f"\n[Exultia Drift Sentinel] Successfully reconciled {reverted_count}/{len(results)} controls to baseline.\n")


def _flag_present(argv: List[str], *flags: str) -> bool:
    for tok in argv:
        for f in flags:
            if tok == f or tok.startswith(f + "="):
                return True
    return False


def _apply_sideloaded_config_to_args(args: argparse.Namespace, argv: List[str], engine: KineticEngine) -> None:
    """
    Overlays preferences from the sideloaded `exultia.conf` file (and persisted host policy)
    onto `args` whenever the user did not explicitly specify the corresponding flag on the CLI.
    Allows zero-flag operation (`xul daemon`, `xul patch`, `xul self-heal`, etc.) driven
    entirely by `exultia.conf`.
    """
    prefs = getattr(engine, "sideloaded_preferences", None) or {}
    if not prefs:
        return

    is_targeted_cve_or_bundle = bool(getattr(args, "cve", None) or getattr(args, "bundle", None))
    is_explicit_vendor_only = bool(
        _flag_present(argv, "--vendor", "--vendor-native")
        and not _flag_present(
            argv,
            "--stage",
            "--auto-stage",
            "--non-reboot",
            "--auto-patch-non-reboot",
            "--disruptive",
            "--disruptive-auto-reboot",
            "--fullauto",
        )
    )
    is_explicit_targeted_op = bool(
        is_targeted_cve_or_bundle
        or is_explicit_vendor_only
        or getattr(args, "fix_drift", False)
        or getattr(args, "patch_all", False)
        or getattr(args, "patch_limit", None) is not None
        or _flag_present(argv, "--tech")
        or getattr(args, "command", None) in ("apply", "validate", "verify")
    )

    if hasattr(args, "os") and not _flag_present(argv, "--os") and prefs.get("target_os") and not is_targeted_cve_or_bundle:
        args.os = prefs["target_os"]
    if (
        hasattr(args, "tech")
        and not _flag_present(argv, "--tech")
        and prefs.get("tech_filter")
        and not is_explicit_targeted_op
    ):
        args.tech = prefs["tech_filter"]

    if not is_explicit_targeted_op:
        if hasattr(args, "auto_stage_patches") and not _flag_present(argv, "--stage", "--auto-stage", "--no-stage", "--no-auto-stage"):
            if "auto_stage" in prefs:
                args.auto_stage_patches = bool(prefs["auto_stage"])
            elif "auto_stage_patches" in prefs:
                args.auto_stage_patches = bool(prefs["auto_stage_patches"])
        if hasattr(args, "allow_downgrade") and not _flag_present(argv, "--allow-downgrade"):
            if "allow_downgrade" in prefs:
                args.allow_downgrade = bool(prefs["allow_downgrade"])
        if hasattr(args, "update_channel") and not _flag_present(argv, "--update-channel"):
            if prefs.get("update_channel"):
                args.update_channel = str(prefs["update_channel"]).strip().lower()
        if hasattr(args, "auto_patch_non_reboot") and not _flag_present(argv, "--non-reboot", "--auto-patch-non-reboot"):
            if "auto_patch_non_reboot" in prefs:
                args.auto_patch_non_reboot = bool(prefs["auto_patch_non_reboot"])
        if hasattr(args, "vendor_native") and not _flag_present(argv, "--vendor", "--vendor-native", "--no-vendor", "--no-vendor-native"):
            if "vendor_native_updates" in prefs:
                args.vendor_native = bool(prefs["vendor_native_updates"])
        if hasattr(args, "kernel_livepatch") and not _flag_present(argv, "--livepatch", "--kernel-livepatch", "--no-livepatch", "--no-kernel-livepatch"):
            if "kernel_livepatch_enabled" in prefs:
                args.kernel_livepatch = bool(prefs["kernel_livepatch_enabled"])
        if hasattr(args, "disruptive_auto_reboot") and not _flag_present(argv, "--disruptive", "--disruptive-auto-reboot"):
            if "disruptive_auto_reboot" in prefs:
                args.disruptive_auto_reboot = bool(prefs["disruptive_auto_reboot"])
        if hasattr(args, "fullauto") and not _flag_present(argv, "--fullauto"):
            if prefs.get("fullauto_confirmed") and prefs.get("fullauto_enabled") is not False:
                args.fullauto = True
                args.confirm = True

    if hasattr(args, "livepatch_mode") and not _flag_present(argv, "--livepatch-mode"):
        if prefs.get("kernel_livepatch_mode"):
            args.livepatch_mode = prefs["kernel_livepatch_mode"]
    if args.command == "livepatch" and hasattr(args, "mode") and not _flag_present(argv, "--mode"):
        if prefs.get("kernel_livepatch_mode"):
            args.mode = prefs["kernel_livepatch_mode"]

    if hasattr(args, "off_peak_window") and not _flag_present(argv, "--window", "--off-peak-window"):
        if prefs.get("off_peak_window"):
            args.off_peak_window = prefs["off_peak_window"]
    if hasattr(args, "deferred_window") and not _flag_present(argv, "--window", "--deferred-window"):
        if prefs.get("off_peak_window"):
            args.deferred_window = prefs["off_peak_window"]
    if hasattr(args, "deferred_windows") and not _flag_present(argv, "--deferred-windows", "--window", "--off-peak-window"):
        if prefs.get("deferred_windows"):
            dw = prefs["deferred_windows"]
            args.deferred_windows = ",".join(dw) if isinstance(dw, list) else str(dw)
    if hasattr(args, "defer_until") and not _flag_present(argv, "--defer-until"):
        if prefs.get("defer_disruptive_until"):
            args.defer_until = prefs["defer_disruptive_until"]

    if hasattr(args, "secondary_feed") and not _flag_present(argv, "--secondary-feed", "--internal-feed"):
        if prefs.get("secondary_feeds"):
            sf = prefs["secondary_feeds"]
            args.secondary_feed = ",".join(sf) if isinstance(sf, list) else str(sf)

    if hasattr(args, "interval") and not _flag_present(argv, "--interval"):
        if "sync_interval" in prefs:
            args.interval = int(prefs["sync_interval"])
    if hasattr(args, "ring") and not _flag_present(argv, "--ring"):
        if "ring" in prefs:
            args.ring = int(prefs["ring"])
    if hasattr(args, "token") and not _flag_present(argv, "--token", "--license-key", "--api-id"):
        if prefs.get("operator_token"):
            args.token = prefs["operator_token"]

    if hasattr(args, "feed_url") and not _flag_present(argv, "--feed-url"):
        if prefs.get("vantage_feed_url"):
            args.feed_url = prefs["vantage_feed_url"]
        elif prefs.get("api_endpoint"):
            args.feed_url = prefs["api_endpoint"]
    if hasattr(args, "argent_feed_url") and not _flag_present(argv, "--argent-feed-url"):
        raw_arg_pref = str(prefs.get("argent_feed_url") or "").strip()
        if raw_arg_pref and "/api/argent" not in raw_arg_pref.lower():
            args.argent_feed_url = raw_arg_pref

    if hasattr(args, "revert_drift") and not _flag_present(argv, "--revert-drift", "--no-revert-drift"):
        if "revert_drift" in prefs:
            args.revert_drift = bool(prefs["revert_drift"])
    if hasattr(args, "compliance_mode") and not _flag_present(argv, "--compliance-mode"):
        if prefs.get("compliance_mode"):
            args.compliance_mode = prefs["compliance_mode"]
    if hasattr(args, "drift_policy_file") and not _flag_present(argv, "--policy-file"):
        if prefs.get("drift_policy_file"):
            args.drift_policy_file = prefs["drift_policy_file"]
    if hasattr(args, "host_role") and not _flag_present(argv, "--host-role"):
        if prefs.get("host_role"):
            args.host_role = prefs["host_role"]
    if hasattr(args, "approve_gated") and not _flag_present(argv, "--approve-gated"):
        if "approve_gated_drift" in prefs:
            args.approve_gated = bool(prefs["approve_gated_drift"])

    if hasattr(args, "schedule_cron") and not _flag_present(argv, "--cron", "--schedule-cron"):
        if prefs.get("cron_expression"):
            args.schedule_cron = prefs["cron_expression"]
    if args.command == "schedule" and hasattr(args, "cron") and not _flag_present(argv, "--cron"):
        if prefs.get("cron_expression"):
            args.cron = prefs["cron_expression"]
    if args.command == "schedule" and hasattr(args, "mode") and not _flag_present(argv, "--mode"):
        if prefs.get("scheduler_mode") in ("auto", "systemd", "cron", "both"):
            args.mode = prefs["scheduler_mode"]
    if args.command in ("run", "daemon") and hasattr(args, "enable_scheduler") and not _flag_present(argv, "--enable-scheduler", "--schedule", "--scheduler"):
        if prefs.get("scheduler_mode") in ("auto", "systemd", "cron", "both"):
            args.enable_scheduler = prefs["scheduler_mode"]

    if hasattr(args, "webhook_listen") and not _flag_present(argv, "--webhook", "--webhook-listen"):
        if "webhook_enabled" in prefs:
            args.webhook_listen = bool(prefs["webhook_enabled"])
    if hasattr(args, "webhook_host") and not _flag_present(argv, "--webhook-host"):
        if prefs.get("webhook_host"):
            args.webhook_host = prefs["webhook_host"]
    if hasattr(args, "webhook_port") and not _flag_present(argv, "--webhook-port"):
        if "webhook_port" in prefs:
            args.webhook_port = int(prefs["webhook_port"])
    if hasattr(args, "webhook_secret") and not _flag_present(argv, "--webhook-secret"):
        if prefs.get("webhook_secret"):
            args.webhook_secret = prefs["webhook_secret"]
    if args.command == "webhook":
        if hasattr(args, "host") and not _flag_present(argv, "--host") and prefs.get("webhook_host"):
            args.host = prefs["webhook_host"]
        if hasattr(args, "port") and not _flag_present(argv, "--port") and "webhook_port" in prefs:
            args.port = int(prefs["webhook_port"])
        if hasattr(args, "secret") and not _flag_present(argv, "--secret") and prefs.get("webhook_secret"):
            args.secret = prefs["webhook_secret"]

    if hasattr(args, "drain_grace_seconds") and not _flag_present(argv, "--drain-grace-seconds"):
        if "drain_grace_seconds" in prefs:
            args.drain_grace_seconds = int(prefs["drain_grace_seconds"])
    if hasattr(args, "pre_patch_hook") and not _flag_present(argv, "--pre-patch-hook"):
        if prefs.get("pre_patch_hook"):
            args.pre_patch_hook = prefs["pre_patch_hook"]
    if hasattr(args, "post_patch_hook") and not _flag_present(argv, "--post-patch-hook"):
        if prefs.get("post_patch_hook"):
            args.post_patch_hook = prefs["post_patch_hook"]
    if hasattr(args, "auto_update") and not _flag_present(argv, "--auto-update", "--no-auto-update"):
        if "auto_update" in prefs:
            args.auto_update = bool(prefs["auto_update"])
    if hasattr(args, "update_check_interval") and not _flag_present(argv, "--update-interval"):
        if "update_check_interval" in prefs:
            args.update_check_interval = int(prefs["update_check_interval"])


def _cli_entry_impl(raw_argv: Optional[List[str]] = None):
    eff_argv = sys.argv[1:] if raw_argv is None else raw_argv

    parser = build_parser()
    normalized = normalize_cli_argv(eff_argv)
    args = parser.parse_args(normalized)

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if getattr(args, "allow_custom_pubkey", False):
        ProvenanceVerifier.set_cli_allow_custom_pubkey(True)

    engine = KineticEngine(
        state_dir=args.state_dir,
        staging_dir=args.staging_dir,
        cbom_path=getattr(args, "cbom_out", None),
        config_path=getattr(args, "config_file", None),
        allow_custom_pubkey=bool(getattr(args, "allow_custom_pubkey", False)),
    )
    engine._json_output_mode = bool(getattr(args, "json", False))
    if getattr(args, "allow_synthetic_lab", False):
        engine.allow_synthetic_lab = True
    if getattr(args, "strict_primitives", False):
        engine.strict_primitives = True

    # Normalize optional positional `target_id` / `query` into `--cve` / `--search` / `--latest` BEFORE applying sideloaded config
    pos_target = getattr(args, "target_id", None)
    if pos_target:
        low_target = str(pos_target).strip().lower()
        if args.command == "rollback" and low_target == "latest":
            args.latest = True
        elif args.command == "rollback" and low_target == "all":
            args.rollback_all = True
        elif args.command in ("patch", "apply") and low_target == "all":
            args.patch_all = True
        elif not getattr(args, "cve", None) or (args.command == "compile" and args.cve == "CVE-2024-6387"):
            args.cve = str(pos_target).strip()

    pos_query = getattr(args, "query", None)
    if pos_query and args.command == "feed":
        q_str = str(pos_query).strip()
        if any(q_str.upper().startswith(p) for p in ("CVE-", "UVI-", "ARG-", "RLSA-", "RHSA-", "USN-", "DSA-", "ALAS")):
            if not getattr(args, "cve", None):
                args.cve = q_str
        else:
            if not getattr(args, "search", None):
                args.search = q_str

    _apply_sideloaded_config_to_args(args, normalized, engine)

    # Apply preset `--profile {safe,standard,autonomous}` if specified
    prof = getattr(args, "profile", None)
    if prof == "safe":
        args.auto_stage_patches = True
        args.auto_patch_non_reboot = True
    elif prof == "standard":
        args.auto_stage_patches = True
        args.auto_patch_non_reboot = True
        args.vendor_native = True
        args.kernel_livepatch = True
        if hasattr(args, "revert_drift"):
            args.revert_drift = True
    elif prof == "autonomous":
        args.auto_stage_patches = True
        args.auto_patch_non_reboot = True
        args.vendor_native = True
        args.kernel_livepatch = True
        args.disruptive_auto_reboot = True
        args.fullauto = True
        if hasattr(args, "revert_drift"):
            args.revert_drift = True

    if getattr(args, "token", None):
        os.environ["EXULTIA_OPERATOR_KEY"] = str(args.token).strip()
        engine.sideloaded_preferences["operator_token"] = str(args.token).strip()

    if getattr(args, "ai_auto", False):
        os.environ["EXULTIA_AI_MODE"] = "auto"
    elif getattr(args, "ai_manual", False):
        os.environ["EXULTIA_AI_MODE"] = "manual"
    elif getattr(args, "ai_off", False):
        os.environ["EXULTIA_AI_MODE"] = "off"
    elif getattr(args, "ai_mode", None):
        os.environ["EXULTIA_AI_MODE"] = args.ai_mode

    if getattr(args, "ai_endpoint", None):
        os.environ["EXULTIA_AI_ENDPOINT"] = args.ai_endpoint
    if getattr(args, "ai_model", None):
        os.environ["EXULTIA_AI_MODEL"] = args.ai_model
    if getattr(args, "ai_key", None):
        os.environ["EXULTIA_AI_API_KEY"] = args.ai_key

    cli_proxy = getattr(args, "proxy", None)
    cli_no_proxy = getattr(args, "no_proxy", None)
    cli_ca_bundle = getattr(args, "ca_bundle", None)
    if cli_proxy is not None or cli_no_proxy is not None or cli_ca_bundle is not None:
        try:
            configure_network_runtime(
                proxy=cli_proxy,
                no_proxy=cli_no_proxy,
                ca_bundle=cli_ca_bundle,
                strict=True,
            )
        except (ValueError, FileNotFoundError) as net_err:
            sys.stderr.write(f"[Exultia Network] Error: {net_err}\n")
            sys.exit(2)

    # Handle `xul patch --export` (consolidated Praxis compiler)
    if args.command == "patch" and getattr(args, "export_format", None):
        target_cve = getattr(args, "cve", None) or "CVE-2024-6387"
        sideload_vantage = (getattr(engine, "sideloaded_preferences", None) or {}).get("vantage_feed_url")
        eff_feed_url = (sideload_vantage or "https://exultia.tech/api/patches/feed") if "exultia.tech/api/argent" in str(args.feed_url).lower() else args.feed_url
        compiled = engine.compile_remediation_artifact(
            cve_id=target_cve,
            output_format=args.export_format,
            feed_url=eff_feed_url,
        )
        if args.json:
            print(json.dumps(compiled, indent=2))
        else:
            print(f"\n[Exultia Compiler] Compiled Remediation Artifacts for {compiled['cve_id']} — {compiled['title']}")
            if compiled.get("posix_script"):
                print("\n--- Standalone POSIX Hotfix Script ---")
                print(compiled["posix_script"])
            if compiled.get("ansible_playbook"):
                print("\n--- Serialized 10% Canary Ansible Playbook ---")
                print(compiled["ansible_playbook"])
        sys.exit(0)

    # Handle `xul patch --drift` (consolidated SOX/PCI drift remediation)
    if args.command == "patch" and getattr(args, "fix_drift", False) and not (
        getattr(args, "cve", None)
        or getattr(args, "tech", None)
        or getattr(args, "patch_all", False)
        or getattr(args, "patch_limit", None)
        or args.auto_patch_non_reboot
        or args.vendor_native
        or args.kernel_livepatch
        or args.disruptive_auto_reboot
        or args.fullauto
    ):
        _run_drift_command(
            engine,
            "fix",
            getattr(args, "compliance_mode", "sox_pci"),
            args.dry_run,
            args.json,
            policy_file=getattr(args, "drift_policy_file", None),
            host_role=getattr(args, "host_role", None),
            approve_gated=bool(getattr(args, "approve_gated", False)),
        )
        sys.exit(0)

    # Handle targeted `xul patch <CVE> --livepatch` directly without staging unrelated OS bundles
    if (
        args.command == "patch"
        and getattr(args, "cve", None)
        and args.kernel_livepatch
        and not (
            args.auto_patch_non_reboot
            or args.vendor_native
            or args.disruptive_auto_reboot
            or args.fullauto
            or args.stage_only
            or args.auto_stage_patches
        )
    ):
        res = engine.apply_kernel_livepatches(
            cve_filter=args.cve,
            mode=args.livepatch_mode,
            dry_run=args.dry_run,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        sys.exit(0)

    is_hotfix_batch_or_cve = (
        getattr(args, "cve", None)
        or getattr(args, "tech", None)
        or getattr(args, "patch_all", False)
        or getattr(args, "patch_limit", None) is not None
    )
    if args.command == "apply" or (args.command == "patch" and is_hotfix_batch_or_cve and not (
        args.auto_patch_non_reboot or args.disruptive_auto_reboot or args.fullauto
    )):
        raw_os_arg = getattr(args, "os", None)
        if raw_os_arg and str(raw_os_arg).strip().lower() == "all":
            target_os = None
        else:
            target_os = raw_os_arg or (None if getattr(args, "cve", None) else engine.detect_host_os())

        prefs = getattr(engine, "sideloaded_preferences", None) or {}
        sideload_vantage = prefs.get("vantage_feed_url")
        eff_feed_url = (
            (sideload_vantage or "https://exultia.tech/api/patches/feed")
            if "exultia.tech/api/argent" in str(args.feed_url).lower()
            else args.feed_url
        )
        patches = engine.fetch_feed(
            feed_url=eff_feed_url,
            token=args.token,
            os_distro=target_os,
            secondary_feed=getattr(args, "secondary_feed", None),
            cve_filter=getattr(args, "cve", None),
            tech_filter=getattr(args, "tech", None),
        )

        if not getattr(args, "cve", None):
            patches = [
                p for p in patches
                if (p.hot_mitigation and p.hot_mitigation.commands)
                or getattr(p, "primitives", None)
            ]
            if not getattr(args, "force_reapply", False):
                active_ids = engine.get_active_cve_ids()
                already_done = sum(1 for p in patches if engine.is_patch_active(p, active_ids))
                if already_done:
                    patches = [p for p in patches if not engine.is_patch_active(p, active_ids)]
                    if not args.json:
                        print(f"[Exultia] Skipping {already_done} already-remediated item(s) (pass --force to re-apply).")
            batch_lim = getattr(args, "patch_limit", None)
            if batch_lim is not None and batch_lim > 0:
                patches = patches[:batch_lim]

        if args.cve:
            patches = [p for p in patches if p.matches_identifier(args.cve)]
            if not patches:
                print(f"[Exultia] Advisory {args.cve} not found in patch feed.")
                sys.exit(1)

        applied = 0
        attempted = 0
        failed = 0
        total_to_apply = len(patches)
        quiet_batch = bool(total_to_apply > 25 or args.json)
        t_batch_start = time.time()
        if quiet_batch and not args.json and total_to_apply > 0:
            print(f"\n[Exultia] Executing one-shot remediation across {total_to_apply} applicable threat-feed item(s) on '{target_os or engine.detect_host_os()}'...")

        prev_batch_dry = getattr(engine, "_daemon_dry_run", False)
        engine._daemon_dry_run = bool(args.dry_run)
        try:
            with engine.batch_transaction(quiet=quiet_batch):
                for idx, p in enumerate(patches, 1):
                    if engine.apply_patch(p, dry_run=args.dry_run):
                        if not args.dry_run and getattr(engine, "_last_apply_evidence_state", None) == "REMEDIATION_ATTEMPTED":
                            attempted += 1
                        else:
                            applied += 1
                    else:
                        failed += 1
                    if quiet_batch and not args.json and (idx % 250 == 0 or idx == total_to_apply):
                        elapsed_s = time.time() - t_batch_start
                        print(f"  [Exultia Progress] {idx}/{total_to_apply} evaluated ({applied} verified, {attempted} attempted, {failed} failed) [{elapsed_s:.1f}s]")
        finally:
            engine._daemon_dry_run = prev_batch_dry

        drift_results = None
        if getattr(args, "fix_drift", False):
            if args.json:
                drift_mgr = ComplianceDriftManager(
                    state_dir=str(engine.base_dir),
                    baseline_mode=getattr(args, "compliance_mode", "sox_pci"),
                    policy_file=getattr(args, "drift_policy_file", None),
                    host_role=getattr(args, "host_role", None),
                    approve_gated=bool(getattr(args, "approve_gated", False)),
                )
                drift_results = drift_mgr.revert_drift(dry_run=args.dry_run, snapshot_engine=engine)
            else:
                _run_drift_command(
                    engine,
                    "fix",
                    getattr(args, "compliance_mode", "sox_pci"),
                    args.dry_run,
                    False,
                    policy_file=getattr(args, "drift_policy_file", None),
                    host_role=getattr(args, "host_role", None),
                    approve_gated=bool(getattr(args, "approve_gated", False)),
                )

        vendor_res = None
        if getattr(args, "vendor_native", False):
            vendor_res = engine.execute_vendor_native_updates(
                os_filter=target_os or engine.detect_host_os(),
                include_disruptive=False,
                enable_builtin_autoupdate=True,
                dry_run=args.dry_run,
            )
        klp_res = None
        if getattr(args, "kernel_livepatch", False) and getattr(args, "livepatch_mode", "auto") != "disabled":
            klp_res = engine.apply_kernel_livepatches(
                cve_filter=getattr(args, "cve", None),
                mode=getattr(args, "livepatch_mode", "auto"),
                dry_run=args.dry_run,
            )

        elapsed_total_s = round(time.time() - t_batch_start, 2)
        rem_summary = engine.get_fixable_feed_summary()
        if args.json:
            out_payload: Dict[str, Any] = {
                "target_os": target_os or engine.detect_host_os(),
                "dry_run": bool(args.dry_run),
                "attempted": total_to_apply,
                "attempted_only": attempted,
                "applied_verified": 0 if args.dry_run else applied,
                "would_apply_count": applied if args.dry_run else 0,
                "failed": failed,
                "elapsed_seconds": elapsed_total_s,
                "validation_status": (
                    "DRY_RUN_PREVIEW"
                    if args.dry_run
                    else (
                        "PASS"
                        if failed == 0 and (not rem_summary or rem_summary["fixable_count"] == 0 or getattr(args, "patch_limit", None))
                        else "PARTIAL"
                    )
                ),
            }
            if rem_summary:
                out_payload["threat_feed_summary"] = rem_summary
            if drift_results is not None:
                out_payload["drift_reconciled"] = [r.to_dict() for r in drift_results]
            if vendor_res is not None:
                out_payload["vendor_native_result"] = vendor_res
            if klp_res is not None:
                out_payload["kernel_livepatch_result"] = klp_res
            print(json.dumps(out_payload, indent=2))
        else:
            if args.dry_run:
                print("\n============================================================")
                print("  EXULTIA ONE-SHOT THREAT FEED DRY-RUN PREVIEW")
                print("============================================================")
                print(f"  Host OS / Distro:          {target_os or engine.detect_host_os()}")
                if rem_summary:
                    print(f"  Registered Feed Items:     {rem_summary.get('registered_total', rem_summary['applicable_total'])}")
                    print(f"  Applicable to Host Stack:  {rem_summary['applicable_total']}")
                    print(f"  Not Applicable (N/A):      {rem_summary.get('not_applicable_count', 0)}")
                print(f"  Would Apply (Preview):     {applied}/{total_to_apply} (failed preview: {failed})")
                print(f"  Elapsed Preview Time:      {elapsed_total_s:.2f}s")
                print("  Validation Gate Result:    DRY-RUN PREVIEW (zero host/state mutation)")
                print("============================================================\n")
            elif rem_summary and getattr(args, "patch_all", False) and not getattr(args, "tech", None) and not getattr(args, "patch_limit", None):
                gate_tag = "PASS (100% REMEDIATED)" if rem_summary["fixable_count"] == 0 and failed == 0 else f"PARTIAL ({rem_summary['fixable_count']} remaining)"
                print("\n============================================================")
                print("  EXULTIA ONE-SHOT THREAT FEED VALIDATION SUMMARY")
                print("============================================================")
                print(f"  Host OS / Distro:          {target_os or engine.detect_host_os()}")
                print(f"  Registered Feed Items:     {rem_summary.get('registered_total', rem_summary['applicable_total'])}")
                print(f"  Applicable to Host Stack:  {rem_summary['applicable_total']}")
                print(f"  Not Applicable (N/A):      {rem_summary.get('not_applicable_count', 0)}")
                print(f"  Applied & Verified Now:    {applied}/{total_to_apply} (attempted only: {attempted}, failed: {failed})")
                print(f"  Total Active Remediations: {rem_summary['remediated_count']}/{rem_summary['applicable_total']}")
                print(f"  Fixable Items Remaining:   {rem_summary['fixable_count']}")
                print(f"  Elapsed Execution Time:    {elapsed_total_s:.2f}s")
                print(f"  Validation Gate Result:    {gate_tag}")
                print("============================================================\n")
            else:
                rem_note = f" ({rem_summary['fixable_count']} fixable remaining on host)" if rem_summary else ""
                print(f"\n[Exultia] Completed in {elapsed_total_s:.2f}s. Applied {applied}/{total_to_apply} remediations (attempted only: {attempted}){rem_note}.")
        sys.exit(0 if ((applied > 0 or attempted > 0) and failed == 0) or total_to_apply == 0 else 1)

    elif args.command in ("patch", "upgrade"):
        if getattr(args, "fix_drift", False):
            _run_drift_command(
                engine,
                "fix",
                getattr(args, "compliance_mode", "sox_pci"),
                args.dry_run,
                args.json,
                policy_file=getattr(args, "drift_policy_file", None),
                host_role=getattr(args, "host_role", None),
                approve_gated=bool(getattr(args, "approve_gated", False)),
            )

        if args.fullauto:
            if not args.confirm:
                sys.stderr.write(
                    "[Exultia Error] --fullauto requires secondary confirmation flag --confirm "
                    "(e.g., `xul patch --fullauto --confirm`).\n"
                )
                sys.exit(2)
            fa_res = engine.execute_fullauto_cycle(
                confirm=True,
                os_filter=args.os,
                feed_url=args.feed_url,
                argent_feed_url=getattr(args, "argent_feed_url", None) or args.feed_url,
                secondary_feed=getattr(args, "secondary_feed", None),
                drain_grace_seconds=int(getattr(args, "drain_grace_seconds", 0) or 0),
                pre_patch_hook=getattr(args, "pre_patch_hook", None),
                post_patch_hook=getattr(args, "post_patch_hook", None),
                dry_run=args.dry_run,
            )
            if args.json:
                print(json.dumps(fa_res, indent=2))
            elif fa_res.get("status") == "blocked_license_required":
                sys.stderr.write(f"[Exultia License Gate] {fa_res.get('message')}\n")
            sys.exit(1 if fa_res.get("status") == "blocked_license_required" else 0)

        deferred_list = (
            [w.strip() for w in args.deferred_windows.split(",") if w.strip()]
            if getattr(args, "deferred_windows", None)
            else None
        )

        wants_bundle_staging = bool(
            args.stage_only
            or args.auto_stage_patches
            or args.auto_patch_non_reboot
            or args.disruptive_auto_reboot
            or deferred_list
            or getattr(args, "defer_until", None)
        )

        if (args.vendor_native or args.kernel_livepatch) and not wants_bundle_staging and not getattr(args, "cve", None) and not getattr(args, "tech", None) and not getattr(args, "patch_all", False):
            target_os = engine.detect_host_os(args.os)
            vendor_res = None
            klp_res = None
            if args.vendor_native:
                vendor_res = engine.execute_vendor_native_updates(
                    os_filter=target_os,
                    include_disruptive=False,
                    enable_builtin_autoupdate=True,
                    dry_run=args.dry_run,
                )
            if args.kernel_livepatch and args.livepatch_mode != "disabled":
                klp_res = engine.apply_kernel_livepatches(
                    mode=args.livepatch_mode,
                    dry_run=args.dry_run,
                )
            summary = {
                "target_os": target_os,
                "vendor_native_updates": bool(args.vendor_native),
                "vendor_native_result": vendor_res,
                "kernel_livepatch": bool(args.kernel_livepatch),
                "kernel_livepatch_result": klp_res,
            }
            if args.json:
                print(json.dumps(summary, indent=2))
            vendor_ok = (not args.vendor_native) or (isinstance(vendor_res, dict) and vendor_res.get("status") in ("success", "dry_run_preview"))
            sys.exit(0 if vendor_ok else 1)

        if wants_bundle_staging:
            if (args.stage_only or args.auto_stage_patches) and not (
                args.auto_patch_non_reboot
                or args.disruptive_auto_reboot
                or args.vendor_native
                or args.kernel_livepatch
            ):
                staged = engine.stage_os_patches(
                    os_filter=args.os,
                    feed_url=args.feed_url,
                    secondary_feed=getattr(args, "secondary_feed", None),
                    custom_staging_dir=args.staging_dir,
                    dry_run=args.dry_run,
                )
                if args.json:
                    print(json.dumps([s.to_dict() for s in staged], indent=2))
                sys.exit(0)

            summary = engine.execute_staged_patch_policy(
                os_filter=args.os,
                auto_patch_non_reboot=args.auto_patch_non_reboot,
                disruptive_auto_reboot=args.disruptive_auto_reboot,
                off_peak_window=args.off_peak_window,
                deferred_windows=deferred_list,
                defer_disruptive_until=getattr(args, "defer_until", None),
                vendor_native_updates=args.vendor_native,
                kernel_livepatch=args.kernel_livepatch,
                kernel_livepatch_mode=args.livepatch_mode,
                feed_url=args.feed_url,
                secondary_feed=getattr(args, "secondary_feed", None),
                dry_run=args.dry_run
            )
            if args.json:
                print(json.dumps(summary, indent=2))
            sys.exit(0)

        success = engine.upgrade_os_packages(
            bundle_id=args.bundle,
            os_filter=args.os,
            feed_url=args.feed_url,
            secondary_feed=getattr(args, "secondary_feed", None),
            dry_run=args.dry_run
        )
        sys.exit(0 if success else 1)

    elif args.command == "rollback":
        is_rb_dry = bool(getattr(args, "dry_run", False))
        if getattr(args, "livepatch", False):
            if not args.cve:
                sys.stderr.write("[Exultia Error] Please specify a CVE ID to unload a kernel livepatch (e.g. `xul rollback CVE-2024-1086 --livepatch`).\n")
                sys.exit(2)
            ok = engine.unload_kernel_livepatch(cve_id=args.cve, dry_run=is_rb_dry)
            if args.json:
                rb_lp_payload = (
                    {"dry_run": True, "would_unload": ok, "cve_id": args.cve}
                    if is_rb_dry
                    else {"unloaded": ok, "cve_id": args.cve}
                )
                print(json.dumps(rb_lp_payload, indent=2))
            elif is_rb_dry:
                print(f"[DRY-RUN] Would unload kernel livepatch for {args.cve}: {ok}")
            sys.exit(0 if ok else 1)
        if getattr(args, "rollback_all", False):
            rolled = engine.rollback_all_patches(
                dry_run=is_rb_dry,
                quiet_output=bool(args.json),
            )
            if args.json:
                rb_all_payload = (
                    {"dry_run": True, "would_rollback_cves": rolled}
                    if is_rb_dry
                    else {"rolled_back_cves": rolled}
                )
                print(json.dumps(rb_all_payload, indent=2))
            elif is_rb_dry:
                print(f"\n[Exultia] [DRY-RUN] Would roll back {rolled} active remediation(s) to baseline.")
            else:
                print(f"\n[Exultia] Rolled back {rolled} active remediation(s) to baseline.")
            sys.exit(0)
        is_latest = bool(args.latest or not args.cve)
        success = engine.rollback_patch(
            cve_id=args.cve,
            latest=is_latest,
            dry_run=is_rb_dry,
        )
        if args.json and is_rb_dry:
            print(json.dumps({"dry_run": True, "would_rollback": success, "cve_id": args.cve}, indent=2))
        sys.exit(0 if success else 1)

    elif args.command in ("run", "daemon"):
        if args.fullauto and not args.confirm:
            sys.stderr.write(
                "[Exultia Error] --fullauto mode requires the secondary confirmation argument --confirm "
                "(usage: `xul run --fullauto --confirm`).\n"
            )
            sys.exit(2)

        deferred_list = (
            [w.strip() for w in args.deferred_windows.split(",") if w.strip()]
            if args.deferred_windows
            else None
        )

        daemon = KineticDaemon(
            engine=engine,
            feed_url=args.feed_url,
            argent_feed_url=getattr(args, "argent_feed_url", None) or args.feed_url,
            secondary_feed=getattr(args, "secondary_feed", None),
            token=args.token,
            interval=args.interval,
            ring=args.ring,
            revert_drift=args.revert_drift,
            compliance_mode=args.compliance_mode,
            os_distro=args.os,
            staging_dir=args.staging_dir,
            auto_stage_patches=args.auto_stage_patches,
            auto_patch_non_reboot=args.auto_patch_non_reboot,
            disruptive_auto_reboot=args.disruptive_auto_reboot,
            off_peak_window=args.off_peak_window,
            deferred_windows=deferred_list,
            defer_disruptive_until=args.defer_until,
            vendor_native_updates=args.vendor_native,
            kernel_livepatch=args.kernel_livepatch,
            kernel_livepatch_mode=args.livepatch_mode,
            enable_scheduler=args.enable_scheduler,
            schedule_cron=args.schedule_cron,
            webhook_listen=args.webhook_listen,
            webhook_host=args.webhook_host,
            webhook_port=args.webhook_port,
            webhook_secret=args.webhook_secret,
            drift_policy_file=getattr(args, "drift_policy_file", None),
            host_role=getattr(args, "host_role", None),
            approve_gated_drift=bool(getattr(args, "approve_gated", False)),
            fullauto=args.fullauto,
            confirm=args.confirm,
            drain_grace_seconds=args.drain_grace_seconds,
            pre_patch_hook=args.pre_patch_hook,
            post_patch_hook=args.post_patch_hook,
            tech_filter=getattr(args, "tech", None),
            dry_run=args.dry_run,
            auto_update=bool(getattr(args, "auto_update", True)),
            update_check_interval=getattr(args, "update_check_interval", None),
            update_channel=getattr(args, "update_channel", None),
            allow_downgrade=getattr(args, "allow_downgrade", None),
        )
        if args.once:
            daemon.validate_continuous_fleet_entitlement()
            total = daemon.run_once()
            if daemon._pending_restart_binary is not None:
                rc = handoff_to_updated_binary(daemon._pending_restart_binary, quiet=bool(args.json))
                sys.exit(rc)
            if args.json:
                print(json.dumps({
                    "once": True,
                    "total_actions": total,
                    "patch_management_summary": daemon.last_patch_management_summary,
                    "fullauto_summary": daemon.last_fullauto_summary,
                    "scheduler_summary": daemon.last_scheduler_summary,
                    "self_update": daemon.last_self_update_result,
                }, indent=2))
            sys.exit(0)
        daemon.start()

    elif args.command == "schedule":
        cron_expr_str = str(args.cron or "").strip()
        cron_min_field = cron_expr_str.split()[0] if cron_expr_str else ""
        is_sub_hourly_cron = False
        if cron_min_field == "*" or "," in cron_min_field or "-" in cron_min_field:
            is_sub_hourly_cron = True
        elif cron_min_field.startswith("*/"):
            try:
                is_sub_hourly_cron = int(cron_min_field[2:]) < 60
            except ValueError:
                is_sub_hourly_cron = False
        if is_sub_hourly_cron and not args.dry_run and not is_test_mode():
            ent_ok, _ent_meta, ent_msg = engine.verify_commercial_entitlement(require_fleet_tier=True)
            if not ent_ok:
                sys.stderr.write(f"[Exultia License Gate] Sub-hourly schedule requires fleet entitlement: {ent_msg}\n")
                sys.exit(1)
        res = engine.configure_system_scheduler(
            mode=args.mode,
            sync_cron=args.cron,
            deferred_window=args.deferred_window,
            enable_vendor_native_timer=True,
            os_filter=args.os,
            dry_run=args.dry_run,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        elif args.dry_run:
            print(f"[Exultia Scheduler] [DRY-RUN] Preview for {res['mode']} scheduler (OS '{res['target_os']}'):")
            for f in res.get("would_install_files") or res.get("installed_files") or []:
                print(f"  • [DRY-RUN] Would install: {f}")
        else:
            print(f"[Exultia Scheduler] Configured {res['mode']} scheduler for OS '{res['target_os']}':")
            for f in res["installed_files"]:
                print(f"  • Installed: {f}")
        sys.exit(0)

    elif args.command == "webhook":
        listener = KineticWebhookListener(
            engine=engine,
            host=args.host,
            port=args.port,
            secret=args.secret,
            os_filter=args.os,
            secondary_feed=getattr(args, "secondary_feed", None),
            dry_run=args.dry_run,
        )
        listener.serve_forever()

    elif args.command == "livepatch":
        if args.action == "probe":
            caps = engine.probe_kernel_livepatch_capabilities()
            if args.json:
                print(json.dumps(caps, indent=2))
            else:
                print(f"[Exultia Kernel Livepatch] Host Kernel: {caps['kernel_release']} ({caps['architecture']})")
                print(f"  • CONFIG_LIVEPATCH (/sys/kernel/livepatch): {caps['config_livepatch_supported']}")
                print(f"  • BTF / eBPF CO-RE (/sys/kernel/btf/vmlinux): {caps['btf_ebpf_core_supported']}")
                print(f"  • kprobes (/sys/kernel/tracing/kprobe_events): {caps['kprobes_supported']}")
                print(f"  • Recommended Non-Commercial Backend: {caps['recommended_backend']}")
            sys.exit(0)
        elif args.action == "apply":
            res = engine.apply_kernel_livepatches(
                cve_filter=args.cve,
                mode=args.mode,
                compile_klp=args.compile_klp,
                dry_run=args.dry_run,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            sys.exit(0)
        elif args.action in ("unload", "rollback"):
            if not args.cve:
                sys.stderr.write("[Exultia Error] Please specify --cve=<CVE_ID> to unload a kernel livepatch.\n")
                sys.exit(2)
            ok = engine.unload_kernel_livepatch(cve_id=args.cve, dry_run=args.dry_run)
            if args.json:
                print(json.dumps({"unloaded": ok, "cve_id": args.cve}, indent=2))
            sys.exit(0 if ok else 1)
        else:
            active = engine.livepatch_engine.get_active_livepatches()
            caps = engine.probe_kernel_livepatch_capabilities()
            payload = {"capabilities": caps, "active_livepatches": active}
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"[Exultia Kernel Livepatch] Active In-Memory Kernel Livepatches: {len(active)}")
                for item in active:
                    print(f"  • {item['livepatch_id']} ({item['cve_id']}) -> symbol `{item['target_symbol']}` [{item['status']}]")
            sys.exit(0)

    elif args.command == "drift":
        _run_drift_command(
            engine,
            args.action,
            args.compliance_mode,
            args.dry_run,
            args.json,
            policy_file=getattr(args, "drift_policy_file", None),
            host_role=getattr(args, "host_role", None),
            approve_gated=bool(getattr(args, "approve_gated", False)),
            in_maintenance_window=bool(getattr(args, "in_maintenance_window", False)),
            control_ids=getattr(args, "control_ids", None),
            full_report=bool(getattr(args, "full_report", False)),
        )

    elif args.command == "audit":
        if getattr(args, "insecure_defaults", False):
            insec_rep = audit_insecure_defaults(custom_root=getattr(args, "target_dir", None))
            if args.json:
                print(json.dumps(insec_rep, indent=2))
            else:
                print("\n======================================================================")
                print("  EXULTIA INSECURE-DEFAULTS & EFFECTIVE-CONFIG REFUTATION AUDIT")
                print("======================================================================")
                print(f"  Scanned Root:       {insec_rep['scannedRoot']}")
                print(f"  Confirmed Findings: {insec_rep['totalFindings']} | Refuted Candidates: {insec_rep['totalRefuted']}")
                print(f"  Coverage Summary:   {insec_rep['coverage']}")
                for f_item in insec_rep["findings"]:
                    print(f"  • [{f_item['severity']}] [{f_item['category']}] {f_item['file']}:{f_item['line']} — {f_item['detail']}")
                for r_item in insec_rep["refutedCandidates"]:
                    print(f"  • [REFUTED] [{r_item['category']}] {r_item['file']}:{r_item['line']} — {r_item['refutation_reason']}")
                print("======================================================================\n")
            sys.exit(1 if insec_rep["totalFindings"] > 0 else 0)

        if getattr(args, "supply_chain", False):
            sc_target = getattr(args, "target_dir", None) or os.getcwd()
            sc_rep = audit_supply_chain_lockfiles(sc_target)
            if args.json:
                print(json.dumps(sc_rep, indent=2))
            else:
                print("\n======================================================================")
                print("  EXULTIA OFFLINE SUPPLY-CHAIN LOCKFILE & LIFECYCLE RISK AUDIT")
                print("======================================================================")
                print(f"  Target Directory:      {sc_rep['targetDir']}")
                print(f"  Manifests Found:       {', '.join(sc_rep['manifestsFound']) or 'None'}")
                print(f"  Dependencies Assessed: {sc_rep['dependenciesAssessed']} | Flagged Findings: {sc_rep['totalFindings']}")
                print(f"  Tri-State Coverage:    {sc_rep['coverage']}")
                for f_item in sc_rep["findings"]:
                    print(f"  • [{f_item['severity']}] [{f_item['criterion']}] {f_item['package']} — {f_item['detail']}")
                print("======================================================================\n")
            sys.exit(0 if sc_rep["status"] == "clean" else 1)

        _run_drift_command(
            engine,
            "audit",
            args.compliance_mode,
            True,
            args.json,
            policy_file=getattr(args, "drift_policy_file", None),
            host_role=getattr(args, "host_role", None),
            approve_gated=bool(getattr(args, "approve_gated", False)),
            in_maintenance_window=bool(getattr(args, "in_maintenance_window", False)),
            control_ids=getattr(args, "control_ids", None),
            full_report=bool(getattr(args, "full_report", False)),
        )

    elif args.command == "fix":
        _run_drift_command(
            engine,
            "fix",
            args.compliance_mode,
            args.dry_run,
            args.json,
            policy_file=getattr(args, "drift_policy_file", None),
            host_role=getattr(args, "host_role", None),
            approve_gated=bool(getattr(args, "approve_gated", False)),
            in_maintenance_window=bool(getattr(args, "in_maintenance_window", False)),
            control_ids=getattr(args, "control_ids", None),
            full_report=bool(getattr(args, "full_report", False)),
        )

    elif args.command == "compile":
        compiled = engine.compile_remediation_artifact(
            cve_id=args.cve,
            output_format=args.format,
            feed_url=args.feed_url,
        )
        if args.json:
            print(json.dumps(compiled, indent=2))
        else:
            print(f"\n[Exultia Compiler] Compiled Remediation Artifacts for {compiled['cve_id']} — {compiled['title']}")
            if compiled.get("posix_script"):
                print("\n--- Standalone POSIX Hotfix Script ---")
                print(compiled["posix_script"])
            if compiled.get("ansible_playbook"):
                print("\n--- Serialized 10% Canary Ansible Playbook ---")
                print(compiled["ansible_playbook"])
        sys.exit(0)

    elif args.command == "feed":
        if getattr(args, "verify", False):
            verify_os = (
                None
                if (args.os and str(args.os).strip().lower() == "all")
                else (args.os if _flag_present(normalized, "--os") else (None if getattr(args, "cve", None) else args.os))
            )
            patches = []
            candidate_urls = [args.feed_url]
            extra_url = getattr(args, "argent_feed_url", None)
            if extra_url and extra_url != args.feed_url and "/api/argent" not in str(extra_url).lower():
                candidate_urls.append(extra_url)
            for cand_url in candidate_urls:
                fetched = engine.fetch_feed(
                    feed_url=cand_url,
                    os_distro=verify_os,
                    cve_filter=getattr(args, "cve", None),
                    tech_filter=getattr(args, "tech", None),
                )
                if args.cve:
                    fetched = [p for p in fetched if p.matches_identifier(args.cve)]
                elif args.search:
                    q_low = str(args.search).lower()
                    fetched = [p for p in fetched if q_low in str(p.title).lower() or q_low in str(p.short_tech or "").lower() or q_low in str(p.id).lower()]
                if fetched:
                    patches = fetched
                    break

            if not patches:
                print("[Exultia] Error: Zero patches matched the verification query; cannot verify empty set.")
                sys.exit(1)

            all_ok = True
            print("\n[Exultia] ─── Verifying SLSA Build Level 2 Cryptographic Provenance ───")
            for p in patches:
                ok, msg = ProvenanceVerifier.verify_patch(p)
                print(f"  • {p.cve_id}: [{'PASS' if ok else 'FAIL'}] {msg}")
                print(f"    Cosign Digest: {p.provenance.cosign_digest}")
                if not ok:
                    all_ok = False
            sys.exit(0 if all_ok else 1)

        eff_feed_os = (
            None
            if (args.os and str(args.os).strip().lower() == "all")
            else (args.os or (None if args.cve else engine.detect_host_os()))
        )
        res = engine.query_unified_feed(
            search=args.search,
            cve_id=args.cve,
            os_filter=eff_feed_os,
            domain_filter=getattr(args, "domain", None),
            tech_filter=getattr(args, "tech", None),
            feed_url=args.feed_url,
            argent_feed_url=getattr(args, "argent_feed_url", None) or args.feed_url,
            secondary_feed=getattr(args, "secondary_feed", None),
        )
        if getattr(args, "only_fixable", False):
            res["items"] = [x for x in res["items"] if not x.get("remediated") and not x.get("abstained_state")]
            res["total_matches"] = len(res["items"])

        if args.json:
            print(json.dumps(res, indent=2))
        else:
            tech_hdr = f" | Tech='{res['tech_filter']}'" if res.get("tech_filter") else ""
            abst_cnt = int(res.get("abstained_matches", 0) or 0)
            abst_hdr = f" | Abstained: {abst_cnt}" if abst_cnt > 0 else ""
            fix_hdr = f" | Fixable: {res.get('fixable_matches', res['total_matches'])}{abst_hdr} | Remediated: {res.get('remediated_matches', 0)}"
            print(f"\n[Exultia Vantage Feed] Query='{res['query']}'{tech_hdr} | Matches: {res['total_matches']}{fix_hdr}")
            disp_lim = max(1, int(getattr(args, "feed_limit", 15) or 15))
            for item in res["items"][:disp_lim]:
                reboot_tag = "REBOOT-REQ" if item["requires_reboot"] else "ZERO-REBOOT"
                state_tag = "REMEDIATED" if item.get("remediated") else (item.get("abstained_state") or "FIXABLE")
                tech_tag = str(item.get("short_tech") or "core").lower()
                fix_sum = item.get("fix_summary") or "Validated remediation available"
                fbom_tag = item.get("fbom_id") or f"FBOM-{item['id']}"
                rule_sfx = f" ({item['expression_rule_id']})" if item.get("expression_rule_id") else ""
                print(f"  • [{item['id']}] [{state_tag}] ({item['severity']} | {tech_tag} | {reboot_tag}) {item['title']}")
                print(f"    Fix:  {fix_sum}")
                print(f"    Proof: {fbom_tag}{rule_sfx}")
            if len(res["items"]) > disp_lim:
                print(f"  ... ({len(res['items']) - disp_lim} more items — pass `--limit N` or `--tech <name>` to filter)")
        sys.exit(0)

    elif args.command == "status":
        if getattr(args, "test", False) or getattr(args, "behavioral", False):
            if getattr(args, "behavioral", False):
                beh = run_behavioral_exploit_gate(
                    str(engine.base_dir),
                    allow_degraded=bool(getattr(args, "allow_degraded", False)),
                )
                if args.json:
                    print(json.dumps(beh, indent=2))
                    sys.exit(0 if beh.get("passed") else 1)
                self_ok = run_self_test(engine)
                _print_behavioral_gate_report(beh)
                sys.exit(0 if (self_ok and beh.get("passed")) else 1)
            ok = run_self_test(engine)
            sys.exit(0 if ok else 1)

        if getattr(args, "cbom", None) is not None:
            out_path = args.cbom if args.cbom else getattr(args, "cbom_out", None)
            cbom_doc = engine.generate_activity_cbom(
                output_path=out_path,
                staging_dir=getattr(args, "staging_dir", None),
            )
            if len(cbom_doc.get("components") or []) > 100:
                print(json.dumps(cbom_doc, separators=(",", ":")))
            else:
                print(json.dumps(cbom_doc, indent=2))
            sys.exit(0)

        if getattr(args, "init_config", False):
            written_path = engine.write_default_config_file(output_path=getattr(args, "config_file", None), overwrite=True)
            print(f"[Exultia Config] Initialized sideloaded daemon configuration file: {written_path}")
            if not getattr(args, "set_pairs", None) and not getattr(args, "show_config", False):
                sys.exit(0)

        if getattr(args, "set_pairs", None):
            for pair in args.set_pairs:
                if "=" not in pair:
                    sys.stderr.write(f"[Exultia Config Error] Invalid --set syntax '{pair}'. Expected key=value.\n")
                    sys.exit(2)
                k, v = pair.split("=", 1)
                updated_file = engine.update_config_file_key(k.strip(), v.strip(), config_path=getattr(args, "config_file", None))
                print(f"[Exultia Config] Updated {k.strip()} = {v.strip()} in {updated_file}")
            if not getattr(args, "show_config", False):
                sys.exit(0)

        if getattr(args, "self_heal_action", None):
            sh_act = args.self_heal_action
            if sh_act == "clear":
                if engine.learned_heals_file.exists():
                    engine.learned_heals_file.unlink(missing_ok=True)
                import shutil
                shutil.rmtree(engine.base_dir / "ai-demo", ignore_errors=True)
                print("[Kinetic Neural Healer] Cleared learned self-heal cache.")
                sys.exit(0)
            if sh_act == "list":
                print(json.dumps(engine.get_learned_heals(), indent=2))
                sys.exit(0)
            if sh_act == "status":
                heals = engine.get_learned_heals()
                active_ep = engine.get_ai_endpoint_url()
                print(f"[Kinetic Neural Healer] Active Policy Mode:      {engine.get_ai_self_heal_mode().upper()} (off | manual | auto)")
                print(f"[Kinetic Neural Healer] Neural Link Destination: {active_ep or 'EXULTIA_DEFAULT_RELAY (https://exultia.tech/api/kinetic/self-heal)'}")
                print(f"[Kinetic Neural Healer] Learned Cache Rules:     {len(heals)} ({engine.learned_heals_file})")
                sys.exit(0)
            if sh_act == "demo":
                if getattr(args, "ai_auto", False):
                    os.environ["EXULTIA_AI_MODE"] = "auto"
                elif getattr(args, "ai_manual", False):
                    os.environ["EXULTIA_AI_MODE"] = "manual"
                elif getattr(args, "ai_off", False):
                    os.environ["EXULTIA_AI_MODE"] = "off"
                else:
                    os.environ.setdefault("EXULTIA_AI_MODE", "auto")
                active_demo_mode = engine.get_ai_self_heal_mode()
                print("\n======================================================================")
                print(f"  EXULTIA NEURAL SELF-HEALING ENGINE (POLICY: {active_demo_mode.upper()} | REDACTED RELAY)")
                print("======================================================================")
                if engine.learned_heals_file.exists():
                    engine.learned_heals_file.unlink(missing_ok=True)
                import shutil
                demo_dir = engine.base_dir / "ai-demo"
                shutil.rmtree(demo_dir, ignore_errors=True)
                demo_conf = demo_dir / "00-hotfix.conf"
                demo_conf_2 = demo_dir / "stage2.conf"
                demo_cmd_1 = f"[[ -d {engine.base_dir} ]] && echo -e '# Exultia AI Hotfix\\nLoginGraceTime 0' > {demo_conf}"
                print(f"\n[Stage 1] Executing broken command (Bashism `[[ ]]` + `echo -e` + missing parent dir under /bin/sh):")
                print(f"  > {demo_cmd_1}")
                rc1, _ = engine.execute_shell(demo_cmd_1, dry_run=False, allow_self_heal=True)
                print(f"  => Stage 1 Final Result: {'PASS (rc=0)' if rc1 == 0 else f'FAIL (rc={rc1})'}")

                demo_cmd_2 = f"source /dev/null && [[ -d {engine.base_dir} ]] && echo -e '# Stage 2 Check' > {demo_conf_2}"
                print(f"\n[Stage 2] Executing broken command (Bash `source` + `[[ ]]` + `echo -e` safe local check):")
                print(f"  > {demo_cmd_2}")
                rc2, _ = engine.execute_shell(demo_cmd_2, dry_run=False, allow_self_heal=True)
                print(f"  => Stage 2 Final Result: {'PASS (rc=0)' if rc2 == 0 else f'FAIL (rc={rc2})'}")

                import hashlib as _hl
                demo_key_1 = _hl.sha256(demo_cmd_1.strip().encode("utf-8")).hexdigest()[:16]
                if rc1 == 0 and demo_key_1 not in engine.get_learned_heals():
                    engine.save_learned_heal(
                        demo_cmd_1,
                        f"mkdir -p {demo_dir} && printf \"%b\\n\" '# Exultia AI Hotfix\\nLoginGraceTime 0' > {demo_conf}",
                        {"engine": "exultia-reflex-core", "fix_category": "POSIX_SYNTAX", "root_cause": "Demo learned cache entry"},
                    )
                cached_entry = engine.get_learned_heals().get(demo_key_1)
                print(f"\n[Stage 3] Reading back Stage 1 repair from learned_heals.json (<1ms cache hit):")
                print(f"  > key={demo_key_1} hit={bool(cached_entry)}")
                if cached_entry and cached_entry.get("repaired_command"):
                    rc3, _ = engine.execute_shell(cached_entry["repaired_command"], dry_run=False, allow_self_heal=False)
                else:
                    rc3 = 1
                print(f"  => Stage 3 Final Result: {'PASS (rc=0)' if rc3 == 0 else f'FAIL (rc={rc3})'}")
                shutil.rmtree(demo_dir, ignore_errors=True)
                print("======================================================================\n")
                sys.exit(0 if (rc1 == 0 and rc2 == 0 and rc3 == 0) else 1)

        info = engine.status()
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            policy = info.get("patch_policy", {})
            cfg_file = info.get("active_config_file") or policy.get("config_file_path") or "None (using CLI/policy defaults)"
            print("\n=================================================")
            print(f"  EXULTIA UNIFIED HOST STATUS (v{info['kinetic_version']})")
            print("=================================================")
            print(f"  Host Platform:      {info['host_os']} (distro: {info.get('detected_distro', 'linux')})")
            print(f"  Active Config File: {cfg_file}")
            print(f"  State Directory:    {info['state_directory']}")
            print(f"  Staging Directory:  {info.get('staging_directory', 'N/A')}")
            print(f"  Active Hotfixes:    {info['active_hotfixes_count']}")
            if "fixable_threat_items_count" in info:
                na_sfx = (
                    f" / {info['threat_feed_not_applicable_count']} N/A / {info['threat_feed_registered_count']} registered"
                    if "threat_feed_not_applicable_count" in info and "threat_feed_registered_count" in info
                    else ""
                )
                print(
                    f"  Fixable Feed Items: {info['fixable_threat_items_count']} unapplied "
                    f"({info.get('remediated_threat_items_count', 0)} remediated / "
                    f"{info.get('threat_feed_applicable_count', 0)} applicable{na_sfx})"
                )
            print(f"  Kernel Livepatches: {info.get('active_kernel_livepatches_count', 0)}")
            print(f"  Staged OS Patches:  {info.get('staged_patches_count', 0)} (deferred off-peak: {info.get('deferred_off_peak_count', 0)})")
            print(f"  Rolled Back Patches:{info['rolled_back_count']}")
            print(f"  Total Snapshots:    {info['total_snapshots']}")
            print("-------------------------------------------------")
            print("  Unified Daemon Policy:")
            print(f"    • Auto-Stage OS Patches:     {'ENABLED' if policy.get('auto_stage_patches', True) else 'DISABLED'}")
            print(f"    • Vendor Built-in Updates:   {'ENABLED' if policy.get('vendor_native_updates', False) else 'DISABLED'}")
            print(f"    • Kernel Livepatching:       {'ENABLED' if policy.get('kernel_livepatch_enabled', False) else 'DISABLED'} ({policy.get('kernel_livepatch_mode', 'auto')})")
            print(f"    • Auto-Patch Non-Reboot:     {'ENABLED' if policy.get('auto_patch_non_reboot', False) else 'DISABLED'}")
            print(f"    • Disruptive Auto-Reboot:    {'ENABLED' if policy.get('disruptive_auto_reboot', False) else 'DISABLED'}")
            print(f"    • Maintenance Window:        {policy.get('off_peak_window', '02:00-05:00')}")
            print(f"    • Scheduler Mode:            {policy.get('scheduler_mode', 'systemd')}")
            print(f"    • Enterprise Webhook Mode:   {'ENABLED' if policy.get('webhook_enabled', False) else 'DISABLED'}")
            print(f"    • FullAuto HA Mode:          {'ACTIVE (--confirm)' if policy.get('fullauto_confirmed', False) else 'DISABLED'}")
            print(f"    • Neural Self-Heal Policy:   {str(policy.get('ai_self_heal_mode', 'manual')).upper()} (off | manual | auto)")
            custom_ep = policy.get("ai_endpoint_url")
            print(f"    • Neural Link Destination:   {f'CORPORATE_CUSTOM ({custom_ep})' if custom_ep else 'EXULTIA_DEFAULT_RELAY (https://exultia.tech/api/kinetic/self-heal)'}")
            net_st = info.get("network") or {}
            eff_proxy = net_st.get("https_proxy") or net_st.get("http_proxy") or net_st.get("proxy")
            print(f"    • Outbound Proxy:            {eff_proxy if eff_proxy else 'Direct (none)'}")
            eff_ca = net_st.get("ca_bundle")
            bundled_ca = net_st.get("bundled_ca_bundle")
            print(f"    • Corporate Root CA:         {eff_ca if eff_ca else ('System + Bundled Mozilla CA' if bundled_ca else 'System Default')}")
            su_st = info.get("self_update") or {}
            print(
                f"    • Continuous Self-Update:    {'ENABLED' if policy.get('auto_update', True) else 'DISABLED'} "
                f"(every {policy.get('update_check_interval', 3600)}s; last={su_st.get('last_result') or 'never'})"
            )
            print("-------------------------------------------------")
            if info['active_hotfixes']:
                print(f"  Active Hotfixes ({len(info['active_hotfixes'])}):")
                for h in info['active_hotfixes'][:20]:
                    print(f"    • {h['cve_id']}: {h['target']} (applied {h['applied_at']})")
                if len(info['active_hotfixes']) > 20:
                    print(f"    ... ({len(info['active_hotfixes']) - 20} additional active snapshots; run `xul status --json` for full list)")
            elif info.get("fixable_threat_items_count", 0) > 0:
                print(
                    f"  WARNING: {info['fixable_threat_items_count']} fixable threat-feed items pending remediation "
                    f"(run `xul feed`, `xul patch <CVE>`, `xul patch --tech <tech>`, or `xul patch --all`)."
                )
            else:
                print("  No active hotfixes applied. Host at clean baseline.")

            if info.get("staged_patches"):
                staged_list = info["staged_patches"]
                print(f"\n  Local Staged OS Patches ({len(staged_list)}):")
                for sp in staged_list[:20]:
                    reboot_flag = "REBOOT-REQUIRED" if sp.get("requires_reboot") else "NON-REBOOT"
                    print(f"    • {sp['patch_id']} [{sp['os_distro']}] ({reboot_flag}) -> {sp['status']} | {sp['local_bundle_path']}")
                if len(staged_list) > 20:
                    print(f"    ... ({len(staged_list) - 20} additional staged patches; run `xul status --json` for full list)")

            if getattr(args, "probe_livepatch", False):
                caps = engine.probe_kernel_livepatch_capabilities()
                print(f"\n  Kernel Livepatch Probe ({caps['kernel_release']}):")
                print(f"    • CONFIG_LIVEPATCH: {caps['config_livepatch_supported']} | BTF/eBPF CO-RE: {caps['btf_ebpf_core_supported']} | Recommended: {caps['recommended_backend']}")

            if args.audit and info['recent_audit_trail']:
                print("\n  Recent Audit Trail:")
                for a in info['recent_audit_trail']:
                    print(f"    [{a.get('timestamp')}] {a.get('action')} {a.get('cve_id')} -> {a.get('status')} ({a.get('latency_ms', 0)}ms)")
            print("=================================================\n")
            if args.audit:
                _run_drift_command(
                    engine,
                    "audit",
                    getattr(args, "compliance_mode", "sox_pci"),
                    True,
                    False,
                    policy_file=getattr(args, "drift_policy_file", None),
                    host_role=getattr(args, "host_role", None),
                    approve_gated=bool(getattr(args, "approve_gated", False)),
                )

    elif args.command == "verify":
        patches = engine.fetch_feed(feed_url=args.feed_url, cve_filter=getattr(args, "cve", None))
        if args.cve:
            patches = [p for p in patches if p.matches_identifier(args.cve)]
        if not patches:
            print("[Exultia] Error: Zero patches matched the verification query; cannot verify empty set.")
            sys.exit(1)

        all_ok = True
        print("\n[Exultia] ─── Verifying SLSA Build Level 2 Cryptographic Provenance ───")
        for p in patches:
            ok, msg = ProvenanceVerifier.verify_patch(p)
            print(f"  • {p.cve_id}: [{'PASS' if ok else 'FAIL'}] {msg}")
            print(f"    Cosign Digest: {p.provenance.cosign_digest}")
            if not ok:
                all_ok = False

        sys.exit(0 if all_ok else 1)

    elif args.command == "cbom":
        out_path = getattr(args, "output_path", None) or getattr(args, "cbom_out", None)
        engine.reconcile_pending_reboots()
        cbom_doc = engine.generate_activity_cbom(
            output_path=out_path,
            staging_dir=getattr(args, "staging_dir", None),
        )
        if len(cbom_doc.get("components") or []) > 100:
            print(json.dumps(cbom_doc, separators=(",", ":")))
        else:
            print(json.dumps(cbom_doc, indent=2))
        sys.exit(0)

    elif args.command == "benchmark":
        iters = getattr(args, "iterations", 50)
        stats = engine.benchmark_rollback(iterations=iters)
        if getattr(args, "json", False):
            print(json.dumps(stats, indent=2))
        else:
            print("\n=== EXULTIA ON-DISK ATOMIC ROLLBACK BENCHMARK (config_file) ===")
            print(f"  Methodology    : {stats['methodology']}")
            print(f"  Iterations     : {stats['iterations']}")
            print(f"  Mean           : {stats['mean_ms']:.4f} ms")
            print(f"  Median (p50)   : {stats['median_ms']:.4f} ms")
            print(f"  p95 / p99      : {stats['p95_ms']:.4f} ms / {stats['p99_ms']:.4f} ms")
            print(f"  Min / Max      : {stats['min_ms']:.4f} ms / {stats['max_ms']:.4f} ms")
            print(f"  SHA-256 Match  : {stats['bitwise_matches']}/{stats['iterations']} ({stats['bitwise_match_percent']}%)")
        sys.exit(0)

    elif args.command == "test":
        if getattr(args, "behavioral", False):
            beh = run_behavioral_exploit_gate(
                str(engine.base_dir),
                allow_degraded=bool(getattr(args, "allow_degraded", False)),
            )
            if args.json:
                print(json.dumps(beh, indent=2))
                sys.exit(0 if beh.get("passed") else 1)
            self_ok = run_self_test(engine)
            _print_behavioral_gate_report(beh)
            sys.exit(0 if (self_ok and beh.get("passed")) else 1)
        ok = run_self_test(engine)
        sys.exit(0 if ok else 1)

    elif args.command == "attest":
        ver_path = getattr(args, "verify_bundle", None)
        if ver_path:
            pubkey_pin = getattr(args, "pubkey", None)
            if not pubkey_pin and not getattr(args, "allow_unpinned", False):
                err_out = {
                    "verified": False,
                    "error": "Unpinned attestation verification refused: pass --pubkey <64-hex> or explicit --allow-unpinned",
                }
                print(json.dumps(err_out, indent=2) if args.json else f"[Exultia Attest] [FAIL] {err_out['error']}")
                sys.exit(1)
            try:
                bundle_doc = json.loads(Path(ver_path).read_text(encoding="utf-8"))
            except Exception as exc:
                err_out = {"verified": False, "error": f"Failed reading attestation bundle '{ver_path}': {exc}"}
                print(json.dumps(err_out, indent=2) if args.json else f"[Exultia Attest] [FAIL] {err_out['error']}")
                sys.exit(1)
            ok, detail = verify_host_attestation(
                bundle_doc,
                expected_nonce=getattr(args, "nonce", None),
                expected_pubkey_hex=pubkey_pin,
            )
            if args.json:
                print(json.dumps(detail, indent=2))
            else:
                print(f"[Exultia Attest] [{'PASS' if ok else 'FAIL'}] tier={detail.get('trust_tier')} chain_entries={detail.get('eventlog_entries')} error={detail.get('error')}")
            sys.exit(0 if ok else 1)

        _prefs_att = getattr(engine, "sideloaded_preferences", None) or {}
        if _flag_present(normalized, "--pcr"):
            eff_pcr = int(getattr(args, "pcr", DEFAULT_TPM_PCR_INDEX))
        elif "tpm_pcr_index" in _prefs_att:
            eff_pcr = int(_prefs_att["tpm_pcr_index"])
        else:
            eff_pcr = int(getattr(args, "pcr", DEFAULT_TPM_PCR_INDEX))
        if eff_pcr < 16 or eff_pcr > 23:
            err_pcr = f"Invalid TPM PCR index {eff_pcr}; must be within [16, 23] for application attestation."
            if args.json:
                print(json.dumps({"error": err_pcr, "pcr_index": eff_pcr}, indent=2))
            else:
                sys.stderr.write(f"[Exultia Attest] [FAIL] {err_pcr}\n")
            sys.exit(2)

        if getattr(args, "extend_test", False):
            from .tpm_attest import HashChainedEventLog
            ev_rec = HashChainedEventLog(engine.base_dir).append_event(
                "ATTESTATION_CHECKPOINT",
                "SYSTEM",
                "VERIFIED",
                f"Attestation PCR[{eff_pcr}] checkpoint",
                extend_tpm=True,
                pcr_index=eff_pcr,
            )
            if not args.json:
                print(f"[Exultia Attest] Appended event seq={ev_rec.get('seq')} tpm_extended={ev_rec.get('tpm_extended')} pcr={eff_pcr}")

        bundle = generate_host_attestation(
            state_dir=engine.base_dir,
            nonce=getattr(args, "nonce", None),
            pcr_index=eff_pcr,
            cbom_path=engine.custom_cbom_path or engine.cbom_file,
            ak_context=getattr(args, "ak_context", None),
        )
        out_p = getattr(args, "output_path", None)
        if out_p:
            Path(out_p).parent.mkdir(parents=True, exist_ok=True)
            Path(out_p).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(bundle, indent=2))
        else:
            pay = bundle["payload"]
            print("\n=== EXULTIA HOST ATTESTATION V1 ===")
            print(f"  Trust Tier    : {pay['trust_tier']}")
            print(f"  Nonce         : {pay['nonce']}")
            print(f"  Eventlog      : intact={pay['eventlog']['intact']} entries={pay['eventlog']['entries']} head={str(pay['eventlog']['chain_head'])[:16]}...")
            print(f"  TPM Present   : {pay['tpm']['tpm_present']} (ver={pay['tpm'].get('tpm_version')}, pcr{pay['tpm']['pcr_index']}={str(pay['tpm'].get('pcr_sha256') or 'none')[:16]})")
            print(f"  Ed25519 Key   : {bundle['signature']['public_key_hex']}")
            if out_p:
                print(f"  Saved Bundle  : {out_p}")
        sys.exit(0)

    elif args.command == "self-heal":
        persisted_change = False
        if getattr(args, "set_ai_mode", None):
            new_mode = engine.set_ai_self_heal_mode(args.set_ai_mode)
            os.environ["EXULTIA_AI_MODE"] = new_mode
            print(f"[Kinetic Neural Healer] Persisted host Neural Self-Heal policy mode: {new_mode.upper()}")
            persisted_change = True
        if getattr(args, "set_ai_endpoint", None) is not None or getattr(args, "set_ai_model", None) is not None:
            ep_in = getattr(args, "set_ai_endpoint", None)
            if ep_in is None:
                ep_in = engine.get_ai_endpoint_url() or "default"
            saved_ep = engine.set_ai_endpoint_url(ep_in, getattr(args, "set_ai_model", None))
            if saved_ep:
                os.environ["EXULTIA_AI_ENDPOINT"] = saved_ep
                mod_tag = f" | Model: {engine.get_ai_model_name()}" if engine.get_ai_model_name() else ""
                print(f"[Kinetic Neural Healer] Persisted Corporate Neural Link Destination: {saved_ep}{mod_tag}")
            else:
                os.environ.pop("EXULTIA_AI_ENDPOINT", None)
                print("[Kinetic Neural Healer] Reset Neural Link Destination to Exultia Default Relay (https://exultia.tech/api/kinetic/self-heal)")
            persisted_change = True
        if persisted_change and not (getattr(args, "demo", False) or getattr(args, "broken_cmd", None) or getattr(args, "list_heals", False) or getattr(args, "clear_heals", False) or getattr(args, "show_heal_status", False)):
            sys.exit(0)
        if getattr(args, "one_shot_auto", False) or getattr(args, "ai_auto", False):
            os.environ["EXULTIA_AI_MODE"] = "auto"
        elif getattr(args, "one_shot_manual", False) or getattr(args, "ai_manual", False):
            os.environ["EXULTIA_AI_MODE"] = "manual"
        elif getattr(args, "ai_off", False):
            os.environ["EXULTIA_AI_MODE"] = "off"

        if getattr(args, "show_heal_status", False):
            heals = engine.get_learned_heals()
            active_ep = engine.get_ai_endpoint_url()
            active_mod = engine.get_ai_model_name()
            print(f"[Kinetic Neural Healer] Active Policy Mode:      {engine.get_ai_self_heal_mode().upper()} (off | manual | auto)")
            if active_ep:
                print(f"[Kinetic Neural Healer] Neural Link Destination: CORPORATE_CUSTOM -> {active_ep}{f' (model={active_mod})' if active_mod else ''}")
            else:
                print("[Kinetic Neural Healer] Neural Link Destination: EXULTIA_DEFAULT_RELAY -> https://exultia.tech/api/kinetic/self-heal")
            print(f"[Kinetic Neural Healer] Learned Cache Rules:     {len(heals)} ({engine.learned_heals_file})")
            sys.exit(0)
        if getattr(args, "clear_heals", False):
            if engine.learned_heals_file.exists():
                engine.learned_heals_file.unlink(missing_ok=True)
            print("[Kinetic Neural Healer] Cleared learned self-heal cache.")
            sys.exit(0)
        if getattr(args, "list_heals", False):
            heals = engine.get_learned_heals()
            print(json.dumps(heals, indent=2))
            sys.exit(0)
        if getattr(args, "broken_cmd", None):
            cmd_str = args.broken_cmd
            active_mode = engine.get_ai_self_heal_mode()
            print(f"[Kinetic Neural Healer] Executing command (policy={active_mode.upper()}):\n  > {cmd_str}")
            rc, out = engine.execute_shell(cmd_str, dry_run=getattr(args, "dry_run", False), allow_self_heal=True)
            print(f"[Kinetic Neural Healer] Final Exit Code: {rc}")
            if out:
                print(f"[Kinetic Neural Healer] Output:\n{out}")
            sys.exit(0 if rc == 0 else rc)

        # Default or --demo: run live 3-stage agentic self-healing demonstration respecting current policy
        active_demo_mode = engine.get_ai_self_heal_mode()
        print("\n======================================================================")
        print(f"  EXULTIA NEURAL SELF-HEALING ENGINE (POLICY: {active_demo_mode.upper()} | REDACTED RELAY)")
        print("======================================================================")
        if engine.learned_heals_file.exists():
            engine.learned_heals_file.unlink(missing_ok=True)
        import shutil
        demo_dir = engine.base_dir / "ai-demo"
        shutil.rmtree(demo_dir, ignore_errors=True)
        demo_conf = demo_dir / "00-hotfix.conf"
        demo_conf_2 = demo_dir / "stage2.conf"

        demo_cmd_1 = f"[[ -d {engine.base_dir} ]] && echo -e '# Exultia AI Hotfix\\nLoginGraceTime 0' > {demo_conf}"
        print(f"\n[Stage 1] Executing broken command (Bashism `[[ ]]` + `echo -e` + missing parent dir under /bin/sh):")
        print(f"  > {demo_cmd_1}")
        rc1, _ = engine.execute_shell(demo_cmd_1, dry_run=False, allow_self_heal=True)
        print(f"  => Stage 1 Final Result: {'PASS (rc=0)' if rc1 == 0 else f'FAIL (rc={rc1})'}")

        demo_cmd_2 = f"source /dev/null && [[ -d {engine.base_dir} ]] && echo -e '# Stage 2 Check' > {demo_conf_2}"
        print(f"\n[Stage 2] Executing broken command (Bash `source` + `[[ ]]` + `echo -e` safe local check):")
        print(f"  > {demo_cmd_2}")
        rc2, _ = engine.execute_shell(demo_cmd_2, dry_run=False, allow_self_heal=True)
        print(f"  => Stage 2 Final Result: {'PASS (rc=0)' if rc2 == 0 else f'FAIL (rc={rc2})'}")

        import hashlib as _hl
        demo_key_1 = _hl.sha256(demo_cmd_1.strip().encode("utf-8")).hexdigest()[:16]
        if rc1 == 0 and demo_key_1 not in engine.get_learned_heals():
            engine.save_learned_heal(
                demo_cmd_1,
                f"mkdir -p {demo_dir} && printf \"%b\\n\" '# Exultia AI Hotfix\\nLoginGraceTime 0' > {demo_conf}",
                {"engine": "exultia-reflex-core", "fix_category": "POSIX_SYNTAX", "root_cause": "Demo learned cache entry"},
            )
        cached_entry = engine.get_learned_heals().get(demo_key_1)
        print(f"\n[Stage 3] Reading back Stage 1 repair from learned_heals.json (<1ms cache hit):")
        print(f"  > key={demo_key_1} hit={bool(cached_entry)}")
        if cached_entry and cached_entry.get("repaired_command"):
            rc3, _ = engine.execute_shell(cached_entry["repaired_command"], dry_run=False, allow_self_heal=False)
        else:
            rc3 = 1
        print(f"  => Stage 3 Final Result: {'PASS (rc=0)' if rc3 == 0 else f'FAIL (rc={rc3})'}")
        shutil.rmtree(demo_dir, ignore_errors=True)
        print("======================================================================\n")
        sys.exit(0 if (rc1 == 0 and rc2 == 0 and rc3 == 0) else 1)

    elif args.command == "config":
        target_out = getattr(args, "output_path", None) or getattr(args, "config_file", None)
        if getattr(args, "init", False):
            written_path = engine.write_default_config_file(output_path=target_out, overwrite=bool(getattr(args, "force", False)))
            print(f"[Exultia Config] Initialized sideloaded daemon configuration file: {written_path}")
            if not getattr(args, "set_pairs", None) and not getattr(args, "show", False) and not getattr(args, "path", False):
                sys.exit(0)

        if getattr(args, "set_pairs", None):
            updated_file = None
            for pair in args.set_pairs:
                if "=" not in pair:
                    sys.stderr.write(f"[Exultia Config Error] Invalid --set syntax '{pair}'. Expected key=value (e.g. --set ai_self_heal_mode=auto).\n")
                    sys.exit(2)
                k, v = pair.split("=", 1)
                updated_file = engine.update_config_file_key(k.strip(), v.strip(), config_path=target_out)
                print(f"[Exultia Config] Updated {k.strip()} = {v.strip()} in {updated_file}")
            if not getattr(args, "show", False) and not getattr(args, "path", False):
                sys.exit(0)

        if getattr(args, "path", False):
            active_path = engine.active_config_file or engine.discover_config_file_path(target_out)
            print(str(active_path) if active_path else "None")
            sys.exit(0)

        if getattr(args, "validate", False):
            val_path = (
                Path(target_out)
                if target_out
                else (engine.active_config_file or engine.discover_config_file_path(None))
            )
            if not val_path or not Path(val_path).is_file():
                err_payload = {
                    "valid": False,
                    "config_file": str(val_path) if val_path else None,
                    "error": "Configuration file not found",
                    "sharp_edges": [],
                }
                if args.json:
                    print(json.dumps(err_payload, indent=2))
                else:
                    sys.stderr.write("[Exultia Config Validate] No configuration file found to validate.\n")
                sys.exit(2)
            parsed_val = KineticEngine.parse_sideloaded_config(Path(val_path), strict=False)
            edges = list(parsed_val.get("config_sharp_edges") or [])
            err_edges = [e for e in edges if e.get("severity") == "ERROR"]
            val_payload = {
                "valid": len(err_edges) == 0,
                "config_file": str(val_path),
                "error_count": len(err_edges),
                "warning_count": len(edges) - len(err_edges),
                "sharp_edges": edges,
            }
            if args.json:
                print(json.dumps(val_payload, indent=2))
            else:
                status_lbl = "PASS" if len(err_edges) == 0 else "FAIL"
                print(f"[Exultia Config Validate] [{status_lbl}] {val_path} (errors={len(err_edges)}, warnings={len(edges) - len(err_edges)})")
                for edge in edges:
                    print(f"  • [{edge.get('severity')}] {edge.get('code')} ({edge.get('key')}): {edge.get('message')}")
            sys.exit(0 if len(err_edges) == 0 else 1)

        # Default or --show: display active exultia.conf path and effective preferences
        active_path = engine.active_config_file or engine.discover_config_file_path(target_out)
        policy_dict = dict(engine.get_patch_policy().to_dict())
        prefs_sanitized = dict(engine.sideloaded_preferences)
        secret_keys = ("operator_token", "webhook_secret", "api_token", "operator_key", "ai_api_key")
        for sk in secret_keys:
            if prefs_sanitized.get(sk):
                prefs_sanitized[sk] = "***REDACTED***"
            if policy_dict.get(sk):
                policy_dict[sk] = "***REDACTED***"
        for pk in ("proxy", "http_proxy", "https_proxy"):
            if prefs_sanitized.get(pk):
                prefs_sanitized[pk] = mask_proxy_url(str(prefs_sanitized[pk]))
            if policy_dict.get(pk):
                policy_dict[pk] = mask_proxy_url(str(policy_dict[pk]))
        payload = {
            "active_config_file": str(active_path) if active_path else None,
            "sideloaded_preferences": prefs_sanitized,
            "effective_policy": policy_dict,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("\n======================================================================")
            print("  EXULTIA SIDELOADED DAEMON CONFIGURATION (`exultia.conf`)")
            print("======================================================================")
            print(f"  Active Config File:        {active_path if active_path else 'None (run `xul config --init` to generate)'}")
            print(f"  Sideloaded Keys Loaded:    {len(engine.sideloaded_preferences)}")
            print("----------------------------------------------------------------------")
            print("  Effective Daemon Preferences:")
            print(f"    • target_os:                 {policy_dict.get('target_os') or 'auto'}")
            print(f"    • ring:                      {policy_dict.get('ring', 0)}")
            print(f"    • sync_interval:             {policy_dict.get('sync_interval', 14400)}s")
            print(f"    • auto_stage_patches:        {policy_dict.get('auto_stage_patches', True)}")
            print(f"    • auto_patch_non_reboot:     {policy_dict.get('auto_patch_non_reboot', False)}")
            print(f"    • vendor_native_updates:     {policy_dict.get('vendor_native_updates', False)}")
            print(f"    • kernel_livepatch_enabled:  {policy_dict.get('kernel_livepatch_enabled', False)} (mode={policy_dict.get('kernel_livepatch_mode', 'auto')})")
            print(f"    • disruptive_auto_reboot:    {policy_dict.get('disruptive_auto_reboot', False)}")
            print(f"    • off_peak_window:           {policy_dict.get('off_peak_window', '02:00-05:00')}")
            print(f"    • revert_drift:              {policy_dict.get('revert_drift', True)} (baseline={policy_dict.get('compliance_mode', 'sox_pci')})")
            print(f"    • ai_self_heal_mode:         {policy_dict.get('ai_self_heal_mode', 'manual')} (off | manual | auto)")
            print(f"    • ai_endpoint_url:           {policy_dict.get('ai_endpoint_url') or 'default (https://exultia.tech/api/kinetic/self-heal)'}")
            print(f"    • ai_model_name:             {policy_dict.get('ai_model_name') or 'default'}")
            print(f"    • scheduler_mode:            {policy_dict.get('scheduler_mode', 'systemd')} (cron='{policy_dict.get('cron_expression', '0 * * * *')}')")
            print(f"    • webhook_enabled:           {policy_dict.get('webhook_enabled', False)} ({policy_dict.get('webhook_host', '127.0.0.1')}:{policy_dict.get('webhook_port', 8765)})")
            print(f"    • auto_update:               {policy_dict.get('auto_update', True)} (channel={policy_dict.get('update_channel', 'stable')}, interval={policy_dict.get('update_check_interval', 3600)}s)")
            print("======================================================================\n")
        sys.exit(0)

    elif args.command == "verify-provenance":
        import urllib.request

        att_src = getattr(args, "attestation", None)
        art_path = getattr(args, "artifact", None)
        art_name = getattr(args, "artifact_name", None)
        pub_hex = getattr(args, "pubkey", None)

        if not att_src:
            inferred_name = art_name or (Path(art_path).name if art_path else ("exultia.exe" if os.name == "nt" else "exultia"))
            att_src = f"https://exultia.tech/api/provenance/attestation?artifact={inferred_name}"

        try:
            if att_src.startswith("http://") or att_src.startswith("https://"):
                req = urllib.request.Request(att_src, headers={"User-Agent": f"Exultia-Unified-Daemon/{__version__}", "Accept": "application/json"})
                with open_url(req, timeout=20) as resp:
                    att_doc = json.loads(resp.read().decode("utf-8"))
            else:
                att_doc = json.loads(Path(att_src).read_text(encoding="utf-8"))
        except Exception as exc:
            err_obj = {"verified": False, "error": f"Failed loading attestation '{att_src}': {exc}"}
            if args.json:
                print(json.dumps(err_obj, indent=2))
            else:
                sys.stderr.write(f"[Exultia Provenance] [FAIL] {err_obj['error']}\n")
            sys.exit(1)

        ok, detail = ProvenanceVerifier.verify_dsse_attestation(att_doc, artifact_path=art_path, pubkey_hex=pub_hex)
        if args.json:
            print(json.dumps(detail, indent=2))
        else:
            if ok:
                print(f"[Exultia Provenance] [PASS] Ed25519 DSSE-PAE signature verified (keyId={detail.get('keyId')})")
                if art_path:
                    print(f"[Exultia Provenance] [PASS] Artifact SHA-256 matches SLSA subject: {detail.get('artifactSha256')}")
            else:
                sys.stderr.write(f"[Exultia Provenance] [FAIL] {detail.get('error')}\n")
        sys.exit(0 if ok else 1)

    elif args.command == "self-update":
        if getattr(args, "verify_runtime", False):
            res = run_runtime_self_check()
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                tag = "PASS" if res.get("ok") else "FAIL"
                print(f"[Exultia Self-Update] Runtime check [{tag}] v{res.get('version')} ({res.get('platform')}): {res.get('checks')}")
            sys.exit(0 if res.get("ok") else 1)

        mirrors_override = [args.mirror_url] if getattr(args, "mirror_url", None) else None
        _allow_dg = (
            bool(args.allow_downgrade)
            if _flag_present(normalized, "--allow-downgrade")
            else bool((getattr(engine, "sideloaded_preferences", None) or {}).get("allow_downgrade", False))
        )
        updater = engine.create_self_updater(
            mirror_urls=mirrors_override,
            allow_downgrade=_allow_dg,
            target_binary=getattr(args, "target_binary", None),
        )

        if getattr(args, "status", False):
            st = updater.get_status()
            if args.json:
                print(json.dumps(st, indent=2))
            else:
                print("\n============================================================")
                print(f"  EXULTIA SELF-UPDATE STATUS (v{st['current_version']})")
                print("============================================================")
                print(f"  Platform:         {st['platform']}")
                print(f"  Binary Path:      {st['binary_path'] or 'Not a standalone binary'}")
                print(f"  Mirrors:          {', '.join(st['mirror_urls'])}")
                print(f"  Check Interval:   {st['check_interval_sec']}s")
                print(f"  Last Check:       {st['last_checked_at'] or 'never'}")
                print(f"  Last Remote Ver:  {st['last_remote_version'] or 'unknown'}")
                print(f"  Last Result:      {st['last_result'] or 'none'}")
                print(f"  Rollback Backup:  {st['backup_path'] if st['backup_available'] else 'none'}")
                if st.get("blocked_versions"):
                    print(f"  Blocked Versions: {', '.join(st['blocked_versions'])}")
                print("============================================================\n")
            sys.exit(0)

        if getattr(args, "rollback", False):
            rb = updater.rollback_to_previous(reason="Manual `exultia self-update --rollback`")
            if args.json:
                print(json.dumps(rb, indent=2))
            else:
                tag = "PASS" if rb.get("rolled_back") else "FAIL"
                print(f"[Exultia Self-Update] [{tag}] {rb.get('message')}")
            sys.exit(0 if rb.get("rolled_back") else 1)

        res = updater.perform_update(
            check_only=bool(getattr(args, "check", False)),
            force=bool(getattr(args, "force", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
            respect_cooldown=False,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            st_code = res.get("status")
            if st_code == "updated":
                print(
                    f"[Exultia Self-Update] [PASS] Updated v{res.get('from_version')} -> v{res.get('to_version')} "
                    f"at {res.get('binary_path')} (backup: {res.get('backup_path')}, keyId: {res.get('dsse_key_id')})."
                )
            elif st_code == "dry_run_verified":
                print(
                    f"[Exultia Self-Update] [DRY-RUN PASS] Verified v{res.get('from_version')} -> v{res.get('to_version')} "
                    f"(sha256={str(res.get('staged_sha256') or '')[:16]}..., {res.get('smoke_test')})."
                )
            elif st_code == "update_available":
                print(
                    f"[Exultia Self-Update] Update available: v{res.get('current_version')} -> v{res.get('remote_version')} "
                    f"(from {res.get('mirror')}). Run `exultia self-update` to install."
                )
            elif st_code == "up_to_date":
                print(f"[Exultia Self-Update] Already up to date (v{res.get('current_version')}).")
            elif st_code in ("skipped", "unsupported_platform", "blocked"):
                print(f"[Exultia Self-Update] [{str(st_code).upper()}] {res.get('reason') or res.get('message')}")
            else:
                sys.stderr.write(f"[Exultia Self-Update] [FAIL] {res.get('error') or res.get('reason') or res}\n")
        sys.exit(0 if res.get("status") != "error" else 1)


def cli_entry(raw_argv: Optional[List[str]] = None):
    try:
        configure_tls_ca_bundle()
        return _cli_entry_impl(raw_argv)
    except FileNotFoundError as fnf_err:
        sys.stderr.write(f"[Exultia Error] {fnf_err}\n")
        sys.exit(1)
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except Exception:
            try:
                sys.stdout.close()
            except Exception:
                pass
        sys.exit(0)


def main():
    cli_entry()


if __name__ == "__main__":
    main()
