"""
Shirudo Compatibility & Co-Orchestration Bridge (BSD-2-Clause Ecosystem Interop).

Detects Shirudo-protected Linux targets (`/run/shirudo/runtime/usr/bin/shirudo`,
`/run/shirudo/bpffs/lsm_link`), parses `shirudo status --json` (schema v1) and
`shirudo bpm list --json`, inspects signed `.upatch`/`.bee` manifests, correlates
loaded Shirudo eBPF shields with Vantage CVE advisories, and safely delegates
upatch/BPM lifecycle operations to Shirudo's own signed runtime binary.

Exultia never spoofs or bypasses Shirudo's BPF LSM guard or TPM bindings. When
Shirudo enforcement is unhealthy or tampered, Exultia surfaces an explicit
fail-closed alert rather than claiming remediation.
"""

import hashlib
import json
import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from .runtime_env import clean_host_env, resolve_host_binary

SHIRUDO_RUNTIME_BIN = "/run/shirudo/runtime/usr/bin/shirudo"
SHIRUDO_LSM_LINK = "/run/shirudo/bpffs/lsm_link"
SHIRUDO_RUNTIME_CERT = "/run/shirudo/runtime/keys/cert.der"
SHIRUDO_VAR_ROOT = "/var/lib/shirudo"
SHIRUDO_NV_INDEX = "0x01818E00"

_SAFE_PKG_REF_RE = re.compile(r"^[a-zA-Z0-9._:/@-]{1,256}$")


def _safe_exec(argv: List[str], timeout: int = 10) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            env=clean_host_env(),
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s"
    except Exception as exc:
        return 127, "", str(exc)


def _is_executable_file(path_str: str) -> bool:
    try:
        p = Path(path_str)
        return p.exists() and not p.is_dir() and (os.name == "nt" or os.access(str(p), os.X_OK))
    except OSError:
        return False


def _normalize_token(val: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(val or "").strip().lower()).strip("-")


def detect_shirudo_environment(
    binary_override: Optional[str] = None,
    bpffs_root: str = "/run/shirudo/bpffs",
    var_root: str = SHIRUDO_VAR_ROOT,
    runtime_bin: str = SHIRUDO_RUNTIME_BIN,
) -> Dict[str, Any]:
    """
    Safely detects whether the current host is a Shirudo target or operator host.
    Prefers Shirudo's immutable runtime binary path (`/run/shirudo/runtime/usr/bin/shirudo`).
    """
    if binary_override is None and platform.system() != "Linux":
        return {
            "detected": False,
            "platform_supported": False,
            "binary_path": None,
            "runtime_binary_trusted": False,
            "lsm_link_pinned": False,
            "cert_present": False,
            "is_operator": False,
            "eventlog_present": False,
        }

    binary_path: Optional[str] = None
    runtime_binary_trusted = False

    def _is_trusted_shirudo_bin(cand_path: str) -> bool:
        try:
            if os.path.realpath(cand_path) != os.path.realpath(runtime_bin):
                return False
            p = Path(cand_path)
            if p.is_symlink():
                return False
            if hasattr(os, "geteuid"):
                st = p.stat()
                if st.st_uid not in (0, os.geteuid()):
                    return False
                if (st.st_mode & 0o022) != 0:
                    return False
            return True
        except OSError:
            return False

    if binary_override:
        if _is_executable_file(binary_override):
            binary_path = str(binary_override)
            runtime_binary_trusted = _is_trusted_shirudo_bin(binary_override)
    elif _is_executable_file(runtime_bin):
        binary_path = runtime_bin
        runtime_binary_trusted = _is_trusted_shirudo_bin(runtime_bin)
    else:
        fallback = resolve_host_binary("shirudo")
        if fallback:
            binary_path = fallback
            runtime_binary_trusted = _is_trusted_shirudo_bin(fallback)

    def _safe_exists(p: Path) -> bool:
        try:
            return p.exists()
        except OSError:
            return False

    var_path = Path(var_root)
    bpffs_path = Path(bpffs_root)
    lsm_link_pinned = _safe_exists(bpffs_path / "lsm_link")
    cert_present = _safe_exists(Path(SHIRUDO_RUNTIME_CERT)) or _safe_exists(var_path / "keys" / "cert.der")
    is_operator = _safe_exists(var_path / "keys" / "signing_key.pem")
    eventlog_present = _safe_exists(var_path / "eventlog")
    detected = bool(binary_path or lsm_link_pinned or cert_present)

    return {
        "detected": detected,
        "platform_supported": True,
        "binary_path": binary_path,
        "runtime_binary_trusted": runtime_binary_trusted,
        "lsm_link_pinned": lsm_link_pinned,
        "cert_present": cert_present,
        "is_operator": is_operator,
        "eventlog_present": eventlog_present,
    }


def parse_shirudo_status(raw_doc: Dict[str, Any]) -> Dict[str, Any]:
    """
    Normalizes Shirudo `status --json` (schema v1) output into enforcement health,
    alert conditions, tamper telemetry, loaded upatches, and TPM measurement flags.
    """
    verdict = str(raw_doc.get("status") or "unknown").strip().lower()
    conditions_raw = raw_doc.get("conditions") if isinstance(raw_doc.get("conditions"), list) else []
    conditions = [c for c in conditions_raw if isinstance(c, dict)]

    alert_conditions = [
        str(c.get("type") or "")
        for c in conditions
        if str(c.get("status") or "").upper() == "ALERT"
    ]
    warn_conditions = [
        str(c.get("type") or "")
        for c in conditions
        if str(c.get("status") or "").upper() == "WARN"
    ]

    tamper_attempts = raw_doc.get("tamper_attempts") if isinstance(raw_doc.get("tamper_attempts"), dict) else None
    integrity_attempts = raw_doc.get("integrity_attempts") if isinstance(raw_doc.get("integrity_attempts"), dict) else None
    tamper_total = int((tamper_attempts or {}).get("total") or 0)
    integrity_total = int((integrity_attempts or {}).get("total") or 0)

    lsm_attached = bool(raw_doc.get("lsm_attached", False))
    tampered = (
        verdict == "tampered"
        or (len(alert_conditions) > 0 and verdict != "lsm-off")
        or tamper_total > 0
        or integrity_total > 0
    )
    enforcement_healthy = (verdict == "ok") and lsm_attached and not alert_conditions and not tampered

    upatches_measured_ok = any(
        c.get("type") == "UpatchesMeasured" and str(c.get("status") or "").upper() == "OK"
        for c in conditions
    )
    tpm_measured_ok = any(
        c.get("type") == "TpmMeasured" and str(c.get("status") or "").upper() == "OK"
        for c in conditions
    )

    upatches_raw = raw_doc.get("upatches_loaded") if isinstance(raw_doc.get("upatches_loaded"), list) else []
    upatches_loaded = [u for u in upatches_raw if isinstance(u, dict)]
    tpm_block = raw_doc.get("tpm") if isinstance(raw_doc.get("tpm"), dict) else {}

    return {
        "schema": raw_doc.get("schema", 1),
        "version_id": raw_doc.get("version_id"),
        "host": raw_doc.get("host"),
        "is_target": bool(raw_doc.get("is_target", False)),
        "is_operator": bool(raw_doc.get("is_operator", False)),
        "status": verdict,
        "reason": raw_doc.get("reason"),
        "lsm_attached": lsm_attached,
        "keyring_serial_matches": raw_doc.get("keyring_serial_matches"),
        "conditions": conditions,
        "alert_conditions": alert_conditions,
        "warn_conditions": warn_conditions,
        "tamper_attempts_total": tamper_total,
        "integrity_attempts_total": integrity_total,
        "tamper_attempts": tamper_attempts,
        "integrity_attempts": integrity_attempts,
        "tampered": tampered,
        "enforcement_healthy": enforcement_healthy,
        "upatches_measured_ok": upatches_measured_ok,
        "tpm_measured_ok": tpm_measured_ok,
        "upatches_loaded": upatches_loaded,
        "loaded_upatches_count": len(upatches_loaded),
        "tpm": tpm_block,
        "upatch_tree": raw_doc.get("upatch_tree") if isinstance(raw_doc.get("upatch_tree"), dict) else None,
        "config": raw_doc.get("config") if isinstance(raw_doc.get("config"), dict) else None,
    }


def query_shirudo_status(
    binary_override: Optional[str] = None,
    include_system: bool = False,
    timeout: int = 10,
    bpffs_root: str = "/run/shirudo/bpffs",
    var_root: str = SHIRUDO_VAR_ROOT,
    runtime_bin: str = SHIRUDO_RUNTIME_BIN,
) -> Dict[str, Any]:
    """
    Probes Shirudo detection state and, when a binary is present, invokes
    `shirudo status --json`. Always parses the JSON verdict rather than trusting
    exit code 0 alone.
    """
    env_info = detect_shirudo_environment(
        binary_override=binary_override,
        bpffs_root=bpffs_root,
        var_root=var_root,
        runtime_bin=runtime_bin,
    )
    if not env_info["detected"] or not env_info["binary_path"]:
        return {
            **env_info,
            "status": "not_installed",
            "reason": None,
            "lsm_attached": False,
            "enforcement_healthy": False,
            "tampered": False,
            "tamper_attempts_total": 0,
            "integrity_attempts_total": 0,
            "upatches_measured_ok": False,
            "tpm_measured_ok": False,
            "loaded_upatches_count": 0,
            "upatches_loaded": [],
            "conditions": [],
            "alert_conditions": [],
            "tpm": {},
        }

    argv = [env_info["binary_path"], "status", "--json"]
    if include_system:
        argv.append("--include-system")
    rc, stdout, stderr = _safe_exec(argv, timeout=timeout)
    if not stdout:
        return {
            **env_info,
            "status": "error",
            "reason": stderr or f"shirudo status exited rc={rc} with empty output",
            "lsm_attached": env_info["lsm_link_pinned"],
            "enforcement_healthy": False,
            "tampered": False,
            "tamper_attempts_total": 0,
            "integrity_attempts_total": 0,
            "upatches_measured_ok": False,
            "tpm_measured_ok": False,
            "loaded_upatches_count": 0,
            "upatches_loaded": [],
            "conditions": [],
            "alert_conditions": [],
            "tpm": {},
        }
    try:
        raw_doc = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return {
            **env_info,
            "status": "parse_error",
            "reason": f"Failed parsing shirudo status JSON: {exc}",
            "lsm_attached": env_info["lsm_link_pinned"],
            "enforcement_healthy": False,
            "tampered": False,
            "tamper_attempts_total": 0,
            "integrity_attempts_total": 0,
            "upatches_measured_ok": False,
            "tpm_measured_ok": False,
            "loaded_upatches_count": 0,
            "upatches_loaded": [],
            "conditions": [],
            "alert_conditions": [],
            "tpm": {},
        }

    parsed = parse_shirudo_status(raw_doc)
    return {**env_info, **parsed}


def list_shirudo_packages(
    binary_override: Optional[str] = None,
    timeout: int = 10,
    runtime_bin: str = SHIRUDO_RUNTIME_BIN,
) -> Dict[str, Any]:
    """Runs `shirudo bpm list --json` when Shirudo is available."""
    env_info = detect_shirudo_environment(binary_override=binary_override, runtime_bin=runtime_bin)
    if not env_info["binary_path"]:
        return {"detected": env_info["detected"], "packages": [], "error": "shirudo binary not found"}

    rc, stdout, stderr = _safe_exec([env_info["binary_path"], "bpm", "list", "--json"], timeout=timeout)
    if rc != 0 and not stdout:
        return {"detected": True, "packages": [], "error": stderr or f"bpm list failed rc={rc}"}
    try:
        raw = json.loads(stdout)
    except Exception as exc:
        return {"detected": True, "packages": [], "error": f"Invalid JSON from bpm list: {exc}"}

    if isinstance(raw, list):
        pkgs = [p for p in raw if isinstance(p, dict)]
    elif isinstance(raw, dict):
        cand = raw.get("packages") or raw.get("installed") or raw.get("items") or []
        pkgs = [p for p in cand if isinstance(p, dict)]
    else:
        pkgs = []

    return {"detected": True, "packages": pkgs, "error": None}


def inspect_upatch_manifest(manifest_path: str) -> Optional[Dict[str, Any]]:
    """
    Safely parses a Shirudo `.bee` / `.upatch` `manifest.json` describing target CVE,
    upatch name, artifact/payload digests, and health status.
    """
    try:
        p = Path(manifest_path)
        if not p.is_file():
            return None
        data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
        if not isinstance(data, dict):
            return None
        cves_raw = data.get("cves") or ([] if not data.get("cve") else [data.get("cve")])
        cves = [str(c).strip().upper() for c in cves_raw if str(c).strip()]
        return {
            "manifest_path": str(p),
            "cve": str(data.get("cve") or (cves[0] if cves else "")).strip().upper(),
            "cves": cves,
            "upatch_name": str(data.get("upatch_name") or data.get("name") or "").strip(),
            "source_package": str(data.get("source_package") or data.get("package") or "").strip(),
            "artifact_sha256": str(data.get("artifact_sha256") or "").strip().lower(),
            "payload_sha256": str(data.get("payload_sha256") or "").strip().lower(),
            "health_status": str(data.get("health_status") or "unknown").strip(),
            "kernel_constraint": str(data.get("kernel_constraint") or "").strip(),
        }
    except Exception:
        return None


def _matches_cve_text(cve_id: str, *candidates: Optional[str]) -> bool:
    norm_cve = _normalize_token(cve_id)
    if not norm_cve:
        return False
    short_num = norm_cve.replace("cve-", "")
    for cand in candidates:
        if not cand:
            continue
        norm_cand = _normalize_token(str(cand))
        if norm_cve in norm_cand or (short_num and len(short_num) >= 8 and short_num in norm_cand):
            return True
    return False


def correlate_cve_with_shirudo(
    cve_id: str,
    status_summary: Dict[str, Any],
    packages: Optional[List[Dict[str, Any]]] = None,
    manifest_dirs: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Correlates an advisory CVE identifier against Shirudo's loaded upatches, installed
    `.bee` BPM packages, and optional local manifest directories.
    Returns honest evidence state aligned with Shirudo's tamper and measurement checks.
    """
    matched_manifest: Optional[Dict[str, Any]] = None
    norm_upper = str(cve_id or "").strip().upper()
    for d in (manifest_dirs or []):
        dp = Path(d)
        if not dp.is_dir():
            continue
        for mf in sorted(dp.rglob("manifest.json")):
            parsed_mf = inspect_upatch_manifest(str(mf))
            if not parsed_mf:
                continue
            if norm_upper in parsed_mf.get("cves", []) or _matches_cve_text(
                norm_upper, parsed_mf.get("cve"), parsed_mf.get("upatch_name"), str(mf.parent.name)
            ):
                matched_manifest = parsed_mf
                break
        if matched_manifest:
            break

    manifest_upatch_name = (matched_manifest or {}).get("upatch_name") or ""
    matched_upatch: Optional[Dict[str, Any]] = None
    for up in status_summary.get("upatches_loaded") or []:
        up_name = str(up.get("name") or "")
        if _matches_cve_text(norm_upper, up_name, up.get("location")) or (
            manifest_upatch_name and _normalize_token(manifest_upatch_name) == _normalize_token(up_name)
        ):
            matched_upatch = up
            break

    matched_package: Optional[Dict[str, Any]] = None
    for pkg in (packages or []):
        if _matches_cve_text(
            norm_upper,
            pkg.get("name"),
            pkg.get("package"),
            pkg.get("cve"),
            json.dumps(pkg.get("upatches") or ""),
        ):
            matched_package = pkg
            break

    tampered = bool(status_summary.get("tampered", False))
    enforcement_healthy = bool(status_summary.get("enforcement_healthy", False))
    upatches_measured_ok = bool(status_summary.get("upatches_measured_ok", False))
    lsm_attached = bool(status_summary.get("lsm_attached", False))
    matched = bool(matched_upatch or matched_package or matched_manifest)

    if tampered:
        evidence_state = "FAILED"
    elif matched_upatch and lsm_attached and enforcement_healthy and upatches_measured_ok:
        evidence_state = "REMEDIATION_VERIFIED"
    elif matched_upatch and lsm_attached:
        evidence_state = "MITIGATED"
    elif matched_upatch:
        evidence_state = "REMEDIATION_ATTEMPTED"
    else:
        evidence_state = "APPLICABLE"

    return {
        "cve_id": norm_upper,
        "matched": matched,
        "loaded_upatch": matched_upatch,
        "matched_package": matched_package,
        "matched_manifest": matched_manifest,
        "enforcement_healthy": enforcement_healthy,
        "evidence_state": evidence_state,
    }


def _require_trusted_binary(
    action_label: str,
    dry_run: bool,
    binary_override: Optional[str],
    allow_untrusted_binary: bool,
    runtime_bin: str = SHIRUDO_RUNTIME_BIN,
) -> tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    env_info = detect_shirudo_environment(binary_override=binary_override, runtime_bin=runtime_bin)
    if not env_info["binary_path"]:
        return None, {
            "ok": False,
            "action": action_label,
            "error": "Shirudo binary not found on host",
            "status_after": None,
        }
    if not dry_run and not allow_untrusted_binary and not env_info["runtime_binary_trusted"]:
        return None, {
            "ok": False,
            "action": action_label,
            "error": (
                f"Refusing to execute mutating Shirudo command '{action_label}' using untrusted path "
                f"'{env_info['binary_path']}' (expected signed runtime binary '{runtime_bin}')"
            ),
            "status_after": None,
        }
    return env_info, None


def _run_mutating_shirudo_cmd(
    action_label: str,
    sub_argv: List[str],
    dry_run: bool = False,
    binary_override: Optional[str] = None,
    allow_untrusted_binary: bool = False,
    timeout: int = 30,
    runtime_bin: str = SHIRUDO_RUNTIME_BIN,
) -> Dict[str, Any]:
    env_info, err = _require_trusted_binary(
        action_label=action_label,
        dry_run=dry_run,
        binary_override=binary_override,
        allow_untrusted_binary=allow_untrusted_binary,
        runtime_bin=runtime_bin,
    )
    if err:
        return err

    assert env_info is not None
    full_argv = [env_info["binary_path"], *sub_argv]
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": action_label,
            "command": full_argv,
            "status_after": query_shirudo_status(binary_override=env_info["binary_path"], runtime_bin=runtime_bin),
        }

    rc, stdout, stderr = _safe_exec(full_argv, timeout=timeout)
    status_after = query_shirudo_status(binary_override=env_info["binary_path"], runtime_bin=runtime_bin)
    if status_after.get("tampered"):
        return {
            "ok": False,
            "action": action_label,
            "command": full_argv,
            "rc": rc,
            "stdout": stdout[:1000],
            "stderr": stderr[:1000],
            "status_after": status_after,
            "error": f"Post-action Shirudo integrity check reported tampered/alert status: {status_after.get('reason') or status_after.get('alert_conditions')}",
        }
    return {
        "ok": rc == 0,
        "action": action_label,
        "command": full_argv,
        "rc": rc,
        "stdout": stdout[:1000],
        "stderr": stderr[:1000],
        "status_after": status_after,
        "error": None if rc == 0 else (stderr or stdout or f"Exited with rc={rc}"),
    }


def sync_shirudo_tree(
    dry_run: bool = False,
    binary_override: Optional[str] = None,
    allow_untrusted_binary: bool = False,
    timeout: int = 30,
) -> Dict[str, Any]:
    """Delegates `shirudo bpm tree sync` (plus `--dry-run` when requested)."""
    args = ["bpm", "tree", "sync"]
    if dry_run:
        args.append("--dry-run")
    return _run_mutating_shirudo_cmd(
        "bpm_tree_sync",
        args,
        dry_run=dry_run,
        binary_override=binary_override,
        allow_untrusted_binary=allow_untrusted_binary,
        timeout=timeout,
    )


def upgrade_shirudo_packages(
    dry_run: bool = False,
    binary_override: Optional[str] = None,
    allow_untrusted_binary: bool = False,
    timeout: int = 60,
) -> Dict[str, Any]:
    """Delegates `shirudo bpm upgrade` to upgrade signed `.bee` packages."""
    return _run_mutating_shirudo_cmd(
        "bpm_upgrade",
        ["bpm", "upgrade"],
        dry_run=dry_run,
        binary_override=binary_override,
        allow_untrusted_binary=allow_untrusted_binary,
        timeout=timeout,
    )


def install_shirudo_package(
    package_ref: str,
    dry_run: bool = False,
    binary_override: Optional[str] = None,
    allow_untrusted_binary: bool = False,
    timeout: int = 60,
) -> Dict[str, Any]:
    """Safely validates `<source>/<name>[@version]` or `oci://...` and invokes `shirudo bpm install`."""
    ref = str(package_ref or "").strip()
    if not _SAFE_PKG_REF_RE.fullmatch(ref):
        return {
            "ok": False,
            "action": "bpm_install",
            "error": f"Invalid Shirudo package reference '{ref}'",
            "status_after": None,
        }
    return _run_mutating_shirudo_cmd(
        "bpm_install",
        ["bpm", "install", ref],
        dry_run=dry_run,
        binary_override=binary_override,
        allow_untrusted_binary=allow_untrusted_binary,
        timeout=timeout,
    )


def load_shirudo_upatch(
    upatch_path: str,
    dry_run: bool = False,
    binary_override: Optional[str] = None,
    allow_untrusted_binary: bool = False,
    timeout: int = 30,
) -> Dict[str, Any]:
    """Validates a local signed `.upatch` path exists and delegates `shirudo upatch load`."""
    p = Path(str(upatch_path or "").strip())
    if not dry_run and not p.is_file():
        return {
            "ok": False,
            "action": "upatch_load",
            "error": f"Upatch file does not exist: {p}",
            "status_after": None,
        }
    return _run_mutating_shirudo_cmd(
        "upatch_load",
        ["upatch", "load", "--report=-", str(p)],
        dry_run=dry_run,
        binary_override=binary_override,
        allow_untrusted_binary=allow_untrusted_binary,
        timeout=timeout,
    )


def collect_shirudo_attestation(
    nonce: Optional[str] = None,
    pcrs: Optional[str] = None,
    out_path: Optional[str] = None,
    binary_override: Optional[str] = None,
    timeout: int = 20,
) -> Dict[str, Any]:
    """Invokes read-only `shirudo attest` to collect TPM-quoted evidence from a Shirudo target."""
    env_info = detect_shirudo_environment(binary_override=binary_override)
    if not env_info["binary_path"]:
        return {"ok": False, "output_path": None, "sha256": None, "raw_output": "", "error": "shirudo binary not found"}

    argv = [env_info["binary_path"], "attest"]
    if nonce:
        clean_nonce = re.sub(r"[^a-zA-Z0-9._-]", "", str(nonce).strip())
        if clean_nonce:
            argv.append(f"--nonce={clean_nonce}")
    if pcrs:
        clean_pcrs = re.sub(r"[^0-9,]", "", str(pcrs).strip())
        if clean_pcrs:
            argv.append(f"--pcrs={clean_pcrs}")
    if out_path:
        argv.extend(["-o", str(out_path)])

    rc, stdout, stderr = _safe_exec(argv, timeout=timeout)
    if rc != 0:
        return {
            "ok": False,
            "output_path": out_path,
            "sha256": None,
            "raw_output": stdout[:1000],
            "error": stderr or f"shirudo attest failed with rc={rc}",
        }

    digest: Optional[str] = None
    if out_path and Path(out_path).is_file():
        digest = hashlib.sha256(Path(out_path).read_bytes()).hexdigest()
    elif stdout:
        digest = hashlib.sha256(stdout.encode("utf-8")).hexdigest()

    return {
        "ok": True,
        "output_path": out_path,
        "sha256": digest,
        "raw_output": stdout[:4000],
        "error": None,
    }
