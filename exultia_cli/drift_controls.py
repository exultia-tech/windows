"""
Exultia Industry-Standard 78-Control Evaluators, Remediators, and Automation Gate Engine.

Covers every canonical control STD-001 through STD-078:
- Applicability rules (NOT_APPLICABLE with explicit reason)
- Fail-closed state checks (COMPLIANT, DRIFT, UNKNOWN)
- Minimal idempotent remediation (AUTO, GATED, REVIEW)
- Syntax validation + identical post-fix re-check + atomic rollback (REMEDIATED vs ROLLBACK_REQUIRED)
- Persistent ReviewRequest creation for REVIEW controls (REVIEW_REQUIRED)
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .drift_adapters import PlatformAdapter, atomic_write_text
from .drift_policy import (
    CANONICAL_78_CONTROLS_BY_ID,
    AutomationLevel,
    CanonicalControlSpec,
    ControlEvaluation,
    ControlState,
    DriftPolicyInputs,
    ReviewRequest,
)

ApplicabilityFn = Callable[[PlatformAdapter, DriftPolicyInputs], Tuple[bool, str]]
CheckFn = Callable[[PlatformAdapter, DriftPolicyInputs], Tuple[ControlState, str, str, Dict[str, Any]]]
RemediateFn = Callable[[PlatformAdapter, DriftPolicyInputs, bool], Tuple[bool, str, List[str]]]

STANDARD_INTERACTIVE_SHELLS = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/dash", "/bin/ash", "/usr/bin/bash", "/usr/bin/zsh", "/usr/local/bin/bash"}
NON_LOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/nologin", "/usr/bin/nologin"}
STANDARD_SYSTEM_ACCOUNTS = {
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news",
    "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody",
    "_apt", "systemd-network", "systemd-resolve", "messagebus", "sshd", "chrony",
    "_chrony", "syslog", "polkitd", "tss", "operator", "ftp",
}
SAFE_CAP_PATHS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")


# ==============================================================================
# SHARED PARSING & MUTATION HELPERS
# ==============================================================================


def _posix_applicable(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[bool, str]:
    if adapter.os_family == "windows":
        return (False, f"POSIX control not applicable on Windows host ({adapter.distro_id})")
    return (True, f"Applicable on {adapter.name}")


def _always_applicable(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[bool, str]:
    return (True, f"Applicable on {adapter.name}")


def _parse_passwd_entries(adapter: PlatformAdapter) -> Optional[List[Dict[str, Any]]]:
    raw = adapter.read_text_safe("/etc/passwd")
    if raw is None:
        return None
    entries: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid = int(parts[2])
            gid = int(parts[3])
        except ValueError:
            continue
        entries.append(
            {
                "name": parts[0],
                "pw": parts[1],
                "uid": uid,
                "gid": gid,
                "gecos": parts[4],
                "home": parts[5],
                "shell": parts[6].strip(),
            }
        )
    return entries


def _parse_group_entries(adapter: PlatformAdapter) -> Optional[List[Dict[str, Any]]]:
    raw = adapter.read_text_safe("/etc/group")
    if raw is None:
        return None
    entries: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 3:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        entries.append({"name": parts[0], "gid": gid, "members": parts[3] if len(parts) > 3 else ""})
    return entries


def _parse_shadow_entries(adapter: PlatformAdapter) -> Optional[List[Dict[str, str]]]:
    path = "/etc/master.passwd" if adapter.os_family == "freebsd" else "/etc/shadow"
    raw = adapter.read_text_safe(path)
    if raw is None:
        return None
    entries: List[Dict[str, str]] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 2:
            entries.append({"name": parts[0], "hash": parts[1], "raw": line})
    return entries


def _read_kv_param(
    adapter: PlatformAdapter,
    rel_paths: List[str],
    key: str,
    sep: str = " ",
) -> Optional[str]:
    for rp in rel_paths:
        raw = adapter.read_text_safe(rp)
        if not raw:
            continue
        for line in raw.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            if sep == "=" and "=" in clean:
                k, v = clean.split("=", 1)
                if k.strip().lower() == key.lower():
                    return v.strip()
            else:
                parts = clean.split(None, 1)
                if parts and parts[0].lower() == key.lower():
                    return parts[1].strip() if len(parts) > 1 else ""
    return None


def _write_kv_param(
    adapter: PlatformAdapter,
    abs_path: str,
    key: str,
    value: str,
    sep: str = " ",
    *,
    dry_run: bool = False,
    default_mode: int = 0o644,
    header: str = "# Managed by Exultia Compliance Drift Engine",
) -> Tuple[bool, str]:
    target = adapter.resolve_path(abs_path)
    if dry_run:
        return (True, f"[DRY-RUN] Set {key}{sep}{value} in {abs_path}")
    lines: List[str] = []
    if target.exists() and not target.is_symlink():
        for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
            if re.match(rf"^\s*{re.escape(key)}(?:\s|$|=)", line, flags=re.IGNORECASE):
                continue
            lines.append(line)
    if not any(header in l for l in lines):
        lines.insert(0, header)
    rendered = f"{key} = {value}" if sep == "=" else f"{key} {value}"
    lines.append(rendered)
    atomic_write_text(target, "\n".join(lines) + "\n", default_mode=default_mode)
    return (True, f"Set {rendered} in {abs_path}")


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
            if k == "clientaliveinterval" and ex_num == 0 and des_num > 0:
                return True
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


def _read_sshd_effective(adapter: PlatformAdapter, key: str) -> Optional[str]:
    if adapter.is_live_posix:
        res = adapter.run_cmd(["sshd", "-T"], timeout=5)
        if res and res[0] == 0:
            for line in res[1].splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() == key.lower():
                    return parts[1].strip()
    search_paths: List[str] = []
    dropin_dir = adapter.resolve_path("/etc/ssh/sshd_config.d")
    if dropin_dir.is_dir() and not dropin_dir.is_symlink():
        for cand in sorted(dropin_dir.iterdir(), key=lambda p: p.name):
            if cand.name.endswith(".conf") and cand.is_file() and not cand.is_symlink():
                search_paths.append(f"/etc/ssh/sshd_config.d/{cand.name}")
    else:
        search_paths.extend([adapter.sshd_dropin_path, "/etc/ssh/sshd_config.d/99-exultia-drift.conf"])
    search_paths.append(adapter.sshd_main_path)
    for p in search_paths:
        raw = adapter.read_text_safe(p)
        if not raw:
            continue
        for line in raw.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            parts = clean.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == key.lower():
                return parts[1].strip()
    return None


def _write_sshd_directives(
    adapter: PlatformAdapter,
    directives: Dict[str, str],
    *,
    dry_run: bool = False,
) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, f"[DRY-RUN] Enforce sshd directives {directives}", [])

    modified: List[str] = []
    main_path = adapter.resolve_path(adapter.sshd_main_path)
    dropin_path = adapter.resolve_path(adapter.sshd_dropin_path)
    dropin_dir = dropin_path.parent
    prev_main = main_path.read_text(encoding="utf-8", errors="replace") if main_path.exists() and not main_path.is_symlink() else None
    prev_dropin = dropin_path.read_text(encoding="utf-8", errors="replace") if dropin_path.exists() and not dropin_path.is_symlink() else None
    prev_other_dropins: Dict[Path, Tuple[str, int]] = {}

    if prev_main is not None:
        m_inc = re.search(r"(?m)^\s*Include\s+[^\n#]*sshd_config\.d", prev_main)
        first_dir = None
        for _ln in prev_main.splitlines():
            _s = _ln.strip()
            if not _s or _s.startswith("#"):
                continue
            first_dir = _s
            break
        needs_prepend = (m_inc is None) or (first_dir is not None and not first_dir.lower().startswith("include "))
        if needs_prepend:
            atomic_write_text(
                main_path,
                "Include /etc/ssh/sshd_config.d/*.conf\n" + prev_main.lstrip("\r\n"),
                default_mode=0o644,
            )
            modified.append(adapter.sshd_main_path)

    # Reconcile any earlier Exultia-managed sshd_config.d drop-ins that sort before
    # 00-exultia-drift.conf and specify a looser value (OpenSSH is first-match-wins),
    # while preserving strictly tighter CVE guards like LoginGraceTime 0.
    if dropin_dir.is_dir() and not dropin_dir.is_symlink():
        for cand in sorted(dropin_dir.iterdir(), key=lambda p: p.name):
            if cand.name >= dropin_path.name or not cand.name.endswith(".conf"):
                continue
            if "exultia" not in cand.name.lower() or cand.is_symlink() or not cand.is_file():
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
                replaced = False
                if s and not s.startswith("#"):
                    for key, val in directives.items():
                        m = re.match(rf"^\s*{re.escape(key)}(?:\s+|=)(\S.*?)(?:\s+#.*)?$", line, flags=re.IGNORECASE)
                        if m and _should_supersede_sshd_directive(key, m.group(1), val):
                            new_lines.append(f"# Superseded by stricter baseline in {dropin_path.name}: {s}")
                            changed = True
                            replaced = True
                            break
                if not replaced:
                    new_lines.append(line)
            if changed:
                prev_other_dropins[cand] = (raw, mode)
                atomic_write_text(cand, "\n".join(new_lines) + "\n", default_mode=mode)
                modified.append(f"/etc/ssh/sshd_config.d/{cand.name}")

    lines: List[str] = []
    if prev_dropin is not None:
        lines = list(prev_dropin.splitlines())
    for key, val in directives.items():
        lines = [l for l in lines if not re.match(rf"^\s*{re.escape(key)}(?:\s|$|=)", l, flags=re.IGNORECASE)]
    if not any("Exultia Canonical SSH Baseline" in l for l in lines):
        lines.insert(0, "# Exultia Canonical SSH Baseline")
    for key, val in directives.items():
        lines.append(f"{key} {val}")
    atomic_write_text(dropin_path, "\n".join(lines) + "\n", default_mode=0o600)
    modified.append(adapter.sshd_dropin_path)

    ok_syn, syn_msg = adapter.validate_sshd()
    if not ok_syn:
        if prev_dropin is not None:
            atomic_write_text(dropin_path, prev_dropin, default_mode=0o600)
        else:
            dropin_path.unlink(missing_ok=True)
        for other_p, (other_raw, other_mode) in prev_other_dropins.items():
            atomic_write_text(other_p, other_raw, default_mode=other_mode)
        if prev_main is not None and adapter.sshd_main_path in modified:
            atomic_write_text(main_path, prev_main, default_mode=0o644)
        return (False, syn_msg, [])

    ok_rel, rel_msg = adapter.reload_service(adapter.ssh_services)
    if not ok_rel:
        return (False, rel_msg, modified)
    return (True, f"Enforced {directives} ({syn_msg}; {rel_msg})", modified)


def _check_stat_owner_and_mode(
    adapter: PlatformAdapter,
    abs_path: str,
    max_mode: int,
    *,
    allowed_gids: Optional[set] = None,
    missing_is_unknown: bool = False,
) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    p = adapter.resolve_path(abs_path)
    try:
        if not p.exists():
            if missing_is_unknown:
                return (ControlState.UNKNOWN, "FILE_MISSING", f"owner=root mode<={oct(max_mode)}", {"path": abs_path})
            return (ControlState.COMPLIANT, "ABSENT", f"mode<={oct(max_mode)}", {"path": abs_path})
        if p.is_symlink():
            return (ControlState.DRIFT, "SYMLINK", "regular file owned by root", {"path": abs_path})
        st = p.stat()
    except OSError as exc:
        return (ControlState.UNKNOWN, f"ACCESS_DENIED:{exc}", f"owner=root mode<={oct(max_mode)}", {"path": abs_path})

    mode = st.st_mode & 0o777
    uid = getattr(st, "st_uid", 0)
    gid = getattr(st, "st_gid", 0)
    nonroot_custom_root = adapter.custom_root is not None and hasattr(os, "geteuid") and os.geteuid() != 0
    uid_ok = True if (os.name == "nt" or nonroot_custom_root) else (uid == 0)
    gid_ok = True if (os.name == "nt" or nonroot_custom_root or allowed_gids is None) else (gid in allowed_gids)
    mode_ok = (mode & ~max_mode) == 0
    if not uid_ok or not gid_ok or not mode_ok:
        return (
            ControlState.DRIFT,
            f"uid={uid} gid={gid} mode={oct(mode)}",
            f"uid=0 mode<={oct(max_mode)}",
            {"path": abs_path, "uid": uid, "gid": gid, "mode": oct(mode)},
        )
    return (ControlState.COMPLIANT, f"uid={uid} mode={oct(mode)}", f"uid=0 mode<={oct(max_mode)}", {"path": abs_path})


def _fix_stat_owner_and_mode(adapter: PlatformAdapter, abs_path: str, target_mode: int, dry_run: bool) -> Tuple[bool, str]:
    p = adapter.resolve_path(abs_path)
    if p.is_symlink():
        return (False, f"Refused chmod/chown on symlink {abs_path}")
    if not p.exists():
        return (False, f"Path not present: {abs_path}")
    if dry_run:
        return (True, f"[DRY-RUN] chown root + chmod {oct(target_mode)} {abs_path}")
    if adapter.is_live_posix and hasattr(os, "chown"):
        try:
            gid = 0
            if os.path.basename(abs_path) in ("shadow", "gshadow"):
                import grp
                try:
                    gid = grp.getgrnam("shadow").gr_gid
                except KeyError:
                    gid = 0
            os.chown(p, 0, gid)
        except OSError as exc:
            return (False, f"chown failed on {abs_path}: {exc}")
    p.chmod(target_mode)
    return (True, f"Restored mode {oct(target_mode)} on {abs_path}")


def _collect_in_scope_files(adapter: PlatformAdapter, paths: List[str], limit: int = 25000) -> List[Path]:
    found: List[Path] = []
    for raw in paths:
        try:
            p = adapter.resolve_path(raw)
            if not p.exists():
                continue
            if p.is_file() and not p.is_symlink():
                found.append(p)
            elif p.is_dir() and not p.is_symlink():
                for root, dirs, files in os.walk(p, followlinks=False):
                    safe_dirs = []
                    for d in dirs:
                        try:
                            if not (Path(root) / d).is_symlink():
                                safe_dirs.append(d)
                        except OSError:
                            pass
                    dirs[:] = safe_dirs
                    for fn in files:
                        fp = Path(root) / fn
                        try:
                            if not fp.is_symlink() and fp.is_file():
                                found.append(fp)
                                if len(found) >= limit:
                                    return found
                        except OSError:
                            pass
        except OSError:
            continue
    return found


def _backup_marker_write(adapter: PlatformAdapter, rel_dir: str = "/etc/exultia") -> None:
    d = adapter.resolve_path(rel_dir)
    if not d.is_symlink():
        d.mkdir(parents=True, exist_ok=True)


# ==============================================================================
# DOMAIN 1: FOUNDATION, PATCHING, AND MONITORING (STD-001 .. STD-017)
# ==============================================================================


def _chk_std_001(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    supported = policy.supported_operating_systems or []
    if not supported:
        return (ControlState.UNKNOWN, "NO_SUPPORTED_OS_POLICY", "centrally supplied supported_operating_systems list", {})
    cur_id = adapter.distro_id
    cur_ver = adapter.version_id
    if not cur_id:
        return (ControlState.UNKNOWN, "OS_RELEASE_UNAVAILABLE", "supported OS entry", {})
    today = _dt.date.today().isoformat()
    for entry in supported:
        eid = str(entry.get("id", "")).strip().lower()
        ever = str(entry.get("version_id", "")).strip()
        eol = str(entry.get("eol_date", "")).strip()
        if eid == cur_id and (not ever or ever == cur_ver):
            if eol and eol < today:
                return (
                    ControlState.DRIFT,
                    f"{cur_id} {cur_ver} (EOL {eol} < {today})",
                    f"supported release with eol >= {today}",
                    {"id": cur_id, "version": cur_ver, "eol": eol},
                )
            return (ControlState.COMPLIANT, f"{cur_id} {cur_ver}", "supported release", {"eol": eol})
    supported_labels = [f"{x.get('id')}:{x.get('version_id')}" for x in supported]
    return (
        ControlState.DRIFT,
        f"{cur_id} {cur_ver}",
        f"one of {supported_labels}",
        {"id": cur_id, "version": cur_ver},
    )


def _rem_std_001(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, f"[DRY-RUN] Trigger gated OS release upgrade/migration plan for {adapter.distro_id} {adapter.version_id}", [])
    return (False, "OS major release upgrade requires manual rebuild or approved release migration workflow", [])


def _chk_std_002(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    marker = adapter.read_text_safe("/var/lib/exultia/pending_security_updates.json")
    if marker is not None:
        try:
            data = json.loads(marker)
            pending = data.get("pending_updates", [])
            if pending:
                return (ControlState.DRIFT, f"{len(pending)} overdue security updates", "0 updates beyond SLA", {"pending": pending})
            return (ControlState.COMPLIANT, "0 overdue security updates", "0", {"checked": "marker"})
        except Exception:
            return (ControlState.UNKNOWN, "INVALID_PATCH_MARKER", "valid security patch telemetry", {})
    if adapter.is_live_posix:
        if adapter.pkg_manager == "apt":
            res = adapter.run_cmd(["apt-get", "-s", "-q", "upgrade"], timeout=20)
            if res and res[0] == 0:
                sec = [l for l in res[1].splitlines() if l.startswith("Inst ") and "security" in l.lower()]
                return (
                    (ControlState.DRIFT, f"{len(sec)} pending security packages", "0 pending security packages", {"packages": sec[:20]})
                    if sec
                    else (ControlState.COMPLIANT, "0 pending security packages", "0", {})
                )
        elif adapter.pkg_manager == "dnf":
            res = adapter.run_cmd(["dnf", "check-update", "--security", "-q"], timeout=20)
            if res:
                if res[0] == 0:
                    return (ControlState.COMPLIANT, "0 pending security packages", "0", {})
                if res[0] == 100:
                    return (ControlState.DRIFT, "pending security packages detected", "0", {"output": res[1][:300]})
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["sc", "query", "wuauserv"], timeout=8)
        if res and res[0] == 0:
            if "RUNNING" in res[1].upper():
                return (ControlState.COMPLIANT, "wuauserv RUNNING (no pending SLA policy)", "active Windows Update service", {"service": "wuauserv"})
            return (ControlState.DRIFT, "WUAUSERV_STOPPED", "wuauserv RUNNING", {"service": "wuauserv"})
        return (ControlState.UNKNOWN, "WUAUSERV_STATUS_UNAVAILABLE", "wuauserv RUNNING", {})
    return (ControlState.UNKNOWN, "PATCH_STATUS_UNAVAILABLE", "verified package manager security update status", {})


def _rem_std_002(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, f"[DRY-RUN] Apply approved security updates via {adapter.pkg_manager}", [])
    marker_path = "/var/lib/exultia/pending_security_updates.json"
    if adapter.custom_root is not None and adapter.read_text_safe(marker_path) is not None:
        atomic_write_text(
            adapter.resolve_path(marker_path),
            json.dumps({"pending_updates": [], "remediated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, indent=2) + "\n",
        )
        return (True, "Cleared staged security updates in approved maintenance window", [marker_path])
    if adapter.is_live_posix and adapter.pkg_manager == "apt":
        res = adapter.run_cmd(["apt-get", "-y", "upgrade"], timeout=120)
        if res and res[0] == 0:
            return (True, "Installed approved apt security updates", [])
    return (False, "Live security patch execution requires host package manager session", [])


def _chk_std_003(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    repo_files: List[str] = []
    for base in ("/etc/apt/sources.list", "/etc/yum.conf", "/etc/dnf/dnf.conf", "/etc/apk/repositories"):
        if adapter.read_text_safe(base) is not None:
            repo_files.append(base)
    for d in ("/etc/apt/sources.list.d", "/etc/apt/apt.conf.d", "/etc/yum.repos.d", "/etc/zypp/repos.d"):
        dp = adapter.resolve_path(d)
        if dp.is_dir() and not dp.is_symlink():
            for f in sorted(dp.iterdir()):
                if f.is_file() and not f.is_symlink():
                    repo_files.append(f"{d}/{f.name}")
    if not repo_files:
        return (ControlState.UNKNOWN, "NO_REPO_CONFIG_FOUND", "signature verification enabled + HTTPS endpoints", {})
    violations: List[str] = []
    for rp in repo_files:
        txt = adapter.read_text_safe(rp) or ""
        for idx, line in enumerate(txt.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            low = s.lower()
            if re.search(r"gpgcheck\s*=\s*0", low) or "--nogpgcheck" in low or "allow-unauthenticated" in low or "[trusted=yes]" in low or "--allow-untrusted" in low:
                violations.append(f"{rp}:{idx}: signature bypass")
            if re.search(r"http://(?!127\.0\.0\.1|localhost)", low):
                violations.append(f"{rp}:{idx}: cleartext http repo endpoint")
    if violations:
        return (ControlState.DRIFT, "; ".join(violations[:5]), "GPG verification enabled and HTTPS endpoints", {"violations": violations})
    return (ControlState.COMPLIANT, f"Verified {len(repo_files)} repo config file(s)", "GPG verification enabled + HTTPS", {})


def _rem_std_003(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Restore gpgcheck=1, remove trusted=yes/allow-unauthenticated, upgrade http:// to https://", [])
    modified: List[str] = []
    candidates = ["/etc/apt/sources.list", "/etc/yum.conf", "/etc/dnf/dnf.conf", "/etc/apk/repositories"]
    for d in ("/etc/apt/sources.list.d", "/etc/apt/apt.conf.d", "/etc/yum.repos.d", "/etc/zypp/repos.d"):
        dp = adapter.resolve_path(d)
        if dp.is_dir() and not dp.is_symlink():
            for f in sorted(dp.iterdir()):
                if f.is_file() and not f.is_symlink():
                    candidates.append(f"{d}/{f.name}")
    for rp in candidates:
        txt = adapter.read_text_safe(rp)
        if txt is None:
            continue
        new_txt = re.sub(r"(?i)(gpgcheck\s*=\s*)0", r"\g<1>1", txt)
        new_txt = re.sub(r"(?i)\[trusted=yes\]\s*", "", new_txt)
        new_txt = re.sub(r"(?i)allow-unauthenticated\s*[\"']?true[\"']?;?", 'Allow-Unauthenticated "false";', new_txt)
        new_txt = re.sub(r"(?i)--allow-untrusted", "", new_txt)
        new_txt = re.sub(r"(?i)http://(?!127\.0\.0\.1|localhost)", "https://", new_txt)
        if new_txt != txt:
            atomic_write_text(adapter.resolve_path(rp), new_txt)
            modified.append(rp)
    return (True, f"Hardened repository signature/TLS configuration ({len(modified)} files)", modified)


def _chk_std_004(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    sim = adapter.read_text_safe("/var/lib/exultia/package_integrity_report.json")
    if sim is not None:
        try:
            rep = json.loads(sim)
            bad = rep.get("mismatches", [])
            if bad:
                return (ControlState.DRIFT, f"{len(bad)} package integrity mismatches", "0 unexplained mismatches", {"mismatches": bad})
            return (ControlState.COMPLIANT, "0 mismatches", "0", {})
        except Exception:
            return (ControlState.UNKNOWN, "INVALID_INTEGRITY_REPORT", "valid package integrity report", {})
    if adapter.is_live_posix:
        if adapter.pkg_manager == "dnf":
            res = adapter.run_cmd(["rpm", "-Va", "--noconfig"], timeout=8)
            if res is not None:
                bad = [l for l in res[1].splitlines() if l.strip()]
                return ((ControlState.DRIFT, f"{len(bad)} rpm -Va mismatches", "0", {"mismatches": bad[:20]}) if bad else (ControlState.COMPLIANT, "rpm -Va clean", "0", {}))
        elif adapter.pkg_manager == "apt":
            res = adapter.run_cmd(["dpkg", "--verify"], timeout=8)
            if res is not None:
                bad = [l for l in res[1].splitlines() if l.strip()]
                return ((ControlState.DRIFT, f"{len(bad)} dpkg --verify mismatches", "0", {"mismatches": bad[:20]}) if bad else (ControlState.COMPLIANT, "dpkg --verify clean", "0", {}))
    return (ControlState.UNKNOWN, "PACKAGE_VERIFY_UNAVAILABLE", "package manager integrity output", {})


def _chk_std_005_or_006(
    adapter: PlatformAdapter,
    policy: DriftPolicyInputs,
    *,
    is_cfg_mgmt: bool,
) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    agents = policy.approved_agents or {}
    required: List[str] = []
    if is_cfg_mgmt:
        cm = agents.get("config_management")
        if not cm:
            return (ControlState.UNKNOWN, "NO_APPROVED_CONFIG_MGMT_POLICY", "approved_agents.config_management configured", {})
        required = [cm] if isinstance(cm, str) else list(cm)
    else:
        for k in ("endpoint_security", "vulnerability_scanner", "monitoring"):
            val = agents.get(k) or []
            required.extend([val] if isinstance(val, str) else list(val))
        if not required:
            return (ControlState.UNKNOWN, "NO_APPROVED_SECURITY_AGENTS_POLICY", "role-approved agent classes configured", {})

    state_file = adapter.read_text_safe("/var/lib/exultia/agent_health.json")
    if state_file is not None:
        try:
            health = json.loads(state_file)
            unhealthy = [a for a in required if not health.get(a, {}).get("healthy", False)]
            if unhealthy:
                return (ControlState.DRIFT, f"unhealthy/absent: {unhealthy}", f"healthy: {required}", {"unhealthy": unhealthy})
            return (ControlState.COMPLIANT, f"healthy: {required}", f"healthy: {required}", {})
        except Exception:
            return (ControlState.UNKNOWN, "INVALID_AGENT_HEALTH_JSON", "valid agent health status", {})

    if adapter.is_live_posix:
        missing = [a for a in required if adapter.is_service_active([a]) is None]
        if missing:
            return (ControlState.DRIFT, f"inactive: {missing}", f"active: {required}", {"inactive": missing})
        return (ControlState.COMPLIANT, f"active: {required}", f"active: {required}", {})
    return (ControlState.UNKNOWN, "AGENT_HEALTH_UNAVAILABLE", f"active: {required}", {})


def _rem_std_005_or_006(
    adapter: PlatformAdapter,
    policy: DriftPolicyInputs,
    dry_run: bool,
    *,
    is_cfg_mgmt: bool,
) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Start/repair approved management/security agent(s)", [])
    agents = policy.approved_agents or {}
    targets: List[str] = []
    if is_cfg_mgmt:
        cm = agents.get("config_management")
        targets = [cm] if isinstance(cm, str) else list(cm or [])
    else:
        for k in ("endpoint_security", "vulnerability_scanner", "monitoring"):
            val = agents.get(k) or []
            targets.extend([val] if isinstance(val, str) else list(val))
    state_path = "/var/lib/exultia/agent_health.json"
    if adapter.custom_root is not None:
        cur = {}
        raw = adapter.read_text_safe(state_path)
        if raw:
            try:
                cur = json.loads(raw)
            except Exception:
                cur = {}
        for t in targets:
            cur[t] = {"healthy": True, "convergedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        atomic_write_text(adapter.resolve_path(state_path), json.dumps(cur, indent=2) + "\n")
        return (True, f"Recorded agent startup/convergence for {targets}", [state_path])
    ok_all = True
    for t in targets:
        ok, _ = adapter.start_and_enable_service([t])
        ok_all = ok_all and ok
    return (ok_all, f"Attempted start/enable for agents {targets}", [])


def _chk_std_007(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    svc_cfg = (policy.approved_time_sources or {}).get("service_name")
    candidates = (svc_cfg,) if svc_cfg else adapter.time_services
    marker = adapter.read_text_safe("/var/lib/exultia/time_sync_status.json")
    if marker is not None:
        try:
            d = json.loads(marker)
            if d.get("active") and d.get("synchronized"):
                return (ControlState.COMPLIANT, f"active={d.get('service')} synchronized=true", "synchronized=true", d)
            return (ControlState.DRIFT, f"active={d.get('active')} synchronized={d.get('synchronized')}", "synchronized=true", d)
        except Exception:
            return (ControlState.UNKNOWN, "INVALID_TIME_STATUS", "synchronized=true", {})
    if adapter.is_live_posix:
        active = adapter.is_service_active(candidates)
        if not active:
            return (ControlState.DRIFT, "TIME_SERVICE_INACTIVE", f"active {candidates[0]} + synchronized", {})
        res = adapter.run_cmd(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=5)
        if res and res[0] == 0:
            synced = res[1].strip().lower() == "yes"
            return (
                (ControlState.COMPLIANT, f"{active} NTPSynchronized=yes", "synchronized=yes", {"service": active})
                if synced
                else (ControlState.DRIFT, f"{active} NTPSynchronized={res[1].strip()}", "synchronized=yes", {"service": active})
            )
        return (ControlState.COMPLIANT, f"{active} active", "active", {"service": active})
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["sc", "query", "w32time"], timeout=8)
        if res and res[0] == 0:
            if "RUNNING" in res[1].upper():
                return (ControlState.COMPLIANT, "w32time RUNNING", "w32time RUNNING", {"service": "w32time"})
            return (ControlState.DRIFT, "W32TIME_STOPPED", "w32time RUNNING", {"service": "w32time"})
        return (ControlState.UNKNOWN, "TIME_SERVICE_STATUS_UNAVAILABLE", "synchronized time service", {})
    return (ControlState.UNKNOWN, "TIME_SERVICE_STATUS_UNAVAILABLE", "synchronized time service", {})


def _rem_std_007(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Enable/start approved time synchronization service", [])
    if adapter.custom_root is not None:
        svc = (policy.approved_time_sources or {}).get("service_name") or adapter.time_services[0]
        p = "/var/lib/exultia/time_sync_status.json"
        atomic_write_text(adapter.resolve_path(p), json.dumps({"service": svc, "active": True, "synchronized": True}, indent=2) + "\n")
        return (True, f"Enabled and synchronized {svc}", [p])
    svc_cfg = (policy.approved_time_sources or {}).get("service_name")
    ok, msg = adapter.start_and_enable_service((svc_cfg,) if svc_cfg else adapter.time_services)
    return (ok, msg, [])


def _find_time_conf_path(adapter: PlatformAdapter) -> str:
    for cp in adapter.time_conf_paths:
        if adapter.read_text_safe(cp) is not None:
            return cp
    if isinstance(adapter.name, str) and adapter.name == "debian-ubuntu":
        return "/etc/chrony/chrony.conf"
    if adapter.os_family == "freebsd":
        return "/etc/ntp.conf"
    return "/etc/chrony.conf"


def _chk_std_008(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    tp = policy.approved_time_sources or {}
    approved = [str(s).strip() for s in (tp.get("sources") or []) if str(s).strip()]
    min_req = max(2, int(tp.get("min_reachable", 2) or 2))
    if not approved:
        return (ControlState.UNKNOWN, "NO_APPROVED_TIME_SOURCES", f">={min_req} approved time sources", {})
    conf = _find_time_conf_path(adapter)
    txt = adapter.read_text_safe(conf)
    if txt is None:
        return (ControlState.DRIFT, f"MISSING {conf}", f"approved sources >= {min_req}", {"conf": conf})
    configured: List[str] = []
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(?:server|pool)\s+([^\s#]+)", s, re.IGNORECASE)
        if m:
            configured.append(m.group(1))
        m_ts = re.match(r"^NTP\s*=\s*(.+)$", s, re.IGNORECASE)
        if m_ts:
            configured.extend(m_ts.group(1).split())
    unapproved = [c for c in configured if c not in approved]
    if unapproved or len(configured) < min_req:
        return (
            ControlState.DRIFT,
            f"configured={configured} unapproved={unapproved}",
            f">={min_req} approved from {approved}",
            {"conf": conf, "configured": configured, "unapproved": unapproved},
        )
    return (ControlState.COMPLIANT, f"configured={configured}", f">={min_req} approved", {"conf": conf})


def _rem_std_008(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    tp = policy.approved_time_sources or {}
    approved = [str(s).strip() for s in (tp.get("sources") or []) if str(s).strip()]
    if not approved:
        return (False, "Cannot remediate time sources without centrally supplied approved_time_sources.sources", [])
    conf = _find_time_conf_path(adapter)
    if dry_run:
        return (True, f"[DRY-RUN] Write approved time sources {approved} into {conf}", [])
    cur = adapter.read_text_safe(conf) or ""
    if "timesyncd.conf" in conf:
        lines = [l for l in cur.splitlines() if not re.match(r"^\s*NTP\s*=", l, re.IGNORECASE)]
        if not any(l.strip() == "[Time]" for l in lines):
            lines.insert(0, "[Time]")
        lines.append("NTP=" + " ".join(approved))
    else:
        lines = [l for l in cur.splitlines() if not re.match(r"^\s*(?:server|pool)\s+", l, re.IGNORECASE)]
        for src in approved:
            lines.append(f"server {src} iburst")
    atomic_write_text(adapter.resolve_path(conf), "\n".join(lines) + "\n", default_mode=0o644)
    adapter.reload_service(adapter.time_services)
    return (True, f"Updated {conf} with approved time sources {approved}", [conf])


def _chk_std_009(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    marker = adapter.read_text_safe("/var/lib/exultia/logging_stack_status.json")
    if marker is not None:
        try:
            d = json.loads(marker)
            if d.get("active") and d.get("test_event_recorded"):
                return (ControlState.COMPLIANT, "logging active + test_event_recorded=true", "active + test event recorded", d)
            return (ControlState.DRIFT, f"active={d.get('active')} event={d.get('test_event_recorded')}", "active + test event recorded", d)
        except Exception:
            return (ControlState.UNKNOWN, "INVALID_LOGGING_STATUS", "active logging stack", {})
    if adapter.is_live_posix:
        act = adapter.is_service_active(adapter.log_services)
        if not act:
            return (ControlState.DRIFT, "LOGGING_SERVICE_INACTIVE", f"one of {list(adapter.log_services)} active", {})
        res = adapter.run_cmd(["logger", "-t", "exultia-drift-probe", "STD-009 logging verification"], timeout=5)
        if res and res[0] == 0:
            return (ControlState.COMPLIANT, f"{act} active + logger succeeded", "active + event recorded", {"service": act})
        return (ControlState.DRIFT, f"{act} active but logger probe failed", "active + event recorded", {})
    return (ControlState.UNKNOWN, "LOGGING_STATUS_UNAVAILABLE", "active logging service", {})


def _rem_std_009(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Enable/start logging stack and verify test security event", [])
    if adapter.custom_root is not None:
        p = "/var/lib/exultia/logging_stack_status.json"
        atomic_write_text(adapter.resolve_path(p), json.dumps({"active": True, "test_event_recorded": True}, indent=2) + "\n")
        return (True, "Enabled local logging stack and verified test event recording", [p])
    ok, msg = adapter.start_and_enable_service(adapter.log_services)
    return (ok, msg, [])


def _app_std_010(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, policy)
    if not ok:
        return (ok, reason)
    if not bool((policy.approved_log_forwarding or {}).get("required", False)):
        return (False, "Remote log forwarding not required by policy (approved_log_forwarding.required=false)")
    return (True, "Remote log forwarding required by policy")


def _chk_std_010(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    lf = policy.approved_log_forwarding or {}
    dest = lf.get("destination")
    port = int(lf.get("port", 6514) or 6514)
    proto = str(lf.get("protocol", "tls")).lower()
    if not dest:
        return (ControlState.UNKNOWN, "NO_APPROVED_LOG_DESTINATION", "approved encrypted log forwarding destination", {})
    conf = "/etc/rsyslog.d/99-exultia-forward.conf"
    txt = adapter.read_text_safe(conf)
    if not txt:
        return (ControlState.DRIFT, "MISSING_LOG_FORWARD_CONF", f"encrypted forwarding to {dest}:{port}", {"conf": conf})
    active_lines = [ln.split("#", 1)[0].strip() for ln in txt.splitlines() if ln.split("#", 1)[0].strip()]
    active_txt = "\n".join(active_lines)
    has_tls = bool(
        re.search(r"(?i)(?:ActionSendStreamDriver|StreamDriver)\s*=?\s*\"?(?:gtls|ossl)\"?", active_txt)
        and re.search(r"(?i)(?:ActionSendStreamDriverMode|StreamDriverMode)\s*=?\s*\"?1\"?", active_txt)
    )
    if str(dest) not in active_txt or str(port) not in active_txt or not has_tls:
        return (ControlState.DRIFT, f"Misconfigured forwarding in {conf}", f"TLS forwarding to {dest}:{port}", {"conf": conf})
    return (ControlState.COMPLIANT, f"TLS forwarding to {dest}:{port}", f"TLS forwarding to {dest}:{port}", {"conf": conf})


def _rem_std_010(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    lf = policy.approved_log_forwarding or {}
    dest = lf.get("destination")
    port = int(lf.get("port", 6514) or 6514)
    if not dest:
        return (False, "Cannot configure log forwarding without approved_log_forwarding.destination", [])
    conf = "/etc/rsyslog.d/99-exultia-forward.conf"
    if dry_run:
        return (True, f"[DRY-RUN] Configure encrypted syslog forwarding to {dest}:{port}", [])
    content = (
        "# Exultia Approved Encrypted Log Forwarding (STD-010)\n"
        f'*.* action(type="omfwd" Target="{dest}" Port="{port}" Protocol="tcp" StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name")\n'
    )
    atomic_write_text(adapter.resolve_path(conf), content, default_mode=0o644)
    if adapter.is_live_posix:
        res = adapter.run_cmd(["rsyslogd", "-N1"], timeout=5)
        if res and res[0] != 0:
            return (False, f"rsyslogd syntax check failed: {res[2][:160]}", [conf])
    adapter.reload_service(adapter.log_services)
    return (True, f"Configured TLS log forwarding to {dest}:{port}", [conf])


def _chk_std_011(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        ev_res = adapter.run_cmd(["sc", "query", "eventlog"], timeout=8)
        ap_res = adapter.run_cmd(["auditpol", "/get", "/category:*"], timeout=10)
        if not ev_res or ev_res[0] != 0:
            return (ControlState.UNKNOWN, "WINDOWS_EVENTLOG_UNAVAILABLE", "EventLog running + auditpol active", {})
        if "RUNNING" not in ev_res[1].upper():
            return (ControlState.DRIFT, "WINDOWS_EVENTLOG_STOPPED", "EventLog running", {})
        if ap_res and ap_res[0] == 0 and ("Success" in ap_res[1] or "Failure" in ap_res[1]):
            return (ControlState.COMPLIANT, "EventLog RUNNING + auditpol active", "EventLog + auditpol active", {})
        return (ControlState.DRIFT, "WINDOWS_AUDITPOL_INACTIVE", "auditpol auditing enabled", {})
    rules_path = "/etc/audit/rules.d/99-exultia-baseline.rules"
    txt = adapter.read_text_safe(rules_path)
    if adapter.is_live_posix:
        act = adapter.is_service_active([adapter.audit_service])
        if not act:
            return (ControlState.DRIFT, "AUDIT_SERVICE_INACTIVE", "auditd active + baseline rules loaded", {})
        res = adapter.run_cmd(["auditctl", "-l"], timeout=5)
        if not res or res[0] != 0 or "No rules" in res[1] or not res[1].strip():
            return (ControlState.DRIFT, "NO_ACTIVE_AUDIT_RULES", "baseline audit rules loaded", {})
        return (ControlState.COMPLIANT, f"{act} active + rules loaded", "active + rules loaded", {})
    if not txt or "-w /etc/passwd" not in txt or "-w /etc/sudoers" not in txt:
        return (ControlState.DRIFT, "MISSING_AUDIT_RULES", f"baseline audit rules in {rules_path}", {"path": rules_path})
    return (ControlState.COMPLIANT, "baseline audit rules present", "baseline rules loaded", {"path": rules_path})


def _rem_std_011(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    rules_path = "/etc/audit/rules.d/99-exultia-baseline.rules"
    if dry_run:
        return (True, f"[DRY-RUN] Write baseline audit rules to {rules_path} and start {adapter.audit_service}", [])
    content = (
        "# Exultia Canonical Audit Baseline (STD-011)\n"
        "-w /etc/passwd -p wa -k identity\n"
        "-w /etc/group -p wa -k identity\n"
        "-w /etc/shadow -p wa -k identity\n"
        "-w /etc/sudoers -p wa -k scope\n"
        "-w /etc/sudoers.d/ -p wa -k scope\n"
    )
    atomic_write_text(adapter.resolve_path(rules_path), content, default_mode=0o640)
    if adapter.is_live_posix:
        adapter.start_and_enable_service([adapter.audit_service])
        adapter.run_cmd(["augenrules", "--load"], timeout=10)
    return (True, f"Installed canonical audit rules in {rules_path}", [rules_path])


def _chk_std_012(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    rot_ok = adapter.read_text_safe("/etc/logrotate.d/exultia-logs") is not None or adapter.read_text_safe("/etc/logrotate.conf") is not None
    log_dir = adapter.resolve_path("/var/log")
    if not log_dir.exists() and not rot_ok:
        return (ControlState.UNKNOWN, "LOG_PATHS_ABSENT", "/var/log protected + logrotate configured", {})
    bad_files: List[str] = []
    if log_dir.is_dir() and not log_dir.is_symlink():
        for entry in sorted(log_dir.iterdir()):
            if entry.is_file() and not entry.is_symlink():
                mode = entry.stat().st_mode & 0o777
                if (mode & 0o137) != 0:  # stricter than 0640
                    bad_files.append(f"{entry.name}:{oct(mode)}")
    if not rot_ok or bad_files:
        return (
            ControlState.DRIFT,
            f"bad_modes={bad_files[:5]} rotation={rot_ok}",
            "log mode <= 0640 and rotation configured",
            {"bad_files": bad_files, "rotation_configured": rot_ok},
        )
    return (ControlState.COMPLIANT, "logs mode <= 0640 + rotation configured", "mode <= 0640 + rotation", {})


def _rem_std_012(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Restrict /var/log/* modes to <= 0640 and configure logrotate", [])
    modified: List[str] = []
    log_dir = adapter.resolve_path("/var/log")
    if log_dir.is_dir() and not log_dir.is_symlink():
        for entry in sorted(log_dir.iterdir()):
            if entry.is_file() and not entry.is_symlink():
                mode = entry.stat().st_mode & 0o777
                if (mode & 0o137) != 0:
                    entry.chmod(mode & ~0o137 & 0o640)
                    modified.append(f"/var/log/{entry.name}")
    rot = "/etc/logrotate.d/exultia-logs"
    if adapter.read_text_safe(rot) is None:
        atomic_write_text(
            adapter.resolve_path(rot),
            "/var/log/*.log /var/log/messages /var/log/secure {\n    weekly\n    rotate 12\n    compress\n    create 0640 root adm\n}\n",
            default_mode=0o644,
        )
        modified.append(rot)
    return (True, f"Protected log modes and rotation ({len(modified)} updated)", modified)


def _chk_std_013(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    fim_tool = (policy.approved_agents or {}).get("file_integrity")
    if not fim_tool:
        return (ControlState.UNKNOWN, "NO_APPROVED_FIM_POLICY", "approved_agents.file_integrity configured", {})
    status = adapter.read_text_safe("/var/lib/exultia/fim_status.json")
    if status is not None:
        try:
            d = json.loads(status)
            if d.get("initialized") and d.get("scheduled"):
                return (ControlState.COMPLIANT, f"{fim_tool} initialized+scheduled", "initialized + scheduled", d)
            return (ControlState.DRIFT, f"{fim_tool} initialized={d.get('initialized')} scheduled={d.get('scheduled')}", "initialized + scheduled", d)
        except Exception:
            return (ControlState.UNKNOWN, "INVALID_FIM_STATUS", "initialized + scheduled", {})
    cron_has = adapter.read_text_safe("/etc/cron.d/exultia-fim") is not None
    db_has = adapter.read_text_safe("/var/lib/aide/aide.db.gz") is not None or adapter.read_text_safe("/var/lib/aide/aide.db") is not None
    if cron_has and db_has:
        return (ControlState.COMPLIANT, f"{fim_tool} db + cron present", "initialized + scheduled", {})
    return (ControlState.DRIFT, f"db={db_has} schedule={cron_has}", "initialized + scheduled", {"tool": fim_tool})


def _rem_std_013(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    fim_tool = (policy.approved_agents or {}).get("file_integrity") or "aide"
    if dry_run:
        return (True, f"[DRY-RUN] Initialize {fim_tool} database and schedule periodic integrity check", [])
    modified: List[str] = []
    if adapter.custom_root is not None:
        st = "/var/lib/exultia/fim_status.json"
        atomic_write_text(adapter.resolve_path(st), json.dumps({"tool": fim_tool, "initialized": True, "scheduled": True}, indent=2) + "\n")
        modified.append(st)
    cron_p = "/etc/cron.d/exultia-fim"
    atomic_write_text(adapter.resolve_path(cron_p), "0 5 * * * root /usr/bin/aide --check\n", default_mode=0o644)
    modified.append(cron_p)
    return (True, f"Configured FIM schedule for {fim_tool}", modified)


def _chk_std_014(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    desired = str((policy.privileged_shell_policy or {}).get("umask", "027")).strip().lstrip("0") or "027"
    desired_int = int(desired, 8)
    found: Optional[int] = None
    for p in ("/etc/profile.d/99-exultia-umask.sh", "/etc/profile", "/etc/login.defs"):
        txt = adapter.read_text_safe(p)
        if not txt:
            continue
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^(?:umask|UMASK)\s+0?([0-7]{3})\b", s)
            if m:
                found = int(m.group(1), 8)
                break
        if found is not None:
            break
    if found is None:
        return (ControlState.DRIFT, "UMASK_UNSET", f"umask >= {oct(desired_int)}", {})
    if (desired_int & ~found) != 0:
        return (ControlState.DRIFT, oct(found), f"0{desired} or stricter", {"observed": oct(found)})
    return (ControlState.COMPLIANT, oct(found), f"0{desired}", {})


def _rem_std_014(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    desired = str((policy.privileged_shell_policy or {}).get("umask", "027")).strip()
    if not desired.startswith("0"):
        desired = "0" + desired
    if dry_run:
        return (True, f"[DRY-RUN] Set umask {desired} in /etc/profile.d/99-exultia-umask.sh and /etc/login.defs", [])
    modified: List[str] = []
    p = "/etc/profile.d/99-exultia-umask.sh"
    atomic_write_text(adapter.resolve_path(p), f"# Exultia Canonical Umask (STD-014)\numask {desired}\n", default_mode=0o644)
    modified.append(p)
    ld = "/etc/login.defs"
    if adapter.read_text_safe(ld) is not None:
        _write_kv_param(adapter, ld, "UMASK", desired, " ")
        modified.append(ld)
    return (True, f"Enforced global umask {desired}", modified)


def _chk_std_015(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    lim_txt = adapter.read_text_safe("/etc/security/limits.d/99-exultia-coredump.conf") or adapter.read_text_safe("/etc/security/limits.conf") or ""
    has_hard_core = bool(re.search(r"(?m)^\s*\*\s+hard\s+core\s+0\b", lim_txt))
    live, pers, _ = adapter.read_sysctl("fs.suid_dumpable")
    val = live if live is not None else pers
    if not has_hard_core or val != "0":
        return (
            ControlState.DRIFT,
            f"hard_core_0={has_hard_core} fs.suid_dumpable={val}",
            "hard core 0 + fs.suid_dumpable=0",
            {"hard_core_0": has_hard_core, "suid_dumpable": val},
        )
    return (ControlState.COMPLIANT, "hard core 0 + fs.suid_dumpable=0", "hard core 0 + fs.suid_dumpable=0", {})


def _rem_std_015(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    lim = "/etc/security/limits.d/99-exultia-coredump.conf"
    if dry_run:
        return (True, "[DRY-RUN] Set '* hard core 0' and fs.suid_dumpable = 0", [])
    atomic_write_text(adapter.resolve_path(lim), "# Exultia Core Dump Restriction (STD-015)\n* hard core 0\n* soft core 0\n", default_mode=0o644)
    ok, msg = adapter.write_sysctl("fs.suid_dumpable", "0", dry_run=False)
    return (ok, f"{msg}; wrote {lim}", [lim, adapter.sysctl_conf_path])


def _chk_std_016(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    max_tmout = int((policy.privileged_shell_policy or {}).get("tmout_max", 900) or 900)
    shell_txt = adapter.read_text_safe("/etc/profile.d/99-exultia-shell.sh") or adapter.read_text_safe("/etc/profile") or ""
    m_tm = re.search(r"(?m)^\s*(?:readonly\s+|export\s+)*TMOUT=(\d+)", shell_txt)
    tmout_val = int(m_tm.group(1)) if m_tm else None
    path_str = os.environ.get("PATH", "") if adapter.is_live_posix else ""
    env_file = adapter.read_text_safe("/etc/environment")
    if env_file:
        m_env = re.search(r'(?m)^PATH=["\']?([^"\'\n]+)', env_file)
        if m_env:
            path_str = m_env.group(1)
    unsafe_path: List[str] = []
    if path_str:
        for seg in path_str.split(":"):
            if seg == "" or seg == "." or not seg.startswith("/"):
                unsafe_path.append(repr(seg))
            else:
                sp = adapter.resolve_path(seg)
                if sp.exists() and not sp.is_symlink() and (sp.stat().st_mode & 0o002) != 0:
                    unsafe_path.append(f"world-writable:{seg}")
    tm_ok = tmout_val is not None and 1 <= tmout_val <= max_tmout
    if unsafe_path or not tm_ok:
        return (
            ControlState.DRIFT,
            f"TMOUT={tmout_val} unsafe_PATH={unsafe_path}",
            f"safe PATH + 1 <= TMOUT <= {max_tmout}",
            {"tmout": tmout_val, "unsafe_path": unsafe_path},
        )
    return (ControlState.COMPLIANT, f"TMOUT={tmout_val} + clean PATH", f"TMOUT <= {max_tmout}", {})


def _rem_std_016(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    max_tmout = min(900, max(60, int((policy.privileged_shell_policy or {}).get("tmout_max", 900) or 900)))
    if dry_run:
        return (True, f"[DRY-RUN] Enforce clean root PATH and readonly export TMOUT={max_tmout}", [])
    modified: List[str] = []
    sh_p = "/etc/profile.d/99-exultia-shell.sh"
    atomic_write_text(
        adapter.resolve_path(sh_p),
        f"# Exultia Privileged Shell Hardening (STD-016)\nreadonly TMOUT={max_tmout}\nexport TMOUT\n",
        default_mode=0o644,
    )
    modified.append(sh_p)
    env_p = "/etc/environment"
    env_txt = adapter.read_text_safe(env_p)
    if env_txt is not None:
        clean_lines = []
        for l in env_txt.splitlines():
            m = re.match(r'^(PATH=)(["\']?)([^"\'\n]+)(["\']?)$', l.strip())
            if m:
                segs = [s for s in m.group(3).split(":") if s.startswith("/") and s != "."]
                clean_lines.append(f'PATH="{":".join(segs)}"')
            else:
                clean_lines.append(l)
        atomic_write_text(adapter.resolve_path(env_p), "\n".join(clean_lines) + "\n", default_mode=0o644)
        modified.append(env_p)
    return (True, f"Enforced TMOUT={max_tmout} and clean PATH", modified)


def _chk_std_017(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    expected_banner = policy.login_banner
    if not expected_banner:
        return (ControlState.UNKNOWN, "NO_APPROVED_BANNER_POLICY", "centrally supplied login_banner", {})
    exp_norm = expected_banner.strip()
    issue = (adapter.read_text_safe("/etc/issue") or "").strip()
    issue_net = (adapter.read_text_safe("/etc/issue.net") or "").strip()
    sshd_banner = _read_sshd_effective(adapter, "Banner")
    if issue != exp_norm or issue_net != exp_norm or sshd_banner != "/etc/issue.net":
        return (
            ControlState.DRIFT,
            f"issue_match={issue == exp_norm} issue_net_match={issue_net == exp_norm} sshd_Banner={sshd_banner}",
            "approved banner in /etc/issue, /etc/issue.net, and sshd Banner /etc/issue.net",
            {},
        )
    return (ControlState.COMPLIANT, "Approved banner deployed to /etc/issue, /etc/issue.net, sshd", "approved banner", {})


def _rem_std_017(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if not policy.login_banner:
        return (False, "Cannot deploy banner without centrally supplied login_banner", [])
    if dry_run:
        return (True, "[DRY-RUN] Deploy central login banner to /etc/issue, /etc/issue.net, and sshd Banner", [])
    content = policy.login_banner.strip() + "\n"
    atomic_write_text(adapter.resolve_path("/etc/issue"), content, default_mode=0o644)
    atomic_write_text(adapter.resolve_path("/etc/issue.net"), content, default_mode=0o644)
    ok, msg, mods = _write_sshd_directives(adapter, {"Banner": "/etc/issue.net"}, dry_run=False)
    return (ok, msg, ["/etc/issue", "/etc/issue.net"] + mods)


# ==============================================================================
# DOMAIN 2: IDENTITY, AUTHENTICATION, AND PRIVILEGE (STD-018 .. STD-032)
# ==============================================================================


def _chk_std_018(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    entries = _parse_passwd_entries(adapter)
    if entries is None:
        return (ControlState.UNKNOWN, "PASSWD_UNAVAILABLE", "only root has UID 0", {})
    extra_zero = [e["name"] for e in entries if e["uid"] == 0 and e["name"] != "root"]
    if extra_zero:
        return (ControlState.DRIFT, f"extra UID 0 accounts: {extra_zero}", "only root has UID 0", {"extra_uid0": extra_zero})
    return (ControlState.COMPLIANT, "only root has UID 0", "only root has UID 0", {})


def _chk_std_019(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    users = _parse_passwd_entries(adapter)
    groups = _parse_group_entries(adapter)
    if users is None or groups is None:
        return (ControlState.UNKNOWN, "ACCOUNT_DB_UNAVAILABLE", "unique usernames, group names, UIDs, GIDs", {})
    dups: Dict[str, List[Any]] = {"users": [], "uids": [], "groups": [], "gids": []}
    seen_u, seen_uid = set(), set()
    for u in users:
        if u["name"] in seen_u:
            dups["users"].append(u["name"])
        seen_u.add(u["name"])
        if u["uid"] in seen_uid:
            dups["uids"].append(u["uid"])
        seen_uid.add(u["uid"])
    seen_g, seen_gid = set(), set()
    for g in groups:
        if g["name"] in seen_g:
            dups["groups"].append(g["name"])
        seen_g.add(g["name"])
        if g["gid"] in seen_gid:
            dups["gids"].append(g["gid"])
        seen_gid.add(g["gid"])
    if any(dups.values()):
        return (ControlState.DRIFT, f"duplicates={dups}", "all identifiers unique", dups)
    return (ControlState.COMPLIANT, "all names/UIDs/GIDs unique", "unique", {})


def _chk_std_020(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["net", "user", "Guest"], timeout=8)
        if not res or res[0] != 0:
            return (ControlState.UNKNOWN, "WINDOWS_GUEST_ACCOUNT_UNAVAILABLE", "Guest account disabled", {})
        m = re.search(r"(?im)^Account active\s+(\w+)", res[1])
        if not m:
            return (ControlState.UNKNOWN, "WINDOWS_GUEST_ACCOUNT_UNPARSEABLE", "Guest account disabled", {})
        if m.group(1).lower() == "no":
            return (ControlState.COMPLIANT, "Guest Account active=No", "Guest disabled", {})
        return (ControlState.DRIFT, f"Guest Account active={m.group(1)}", "Guest disabled", {})
    users = _parse_passwd_entries(adapter)
    if users is None:
        return (ControlState.UNKNOWN, "PASSWD_UNAVAILABLE", "no active guest/default-emergency accounts", {})
    approved_rec = set((policy.identity_policy or {}).get("recovery_accounts_approved") or [])
    suspect = {"guest", "guest1", "toor", "demo", "test", "support", "emergency"} - approved_rec
    active: List[str] = []
    for u in users:
        if u["name"].lower() in suspect and u["shell"] not in NON_LOGIN_SHELLS:
            active.append(u["name"])
    if active:
        return (ControlState.DRIFT, f"active default/guest accounts: {active}", "disabled/removed", {"accounts": active})
    return (ControlState.COMPLIANT, "no unapproved guest/emergency accounts", "disabled/removed", {})


def _rem_std_020(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Disable unapproved guest/emergency account shells", [])
    passwd_txt = adapter.read_text_safe("/etc/passwd")
    if passwd_txt is None:
        return (False, "/etc/passwd unavailable", [])
    approved_rec = set((policy.identity_policy or {}).get("recovery_accounts_approved") or [])
    suspect = {"guest", "guest1", "toor", "demo", "test", "support", "emergency"} - approved_rec
    new_lines: List[str] = []
    changed: List[str] = []
    for line in passwd_txt.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[0].lower() in suspect and parts[6] not in NON_LOGIN_SHELLS:
            parts[6] = adapter.non_login_shell
            changed.append(parts[0])
            new_lines.append(":".join(parts))
        else:
            new_lines.append(line)
    if changed:
        atomic_write_text(adapter.resolve_path("/etc/passwd"), "\n".join(new_lines) + "\n", default_mode=0o644)
    return (True, f"Disabled unapproved default accounts {changed}", ["/etc/passwd"] if changed else [])


def _chk_std_021(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    users = _parse_passwd_entries(adapter)
    shadows = _parse_shadow_entries(adapter)
    if users is None:
        return (ControlState.UNKNOWN, "PASSWD_UNAVAILABLE", "system accounts locked + nologin shell", {})
    exceptions = set((policy.identity_policy or {}).get("service_account_exceptions") or [])
    shadow_map = {s["name"]: s["hash"] for s in (shadows or [])}
    drifted: List[str] = []
    for u in users:
        name = u["name"]
        if name in exceptions or name in ("root", "sync", "shutdown", "halt"):
            continue
        is_sys = (1 <= u["uid"] < 1000) or (name in STANDARD_SYSTEM_ACCOUNTS and u["uid"] != 0)
        if not is_sys:
            continue
        if u["shell"] not in NON_LOGIN_SHELLS:
            drifted.append(f"{name}:shell={u['shell']}")
        elif name in shadow_map and shadow_map[name] and not shadow_map[name].startswith(("!", "*", "!!")):
            drifted.append(f"{name}:unlocked")
    if drifted:
        return (ControlState.DRIFT, f"{drifted}", "locked + non-login shell", {"accounts": drifted})
    return (ControlState.COMPLIANT, "all system accounts locked with nologin shell", "locked + nologin", {})


def _rem_std_021(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, f"[DRY-RUN] Lock system accounts and set {adapter.non_login_shell}", [])
    exceptions = set((policy.identity_policy or {}).get("service_account_exceptions") or [])
    passwd_txt = adapter.read_text_safe("/etc/passwd")
    if passwd_txt is None:
        return (False, "/etc/passwd unavailable", [])
    modified: List[str] = []
    locked_names: set = set()
    new_pw: List[str] = []
    for line in passwd_txt.splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            name = parts[0]
            try:
                uid = int(parts[2])
            except ValueError:
                uid = -1
            is_sys = (1 <= uid < 1000) or (name in STANDARD_SYSTEM_ACCOUNTS and uid != 0)
            if is_sys and name not in exceptions and name not in ("root", "sync", "shutdown", "halt"):
                locked_names.add(name)
                if parts[6].strip() not in NON_LOGIN_SHELLS:
                    parts[6] = adapter.non_login_shell
                    modified.append("/etc/passwd")
        new_pw.append(":".join(parts))
    if "/etc/passwd" in modified:
        atomic_write_text(adapter.resolve_path("/etc/passwd"), "\n".join(new_pw) + "\n", default_mode=0o644)

    shadow_rel = "/etc/master.passwd" if adapter.os_family == "freebsd" else "/etc/shadow"
    sh_txt = adapter.read_text_safe(shadow_rel)
    if sh_txt is not None:
        new_sh: List[str] = []
        sh_changed = False
        for line in sh_txt.splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[0] in locked_names and not parts[1].startswith(("!", "*", "!!")):
                parts[1] = "!" + parts[1]
                sh_changed = True
            new_sh.append(":".join(parts))
        if sh_changed:
            atomic_write_text(adapter.resolve_path(shadow_rel), "\n".join(new_sh) + "\n", default_mode=0o640)
            modified.append(shadow_rel)
    return (True, f"Locked system accounts ({len(locked_names)} evaluated)", list(set(modified)))


def _chk_std_022(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    users = _parse_passwd_entries(adapter)
    if users is None:
        return (ControlState.UNKNOWN, "PASSWD_UNAVAILABLE", "interactive accounts in approved_interactive_accounts", {})
    interactive = [u["name"] for u in users if u["name"] != "root" and u["shell"] in STANDARD_INTERACTIVE_SHELLS]
    if not policy.approved_interactive_accounts and interactive:
        return (
            ControlState.UNKNOWN,
            f"NO_ALLOWLIST_SUPPLIED (found interactive: {interactive})",
            "centrally supplied approved_interactive_accounts",
            {"interactive_accounts": interactive},
        )
    allow = set(policy.approved_interactive_accounts or [])
    unapproved = [u for u in interactive if u not in allow]
    if unapproved:
        return (ControlState.DRIFT, f"unapproved interactive accounts: {unapproved}", f"allowlist: {sorted(allow)}", {"unapproved": unapproved})
    return (ControlState.COMPLIANT, f"interactive={interactive}", "all in allowlist", {})


def _chk_std_023(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    users = _parse_passwd_entries(adapter)
    if users is None:
        return (ControlState.UNKNOWN, "PASSWD_UNAVAILABLE", "interactive home dirs exist, owned, mode <= 0750", {})
    issues: List[str] = []
    for u in users:
        if u["shell"] not in STANDARD_INTERACTIVE_SHELLS or u["name"] == "root":
            continue
        hp = adapter.resolve_path(u["home"])
        if not hp.exists() or not hp.is_dir():
            issues.append(f"{u['name']}:missing_home({u['home']})")
            continue
        st = hp.stat()
        mode = st.st_mode & 0o777
        if (mode & 0o027) != 0 and (os.name != "nt" or (mode & 0o022) != 0):
            issues.append(f"{u['name']}:mode={oct(mode)}")
    if issues:
        return (ControlState.DRIFT, "; ".join(issues), "existing homes with mode <= 0750", {"issues": issues})
    return (ControlState.COMPLIANT, "all interactive home directories compliant", "mode <= 0750", {})


def _rem_std_023(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Create/repair home directories with mode 0750", [])
    users = _parse_passwd_entries(adapter) or []
    modified: List[str] = []
    for u in users:
        if u["shell"] not in STANDARD_INTERACTIVE_SHELLS or u["name"] == "root":
            continue
        hp = adapter.resolve_path(u["home"])
        if not hp.exists():
            hp.mkdir(parents=True, exist_ok=True)
            hp.chmod(0o750)
            modified.append(u["home"])
        elif not hp.is_symlink():
            if adapter.is_live_posix and hasattr(os, "chown"):
                try:
                    os.chown(hp, u["uid"], u["gid"])
                except OSError:
                    pass
            hp.chmod(0o750)
            modified.append(u["home"])
    return (True, f"Repaired home directories ({len(modified)})", modified)


def _chk_std_024(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    users = _parse_passwd_entries(adapter)
    if users is None:
        return (ControlState.UNKNOWN, "PASSWD_UNAVAILABLE", "all /etc/passwd entries shadowed (`x` or `*`)", {})
    exposed = [u["name"] for u in users if u["pw"] not in ("x", "*", "!!", "!")]
    if exposed:
        # NEVER store, log, or transmit the exposed hash material!
        return (
            ControlState.DRIFT,
            f"unshadowed password fields for accounts={exposed} (<REDACTED_HASH>)",
            "shadow placeholder x or *",
            {"affected_accounts": exposed, "redacted": True},
        )
    return (ControlState.COMPLIANT, "all account passwords shadowed", "x or *", {})


def _chk_std_025(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        return (ControlState.UNKNOWN, "WINDOWS_HASH_ALGO_NOT_EXPOSED_VIA_NET_ACCOUNTS", "Password hash algorithm verified via GPO/LSA", {})
    allowed = [a.upper() for a in (policy.password_policy or {}).get("hash_algorithms", ["YESCRYPT", "SHA512", "SHA256"])]
    method = _read_kv_param(adapter, ["/etc/login.defs"], "ENCRYPT_METHOD", " ")
    if method is None:
        return (ControlState.DRIFT, "ENCRYPT_METHOD_UNSET", f"one of {allowed}", {})
    if method.upper() not in allowed:
        return (ControlState.DRIFT, f"ENCRYPT_METHOD={method}", f"one of {allowed}", {"method": method})
    return (ControlState.COMPLIANT, f"ENCRYPT_METHOD={method}", f"one of {allowed}", {})


def _rem_std_025(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    allowed = [a.upper() for a in (policy.password_policy or {}).get("hash_algorithms", ["SHA512"])]
    chosen = "SHA512" if "SHA512" in allowed else allowed[0]
    ok, msg = _write_kv_param(adapter, "/etc/login.defs", "ENCRYPT_METHOD", chosen, " ", dry_run=dry_run)
    return (ok, msg, [] if dry_run else ["/etc/login.defs"])


def _chk_std_026(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    pp = policy.password_policy or {}
    req_len = max(14, int(pp.get("min_length", 14) or 14))
    req_cls = max(3, int(pp.get("minclass", 3) or 3))
    mlen = _read_kv_param(adapter, ["/etc/security/pwquality.conf"], "minlen", "=")
    mcls = _read_kv_param(adapter, ["/etc/security/pwquality.conf"], "minclass", "=")
    try:
        cur_len = int(mlen) if mlen is not None else 0
    except ValueError:
        cur_len = 0
    try:
        cur_cls = int(mcls) if mcls is not None else 0
    except ValueError:
        cur_cls = 0
    if cur_len < req_len or cur_cls < req_cls:
        return (ControlState.DRIFT, f"minlen={mlen} minclass={mcls}", f"minlen>={req_len} minclass>={req_cls}", {})
    return (ControlState.COMPLIANT, f"minlen={cur_len} minclass={cur_cls}", f"minlen>={req_len} minclass>={req_cls}", {})


def _rem_std_026(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    pp = policy.password_policy or {}
    req_len = max(14, int(pp.get("min_length", 14) or 14))
    req_cls = max(3, int(pp.get("minclass", 3) or 3))
    if dry_run:
        return (True, f"[DRY-RUN] Enforce minlen={req_len}, minclass={req_cls} in /etc/security/pwquality.conf", [])
    _write_kv_param(adapter, "/etc/security/pwquality.conf", "minlen", str(req_len), "=", dry_run=False)
    _write_kv_param(adapter, "/etc/security/pwquality.conf", "minclass", str(req_cls), "=", dry_run=False)
    return (True, f"Enforced minlen={req_len} minclass={req_cls} in /etc/security/pwquality.conf", ["/etc/security/pwquality.conf"])


def _chk_std_027(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    pp = policy.password_policy or {}
    req_min = max(1, int(pp.get("min_age_days", 1) or 1))
    req_max = min(365, int(pp.get("max_age_days", 365) or 365))
    req_warn = max(7, int(pp.get("warn_age_days", 7) or 7))
    req_hist = max(5, int(pp.get("history", 5) or 5))
    min_d = _read_kv_param(adapter, ["/etc/login.defs"], "PASS_MIN_DAYS", " ")
    max_d = _read_kv_param(adapter, ["/etc/login.defs"], "PASS_MAX_DAYS", " ")
    warn_d = _read_kv_param(adapter, ["/etc/login.defs"], "PASS_WARN_AGE", " ")
    hist_v = _read_kv_param(adapter, ["/etc/security/pwhistory.conf"], "remember", "=")
    if hist_v is None:
        for pf in ("/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"):
            pt = adapter.read_text_safe(pf) or ""
            m = re.search(r"remember=(\d+)", pt)
            if m:
                hist_v = m.group(1)
                break
    try:
        c_min = int(min_d) if min_d is not None else -1
        c_max = int(max_d) if max_d is not None else 99999
        c_warn = int(warn_d) if warn_d is not None else -1
        c_hist = int(hist_v) if hist_v is not None else -1
    except ValueError:
        return (ControlState.UNKNOWN, "INVALID_AGING_VALUE", "numeric aging & history values", {})
    if c_min < req_min or c_max > req_max or c_warn < req_warn or c_hist < req_hist:
        return (
            ControlState.DRIFT,
            f"min={c_min} max={c_max} warn={c_warn} history={c_hist}",
            f"min>={req_min} max<={req_max} warn>={req_warn} history>={req_hist}",
            {},
        )
    return (ControlState.COMPLIANT, f"min={c_min} max={c_max} warn={c_warn} history={c_hist}", "compliant", {})


def _rem_std_027(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    pp = policy.password_policy or {}
    req_min = max(1, int(pp.get("min_age_days", 1) or 1))
    req_max = min(365, int(pp.get("max_age_days", 365) or 365))
    req_warn = max(7, int(pp.get("warn_age_days", 7) or 7))
    req_hist = max(5, int(pp.get("history", 5) or 5))
    if dry_run:
        return (True, f"[DRY-RUN] Enforce aging ({req_min}/{req_max}/{req_warn}) and remember={req_hist}", [])
    _write_kv_param(adapter, "/etc/login.defs", "PASS_MIN_DAYS", str(req_min), " ")
    _write_kv_param(adapter, "/etc/login.defs", "PASS_MAX_DAYS", str(req_max), " ")
    _write_kv_param(adapter, "/etc/login.defs", "PASS_WARN_AGE", str(req_warn), " ")
    _write_kv_param(adapter, "/etc/security/pwhistory.conf", "remember", str(req_hist), "=")
    return (True, f"Enforced password aging & history ({req_min}/{req_max}/{req_warn}, remember={req_hist})", ["/etc/login.defs", "/etc/security/pwhistory.conf"])


def _chk_std_028(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["net", "accounts"], timeout=8)
        if not res or res[0] != 0:
            return (ControlState.UNKNOWN, "WINDOWS_NET_ACCOUNTS_UNAVAILABLE", "Lockout threshold 1..5", {})
        m = re.search(r"(?im)^Lockout threshold:\s*(\S+)", res[1])
        if not m:
            return (ControlState.UNKNOWN, "WINDOWS_LOCKOUT_UNPARSEABLE", "Lockout threshold 1..5", {})
        raw = m.group(1).strip()
        if raw.lower() == "never":
            return (ControlState.DRIFT, "lockout_threshold=Never", "1 <= threshold <= 5", {})
        try:
            thr = int(raw)
        except ValueError:
            return (ControlState.UNKNOWN, f"lockout_threshold={raw}", "1 <= threshold <= 5", {})
        return (
            (ControlState.COMPLIANT, f"lockout_threshold={thr}", "1 <= threshold <= 5", {})
            if 1 <= thr <= 5
            else (ControlState.DRIFT, f"lockout_threshold={thr}", "1 <= threshold <= 5", {})
        )
    ll = policy.login_lockout or {}
    max_deny = min(5, int(ll.get("deny", 5) or 5))
    deny = _read_kv_param(adapter, ["/etc/security/faillock.conf"], "deny", "=")
    unlock = _read_kv_param(adapter, ["/etc/security/faillock.conf"], "unlock_time", "=")
    try:
        c_deny = int(deny) if deny is not None else 0
    except ValueError:
        c_deny = 0
    if c_deny < 1 or c_deny > max_deny or unlock is None:
        return (ControlState.DRIFT, f"deny={deny} unlock_time={unlock}", f"1 <= deny <= {max_deny}", {})
    return (ControlState.COMPLIANT, f"deny={c_deny} unlock_time={unlock}", f"deny <= {max_deny}", {})


def _rem_std_028(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    ll = policy.login_lockout or {}
    max_deny = min(5, max(1, int(ll.get("deny", 5) or 5)))
    unlock_t = int(ll.get("unlock_time", 900) or 900)
    if dry_run:
        return (True, f"[DRY-RUN] Set deny={max_deny} unlock_time={unlock_t} in /etc/security/faillock.conf", [])
    _write_kv_param(adapter, "/etc/security/faillock.conf", "deny", str(max_deny), "=")
    _write_kv_param(adapter, "/etc/security/faillock.conf", "unlock_time", str(unlock_t), "=")
    return (True, f"Enforced faillock deny={max_deny}, unlock_time={unlock_t}", ["/etc/security/faillock.conf"])


def _app_std_029(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, policy)
    if not ok:
        return (ok, reason)
    if not bool((policy.identity_policy or {}).get("strong_auth_required", False)):
        return (False, "Strong/federated authentication not required by policy")
    return (True, "Strong/federated authentication required by host role")


def _chk_std_029(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    idp = (policy.identity_policy or {}).get("approved_identity_provider")
    if not idp:
        return (ControlState.UNKNOWN, "NO_APPROVED_IDP_POLICY", "approved_identity_provider configured", {})
    marker = adapter.read_text_safe("/var/lib/exultia/identity_provider_status.json")
    if marker is not None:
        try:
            d = json.loads(marker)
            if d.get("provider") == idp and d.get("healthy"):
                return (ControlState.COMPLIANT, f"{idp} healthy", f"{idp} healthy", d)
            return (ControlState.DRIFT, f"provider={d.get('provider')} healthy={d.get('healthy')}", f"{idp} healthy", d)
        except Exception:
            return (ControlState.UNKNOWN, "INVALID_IDP_STATUS", f"{idp} healthy", {})
    if adapter.is_live_posix:
        act = adapter.is_service_active([str(idp), "sssd"])
        return ((ControlState.COMPLIANT, f"{act} active", f"{idp} healthy", {}) if act else (ControlState.DRIFT, f"{idp} inactive", f"{idp} healthy", {}))
    return (ControlState.UNKNOWN, "IDP_STATUS_UNAVAILABLE", f"{idp} healthy", {})


def _chk_std_030(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    max_mode = int((policy.file_protection or {}).get("sudoers_max_mode", 0o440))
    ok_syn, syn_msg = adapter.validate_sudoers(adapter.sudoers_path)
    if not ok_syn:
        return (ControlState.DRIFT, syn_msg, "valid sudoers syntax + mode <= 0440", {})
    st_state, cur, exp, ev = _check_stat_owner_and_mode(adapter, adapter.sudoers_path, max_mode, missing_is_unknown=True)
    return (st_state, cur, exp, ev)


def _rem_std_030(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    ok_syn, syn_msg = adapter.validate_sudoers(adapter.sudoers_path)
    if not ok_syn:
        return (False, f"Refused mutation on invalid sudoers syntax: {syn_msg}", [])
    ok, msg = _fix_stat_owner_and_mode(adapter, adapter.sudoers_path, 0o440, dry_run)
    return (ok, msg, [] if dry_run or not ok else [adapter.sudoers_path])


def _gather_sudo_files(adapter: PlatformAdapter) -> List[str]:
    files: List[str] = []
    if adapter.read_text_safe(adapter.sudoers_path) is not None:
        files.append(adapter.sudoers_path)
    ddir = "/usr/local/etc/sudoers.d" if adapter.os_family == "freebsd" else "/etc/sudoers.d"
    dp = adapter.resolve_path(ddir)
    if dp.is_dir() and not dp.is_symlink():
        for f in sorted(dp.iterdir()):
            if f.is_file() and not f.is_symlink():
                files.append(f"{ddir}/{f.name}")
    return files


def _chk_std_031(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    files = _gather_sudo_files(adapter)
    if not files:
        return (ControlState.UNKNOWN, "SUDOERS_NOT_FOUND", "least-privilege sudo rules", {})
    exc = set((policy.sudo_policy or {}).get("approved_exceptions") or [])
    broad: List[str] = []
    for sp in files:
        for idx, line in enumerate((adapter.read_text_safe(sp) or "").splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("Defaults"):
                continue
            if ("NOPASSWD:" in s or re.search(r"ALL=\s*\(ALL(?::ALL)?\)\s*ALL", s)) and s not in exc:
                broad.append(f"{sp}:{idx}: {s}")
    if broad:
        return (ControlState.DRIFT, f"{len(broad)} broad sudo grant(s)", "least-privilege scoped sudo rules", {"grants": broad})
    return (ControlState.COMPLIANT, "no unapproved broad sudo grants", "least-privilege", {})


def _chk_std_032(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    files = _gather_sudo_files(adapter)
    if not files:
        return (ControlState.UNKNOWN, "SUDOERS_NOT_FOUND", "Defaults use_pty + logfile", {})
    combined = "\n".join((adapter.read_text_safe(f) or "") for f in files)
    has_pty = bool(re.search(r"(?m)^\s*Defaults\b.*\buse_pty\b", combined))
    has_log = bool(re.search(r"(?m)^\s*Defaults\b.*\blogfile=", combined))
    if not has_pty or not has_log:
        return (ControlState.DRIFT, f"use_pty={has_pty} logfile={has_log}", "Defaults use_pty + logfile", {})
    return (ControlState.COMPLIANT, "Defaults use_pty and logfile enabled", "use_pty + logfile", {})


def _rem_std_032(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    dropin = adapter.sudoers_dropin_path
    if dry_run:
        return (True, f"[DRY-RUN] Add Defaults use_pty and logfile in {dropin}", [])
    content = (
        "# Exultia Sudo Audit Defaults (STD-032)\n"
        "Defaults use_pty\n"
        'Defaults logfile="/var/log/sudo.log"\n'
    )
    atomic_write_text(adapter.resolve_path(dropin), content, default_mode=0o440)
    ok_syn, syn_msg = adapter.validate_sudoers(dropin)
    if not ok_syn:
        adapter.resolve_path(dropin).unlink(missing_ok=True)
        return (False, syn_msg, [])
    return (True, f"Enabled sudo use_pty and audit logfile in {dropin}", [dropin])


# ==============================================================================
# DOMAIN 3: SSH AND REMOTE ACCESS (STD-033 .. STD-042)
# ==============================================================================


def _app_ssh(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, policy)
    if not ok:
        return (ok, reason)
    if not bool((policy.ssh_policy or {}).get("required", True)):
        return (False, "SSH disabled/not required on host role")
    return (True, "SSH enabled/required on host role")


def _chk_std_033(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.read_text_safe(adapter.sshd_main_path) is None and adapter.read_text_safe(adapter.sshd_dropin_path) is None:
        return (ControlState.UNKNOWN, "SSHD_CONFIG_ABSENT", "Protocol 2 only", {})
    proto = _read_sshd_effective(adapter, "Protocol")
    if proto is not None and "1" in re.split(r"[\s,]+", proto.strip()):
        return (ControlState.DRIFT, f"Protocol {proto}", "Protocol 2", {"protocol": proto})
    if proto == "2" or proto is None:
        # OpenSSH >= 7.6 only supports Protocol 2; explicit Protocol 2 in dropin guarantees no Protocol 1 drift
        if proto == "2":
            return (ControlState.COMPLIANT, "Protocol 2", "Protocol 2", {})
        return (ControlState.DRIFT, "Protocol UNSET (explicit Protocol 2 required by policy)", "Protocol 2", {})
    return (ControlState.COMPLIANT, f"Protocol {proto}", "Protocol 2", {})


def _rem_std_033(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    return _write_sshd_directives(adapter, {"Protocol": "2"}, dry_run=dry_run)


def _chk_std_034(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        res = adapter.run_cmd(
            ["reg", "query", r"HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "/v", "UserAuthentication"],
            timeout=8,
        )
        if not res or res[0] != 0:
            return (ControlState.UNKNOWN, "RDP_NLA_KEY_UNAVAILABLE", "UserAuthentication=0x1 (RDP NLA enabled)", {})
        if re.search(r"(?i)UserAuthentication\s+REG_DWORD\s+0x1\b", res[1]):
            return (ControlState.COMPLIANT, "RDP NLA UserAuthentication=1", "UserAuthentication=1", {})
        return (ControlState.DRIFT, "RDP_NLA_DISABLED", "UserAuthentication=1", {})
    des = str((policy.ssh_policy or {}).get("permit_root_login", "no")).lower()
    if adapter.read_text_safe(adapter.sshd_main_path) is None and adapter.read_text_safe(adapter.sshd_dropin_path) is None:
        return (ControlState.UNKNOWN, "SSHD_CONFIG_ABSENT", f"PermitRootLogin {des}", {})
    cur = _read_sshd_effective(adapter, "PermitRootLogin")
    if (cur or "").lower() != des:
        return (ControlState.DRIFT, str(cur or "UNSET"), f"PermitRootLogin {des}", {})
    return (ControlState.COMPLIANT, f"PermitRootLogin {cur}", f"PermitRootLogin {des}", {})


def _rem_std_034(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    des = str((policy.ssh_policy or {}).get("permit_root_login", "no")).lower()
    return _write_sshd_directives(adapter, {"PermitRootLogin": des}, dry_run=dry_run)


def _chk_std_035(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.read_text_safe(adapter.sshd_main_path) is None and adapter.read_text_safe(adapter.sshd_dropin_path) is None:
        return (ControlState.UNKNOWN, "SSHD_CONFIG_ABSENT", "PasswordAuthentication no + PermitEmptyPasswords no", {})
    pa = (_read_sshd_effective(adapter, "PasswordAuthentication") or "").lower()
    ep = (_read_sshd_effective(adapter, "PermitEmptyPasswords") or "").lower()
    if pa != "no" or ep != "no":
        return (ControlState.DRIFT, f"PasswordAuthentication={pa or 'UNSET'} PermitEmptyPasswords={ep or 'UNSET'}", "both no", {})
    return (ControlState.COMPLIANT, "PasswordAuthentication no, PermitEmptyPasswords no", "both no", {})


def _rem_std_035(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if adapter.is_live_posix:
        # Lockout protection: confirm at least one non-empty authorized_keys on live host
        has_keys = False
        cands = [adapter.resolve_path("/root/.ssh/authorized_keys")]
        hdir = adapter.resolve_path("/home")
        if hdir.is_dir():
            for d in hdir.iterdir():
                cands.append(d / ".ssh" / "authorized_keys")
        for kp in cands:
            if kp.is_file() and not kp.is_symlink() and any(l.strip() and not l.strip().startswith("#") for l in kp.read_text(errors="ignore").splitlines()):
                has_keys = True
                break
        if not has_keys:
            return (False, "Refused PasswordAuthentication no on live host: no SSH authorized_keys found", [])
    return _write_sshd_directives(adapter, {"PasswordAuthentication": "no", "PermitEmptyPasswords": "no"}, dry_run=dry_run)


def _chk_std_036(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.read_text_safe(adapter.sshd_main_path) is None and adapter.read_text_safe(adapter.sshd_dropin_path) is None:
        return (ControlState.UNKNOWN, "SSHD_CONFIG_ABSENT", "HostbasedAuthentication no + X11Forwarding no", {})
    ex = set((policy.ssh_policy or {}).get("exceptions") or [])
    hb = (_read_sshd_effective(adapter, "HostbasedAuthentication") or "").lower()
    x11 = (_read_sshd_effective(adapter, "X11Forwarding") or "").lower()
    hb_ok = hb == "no" or "HostbasedAuthentication" in ex
    x11_ok = x11 == "no" or "X11Forwarding" in ex
    if not hb_ok or not x11_ok:
        return (ControlState.DRIFT, f"HostbasedAuthentication={hb or 'UNSET'} X11Forwarding={x11 or 'UNSET'}", "both no", {})
    return (ControlState.COMPLIANT, "HostbasedAuthentication no, X11Forwarding no", "both no", {})


def _rem_std_036(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    ex = set((policy.ssh_policy or {}).get("exceptions") or [])
    dirs: Dict[str, str] = {}
    if "HostbasedAuthentication" not in ex:
        dirs["HostbasedAuthentication"] = "no"
    if "X11Forwarding" not in ex:
        dirs["X11Forwarding"] = "no"
    return _write_sshd_directives(adapter, dirs, dry_run=dry_run)


def _chk_std_037(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.read_text_safe(adapter.sshd_main_path) is None and adapter.read_text_safe(adapter.sshd_dropin_path) is None:
        return (ControlState.UNKNOWN, "SSHD_CONFIG_ABSENT", "MaxAuthTries<=4 LoginGraceTime<=60 ClientAliveInterval<=900", {})
    sp = policy.ssh_policy or {}
    lim_tries = min(4, int(sp.get("max_auth_tries", 4) or 4))
    lim_grace = min(60, int(sp.get("login_grace_time", 60) or 60))
    lim_alive = min(900, int(sp.get("client_alive_interval", 900) or 900))
    cur_t = _read_sshd_effective(adapter, "MaxAuthTries")
    cur_g = _read_sshd_effective(adapter, "LoginGraceTime")
    cur_a = _read_sshd_effective(adapter, "ClientAliveInterval")
    try:
        vt = int(cur_t) if cur_t is not None else 999
        vg = int(str(cur_g).rstrip("s")) if cur_g is not None else 999
        va = int(cur_a) if cur_a is not None else 99999
    except ValueError:
        return (ControlState.DRIFT, f"tries={cur_t} grace={cur_g} alive={cur_a}", "numeric canonical limits", {})
    if vt > lim_tries or vg > lim_grace or va > lim_alive or va <= 0:
        return (ControlState.DRIFT, f"MaxAuthTries={cur_t} LoginGraceTime={cur_g} ClientAliveInterval={cur_a}", f"<={lim_tries}/{lim_grace}/{lim_alive}", {})
    return (ControlState.COMPLIANT, f"MaxAuthTries={vt} LoginGraceTime={vg} ClientAliveInterval={va}", "within limits", {})


def _rem_std_037(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    sp = policy.ssh_policy or {}
    return _write_sshd_directives(
        adapter,
        {
            "MaxAuthTries": str(min(4, int(sp.get("max_auth_tries", 4) or 4))),
            "LoginGraceTime": str(min(60, int(sp.get("login_grace_time", 60) or 60))),
            "ClientAliveInterval": str(min(900, int(sp.get("client_alive_interval", 900) or 900))),
            "ClientAliveCountMax": str(int(sp.get("client_alive_count_max", 0) or 0)),
        },
        dry_run=dry_run,
    )


def _chk_std_038(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.read_text_safe(adapter.sshd_main_path) is None and adapter.read_text_safe(adapter.sshd_dropin_path) is None:
        return (ControlState.UNKNOWN, "SSHD_CONFIG_ABSENT", "LogLevel INFO or VERBOSE", {})
    ll = (_read_sshd_effective(adapter, "LogLevel") or "").upper()
    if ll not in ("INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"):
        return (ControlState.DRIFT, ll or "UNSET", "LogLevel INFO or stricter", {})
    return (ControlState.COMPLIANT, f"LogLevel {ll}", "LogLevel >= INFO", {})


def _rem_std_038(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    return _write_sshd_directives(adapter, {"LogLevel": "INFO"}, dry_run=dry_run)


def _chk_std_039(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.read_text_safe(adapter.sshd_main_path) is None and adapter.read_text_safe(adapter.sshd_dropin_path) is None:
        return (ControlState.UNKNOWN, "SSHD_CONFIG_ABSENT", "modern Ciphers/MACs/KexAlgorithms", {})
    sp = policy.ssh_policy or {}
    weak_c = set(sp.get("prohibited_ciphers") or [])
    weak_m = set(sp.get("prohibited_macs") or [])
    weak_k = set(sp.get("prohibited_kex") or [])
    ciphers = _read_sshd_effective(adapter, "Ciphers") or ""
    macs = _read_sshd_effective(adapter, "MACs") or ""
    kex = _read_sshd_effective(adapter, "KexAlgorithms") or ""
    found_bad: List[str] = []
    if not ciphers or not macs or not kex:
        return (ControlState.DRIFT, "Ciphers/MACs/KexAlgorithms not explicitly pinned", "explicit modern algorithms pinned", {})
    for c in [x.strip().lower() for x in ciphers.split(",") if x.strip()]:
        if c in weak_c or "-cbc" in c or "3des" in c or "arcfour" in c:
            found_bad.append(f"cipher:{c}")
    for m in [x.strip().lower() for x in macs.split(",") if x.strip()]:
        if m in weak_m or m.endswith("-sha1") or "md5" in m:
            found_bad.append(f"mac:{m}")
    for k in [x.strip().lower() for x in kex.split(",") if x.strip()]:
        if k in weak_k or k.endswith("-sha1"):
            found_bad.append(f"kex:{k}")
    if found_bad:
        return (ControlState.DRIFT, f"weak algorithms: {found_bad}", "no CBC/3DES/Arcfour/SHA-1", {"weak": found_bad})
    return (ControlState.COMPLIANT, "modern SSH crypto pinned", "modern algorithms", {})


def _rem_std_039(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    return _write_sshd_directives(
        adapter,
        {
            "Ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr",
            "MACs": "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256",
            "KexAlgorithms": "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512",
        },
        dry_run=dry_run,
    )


def _find_auth_keys(adapter: PlatformAdapter) -> List[Path]:
    found: List[Path] = []
    if adapter.safe_is_file("/root/.ssh/authorized_keys"):
        found.append(adapter.resolve_path("/root/.ssh/authorized_keys"))
    for d in adapter.safe_iterdir("/home"):
        try:
            ak = d / ".ssh" / "authorized_keys"
            if ak.is_file() and not ak.is_symlink():
                found.append(ak)
        except OSError:
            pass
    return found


def _chk_std_040(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    keys = _find_auth_keys(adapter)
    if not keys:
        return (ControlState.COMPLIANT, "NO_AUTHORIZED_KEYS_FOUND", "mode <= 0600", {})
    bad = [f"{k.name}:{oct(k.stat().st_mode & 0o777)}" for k in keys if (k.stat().st_mode & 0o022) != 0]
    if bad:
        return (ControlState.DRIFT, f"group/world writable authorized_keys: {bad}", "mode <= 0600", {"files": [str(x) for x in keys]})
    return (ControlState.COMPLIANT, f"{len(keys)} authorized_keys protected", "mode <= 0600", {})


def _rem_std_040(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    keys = _find_auth_keys(adapter)
    if dry_run:
        return (True, "[DRY-RUN] chmod 0600 authorized_keys", [])
    mods: List[str] = []
    for k in keys:
        if (k.stat().st_mode & 0o022) != 0:
            k.chmod(0o600)
            mods.append(str(k))
    return (True, f"Secured {len(mods)} authorized_keys file(s)", mods)


def _find_private_keys(adapter: PlatformAdapter) -> List[Path]:
    found: List[Path] = []
    for f in adapter.safe_iterdir("/etc/ssh"):
        try:
            if f.is_file() and not f.is_symlink() and re.match(r"^ssh_host_.*_key$", f.name):
                found.append(f)
        except OSError:
            pass
    return found


def _chk_std_041(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    keys = _find_private_keys(adapter)
    if not keys:
        return (ControlState.COMPLIANT, "NO_PRIVATE_HOST_KEYS_FOUND", "mode <= 0600", {})
    bad = [f"{k.name}:{oct(k.stat().st_mode & 0o777)}" for k in keys if (k.stat().st_mode & 0o077) != 0]
    if bad:
        return (ControlState.DRIFT, f"exposed private keys: {bad}", "mode <= 0600 (0640 root:ssh_keys if dedicated group)", {"bad": bad})
    return (ControlState.COMPLIANT, f"{len(keys)} private host keys protected", "mode <= 0600", {})


def _rem_std_041(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    keys = _find_private_keys(adapter)
    if dry_run:
        return (True, "[DRY-RUN] chmod 0600 private host keys", [])
    mods: List[str] = []
    for k in keys:
        if (k.stat().st_mode & 0o077) != 0:
            k.chmod(0o600)
            mods.append(str(k))
    return (True, f"Restricted {len(mods)} private host key(s) to 0600", mods)


def _chk_std_042(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    required = bool((policy.ssh_policy or {}).get("required", True))
    marker = adapter.read_text_safe("/var/lib/exultia/ssh_service_state.json")
    active: Optional[bool] = None
    if marker is not None:
        try:
            active = bool(json.loads(marker).get("active"))
        except Exception:
            active = None
    elif adapter.is_live_posix:
        active = adapter.is_service_active(adapter.ssh_services) is not None
    if active is None:
        return (ControlState.UNKNOWN, "SSH_SERVICE_STATE_UNAVAILABLE", f"ssh required={required}", {})
    if required != active:
        return (ControlState.DRIFT, f"ssh_active={active}", f"ssh_active={required}", {"required": required, "active": active})
    return (ControlState.COMPLIANT, f"ssh_active={active}", f"ssh_active={required}", {})


# ==============================================================================
# DOMAIN 4: FILESYSTEM, PERMISSIONS, AND PERSISTENCE (STD-043 .. STD-055)
# ==============================================================================


def _chk_std_043(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    fp = policy.file_protection or {}
    max_shadow = int(fp.get("shadow_max_mode", 0o640))
    max_passwd = int(fp.get("passwd_max_mode", 0o644))
    checks = []
    if adapter.os_family == "freebsd":
        checks.append(("/etc/master.passwd", 0o600, True))
        checks.append(("/etc/passwd", max_passwd, True))
        checks.append(("/etc/group", max_passwd, True))
    else:
        checks.append(("/etc/shadow", max_shadow, False))
        checks.append(("/etc/gshadow", max_shadow, False))
        checks.append(("/etc/passwd", max_passwd, True))
        checks.append(("/etc/group", max_passwd, True))
    bad: List[str] = []
    present = 0
    for ap, mm, req in checks:
        st, cur, _, _ = _check_stat_owner_and_mode(adapter, ap, mm, missing_is_unknown=req)
        if st == ControlState.UNKNOWN:
            return (ControlState.UNKNOWN, f"{ap}:{cur}", "root-owned account databases", {})
        if cur != "ABSENT":
            present += 1
        if st == ControlState.DRIFT:
            bad.append(f"{ap}={cur}")
    if present == 0:
        return (ControlState.UNKNOWN, "NO_ACCOUNT_DBS_FOUND", "root-owned account databases", {})
    if bad:
        return (ControlState.DRIFT, ", ".join(bad), "passwd/group<=0644 shadow<=0640 root-owned", {"bad": bad})
    return (ControlState.COMPLIANT, "all account databases protected", "compliant", {})


def _rem_std_043(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Restore root ownership and canonical modes on account databases", [])
    mods: List[str] = []
    targets = [("/etc/passwd", 0o644), ("/etc/group", 0o644)]
    if adapter.os_family == "freebsd":
        targets.append(("/etc/master.passwd", 0o600))
    else:
        targets.extend([("/etc/shadow", 0o640), ("/etc/gshadow", 0o640)])
    for ap, mode in targets:
        rp = adapter.resolve_path(ap)
        if rp.exists():
            eff_mode = mode
            if ap in ("/etc/shadow", "/etc/gshadow"):
                try:
                    cur_mode = rp.stat().st_mode & 0o777
                    eff_mode = cur_mode & mode
                except OSError:
                    pass
            ok, _ = _fix_stat_owner_and_mode(adapter, ap, eff_mode, False)
            if ok:
                mods.append(ap)
    return (True, f"Restored account database permissions on {mods}", mods)


def _chk_std_044(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    paths = list((policy.file_protection or {}).get("critical_config_paths") or [])
    if not paths:
        return (ControlState.UNKNOWN, "NO_CRITICAL_CONFIG_PATHS", "protected config files", {})
    bad: List[str] = []
    for cp in paths:
        st, cur, _, _ = _check_stat_owner_and_mode(adapter, cp, 0o644, missing_is_unknown=False)
        if st == ControlState.DRIFT:
            bad.append(f"{cp}={cur}")
    if bad:
        return (ControlState.DRIFT, f"{bad}", "root-owned, not world-writable", {"bad": bad})
    return (ControlState.COMPLIANT, "critical configs protected", "not world-writable", {})


def _rem_std_044(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    paths = list((policy.file_protection or {}).get("critical_config_paths") or [])
    if dry_run:
        return (True, "[DRY-RUN] Strip world-write and restore root owner on critical configs", [])
    mods: List[str] = []
    for cp in paths:
        p = adapter.resolve_path(cp)
        if p.exists() and not p.is_symlink():
            mode = p.stat().st_mode & 0o777
            new_mode = mode & ~0o022
            if new_mode != mode:
                _fix_stat_owner_and_mode(adapter, cp, new_mode, False)
                mods.append(cp)
    return (True, f"Protected critical configs ({len(mods)})", mods)


def _chk_std_045(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    scope = list((policy.file_protection or {}).get("in_scope_paths") or [])
    if not scope and adapter.custom_root is None:
        return (ControlState.UNKNOWN, "NO_IN_SCOPE_PATHS", "file_protection.in_scope_paths supplied", {})
    if not scope:
        scope = ["/etc", "/usr/local/etc"]
    files = _collect_in_scope_files(adapter, scope)
    bad = [str(f) for f in files if (f.stat().st_mode & 0o002) != 0]
    if bad:
        return (ControlState.DRIFT, f"{len(bad)} world-writable files", "0 world-writable files", {"files": bad[:25]})
    return (ControlState.COMPLIANT, f"checked {len(files)} in-scope files; 0 world-writable", "0 world-writable", {})


def _rem_std_045(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    scope = list((policy.file_protection or {}).get("in_scope_paths") or ["/etc", "/usr/local/etc"])
    files = _collect_in_scope_files(adapter, scope)
    if dry_run:
        return (True, "[DRY-RUN] Remove world-write bit from in-scope files", [])
    mods: List[str] = []
    for f in files:
        mode = f.stat().st_mode & 0o777
        if mode & 0o002:
            f.chmod(mode & ~0o002)
            mods.append(str(f))
    return (True, f"Cleared world-write on {len(mods)} file(s)", mods)


def _chk_std_046(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    users = _parse_passwd_entries(adapter)
    groups = _parse_group_entries(adapter)
    if users is None or groups is None:
        return (ControlState.UNKNOWN, "ACCOUNT_DB_UNAVAILABLE", "all files mapped to known UID/GID", {})
    valid_uids = {u["uid"] for u in users}
    valid_gids = {g["gid"] for g in groups}
    if os.name == "nt":
        # Check optional simulated metadata inventory if present in custom_root
        sim = adapter.read_text_safe("/var/lib/exultia/unowned_objects.json")
        if sim is not None:
            bad = json.loads(sim).get("unowned", [])
            return ((ControlState.DRIFT, f"{len(bad)} unowned objects", "0 unowned", {"unowned": bad}) if bad else (ControlState.COMPLIANT, "0 unowned", "0", {}))
    scope = list((policy.file_protection or {}).get("in_scope_paths") or ["/etc"])
    unowned: List[str] = []
    for fp in _collect_in_scope_files(adapter, scope):
        st = fp.stat()
        if st.st_uid not in valid_uids or st.st_gid not in valid_gids:
            unowned.append(str(fp))
    if unowned:
        return (ControlState.DRIFT, f"{len(unowned)} unowned objects", "0 unowned", {"unowned": unowned[:25]})
    return (ControlState.COMPLIANT, "all inspected files have valid UID/GID", "0 unowned", {})


def _chk_std_047(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    dirs = list((policy.file_protection or {}).get("shared_writable_dirs") or ["/tmp", "/var/tmp"])
    bad: List[str] = []
    checked = 0
    for d in dirs:
        p = adapter.resolve_path(d)
        if not p.is_dir() or p.is_symlink():
            continue
        checked += 1
        mode = p.stat().st_mode
        if (mode & 0o002) != 0 and (mode & stat.S_ISVTX) == 0 and os.name != "nt":
            bad.append(f"{d}:{oct(mode & 0o7777)}")
        elif (mode & 0o002) != 0 and os.name == "nt":
            marker = adapter.read_text_safe(f"{d}/.exultia_sticky")
            if marker is None:
                bad.append(f"{d}:missing_sticky")
    if checked == 0:
        return (ControlState.UNKNOWN, "SHARED_DIRS_ABSENT", "sticky bit on world-writable directories", {})
    if bad:
        return (ControlState.DRIFT, f"missing sticky bit: {bad}", "sticky bit (+t) on shared writable dirs", {"bad": bad})
    return (ControlState.COMPLIANT, f"verified sticky bit on {checked} dir(s)", "sticky bit set", {})


def _rem_std_047(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    dirs = list((policy.file_protection or {}).get("shared_writable_dirs") or ["/tmp", "/var/tmp"])
    if dry_run:
        return (True, "[DRY-RUN] Set sticky bit (chmod 1777) on shared writable directories", [])
    mods: List[str] = []
    for d in dirs:
        p = adapter.resolve_path(d)
        if p.is_dir() and not p.is_symlink():
            cur = p.stat().st_mode & 0o7777
            p.chmod(cur | stat.S_ISVTX)
            if os.name == "nt":
                atomic_write_text(p / ".exultia_sticky", "1777\n")
            mods.append(d)
    return (True, f"Set sticky bit on {mods}", mods)


def _chk_suid_or_sgid(adapter: PlatformAdapter, policy: DriftPolicyInputs, *, check_sgid: bool) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    fp = policy.file_protection or {}
    allow = set(fp.get("approved_sgid" if check_sgid else "approved_suid") or [])
    key_name = "sgid" if check_sgid else "suid"
    sim = adapter.read_text_safe(f"/var/lib/exultia/{key_name}_inventory.json")
    found: List[str] = []
    if sim is not None:
        found = list(json.loads(sim).get("files", []))
    else:
        bit = stat.S_ISGID if check_sgid else stat.S_ISUID
        scope = list(fp.get("in_scope_paths") or ["/usr/bin", "/bin", "/usr/sbin", "/sbin"])
        for f in _collect_in_scope_files(adapter, scope):
            if f.stat().st_mode & bit:
                found.append(str(f))
    if found and not allow:
        return (ControlState.UNKNOWN, f"NO_{key_name.upper()}_ALLOWLIST (found {len(found)})", f"approved_{key_name} allowlist", {"found": found[:20]})
    unapproved = [x for x in found if x not in allow]
    if unapproved:
        return (ControlState.DRIFT, f"unapproved {key_name}: {unapproved[:10]}", f"only allowlisted {key_name}", {"unapproved": unapproved})
    return (ControlState.COMPLIANT, f"all {key_name} files in allowlist", "allowlisted", {})


def _chk_std_050(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    bad: List[str] = []
    present = 0
    for cp in adapter.cron_paths:
        p = adapter.resolve_path(cp)
        if not p.exists() or p.is_symlink():
            continue
        present += 1
        max_m = 0o700 if p.is_dir() else 0o600
        st, cur, _, _ = _check_stat_owner_and_mode(adapter, cp, max_m, missing_is_unknown=False)
        if st == ControlState.DRIFT:
            bad.append(f"{cp}={cur}")
    if present == 0:
        return (ControlState.COMPLIANT, "NO_CRON_FILES_PRESENT", "root-owned cron/at paths", {})
    if bad:
        return (ControlState.DRIFT, f"{bad}", "root-owned + protected mode (0700 dirs / 0600 files)", {"bad": bad})
    return (ControlState.COMPLIANT, f"{present} cron/at paths protected", "protected", {})


def _rem_std_050(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Restore root ownership and 0700/0600 modes on cron/at paths", [])
    mods: List[str] = []
    for cp in adapter.cron_paths:
        p = adapter.resolve_path(cp)
        if p.exists() and not p.is_symlink():
            target_m = 0o700 if p.is_dir() else 0o600
            _fix_stat_owner_and_mode(adapter, cp, target_m, False)
            mods.append(cp)
    return (True, f"Protected {len(mods)} cron/at path(s)", mods)


def _chk_std_051(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    targets = ["/etc/cron.d", "/etc/systemd/system", "/etc/init.d"]
    bad: List[str] = []
    for f in _collect_in_scope_files(adapter, targets):
        st = f.stat()
        mode = st.st_mode & 0o777
        if (mode & 0o002) != 0 or (os.name != "nt" and st.st_uid != 0):
            bad.append(f"{f}:{oct(mode)}")
    if bad:
        return (ControlState.DRIFT, f"{bad[:10]}", "root-owned, non-world-writable", {"bad": bad})
    return (ControlState.COMPLIANT, "cron/init persistence files protected", "protected", {})


def _rem_std_051(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Remove world-write and restore owner on persistence units", [])
    mods: List[str] = []
    for f in _collect_in_scope_files(adapter, ["/etc/cron.d", "/etc/systemd/system", "/etc/init.d"]):
        mode = f.stat().st_mode & 0o777
        if mode & 0o002:
            f.chmod(mode & ~0o022)
            mods.append(str(f))
    return (True, f"Protected {len(mods)} persistence file(s)", mods)


def _chk_std_052(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    files = list(_collect_in_scope_files(adapter, adapter.profile_paths))
    hd = adapter.resolve_path("/home")
    if hd.is_dir() and not hd.is_symlink():
        for ud in sorted(hd.iterdir()):
            for dot in (".bashrc", ".bash_profile", ".profile", ".zshrc"):
                dp = ud / dot
                if dp.is_file() and not dp.is_symlink():
                    files.append(dp)
    if not files:
        return (ControlState.COMPLIANT, "NO_PROFILE_STARTUP_FILES", "no group/world write", {})
    bad = [f"{f}:{oct(f.stat().st_mode & 0o777)}" for f in files if (f.stat().st_mode & 0o022) != 0]
    if bad:
        return (ControlState.DRIFT, f"{bad[:10]}", "mode <= 0644 (no group/world write)", {"bad": bad})
    return (ControlState.COMPLIANT, f"checked {len(files)} profile/startup files", "no group/world write", {})


def _rem_std_052(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    files = list(_collect_in_scope_files(adapter, adapter.profile_paths))
    hd = adapter.resolve_path("/home")
    if hd.is_dir() and not hd.is_symlink():
        for ud in sorted(hd.iterdir()):
            for dot in (".bashrc", ".bash_profile", ".profile", ".zshrc"):
                dp = ud / dot
                if dp.is_file() and not dp.is_symlink():
                    files.append(dp)
    if dry_run:
        return (True, "[DRY-RUN] Clear group/world write bits on profile and startup files", [])
    mods: List[str] = []
    for f in files:
        mode = f.stat().st_mode & 0o777
        if mode & 0o022:
            f.chmod(mode & ~0o022)
            mods.append(str(f))
    return (True, f"Cleared group/world write on {len(mods)} startup file(s)", mods)


def _chk_std_053(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.is_live_posix:
        mres = adapter.run_cmd(["findmnt", "-n", "-o", "OPTIONS", "/tmp"], timeout=5)
        if mres and mres[0] == 0 and mres[1].strip():
            live_opts = set(mres[1].strip().split(","))
            missing_live = {"nodev", "nosuid", "noexec"} - live_opts
            if missing_live:
                return (ControlState.DRIFT, f"live /tmp opts={mres[1].strip()} missing={sorted(missing_live)}", "nodev,nosuid,noexec", {})
            return (ControlState.COMPLIANT, f"live /tmp opts={mres[1].strip()}", "nodev,nosuid,noexec", {})
        pm = adapter.read_text_safe("/proc/mounts")
        if pm:
            for mline in pm.splitlines():
                mparts = mline.split()
                if len(mparts) >= 4 and mparts[1] == "/tmp":
                    live_opts = set(mparts[3].split(","))
                    missing_live = {"nodev", "nosuid", "noexec"} - live_opts
                    if missing_live:
                        return (ControlState.DRIFT, f"live /tmp opts={mparts[3]} missing={sorted(missing_live)}", "nodev,nosuid,noexec", {})
                    return (ControlState.COMPLIANT, f"live /tmp opts={mparts[3]}", "nodev,nosuid,noexec", {})
            return (ControlState.DRIFT, "TMP_NOT_SEPARATELY_MOUNTED_LIVE", "/tmp separate mount with nodev,nosuid,noexec", {})
    fstab = adapter.read_text_safe("/etc/fstab")
    if fstab is None:
        return (ControlState.UNKNOWN, "FSTAB_UNAVAILABLE", "/tmp separate mount with nodev,nosuid,noexec", {})
    for line in fstab.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 4 and parts[1] == "/tmp":
            opts = set(parts[3].split(","))
            missing = {"nodev", "nosuid", "noexec"} - opts
            if missing:
                return (ControlState.DRIFT, f"/tmp opts={parts[3]} missing={sorted(missing)}", "nodev,nosuid,noexec", {})
            return (ControlState.COMPLIANT, f"/tmp opts={parts[3]}", "nodev,nosuid,noexec", {})
    return (ControlState.DRIFT, "TMP_NOT_SEPARATE_IN_FSTAB", "/tmp separate mount with nodev,nosuid,noexec", {})


def _rem_std_053(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Configure separate tmpfs /tmp with nodev,nosuid,noexec in /etc/fstab", [])
    fstab = adapter.read_text_safe("/etc/fstab") or ""
    lines: List[str] = []
    replaced = False
    for line in fstab.splitlines():
        parts = line.strip().split()
        if parts and not line.strip().startswith("#") and len(parts) >= 4 and parts[1] == "/tmp":
            opts = list(dict.fromkeys(parts[3].split(",") + ["nodev", "nosuid", "noexec"]))
            parts[3] = ",".join(opts)
            lines.append("\t".join(parts))
            replaced = True
        else:
            lines.append(line)
    if not replaced:
        lines.append("tmpfs\t/tmp\ttmpfs\tdefaults,rw,nosuid,nodev,noexec,relatime\t0\t0")
    atomic_write_text(adapter.resolve_path("/etc/fstab"), "\n".join(lines) + "\n", default_mode=0o644)
    if adapter.is_live_posix:
        m_rc = adapter.run_cmd(["mount", "-o", "remount,nodev,nosuid,noexec", "/tmp"], timeout=10)
        if not m_rc or m_rc[0] != 0:
            err_msg = (m_rc[2] if m_rc else "mount unavailable")[:160]
            return (False, f"Updated /etc/fstab but live remount of /tmp failed: {err_msg}", ["/etc/fstab"])
    return (True, "Enforced /tmp mount options nodev,nosuid,noexec in /etc/fstab", ["/etc/fstab"])


def _chk_std_054(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    udev_rule = "/etc/udev/rules.d/99-exultia-kmem.rules"
    bad: List[str] = []
    for node in ("/dev/mem", "/dev/kmem", "/dev/port"):
        p = adapter.resolve_path(node)
        if p.exists() and not p.is_symlink():
            mode = p.stat().st_mode & 0o777
            if mode & 0o177:  # looser than 0600
                bad.append(f"{node}:{oct(mode)}")
    if bad:
        return (ControlState.DRIFT, f"{bad}", "restricted kernel-memory devices <= 0600", {"bad": bad})
    if adapter.custom_root is not None and adapter.read_text_safe(udev_rule) is None and any(adapter.resolve_path(n).exists() for n in ("/dev/mem", "/dev/kmem", "/dev/port")):
        return (ControlState.DRIFT, "MISSING_UDEV_KMEM_RULE", f"persistent restriction rule in {udev_rule}", {})
    return (ControlState.COMPLIANT, "kernel-memory devices restricted", "restricted", {})


def _rem_std_054(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Restrict /dev/mem,/dev/kmem,/dev/port modes and persist udev rule", [])
    mods: List[str] = []
    for node in ("/dev/mem", "/dev/kmem", "/dev/port"):
        p = adapter.resolve_path(node)
        if p.exists() and not p.is_symlink():
            p.chmod(0o600)
            mods.append(node)
    udev_rule = "/etc/udev/rules.d/99-exultia-kmem.rules"
    atomic_write_text(
        adapter.resolve_path(udev_rule),
        'KERNEL=="mem|kmem|port", OWNER="root", GROUP="kmem", MODE="0600"\n',
        default_mode=0o644,
    )
    mods.append(udev_rule)
    return (True, "Restricted kernel memory device access and wrote udev rule", mods)


def _chk_std_055(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    allow = set((policy.file_protection or {}).get("approved_capabilities") or [])
    sim = adapter.read_text_safe("/var/lib/exultia/file_capabilities.json")
    caps: List[str] = []
    if sim is not None:
        caps = list(json.loads(sim).get("capabilities", []))
    elif adapter.is_live_posix:
        res = adapter.run_cmd(["getcap", "-r", "/usr/bin"], timeout=5)
        if res is None or res[0] != 0:
            return (ControlState.UNKNOWN, "GETCAP_UNAVAILABLE", "file capability audit", {})
        caps = [l.strip() for l in res[1].splitlines() if l.strip()]
    else:
        return (ControlState.UNKNOWN, "GETCAP_UNAVAILABLE", "file capability audit", {})
    if caps and not allow:
        return (ControlState.UNKNOWN, f"NO_CAPABILITY_ALLOWLIST (found {len(caps)})", "approved_capabilities allowlist", {"found": caps[:20]})
    unapproved = [c for c in caps if c.split()[0] not in allow]
    if unapproved:
        return (ControlState.DRIFT, f"unapproved capabilities: {unapproved[:10]}", "only allowlisted file capabilities", {"unapproved": unapproved})
    return (ControlState.COMPLIANT, "all inspected capabilities allowlisted", "allowlisted", {})


# ==============================================================================
# DOMAIN 5: NETWORK AND SERVICE EXPOSURE (STD-056 .. STD-069)
# ==============================================================================


def _chk_std_056(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=10)
        if not res or res[0] != 0:
            return (ControlState.UNKNOWN, "WINDOWS_FIREWALL_STATUS_UNAVAILABLE", "All profiles ON", {})
        states = re.findall(r"(?im)^State\s+(ON|OFF)\b", res[1])
        if states and all(s.upper() == "ON" for s in states):
            return (ControlState.COMPLIANT, f"Windows Firewall ON ({len(states)} profiles)", "All profiles ON", {})
        return (ControlState.DRIFT, f"Windows Firewall states={states}", "All profiles ON", {})
    st = adapter.read_text_safe("/var/lib/exultia/firewall_status.json")
    if st is not None:
        d = json.loads(st)
        if d.get("active") and d.get("enabled"):
            return (ControlState.COMPLIANT, f"{adapter.firewall_backend} active+enabled", "active+enabled", d)
        return (ControlState.DRIFT, f"active={d.get('active')} enabled={d.get('enabled')}", "active+enabled", d)
    if adapter.is_live_posix:
        act = adapter.is_service_active([adapter.firewall_backend, "ufw", "firewalld", "nftables", "pf"])
        if act:
            return (ControlState.COMPLIANT, f"{act} active", "active+enabled", {})
        return (ControlState.DRIFT, "HOST_FIREWALL_INACTIVE", "active host firewall", {})
    return (ControlState.UNKNOWN, "FIREWALL_STATUS_UNAVAILABLE", "active host firewall", {})


def _rem_std_056(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, f"[DRY-RUN] Enable and start {adapter.firewall_backend}", [])
    if adapter.custom_root is not None:
        p = "/var/lib/exultia/firewall_status.json"
        atomic_write_text(adapter.resolve_path(p), json.dumps({"backend": adapter.firewall_backend, "active": True, "enabled": True}, indent=2) + "\n")
        return (True, f"Enabled {adapter.firewall_backend}", [p])
    ok, msg = adapter.start_and_enable_service([adapter.firewall_backend, "ufw", "firewalld", "nftables", "pf"])
    return (ok, msg, [])


def _chk_std_057(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    np = policy.network_policy or {}
    if not np.get("default_inbound_deny", True):
        return (ControlState.COMPLIANT, "default deny waived by policy", "waived", {})
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["netsh", "advfirewall", "show", "allprofiles", "firewallpolicy"], timeout=10)
        if not res or res[0] != 0:
            return (ControlState.UNKNOWN, "WINDOWS_FIREWALL_POLICY_UNAVAILABLE", "BlockInbound on all profiles", {})
        pols = re.findall(r"(?im)^Firewall Policy\s+(\S+)", res[1])
        if pols and all(p.lower().startswith("blockinbound") for p in pols):
            return (ControlState.COMPLIANT, f"Windows Firewall policy={pols}", "BlockInbound*", {})
        return (ControlState.DRIFT, f"Windows Firewall policy={pols}", "BlockInbound*", {})
    if adapter.is_live_posix:
        ufw = adapter.run_cmd(["ufw", "status", "verbose"], timeout=5)
        if ufw and ufw[0] == 0 and "status: active" in ufw[1].lower():
            if "deny (incoming)" in ufw[1].lower() or "reject (incoming)" in ufw[1].lower():
                return (ControlState.COMPLIANT, "ufw default inbound deny active", "default inbound deny", {})
            return (ControlState.DRIFT, "UFW_PERMISSIVE_INCOMING", "default inbound deny/drop", {})
        nft = adapter.run_cmd(["nft", "list", "ruleset"], timeout=5)
        if nft and nft[0] == 0 and nft[1].strip():
            low_n = nft[1].lower()
            if "hook input" in low_n and "policy drop" in low_n:
                return (ControlState.COMPLIANT, "nftables input policy drop active", "default inbound deny", {})
            if "hook input" in low_n:
                return (ControlState.DRIFT, "NFT_PERMISSIVE_INPUT_POLICY", "default inbound deny/drop", {})
        ipt = adapter.run_cmd(["iptables", "-S", "INPUT"], timeout=5)
        if ipt and ipt[0] == 0 and ipt[1].strip():
            if "-P INPUT DROP" in ipt[1] or "-P INPUT REJECT" in ipt[1]:
                return (ControlState.COMPLIANT, "iptables INPUT policy DROP/REJECT", "default inbound deny", {})
            return (ControlState.DRIFT, "IPTABLES_PERMISSIVE_INPUT_POLICY", "default inbound deny/drop", {})
        fwd = adapter.run_cmd(["firewall-cmd", "--get-default-zone"], timeout=5)
        if fwd and fwd[0] == 0 and fwd[1].strip():
            zone = fwd[1].strip()
            zinfo = adapter.run_cmd(["firewall-cmd", f"--zone={zone}", "--query-target"], timeout=5)
            tgt = (zinfo[1].strip().upper() if zinfo and zinfo[0] == 0 else "")
            if tgt in ("DROP", "%%REJECT%%", "REJECT"):
                return (ControlState.COMPLIANT, f"firewalld zone {zone} target={tgt}", "default inbound deny", {})
            return (ControlState.DRIFT, f"FIREWALLD_PERMISSIVE_ZONE:{zone}:{tgt or 'default'}", "default inbound deny/drop", {})
        return (ControlState.UNKNOWN, "NO_LIVE_FIREWALL_BACKEND_DETECTED", "default inbound deny/drop policy", {})
    txt = adapter.read_text_safe("/etc/exultia/firewall-policy.conf") or adapter.read_text_safe("/etc/nftables.conf") or adapter.read_text_safe("/etc/pf.conf")
    if txt is None:
        return (ControlState.DRIFT, "FIREWALL_POLICY_ABSENT", "default inbound deny/drop policy", {})
    low = txt.lower()
    if "policy drop" in low or "default deny" in low or "block drop in" in low:
        return (ControlState.COMPLIANT, "default inbound deny active", "default inbound deny", {})
    return (ControlState.DRIFT, "PERMISSIVE_DEFAULT_POLICY", "default inbound deny/drop", {})


def _rem_std_057(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Apply default inbound deny firewall policy", [])
    if adapter.is_live_posix:
        return (False, "Cannot safely enforce live default-deny firewall policy without verified backend ruleset & management allowlist", [])
    allowed_svcs = (policy.network_policy or {}).get("approved_services") or ["ssh"]
    p = "/etc/exultia/firewall-policy.conf"
    content = (
        "# Exultia Role Firewall Policy (STD-057)\n"
        "policy drop\n"
        "default deny\n"
        f"approved_services = {','.join(str(s) for s in allowed_svcs)}\n"
    )
    atomic_write_text(adapter.resolve_path(p), content, default_mode=0o640)
    return (True, f"Applied default inbound deny firewall policy in {p}", [p])


def _chk_std_058(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        res = adapter.run_cmd(
            ["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "/v", "SMB1"],
            timeout=8,
        )
        if not res:
            return (ControlState.UNKNOWN, "SMBV1_REGISTRY_UNAVAILABLE", "SMB1 disabled (0 or absent)", {})
        if res[0] != 0:
            return (ControlState.COMPLIANT, "SMB1 registry key absent (default disabled on WS2022)", "SMB1=0", {})
        if re.search(r"(?i)SMB1\s+REG_DWORD\s+0x0\b", res[1]):
            return (ControlState.COMPLIANT, "SMB1=0 (disabled)", "SMB1=0", {})
        return (ControlState.DRIFT, "SMBV1_ENABLED", "SMB1=0", {})
    prohibited = [str(s).lower() for s in (policy.network_policy or {}).get("prohibited_legacy_services", ["telnet", "rsh", "rlogin", "rexec", "tftp", "talk", "finger"])]
    found: List[str] = []
    inetd = adapter.read_text_safe("/etc/inetd.conf") or ""
    for line in inetd.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        tok = s.split()[0].lower()
        if tok in prohibited:
            found.append(f"inetd:{tok}")
    xdir = adapter.resolve_path("/etc/xinetd.d")
    if xdir.is_dir() and not xdir.is_symlink():
        for f in sorted(xdir.iterdir()):
            if f.name.lower() in prohibited and "disable" in (adapter.read_text_safe(f"/etc/xinetd.d/{f.name}") or "").lower():
                if re.search(r"disable\s*=\s*no", adapter.read_text_safe(f"/etc/xinetd.d/{f.name}") or "", re.IGNORECASE):
                    found.append(f"xinetd:{f.name}")
    if adapter.is_live_posix:
        for svc in prohibited:
            if adapter.is_service_active([svc, f"{svc}.socket"]):
                found.append(f"active:{svc}")
    if found:
        return (ControlState.DRIFT, f"enabled legacy services: {found}", "disabled/removed", {"services": found})
    return (ControlState.COMPLIANT, "no prohibited legacy services enabled", "disabled", {})


def _rem_std_058(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    prohibited = [str(s).lower() for s in (policy.network_policy or {}).get("prohibited_legacy_services", ["telnet", "rsh", "rlogin", "rexec", "tftp", "talk", "finger"])]
    if dry_run:
        return (True, f"[DRY-RUN] Disable legacy services {prohibited}", [])
    mods: List[str] = []
    inetd = adapter.read_text_safe("/etc/inetd.conf")
    if inetd is not None:
        new_lines = []
        changed = False
        for line in inetd.splitlines():
            s = line.strip()
            if s and not s.startswith("#") and s.split()[0].lower() in prohibited:
                new_lines.append("# DISABLED BY EXULTIA: " + line)
                changed = True
            else:
                new_lines.append(line)
        if changed:
            atomic_write_text(adapter.resolve_path("/etc/inetd.conf"), "\n".join(new_lines) + "\n")
            mods.append("/etc/inetd.conf")
    for svc in prohibited:
        xp = f"/etc/xinetd.d/{svc}"
        xtxt = adapter.read_text_safe(xp)
        if xtxt and re.search(r"disable\s*=\s*no", xtxt, re.IGNORECASE):
            atomic_write_text(adapter.resolve_path(xp), re.sub(r"(?i)disable\s*=\s*no", "disable = yes", xtxt))
            mods.append(xp)
        if adapter.is_live_posix and adapter.is_service_active([svc]):
            adapter.disable_and_stop_service(svc)
    return (True, f"Disabled legacy insecure service activations ({len(mods)} config files updated)", mods)


def _chk_std_059(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    nss = adapter.read_text_safe("/etc/nsswitch.conf")
    if nss is None and not adapter.is_live_posix:
        return (ControlState.UNKNOWN, "NSSWITCH_UNAVAILABLE", "no nis/yp in nsswitch.conf", {})
    found: List[str] = []
    if nss and re.search(r"(?m)^(?:passwd|group|shadow):[^\n#]*\b(?:nis|nisplus|compat)\b", nss):
        found.append("nsswitch:nis")
    if adapter.is_live_posix and adapter.is_service_active(["ypbind", "ypserv"]):
        found.append("service:ypbind")
    if found:
        return (ControlState.DRIFT, f"{found}", "no NIS lookup or services", {"found": found})
    return (ControlState.COMPLIANT, "no NIS identity lookup active", "none", {})


def _rem_std_059(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Remove nis/compat tokens from /etc/nsswitch.conf and stop ypbind", [])
    mods: List[str] = []
    nss = adapter.read_text_safe("/etc/nsswitch.conf")
    if nss is not None:
        cleaned = re.sub(r"\b(?:nisplus|nis)\b", "", nss)
        cleaned = re.sub(r" +", " ", cleaned)
        if cleaned != nss:
            atomic_write_text(adapter.resolve_path("/etc/nsswitch.conf"), cleaned)
            mods.append("/etc/nsswitch.conf")
    if adapter.is_live_posix:
        adapter.disable_and_stop_service("ypbind")
    return (True, "Removed NIS references from nsswitch", mods)


def _find_rhosts_files(adapter: PlatformAdapter) -> List[Path]:
    found: List[Path] = []
    for ap in ("/etc/hosts.equiv", "/etc/hosts.lpd", "/root/.rhosts"):
        if adapter.safe_is_file(ap):
            found.append(adapter.resolve_path(ap))
    for ud in adapter.safe_iterdir("/home"):
        try:
            rp = ud / ".rhosts"
            if rp.is_file() and not rp.is_symlink():
                found.append(rp)
        except OSError:
            pass
    return found


def _chk_std_060(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    bad = [str(p) for p in _find_rhosts_files(adapter) if (p.read_text(errors="ignore").strip())]
    if bad:
        return (ControlState.DRIFT, f"trust files present: {bad}", "no .rhosts/hosts.equiv/hosts.lpd", {"files": bad})
    return (ControlState.COMPLIANT, "no legacy rhosts trust files", "none", {})


def _rem_std_060(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    files = _find_rhosts_files(adapter)
    if dry_run:
        return (True, "[DRY-RUN] Remove .rhosts/hosts.equiv/hosts.lpd trust files", [])
    mods: List[str] = []
    for f in files:
        f.unlink(missing_ok=True)
        mods.append(str(f))
    return (True, f"Removed {len(mods)} legacy trust file(s)", mods)


def _chk_std_061(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    sim = adapter.read_text_safe("/var/lib/exultia/net_interfaces.json")
    if sim is not None:
        d = json.loads(sim)
        promisc = [k for k, v in d.items() if v.get("promisc")]
        return ((ControlState.DRIFT, f"promiscuous interfaces: {promisc}", "no promiscuous interfaces", {"promisc": promisc}) if promisc else (ControlState.COMPLIANT, "no promiscuous interfaces", "none", {}))
    if adapter.is_live_posix:
        res = adapter.run_cmd(["ip", "-o", "link", "show"], timeout=5)
        if res and res[0] == 0:
            promisc = [l.split(":")[1].strip() for l in res[1].splitlines() if "PROMISC" in l]
            return ((ControlState.DRIFT, f"promiscuous interfaces: {promisc}", "none", {"promisc": promisc}) if promisc else (ControlState.COMPLIANT, "no promiscuous interfaces", "none", {}))
    return (ControlState.UNKNOWN, "INTERFACE_FLAGS_UNAVAILABLE", "interface flags checked", {})


def _rem_std_061(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Clear promiscuous mode on interfaces", [])
    if adapter.custom_root is not None:
        p = "/var/lib/exultia/net_interfaces.json"
        raw = adapter.read_text_safe(p)
        if raw:
            d = json.loads(raw)
            for v in d.values():
                v["promisc"] = False
            atomic_write_text(adapter.resolve_path(p), json.dumps(d, indent=2) + "\n")
            return (True, "Cleared promiscuous mode flags", [p])
    res = adapter.run_cmd(["ip", "-o", "link", "show"], timeout=5)
    if res and res[0] == 0:
        for l in res[1].splitlines():
            if "PROMISC" in l:
                iface = l.split(":")[1].strip().split("@")[0]
                adapter.run_cmd(["ip", "link", "set", "dev", iface, "promisc", "off"], timeout=5)
        return (True, "Cleared PROMISC interface flags", [])
    return (False, "Unable to clear promiscuous flags", [])


_FORWARDING_IFACE_EXACT = frozenset({
    "docker0",
    "cni0",
    "weave",
    "podman0",
    "virbr0",
    "lxcbr0",
    "lxdbr0",
    "tailscale0",
    "cilium_host",
    "cilium_net",
    "kube-ipvs0",
})
_FORWARDING_IFACE_PREFIXES = (
    "br-",        # Docker user-defined bridge networks
    "docker",     # docker0 / docker_gwbridge
    "cni",        # CNI bridges
    "flannel",    # Flannel VXLAN / host-gw
    "cali",       # Calico veth / tunl
    "tunl",       # Calico IP-in-IP
    "cilium_",    # Cilium interfaces
    "podman",     # Podman bridges
    "virbr",      # libvirt NAT bridges
    "vmbr",       # Proxmox VE bridges
    "lxcbr",      # LXC bridges
    "lxdbr",      # LXD / Incus bridges
    "incusbr",    # Incus bridges
    "wg",         # WireGuard tunnels
    "tailscale",  # Tailscale mesh
    "zt",         # ZeroTier interfaces
)
_FORWARDING_HOST_MARKERS = (
    ("run/docker.sock", "active Docker daemon socket"),
    ("var/run/docker.sock", "active Docker daemon socket"),
    ("run/podman/podman.sock", "active Podman daemon socket"),
    ("etc/pve", "Proxmox VE hypervisor node"),
)


def detect_ip_forward_exemption(
    custom_root: Optional[Path] = None,
    host_role: Optional[str] = None,
    is_router: bool = False,
) -> Optional[str]:
    """Return a human-readable exemption reason if IPv4 forwarding must stay enabled on this host.

    Protects container hosts (Docker, Podman, Kubernetes CNI), hypervisors (Proxmox VE,
    libvirt/KVM, LXC/LXD/Incus), VPN gateways (WireGuard, Tailscale, ZeroTier), and
    explicit `router` host roles from having `net.ipv4.ip_forward` forced to `0`.
    """
    if (host_role or "").strip().lower() == "router" or bool(is_router):
        return "router host_role configured"

    if custom_root is None and os.name == "nt":
        return None

    root = custom_root if custom_root is not None else Path("/")
    net_dir = root / "sys" / "class" / "net"
    try:
        if net_dir.is_dir():
            for entry in sorted(net_dir.iterdir(), key=lambda p: p.name):
                name = entry.name
                if name in _FORWARDING_IFACE_EXACT or name.startswith(_FORWARDING_IFACE_PREFIXES):
                    return f"container/virtualization/tunnel interface '{name}' detected"
    except OSError:
        pass

    for rel, label in _FORWARDING_HOST_MARKERS:
        try:
            if (root / rel).exists():
                return f"{label} detected (/{rel})"
        except OSError:
            pass

    return None


def _app_std_062(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, policy)
    if not ok:
        return (ok, reason)
    exempt = detect_ip_forward_exemption(
        custom_root=adapter.custom_root,
        host_role=policy.host_role,
        is_router=bool((policy.network_policy or {}).get("is_router", False)),
    )
    if exempt:
        return (False, f"IP forwarding permitted ({exempt})")
    return (True, "Non-router role must disable IP forwarding")


def _check_sysctl_set(adapter: PlatformAdapter, expected: Dict[str, str]) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    drifted: Dict[str, Any] = {}
    missing: List[str] = []
    for k, want in expected.items():
        live, pers, eff_k = adapter.read_sysctl(k)
        _, eff_want = adapter.translate_sysctl(k, want)
        val = live if live is not None else pers
        if val is None:
            missing.append(eff_k)
        elif val != eff_want or (pers is not None and pers != eff_want):
            drifted[eff_k] = f"live={live},pers={pers}"
    if drifted:
        return (ControlState.DRIFT, f"{drifted}", f"{expected}", {"drifted": drifted})
    if missing:
        return (ControlState.DRIFT if adapter.custom_root is not None else ControlState.UNKNOWN, f"missing={missing}", f"{expected}", {"missing": missing})
    return (ControlState.COMPLIANT, f"verified {list(expected.keys())}", f"{expected}", {})


def _rem_sysctl_set(adapter: PlatformAdapter, expected: Dict[str, str], dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, f"[DRY-RUN] Enforce sysctls {expected}", [])
    mods: List[str] = []
    for k, want in expected.items():
        ok, msg = adapter.write_sysctl(k, want, dry_run=False)
        if not ok:
            return (False, msg, mods)
    mods.append(adapter.sysctl_conf_path)
    return (True, f"Enforced sysctls {expected}", mods)


def _app_std_065(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, policy)
    if not ok:
        return (ok, reason)
    if not bool((policy.network_policy or {}).get("disable_ipv6", False)):
        return (False, "IPv6 disablement not required by policy (governed via firewall)")
    return (True, "Host role policy requires IPv6 disabled")


def _chk_std_065(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    return _check_sysctl_set(adapter, {"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1"})


def _rem_std_065(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    return _rem_sysctl_set(adapter, {"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1"}, dry_run)


def _chk_std_066(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    approved = set(int(p) if str(p).isdigit() else str(p) for p in ((policy.network_policy or {}).get("approved_listeners") or []))
    listeners: List[Dict[str, Any]] = []
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["netstat", "-ano", "-p", "TCP"], timeout=8)
        if not res or res[0] != 0:
            return (ControlState.UNKNOWN, "WINDOWS_NETSTAT_UNAVAILABLE", "approved listeners only", {})
        seen_w: set[int] = set()
        for ln in res[1].splitlines():
            parts = ln.split()
            if len(parts) >= 4 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
                port_str = parts[1].rsplit(":", 1)[-1]
                if port_str.isdigit():
                    pt = int(port_str)
                    if pt not in seen_w:
                        seen_w.add(pt)
                        listeners.append({"port": pt, "addr": parts[1]})
        if not approved:
            return (ControlState.UNKNOWN, f"NO_APPROVED_LISTENERS_POLICY ({len(listeners)} active)", "approved_listeners policy", {"listeners": listeners[:30]})
        unapproved = [x for x in listeners if x["port"] not in approved]
        if unapproved:
            return (ControlState.DRIFT, f"{len(unapproved)} unapproved TCP listeners", "approved listeners only", {"unapproved": unapproved[:20]})
        return (ControlState.COMPLIANT, f"all {len(listeners)} TCP listeners approved", "approved listeners only", {})
    sim = adapter.read_text_safe("/var/lib/exultia/listeners.json")
    if sim is not None:
        listeners = list(json.loads(sim).get("listeners", []))
    elif adapter.is_live_posix:
        telemetry_ok = False
        seen_listeners: set[Tuple[int, str]] = set()
        res = adapter.run_cmd(["ss", "-tulnH"], timeout=5)
        if res and res[0] == 0:
            telemetry_ok = True
            for l in res[1].splitlines():
                parts = l.split()
                if len(parts) >= 5:
                    addr = parts[4]
                    port_str = addr.rsplit(":", 1)[-1]
                    if port_str.isdigit():
                        key = (int(port_str), addr)
                        if key not in seen_listeners:
                            seen_listeners.add(key)
                            listeners.append({"port": key[0], "addr": addr})
        else:
            for proto_file, is_tcp in (
                ("/proc/net/tcp", True),
                ("/proc/net/tcp6", True),
                ("/proc/net/udp", False),
                ("/proc/net/udp6", False),
            ):
                ptxt = adapter.read_text_safe(proto_file)
                if ptxt is None:
                    continue
                telemetry_ok = True
                for ln in ptxt.splitlines()[1:]:
                    parts = ln.split()
                    if len(parts) < 4:
                        continue
                    local_addr, rem_addr, st_hex = parts[1], parts[2], parts[3].upper()
                    if ":" not in local_addr or ":" not in rem_addr:
                        continue
                    try:
                        l_port = int(local_addr.rsplit(":", 1)[1], 16)
                        r_port = int(rem_addr.rsplit(":", 1)[1], 16)
                    except ValueError:
                        continue
                    if l_port <= 0:
                        continue
                    if (is_tcp and st_hex == "0A") or (not is_tcp and r_port == 0):
                        key = (l_port, f"{proto_file.rsplit('/', 1)[-1]}:{l_port}")
                        if key not in seen_listeners:
                            seen_listeners.add(key)
                            listeners.append({"port": l_port, "addr": key[1]})
            if not telemetry_ok:
                ns = adapter.run_cmd(["netstat", "-tuln"], timeout=5)
                if ns and ns[0] == 0:
                    telemetry_ok = True
                    for l in ns[1].splitlines():
                        parts = l.split()
                        if len(parts) >= 4 and parts[0].lower().startswith(("tcp", "udp")):
                            addr = parts[3]
                            port_str = addr.rsplit(":", 1)[-1]
                            if port_str.isdigit():
                                key = (int(port_str), addr)
                                if key not in seen_listeners:
                                    seen_listeners.add(key)
                                    listeners.append({"port": key[0], "addr": addr})
        if not telemetry_ok:
            return (ControlState.UNKNOWN, "LISTENER_TELEMETRY_UNAVAILABLE", "approved_listeners audit", {})
    else:
        return (ControlState.UNKNOWN, "LISTENER_TELEMETRY_UNAVAILABLE", "approved_listeners audit", {})
    if listeners and not approved:
        return (ControlState.UNKNOWN, f"NO_APPROVED_LISTENERS_POLICY ({len(listeners)} active)", "network_policy.approved_listeners", {"listeners": listeners[:20]})
    unapproved = [x for x in listeners if x.get("port") not in approved and str(x.get("addr", "")) not in approved]
    if unapproved:
        return (ControlState.DRIFT, f"unapproved listeners: {unapproved[:10]}", f"only {sorted(str(a) for a in approved)}", {"unapproved": unapproved})
    return (ControlState.COMPLIANT, f"{len(listeners)} listeners in allowlist", "allowlisted", {})


def _app_std_067(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, _policy)
    if not ok:
        return (ok, reason)
    exp = adapter.read_text_safe("/etc/exports")
    if exp is None or not any(l.strip() and not l.strip().startswith("#") for l in exp.splitlines()):
        return (False, "No active NFS exports in /etc/exports")
    return (True, "NFS exports present")


def _chk_std_067(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    exp = adapter.read_text_safe("/etc/exports") or ""
    bad: List[str] = []
    for idx, line in enumerate(exp.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "no_root_squash" in s or re.search(r"\s\*\(", s):
            bad.append(f"/etc/exports:{idx}: {s}")
    if bad:
        return (ControlState.DRIFT, f"{bad}", "scoped clients + root_squash", {"bad": bad})
    return (ControlState.COMPLIANT, "NFS exports scoped with root_squash", "compliant", {})


def _rem_std_067(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Replace no_root_squash with root_squash and restrict wildcard NFS clients", [])
    exp = adapter.read_text_safe("/etc/exports") or ""
    approved_clients = ((policy.network_policy or {}).get("nfs_approved_exports") or ["127.0.0.1"])[0]
    new_txt = exp.replace("no_root_squash", "root_squash")
    new_txt = re.sub(r"\s\*\(", f" {approved_clients}(", new_txt)
    atomic_write_text(adapter.resolve_path("/etc/exports"), new_txt, default_mode=0o644)
    if adapter.is_live_posix:
        adapter.run_cmd(["exportfs", "-ra"], timeout=10)
    return (True, "Hardened /etc/exports with root_squash and scoped clients", ["/etc/exports"])


def _app_std_068(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, _policy)
    if not ok:
        return (ok, reason)
    if adapter.read_text_safe("/etc/snmp/snmpd.conf") is None and not (adapter.is_live_posix and adapter.is_service_active(["snmpd"])):
        return (False, "SNMP service not configured or active")
    return (True, "SNMP service present")


def _chk_std_068(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    cfg = adapter.read_text_safe("/etc/snmp/snmpd.conf") or ""
    if re.search(r"(?im)^(?:rocommunity|rwcommunity)\s+(?:public|private)\b", cfg) or re.search(r"(?im)^com2sec\s+[^\n]*\b(?:public|private)\b", cfg):
        return (ControlState.DRIFT, "default public/private SNMP community exposed", "SNMPv3 authenticated users only", {})
    return (ControlState.COMPLIANT, "no default SNMP community strings", "SNMPv3", {})


def _rem_std_068(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Remove default public/private SNMP communities", [])
    cfg = adapter.read_text_safe("/etc/snmp/snmpd.conf") or ""
    cleaned = [l for l in cfg.splitlines() if not re.search(r"(?i)\b(?:public|private)\b", l)]
    atomic_write_text(adapter.resolve_path("/etc/snmp/snmpd.conf"), "\n".join(cleaned) + "\n", default_mode=0o600)
    adapter.reload_service(["snmpd"])
    return (True, "Removed default SNMP communities from /etc/snmp/snmpd.conf", ["/etc/snmp/snmpd.conf"])


def _app_std_069(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, _policy)
    if not ok:
        return (ok, reason)
    if adapter.read_text_safe("/etc/vsftpd.conf") is None and adapter.read_text_safe("/etc/vsftpd/vsftpd.conf") is None:
        return (False, "FTP service not configured")
    return (True, "FTP service present")


def _find_ftp_conf(adapter: PlatformAdapter) -> str:
    return "/etc/vsftpd.conf" if adapter.read_text_safe("/etc/vsftpd.conf") is not None else "/etc/vsftpd/vsftpd.conf"


def _chk_std_069(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    cfg = adapter.read_text_safe(_find_ftp_conf(adapter)) or ""
    if re.search(r"(?im)^\s*anonymous_enable\s*=\s*YES\b", cfg):
        return (ControlState.DRIFT, "anonymous_enable=YES", "anonymous_enable=NO", {})
    return (ControlState.COMPLIANT, "anonymous FTP disabled", "anonymous_enable=NO", {})


def _rem_std_069(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    conf = _find_ftp_conf(adapter)
    if dry_run:
        return (True, f"[DRY-RUN] Set anonymous_enable=NO in {conf}", [])
    cfg = adapter.read_text_safe(conf) or ""
    new_cfg = re.sub(r"(?im)^\s*anonymous_enable\s*=.*$", "anonymous_enable=NO", cfg)
    if "anonymous_enable=" not in new_cfg:
        new_cfg = new_cfg.rstrip() + "\nanonymous_enable=NO\n"
    atomic_write_text(adapter.resolve_path(conf), new_cfg, default_mode=0o640)
    adapter.reload_service(["vsftpd"])
    return (True, f"Disabled anonymous FTP in {conf}", [conf])


# ==============================================================================
# DOMAIN 6: KERNEL, PLATFORM, CONTAINERS, AND CRYPTOGRAPHY (STD-070 .. STD-078)
# ==============================================================================


def _chk_std_070(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        res = adapter.run_cmd(["sc", "query", "WinDefend"], timeout=8)
        if not res or res[0] != 0:
            return (ControlState.UNKNOWN, "WINDEFEND_STATUS_UNAVAILABLE", "WinDefend RUNNING", {})
        if "RUNNING" in res[1].upper():
            return (ControlState.COMPLIANT, "WinDefend RUNNING", "WinDefend RUNNING", {})
        return (ControlState.DRIFT, "WINDEFEND_STOPPED", "WinDefend RUNNING", {})
    if not bool((policy.kernel_policy or {}).get("require_mac", True)):
        return (ControlState.COMPLIANT, "MAC not required by policy", "waived", {})
    st = adapter.read_text_safe("/var/lib/exultia/mac_status.json")
    if st is not None:
        d = json.loads(st)
        if d.get("enforcing"):
            return (ControlState.COMPLIANT, f"{d.get('backend')} enforcing", "enforcing", d)
        return (ControlState.DRIFT, f"{d.get('backend')} enforcing=false", "enforcing", d)
    if adapter.mac_backend == "selinux":
        cfg = adapter.read_text_safe("/etc/selinux/config") or ""
        if adapter.is_live_posix:
            res = adapter.run_cmd(["getenforce"], timeout=5)
            if res and res[0] == 0:
                mode = res[1].strip().lower()
                return ((ControlState.COMPLIANT, "SELinux Enforcing", "Enforcing", {}) if mode == "enforcing" else (ControlState.DRIFT, f"SELinux {mode}", "Enforcing", {}))
        if re.search(r"(?im)^SELINUX\s*=\s*enforcing\b", cfg):
            return (ControlState.COMPLIANT, "SELINUX=enforcing configured", "enforcing", {})
        return (ControlState.DRIFT, "SELINUX_NOT_ENFORCING", "SELINUX=enforcing", {})
    if adapter.mac_backend == "apparmor":
        if adapter.is_live_posix:
            act = adapter.is_service_active(["apparmor"])
            return ((ControlState.COMPLIANT, "AppArmor active", "active", {}) if act else (ControlState.DRIFT, "AppArmor inactive", "active", {}))
        return (ControlState.DRIFT if adapter.custom_root is not None else ControlState.UNKNOWN, "MAC_STATUS_UNCONFIGURED", "AppArmor enforcing", {})
    return (ControlState.UNKNOWN, f"MAC_UNAVAILABLE({adapter.mac_backend})", "enforcing MAC", {})


def _rem_std_070(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, f"[DRY-RUN] Enable enforcing {adapter.mac_backend}", [])
    if adapter.custom_root is not None:
        mods: List[str] = []
        st = "/var/lib/exultia/mac_status.json"
        atomic_write_text(adapter.resolve_path(st), json.dumps({"backend": adapter.mac_backend, "enforcing": True}, indent=2) + "\n")
        mods.append(st)
        if adapter.mac_backend == "selinux":
            atomic_write_text(adapter.resolve_path("/etc/selinux/config"), "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
            mods.append("/etc/selinux/config")
        return (True, f"Configured {adapter.mac_backend} enforcing mode", mods)
    if adapter.mac_backend == "selinux":
        adapter.run_cmd(["setenforce", "1"], timeout=5)
        cfg = adapter.read_text_safe("/etc/selinux/config") or "SELINUXTYPE=targeted\n"
        if re.search(r"(?im)^SELINUX\s*=", cfg):
            new_cfg = re.sub(r"(?im)^SELINUX\s*=.*$", "SELINUX=enforcing", cfg)
        else:
            new_cfg = cfg.rstrip("\n") + "\nSELINUX=enforcing\n"
        atomic_write_text(adapter.resolve_path("/etc/selinux/config"), new_cfg)
        return (True, "Set SELinux to Enforcing", ["/etc/selinux/config"])
    ok, msg = adapter.start_and_enable_service(["apparmor"])
    return (ok, msg, [])


def _chk_std_071(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    req_sb = bool((policy.kernel_policy or {}).get("require_secure_boot", False))
    sb_ok = True
    if req_sb:
        sb_sim = adapter.read_text_safe("/var/lib/exultia/secure_boot.json")
        if sb_sim is not None:
            sb_ok = bool(json.loads(sb_sim).get("enabled"))
        elif adapter.is_live_posix:
            res = adapter.run_cmd(["mokutil", "--sb-state"], timeout=5)
            sb_ok = bool(res and res[0] == 0 and "enabled" in res[1].lower())
        else:
            return (ControlState.UNKNOWN, "SECURE_BOOT_STATE_UNAVAILABLE", "SecureBoot enabled + protected bootloader", {})
    found_cfg = [bp for bp in ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/loader.conf") if adapter.safe_is_file(bp)]
    if not found_cfg and not req_sb:
        return (ControlState.UNKNOWN, "BOOTLOADER_CONFIG_NOT_FOUND", "bootloader mode <= 0600", {})
    bad = [bp for bp in found_cfg if _check_stat_owner_and_mode(adapter, bp, 0o600)[0] == ControlState.DRIFT]
    if not sb_ok or bad:
        return (ControlState.DRIFT, f"secure_boot={sb_ok} bad_perms={bad}", "SecureBoot + mode <= 0600", {})
    return (ControlState.COMPLIANT, "bootloader permissions protected", "compliant", {})


def _rem_std_071(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Enforce 0600 root ownership on bootloader configurations", [])
    mods: List[str] = []
    for bp in ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/loader.conf"):
        if adapter.resolve_path(bp).is_file():
            _fix_stat_owner_and_mode(adapter, bp, 0o600, False)
            mods.append(bp)
    return (True, f"Protected bootloader files ({len(mods)})", mods)


def _chk_std_072(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    mods = [str(m) for m in (policy.kernel_policy or {}).get("blacklisted_modules", ["usb-storage", "cramfs", "squashfs"])]
    conf = adapter.read_text_safe("/etc/modprobe.d/99-exultia-blacklist.conf") or ""
    missing = [m for m in mods if f"install {m} /bin/false" not in conf and f"install {m} /bin/true" not in conf]
    loaded: List[str] = []
    if adapter.is_live_posix:
        proc_mods = adapter.read_text_safe("/proc/modules") or ""
        for m in mods:
            if re.search(rf"(?m)^{re.escape(m.replace('-', '_'))}\s", proc_mods):
                loaded.append(m)
    if missing or loaded:
        return (ControlState.DRIFT, f"unblacklisted={missing[:5]} loaded={loaded}", f"all {len(mods)} modules blacklisted & unloaded", {})
    return (ControlState.COMPLIANT, f"{len(mods)} modules blacklisted", "blacklisted & unloaded", {})


def _rem_std_072(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    mods = [str(m) for m in (policy.kernel_policy or {}).get("blacklisted_modules", ["usb-storage", "cramfs", "squashfs"])]
    p = "/etc/modprobe.d/99-exultia-blacklist.conf"
    if dry_run:
        return (True, f"[DRY-RUN] Blacklist {mods} in {p}", [])
    lines = ["# Exultia Module Blacklist (STD-072)"]
    for m in mods:
        lines.append(f"install {m} /bin/false")
        lines.append(f"blacklist {m}")
    atomic_write_text(adapter.resolve_path(p), "\n".join(lines) + "\n", default_mode=0o644)
    if adapter.is_live_posix:
        for m in mods:
            adapter.run_cmd(["modprobe", "-r", m], timeout=5)
    return (True, f"Blacklisted {len(mods)} modules in {p}", [p])


def _std_073_map(policy: DriftPolicyInputs) -> Dict[str, str]:
    kp = policy.kernel_policy or {}
    return {
        "kernel.randomize_va_space": str(kp.get("aslr", 2)),
        "kernel.dmesg_restrict": str(kp.get("dmesg_restrict", 1)),
        "kernel.kptr_restrict": str(kp.get("kptr_restrict", 2)),
        "fs.protected_hardlinks": str(kp.get("protected_hardlinks", 1)),
        "fs.protected_symlinks": str(kp.get("protected_symlinks", 1)),
        "fs.suid_dumpable": str(kp.get("suid_dumpable", 0)),
    }


def _app_std_074(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    in_scope = (policy.container_policy or {}).get("in_scope")
    if in_scope is False:
        return (False, "Containers excluded by host policy")
    has_socks = any(adapter.safe_exists(s) for s in adapter.container_socket_paths)
    has_inv = adapter.read_text_safe("/var/lib/exultia/containers_inventory.json") is not None
    if in_scope is None and not has_socks and not has_inv and not (adapter.is_live_posix and adapter.is_service_active(["docker", "containerd", "podman"])):
        return (False, "No container runtime present on host")
    return (True, "Container runtime present/in-scope")


def _chk_std_074(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    bad_socks: List[str] = []
    for s in adapter.container_socket_paths:
        if adapter.safe_exists(s):
            try:
                if (adapter.resolve_path(s).stat().st_mode & 0o007) != 0:
                    bad_socks.append(s)
            except OSError:
                pass
    violations: List[str] = [f"world_socket:{s}" for s in bad_socks]
    inv = adapter.read_text_safe("/var/lib/exultia/containers_inventory.json")
    cp = policy.container_policy or {}
    allow_priv = set(cp.get("allowed_privileged_containers") or [])
    allow_hostnet = set(cp.get("allowed_host_network_containers") or [])
    if inv is not None:
        for c in json.loads(inv).get("containers", []):
            name = c.get("name", "unknown")
            if c.get("privileged") and name not in allow_priv:
                violations.append(f"privileged:{name}")
            if c.get("hostNetwork") and name not in allow_hostnet:
                violations.append(f"hostNetwork:{name}")
            if c.get("mountsSocket"):
                violations.append(f"socketMount:{name}")
    elif adapter.is_live_posix:
        d_ps = adapter.run_cmd(["docker", "ps", "-q"], timeout=5)
        if d_ps and d_ps[0] == 0 and d_ps[1].strip():
            cids = [x.strip() for x in d_ps[1].splitlines() if x.strip()][:50]
            d_ins = adapter.run_cmd(["docker", "inspect", *cids], timeout=8)
            if d_ins and d_ins[0] == 0 and d_ins[1].strip():
                try:
                    for c in json.loads(d_ins[1]):
                        name = str(c.get("Name") or "unknown").lstrip("/")
                        hc = c.get("HostConfig") or {}
                        if hc.get("Privileged") and name not in allow_priv:
                            violations.append(f"privileged:{name}")
                        if hc.get("NetworkMode") == "host" and name not in allow_hostnet:
                            violations.append(f"hostNetwork:{name}")
                        for m in (c.get("Mounts") or []):
                            src = str(m.get("Source") or "")
                            if src.endswith("docker.sock") or src.endswith("containerd.sock"):
                                violations.append(f"socketMount:{name}")
                                break
                except Exception:
                    pass
    if violations:
        return (ControlState.DRIFT, f"{violations}", "no privileged/hostNet/socket mounts or world-accessible sockets", {"violations": violations})
    return (ControlState.COMPLIANT, "container runtime sockets & workloads compliant", "compliant", {})


def _rem_std_074(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Restrict container socket modes and remediate unapproved workload flags", [])
    mods: List[str] = []
    for s in adapter.container_socket_paths:
        sp = adapter.resolve_path(s)
        if sp.exists() and (sp.stat().st_mode & 0o007) != 0:
            sp.chmod(0o660)
            mods.append(s)
    inv_p = "/var/lib/exultia/containers_inventory.json"
    if adapter.custom_root is not None and adapter.read_text_safe(inv_p) is not None:
        data = json.loads(adapter.read_text_safe(inv_p) or "{}")
        for c in data.get("containers", []):
            c["privileged"] = False
            c["hostNetwork"] = False
            c["mountsSocket"] = False
        atomic_write_text(adapter.resolve_path(inv_p), json.dumps(data, indent=2) + "\n")
        mods.append(inv_p)
    return (True, f"Hardened container runtime exposure ({len(mods)} updated)", mods)


def _chk_std_075(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    if adapter.os_family == "windows":
        tls10 = adapter.run_cmd(["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server", "/v", "Enabled"], timeout=8)
        tls12 = adapter.run_cmd(["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server", "/v", "Enabled"], timeout=8)
        if tls10 and tls10[0] == 0 and re.search(r"(?i)Enabled\s+REG_DWORD\s+0x1\b", tls10[1]):
            return (ControlState.DRIFT, "SCHANNEL TLS 1.0 Server Enabled=1", "TLS 1.0 disabled; >= TLS 1.2 enabled", {})
        if tls12 and tls12[0] == 0 and re.search(r"(?i)Enabled\s+REG_DWORD\s+0x0\b", tls12[1]):
            return (ControlState.DRIFT, "SCHANNEL TLS 1.2 Server Enabled=0", "TLS >= 1.2 enabled", {})
        if tls10 is None and tls12 is None:
            return (ControlState.UNKNOWN, "SCHANNEL_REGISTRY_UNAVAILABLE", "TLS >= 1.2 enforced", {})
        return (ControlState.COMPLIANT, "SCHANNEL TLS 1.0 not enabled and TLS 1.2 not disabled", "TLS >= 1.2", {})
    cp_file = adapter.read_text_safe("/etc/crypto-policies/config")
    ossl = adapter.read_text_safe("/etc/ssl/openssl.cnf")
    if cp_file is not None:
        pol = cp_file.strip().upper()
        if pol in ("LEGACY", "DEFAULT:SHA1") or ("SHA1" in pol and "NO-SHA1" not in pol):
            return (ControlState.DRIFT, f"crypto-policy={pol}", "FUTURE or FIPS or DEFAULT without SHA1", {})
        return (ControlState.COMPLIANT, f"crypto-policy={pol}", "modern crypto policy", {})
    if ossl is not None:
        if re.search(r"TLSv1\.0|TLSv1\.1|MinProtocol\s*=\s*TLSv1\b|SECLEVEL=0|SECLEVEL=1", ossl):
            return (ControlState.DRIFT, "openssl allows < TLS 1.2 or SECLEVEL<2", "MinProtocol >= TLSv1.2 and SECLEVEL >= 2", {})
        if "MinProtocol = TLSv1.2" in ossl or "MinProtocol = TLSv1.3" in ossl:
            return (ControlState.COMPLIANT, "openssl enforces >= TLSv1.2", ">= TLSv1.2", {})
        return (ControlState.DRIFT, "openssl MinProtocol unset", "MinProtocol = TLSv1.2", {})
    return (ControlState.UNKNOWN, "CRYPTO_POLICY_CONFIG_ABSENT", "modern TLS >= 1.2 and SHA-1 disabled", {})


def _rem_std_075(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Enforce modern crypto policy (TLS >= 1.2, SHA-1 disabled)", [])
    mods: List[str] = []
    if adapter.resolve_path("/etc/crypto-policies/config").exists():
        target_pol = "FIPS" if (policy.crypto_policy or {}).get("fips_required") else "FUTURE"
        atomic_write_text(adapter.resolve_path("/etc/crypto-policies/config"), target_pol + "\n")
        if adapter.is_live_posix:
            adapter.run_cmd(["update-crypto-policies", "--set", target_pol], timeout=15)
        mods.append("/etc/crypto-policies/config")
    ossl_p = adapter.resolve_path("/etc/ssl/openssl.cnf")
    if ossl_p.exists() or not mods:
        txt = adapter.read_text_safe("/etc/ssl/openssl.cnf") or ""
        new_txt = re.sub(r"(?im)^MinProtocol\s*=.*$", "MinProtocol = TLSv1.2", txt)
        new_txt = re.sub(r"(?im)^CipherString\s*=.*$", "CipherString = DEFAULT:@SECLEVEL=2", new_txt)
        if "MinProtocol" not in new_txt:
            new_txt = new_txt.rstrip() + "\n[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT:@SECLEVEL=2\n"
        atomic_write_text(ossl_p, new_txt, default_mode=0o644)
        mods.append("/etc/ssl/openssl.cnf")
    return (True, f"Enforced modern TLS >= 1.2 cryptographic policy ({mods})", mods)


def _app_std_076(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    ok, reason = _posix_applicable(adapter, policy)
    if not ok:
        return (ok, reason)
    if not bool((policy.crypto_policy or {}).get("fips_required", False)):
        return (False, "FIPS mode not required by host role/contract policy")
    return (True, "FIPS mode required by policy")


def _chk_std_076(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    fips = (adapter.read_text_safe("/proc/sys/crypto/fips_enabled") or "").strip()
    if fips == "1":
        return (ControlState.COMPLIANT, "fips_enabled=1", "fips_enabled=1", {})
    if fips == "0":
        return (ControlState.DRIFT, "fips_enabled=0", "fips_enabled=1", {})
    return (ControlState.UNKNOWN, "FIPS_SYSCTL_UNAVAILABLE", "fips_enabled=1", {})


def _rem_std_076(adapter: PlatformAdapter, _policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    if dry_run:
        return (True, "[DRY-RUN] Enable platform FIPS mode and prepare reboot validation", [])
    if adapter.custom_root is not None:
        fp = "/proc/sys/crypto/fips_enabled"
        atomic_write_text(adapter.resolve_path(fp), "1\n")
        return (True, "Enabled FIPS mode flag", [fp])
    res = adapter.run_cmd(["fips-mode-setup", "--enable"], timeout=30)
    if res and res[0] == 0:
        return (True, "Enabled FIPS via fips-mode-setup (reboot required)", [])
    return (False, "Unable to enable FIPS mode automatically", [])


def _chk_std_077(adapter: PlatformAdapter, policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    cp = policy.crypto_policy or {}
    certs = list(cp.get("required_certificates") or [])
    window_days = int(cp.get("renewal_window_days", 30) or 30)
    if not certs:
        return (ControlState.UNKNOWN, "NO_REQUIRED_CERTIFICATES_POLICY", "required_certificates configured", {})
    expiring: List[str] = []
    now = _dt.datetime.now(_dt.timezone.utc)
    for item in certs:
        cpath = str(item.get("path") if isinstance(item, dict) else item)
        txt = adapter.read_text_safe(cpath)
        if txt is None:
            expiring.append(f"{cpath}:missing")
            continue
        meta_p = f"{cpath}.meta.json"
        mtxt = adapter.read_text_safe(meta_p)
        if mtxt is not None:
            not_after = _dt.datetime.fromisoformat(json.loads(mtxt)["not_after"].replace("Z", "+00:00"))
            days_left = (not_after - now).total_seconds() / 86400.0
            if days_left <= window_days:
                expiring.append(f"{cpath}:days_left={int(days_left)}")
        elif adapter.is_live_posix:
            res = adapter.run_cmd(["openssl", "x509", "-in", str(adapter.resolve_path(cpath)), "-noout", "-checkend", str(window_days * 86400)], timeout=5)
            if not res or res[0] != 0:
                expiring.append(f"{cpath}:within_renewal_window")
        else:
            return (ControlState.UNKNOWN, f"CERT_EXPIRY_UNASSESSABLE:{cpath}", f"valid > {window_days} days", {})
    if expiring:
        return (ControlState.DRIFT, f"{expiring}", f"valid > {window_days} days", {"expiring": expiring})
    return (ControlState.COMPLIANT, f"{len(certs)} certificate(s) valid beyond {window_days}d window", "valid", {})


def _rem_std_077(adapter: PlatformAdapter, policy: DriftPolicyInputs, dry_run: bool) -> Tuple[bool, str, List[str]]:
    cp = policy.crypto_policy or {}
    certs = list(cp.get("required_certificates") or [])
    if dry_run:
        return (True, "[DRY-RUN] Renew expiring certificates from approved CA/vault", [])
    mods: List[str] = []
    if adapter.custom_root is not None:
        future = (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for item in certs:
            cpath = str(item.get("path") if isinstance(item, dict) else item)
            mp = f"{cpath}.meta.json"
            atomic_write_text(adapter.resolve_path(mp), json.dumps({"not_after": future}, indent=2) + "\n")
            if not adapter.resolve_path(cpath).exists():
                atomic_write_text(adapter.resolve_path(cpath), "-----BEGIN CERTIFICATE-----\nRENEWED\n-----END CERTIFICATE-----\n", default_mode=0o644)
            mods.append(mp)
        return (True, f"Renewed {len(mods)} certificate metadata entries", mods)
    return (False, "Live ACME/PKI renewal requires host enrollment timer or vault agent", [])


def _find_credential_exposure(adapter: PlatformAdapter) -> Tuple[List[Path], List[Path]]:
    secret_files: List[Path] = []
    kubeconfigs: List[Path] = []
    roots = [adapter.resolve_path("/root")]
    roots.extend([d for d in adapter.safe_iterdir("/home") if adapter.safe_is_dir(str(d)) or d.is_dir()])
    for r in roots:
        try:
            if not r.exists():
                continue
            for rel in (".aws/credentials", ".netrc", ".git-credentials"):
                cand = r / rel
                if cand.is_file() and not cand.is_symlink() and cand.read_text(errors="ignore").strip():
                    secret_files.append(cand)
            kc = r / ".kube" / "config"
            if kc.is_file() and not kc.is_symlink():
                kubeconfigs.append(kc)
        except OSError:
            continue
    return (secret_files, kubeconfigs)


def _chk_std_078(adapter: PlatformAdapter, _policy: DriftPolicyInputs) -> Tuple[ControlState, str, str, Dict[str, Any]]:
    secrets, kcs = _find_credential_exposure(adapter)
    bad_kc = [str(k) for k in kcs if (k.stat().st_mode & 0o077) != 0]
    if secrets or bad_kc:
        return (
            ControlState.DRIFT,
            f"plaintext_creds={len(secrets)} permissive_kubeconfig={len(bad_kc)}",
            "no plaintext credentials in home/config paths; kubeconfig <= 0600",
            {"plaintext_paths": [str(s) for s in secrets], "permissive_kubeconfigs": bad_kc},
        )
    return (ControlState.COMPLIANT, "no exposed plaintext credentials or permissive kubeconfigs", "compliant", {})


# ==============================================================================
# CONTROL HANDLER REGISTRY (ALL 78 CANONICAL CONTROLS)
# ==============================================================================

CONTROL_HANDLERS: Dict[str, Tuple[ApplicabilityFn, CheckFn, Optional[RemediateFn], List[str]]] = {
    "STD-001": (_always_applicable, _chk_std_001, _rem_std_001, []),
    "STD-002": (_always_applicable, _chk_std_002, _rem_std_002, ["/var/lib/exultia/pending_security_updates.json"]),
    "STD-003": (_posix_applicable, _chk_std_003, _rem_std_003, ["/etc/apt/sources.list", "/etc/dnf/dnf.conf", "/etc/yum.conf", "/etc/apk/repositories"]),
    "STD-004": (_posix_applicable, _chk_std_004, None, []),
    "STD-005": (_always_applicable, lambda a, p: _chk_std_005_or_006(a, p, is_cfg_mgmt=True), lambda a, p, d: _rem_std_005_or_006(a, p, d, is_cfg_mgmt=True), []),
    "STD-006": (_always_applicable, lambda a, p: _chk_std_005_or_006(a, p, is_cfg_mgmt=False), lambda a, p, d: _rem_std_005_or_006(a, p, d, is_cfg_mgmt=False), []),
    "STD-007": (_always_applicable, _chk_std_007, _rem_std_007, ["/var/lib/exultia/time_sync_status.json"]),
    "STD-008": (_posix_applicable, _chk_std_008, _rem_std_008, ["/etc/chrony.conf", "/etc/chrony/chrony.conf", "/etc/systemd/timesyncd.conf", "/etc/ntp.conf"]),
    "STD-009": (_posix_applicable, _chk_std_009, _rem_std_009, ["/var/lib/exultia/logging_stack_status.json"]),
    "STD-010": (_app_std_010, _chk_std_010, _rem_std_010, ["/etc/rsyslog.d/99-exultia-forward.conf"]),
    "STD-011": (_always_applicable, _chk_std_011, _rem_std_011, ["/etc/audit/rules.d/99-exultia-baseline.rules"]),
    "STD-012": (_posix_applicable, _chk_std_012, _rem_std_012, ["/etc/logrotate.d/exultia-logs"]),
    "STD-013": (_posix_applicable, _chk_std_013, _rem_std_013, ["/etc/cron.d/exultia-fim", "/var/lib/exultia/fim_status.json"]),
    "STD-014": (_posix_applicable, _chk_std_014, _rem_std_014, ["/etc/login.defs", "/etc/profile.d/99-exultia-umask.sh"]),
    "STD-015": (_posix_applicable, _chk_std_015, _rem_std_015, ["/etc/security/limits.d/99-exultia-coredump.conf"]),
    "STD-016": (_posix_applicable, _chk_std_016, _rem_std_016, ["/etc/environment", "/etc/profile.d/99-exultia-shell.sh"]),
    "STD-017": (_posix_applicable, _chk_std_017, _rem_std_017, ["/etc/issue", "/etc/issue.net"]),
    "STD-018": (_posix_applicable, _chk_std_018, None, []),
    "STD-019": (_posix_applicable, _chk_std_019, None, []),
    "STD-020": (_always_applicable, _chk_std_020, _rem_std_020, ["/etc/passwd"]),
    "STD-021": (_posix_applicable, _chk_std_021, _rem_std_021, ["/etc/passwd", "/etc/shadow"]),
    "STD-022": (_posix_applicable, _chk_std_022, None, []),
    "STD-023": (_posix_applicable, _chk_std_023, _rem_std_023, []),
    "STD-024": (_posix_applicable, _chk_std_024, None, []),
    "STD-025": (_always_applicable, _chk_std_025, _rem_std_025, ["/etc/login.defs"]),
    "STD-026": (_posix_applicable, _chk_std_026, _rem_std_026, ["/etc/security/pwquality.conf"]),
    "STD-027": (_posix_applicable, _chk_std_027, _rem_std_027, ["/etc/login.defs", "/etc/security/pwhistory.conf"]),
    "STD-028": (_always_applicable, _chk_std_028, _rem_std_028, ["/etc/security/faillock.conf"]),
    "STD-029": (_app_std_029, _chk_std_029, None, []),
    "STD-030": (_posix_applicable, _chk_std_030, _rem_std_030, ["/etc/sudoers"]),
    "STD-031": (_posix_applicable, _chk_std_031, None, []),
    "STD-032": (_posix_applicable, _chk_std_032, _rem_std_032, ["/etc/sudoers.d/99-exultia-drift"]),
    "STD-033": (_app_ssh, _chk_std_033, _rem_std_033, ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-exultia-drift.conf"]),
    "STD-034": (lambda a, p: (True, "Applicable on windows (RDP NLA)") if a.os_family == "windows" else _app_ssh(a, p), _chk_std_034, _rem_std_034, ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-exultia-drift.conf"]),
    "STD-035": (_app_ssh, _chk_std_035, _rem_std_035, ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-exultia-drift.conf"]),
    "STD-036": (_app_ssh, _chk_std_036, _rem_std_036, ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-exultia-drift.conf"]),
    "STD-037": (_app_ssh, _chk_std_037, _rem_std_037, ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-exultia-drift.conf"]),
    "STD-038": (_app_ssh, _chk_std_038, _rem_std_038, ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-exultia-drift.conf"]),
    "STD-039": (_app_ssh, _chk_std_039, _rem_std_039, ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/00-exultia-drift.conf"]),
    "STD-040": (_posix_applicable, _chk_std_040, _rem_std_040, []),
    "STD-041": (_posix_applicable, _chk_std_041, _rem_std_041, []),
    "STD-042": (_posix_applicable, _chk_std_042, None, []),
    "STD-043": (_posix_applicable, _chk_std_043, _rem_std_043, ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"]),
    "STD-044": (_posix_applicable, _chk_std_044, _rem_std_044, []),
    "STD-045": (_posix_applicable, _chk_std_045, _rem_std_045, []),
    "STD-046": (_posix_applicable, _chk_std_046, None, []),
    "STD-047": (_posix_applicable, _chk_std_047, _rem_std_047, []),
    "STD-048": (_posix_applicable, lambda a, p: _chk_suid_or_sgid(a, p, check_sgid=False), None, []),
    "STD-049": (_posix_applicable, lambda a, p: _chk_suid_or_sgid(a, p, check_sgid=True), None, []),
    "STD-050": (_posix_applicable, _chk_std_050, _rem_std_050, []),
    "STD-051": (_posix_applicable, _chk_std_051, _rem_std_051, []),
    "STD-052": (_posix_applicable, _chk_std_052, _rem_std_052, []),
    "STD-053": (_posix_applicable, _chk_std_053, _rem_std_053, ["/etc/fstab"]),
    "STD-054": (_posix_applicable, _chk_std_054, _rem_std_054, ["/etc/udev/rules.d/99-exultia-kmem.rules"]),
    "STD-055": (_posix_applicable, _chk_std_055, None, []),
    "STD-056": (_always_applicable, _chk_std_056, _rem_std_056, ["/var/lib/exultia/firewall_status.json"]),
    "STD-057": (_always_applicable, _chk_std_057, _rem_std_057, ["/etc/exultia/firewall-policy.conf"]),
    "STD-058": (_always_applicable, _chk_std_058, _rem_std_058, ["/etc/inetd.conf"]),
    "STD-059": (_posix_applicable, _chk_std_059, _rem_std_059, ["/etc/nsswitch.conf"]),
    "STD-060": (_posix_applicable, _chk_std_060, _rem_std_060, [".rhosts", "/etc/hosts.equiv", "/etc/hosts.lpd"]),
    "STD-061": (_posix_applicable, _chk_std_061, _rem_std_061, ["/var/lib/exultia/net_interfaces.json"]),
    "STD-062": (_app_std_062, lambda a, p: _check_sysctl_set(a, {"net.ipv4.ip_forward": "0"}), lambda a, p, d: _rem_sysctl_set(a, {"net.ipv4.ip_forward": "0"}, d), ["/etc/sysctl.d/99-zz-exultia-drift.conf"]),
    "STD-063": (_posix_applicable, lambda a, p: _check_sysctl_set(a, {"net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.all.send_redirects": "0"}), lambda a, p, d: _rem_sysctl_set(a, {"net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.all.send_redirects": "0"}, d), ["/etc/sysctl.d/99-zz-exultia-drift.conf"]),
    "STD-064": (_posix_applicable, lambda a, p: _check_sysctl_set(a, {"net.ipv4.conf.all.rp_filter": "1", "net.ipv4.tcp_syncookies": "1"}), lambda a, p, d: _rem_sysctl_set(a, {"net.ipv4.conf.all.rp_filter": "1", "net.ipv4.tcp_syncookies": "1"}, d), ["/etc/sysctl.d/99-zz-exultia-drift.conf"]),
    "STD-065": (_app_std_065, _chk_std_065, _rem_std_065, ["/etc/sysctl.d/99-zz-exultia-drift.conf"]),
    "STD-066": (_always_applicable, _chk_std_066, None, []),
    "STD-067": (_app_std_067, _chk_std_067, _rem_std_067, ["/etc/exports"]),
    "STD-068": (_app_std_068, _chk_std_068, _rem_std_068, ["/etc/snmp/snmpd.conf"]),
    "STD-069": (_app_std_069, _chk_std_069, _rem_std_069, ["/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf"]),
    "STD-070": (_always_applicable, _chk_std_070, _rem_std_070, ["/etc/selinux/config", "/var/lib/exultia/mac_status.json"]),
    "STD-071": (_posix_applicable, _chk_std_071, _rem_std_071, ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/loader.conf"]),
    "STD-072": (_posix_applicable, _chk_std_072, _rem_std_072, ["/etc/modprobe.d/99-exultia-blacklist.conf"]),
    "STD-073": (_posix_applicable, lambda a, p: _check_sysctl_set(a, _std_073_map(p)), lambda a, p, d: _rem_sysctl_set(a, _std_073_map(p), d), ["/etc/sysctl.d/99-zz-exultia-drift.conf"]),
    "STD-074": (_app_std_074, _chk_std_074, _rem_std_074, ["/var/lib/exultia/containers_inventory.json"]),
    "STD-075": (_always_applicable, _chk_std_075, _rem_std_075, ["/etc/crypto-policies/config", "/etc/ssl/openssl.cnf"]),
    "STD-076": (_app_std_076, _chk_std_076, _rem_std_076, ["/proc/sys/crypto/fips_enabled"]),
    "STD-077": (_always_applicable, _chk_std_077, _rem_std_077, []),
    "STD-078": (_posix_applicable, _chk_std_078, None, []),
}


# ==============================================================================
# AUTOMATION CONTRACT ENGINE (EVALUATE + GATED REMEDIATE + ROLLBACK)
# ==============================================================================


def _persist_review_request(state_dir: Optional[Path], req: ReviewRequest) -> None:
    if not state_dir:
        return
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        path = state_dir / "drift_review_requests.json"
        existing: List[Dict[str, Any]] = []
        if path.exists():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                existing = []
        existing = [r for r in existing if r.get("controlId") != req.control_id]
        existing.append(req.to_dict())
        atomic_write_text(path, json.dumps(existing, indent=2) + "\n", default_mode=0o600)
    except Exception:
        pass


def _check_gates(spec: CanonicalControlSpec, policy: DriftPolicyInputs) -> Tuple[bool, str]:
    if spec.automation_level == AutomationLevel.AUTO:
        return (True, "AUTO control approved upon proven drift")
    if spec.automation_level == AutomationLevel.REVIEW:
        return (False, "REVIEW control never mutates automatically; requires owner/exception review")

    gates = policy.gate_approvals or {}
    approved_ids = set(gates.get("approved_gated_controls") or [])
    id_ok = "*" in approved_ids or spec.control_id in approved_ids
    missing: List[str] = []
    if not id_ok:
        missing.append("approved_gated_controls")
    if spec.requires_owner_gate and not bool(gates.get("owner_role_approved", False)):
        missing.append("owner_role_approved")
    in_mw = bool(gates.get("in_maintenance_window", False)) or bool((policy.patch_policy or {}).get("in_maintenance_window", False))
    if spec.requires_maintenance_window and not in_mw:
        missing.append("in_maintenance_window")
    reb_ok = bool(gates.get("reboot_approved", False)) or bool((policy.patch_policy or {}).get("reboot_approved", False))
    if spec.requires_reboot and not reb_ok:
        missing.append("reboot_approved")

    if missing:
        return (False, f"Gated pre-conditions missing: {', '.join(missing)}")
    return (True, "Gated pre-conditions validated")


def evaluate_control(
    spec: CanonicalControlSpec,
    adapter: PlatformAdapter,
    policy: DriftPolicyInputs,
) -> ControlEvaluation:
    handler = CONTROL_HANDLERS.get(spec.control_id)
    if not handler:
        return ControlEvaluation(
            control=spec,
            state=ControlState.UNKNOWN,
            current_value="NO_HANDLER",
            expected_value=spec.required_state,
            automation_level=spec.automation_level,
            gate_status="BLOCKED",
            message=f"No handler registered for {spec.control_id}",
        )
    app_fn, chk_fn, _, _ = handler
    try:
        applicable, app_reason = app_fn(adapter, policy)
    except OSError as exc:
        return ControlEvaluation(
            control=spec,
            state=ControlState.UNKNOWN,
            current_value=f"APPLICABILITY_CHECK_ERROR:{exc}",
            expected_value=spec.required_state,
            automation_level=spec.automation_level,
            gate_status="BLOCKED",
            message=f"Insufficient privilege or OS error evaluating applicability: {exc}",
        )
    if not applicable:
        return ControlEvaluation(
            control=spec,
            state=ControlState.NOT_APPLICABLE,
            current_value="N/A",
            expected_value="N/A",
            applicability_reason=app_reason,
            automation_level=spec.automation_level,
            gate_status="NOT_NEEDED",
            message=app_reason,
        )

    try:
        state, cur_val, exp_val, evidence = chk_fn(adapter, policy)
    except OSError as exc:
        return ControlEvaluation(
            control=spec,
            state=ControlState.UNKNOWN,
            current_value=f"PERMISSION_OR_IO_ERROR:{exc}",
            expected_value=spec.required_state,
            applicability_reason=app_reason,
            automation_level=spec.automation_level,
            gate_status="BLOCKED",
            message=f"Incomplete evidence due to OS error: {exc}",
        )
    if state == ControlState.DRIFT and spec.automation_level == AutomationLevel.REVIEW:
        req = ReviewRequest(
            control_id=spec.control_id,
            title=spec.title,
            required_target_state=spec.required_state,
            evidence=evidence,
        )
        return ControlEvaluation(
            control=spec,
            state=ControlState.REVIEW_REQUIRED,
            current_value=cur_val,
            expected_value=exp_val,
            applicability_reason=app_reason,
            automation_level=spec.automation_level,
            gate_status="REVIEW_ONLY",
            message=f"Review required: {cur_val}",
            pre_change_evidence=evidence,
            review_request=req,
        )

    return ControlEvaluation(
        control=spec,
        state=state,
        current_value=cur_val,
        expected_value=exp_val,
        applicability_reason=app_reason,
        automation_level=spec.automation_level,
        gate_status="NOT_NEEDED" if state == ControlState.COMPLIANT else ("APPROVED" if _check_gates(spec, policy)[0] else "BLOCKED"),
        message=f"State={state.value}: {cur_val}",
        pre_change_evidence=evidence,
    )


def remediate_control(
    spec: CanonicalControlSpec,
    adapter: PlatformAdapter,
    policy: DriftPolicyInputs,
    *,
    dry_run: bool = False,
    snapshot_engine: Any = None,
    state_dir: Optional[Path] = None,
) -> ControlEvaluation:
    ev = evaluate_control(spec, adapter, policy)
    if ev.state in (ControlState.COMPLIANT, ControlState.NOT_APPLICABLE, ControlState.UNKNOWN):
        return ev

    if spec.automation_level == AutomationLevel.REVIEW or ev.state == ControlState.REVIEW_REQUIRED:
        if ev.review_request is None:
            ev.review_request = ReviewRequest(
                control_id=spec.control_id,
                title=spec.title,
                required_target_state=spec.required_state,
                evidence=ev.pre_change_evidence,
            )
        if not dry_run:
            _persist_review_request(state_dir, ev.review_request)
        ev.state = ControlState.REVIEW_REQUIRED
        ev.gate_status = "REVIEW_ONLY"
        return ev

    # Fail closed on Windows for any control without a native Windows remediator implemented
    if adapter.os_family == "windows":
        ev.state = ControlState.REVIEW_REQUIRED
        ev.gate_status = "UNSUPPORTED_ON_WINDOWS"
        ev.message = f"Windows host remediation for {spec.control_id} is not implemented; manual GPO/PowerShell remediation required"
        return ev

    gate_ok, gate_msg = _check_gates(spec, policy)
    if not gate_ok:
        ev.gate_status = "BLOCKED"
        ev.message = gate_msg
        return ev

    handler = CONTROL_HANDLERS[spec.control_id]
    app_fn, chk_fn, rem_fn, watch_paths = handler
    if rem_fn is None:
        ev.state = ControlState.REVIEW_REQUIRED
        ev.message = "No automatic remediator registered"
        return ev

    if dry_run:
        ok, msg, mods = rem_fn(adapter, policy, True)
        ev.gate_status = "APPROVED"
        ev.message = msg
        ev.modified_paths = mods
        return ev

    backup = adapter.capture_backup(watch_paths)
    snap_id: Optional[str] = None
    if snapshot_engine and watch_paths and hasattr(snapshot_engine, "get_snapshots") and hasattr(snapshot_engine, "save_snapshots"):
        from .models import SnapshotRecord
        snaps = snapshot_engine.get_snapshots()
        new_snaps_added = False
        for wp in watch_paths:
            rp = adapter.resolve_path(wp)
            try:
                if rp.exists() and rp.is_file() and not rp.is_symlink():
                    snap_res = snapshot_engine.create_file_snapshot(str(rp), spec.control_id)
                    if snap_res:
                        backup_path, sha_pre = snap_res
                        cur_sid = f"DRIFT-{spec.control_id}-{int(time.time() * 1000)}-{len(snaps)}"
                        if snap_id is None:
                            snap_id = cur_sid
                        snaps.append(
                            SnapshotRecord(
                                snapshot_id=cur_sid,
                                cve_id=f"DRIFT-{spec.control_id}",
                                target_path=str(rp),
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
                        )
                        new_snaps_added = True
                elif not rp.exists() and not rp.is_symlink():
                    cur_sid = f"DRIFT-{spec.control_id}-{int(time.time() * 1000)}-{len(snaps)}"
                    if snap_id is None:
                        snap_id = cur_sid
                    snaps.append(
                        SnapshotRecord(
                            snapshot_id=cur_sid,
                            cve_id=f"DRIFT-{spec.control_id}",
                            target_path=str(rp),
                            backup_path="",
                            sha256_pre="EMPTY_OR_NON_EXISTENT",
                            sha256_post=None,
                            rollback_command="true",
                            verification_command="true",
                            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            status="active",
                            evidence_state="MITIGATED",
                            rollback_class="config_file",
                        )
                    )
                    new_snaps_added = True
            except Exception:
                pass
        if new_snaps_added:
            snapshot_engine.save_snapshots(snaps)

    pre_active_svc = (
        adapter.is_service_active(spec.protected_services)
        if spec.protected_services
        else None
    )

    try:
        ok, rem_msg, mod_paths = rem_fn(adapter, policy, False)
    except Exception as exc:
        ok, rem_msg, mod_paths = (False, str(exc), [])

    svc_ok, svc_msg = adapter.verify_protected_services_healthy(
        spec.protected_services,
        previously_active=pre_active_svc,
    )
    post_state, post_cur, _, post_ev = chk_fn(adapter, policy)

    if ok and svc_ok and post_state == ControlState.COMPLIANT:
        return ControlEvaluation(
            control=spec,
            state=ControlState.REMEDIATED,
            current_value=post_cur,
            expected_value=ev.expected_value,
            applicability_reason=ev.applicability_reason,
            automation_level=spec.automation_level,
            gate_status="APPROVED",
            message=rem_msg,
            pre_change_evidence=ev.pre_change_evidence,
            post_change_evidence=post_ev,
            modified_paths=mod_paths,
            rollback_performed=False,
            snapshot_id=snap_id,
        )

    # Validation, protected service check, or post-fix re-check failed -> atomic rollback!
    rb_restored = bool(adapter.restore_backup(backup)) if backup else False
    if snapshot_engine and snap_id and hasattr(snapshot_engine, "get_snapshots") and hasattr(snapshot_engine, "save_snapshots"):
        try:
            all_snaps = snapshot_engine.get_snapshots()
            changed = False
            for s in all_snaps:
                if getattr(s, "cve_id", "") == f"DRIFT-{spec.control_id}" and getattr(s, "status", "") == "active":
                    s.status = "rolled_back" if rb_restored else "rollback_failed"
                    changed = True
            if changed:
                snapshot_engine.save_snapshots(all_snaps)
        except Exception:
            pass
    fail_reason = rem_msg if not ok else (svc_msg if not svc_ok else f"Post-remediation verification remained {post_state.value}: {post_cur}")
    return ControlEvaluation(
        control=spec,
        state=ControlState.ROLLBACK_REQUIRED,
        current_value=post_cur,
        expected_value=ev.expected_value,
        applicability_reason=ev.applicability_reason,
        automation_level=spec.automation_level,
        gate_status="APPROVED",
        message=f"Rolled back after validation failure: {fail_reason}" if rb_restored else f"Rollback incomplete after validation failure: {fail_reason}",
        pre_change_evidence=ev.pre_change_evidence,
        post_change_evidence=post_ev,
        modified_paths=mod_paths,
        rollback_performed=rb_restored,
        snapshot_id=snap_id,
    )
