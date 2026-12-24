"""
Optional Hardware TPM 2.0 Measurement & Universal Hash-Chained Attestation.

Provides two layered attestation primitives with graceful fallback across all platforms:
  1. Universal append-only SHA-256 hash-chained `remediation_eventlog.jsonl` backed by a
     persistent RFC 8032 Ed25519 host attestation key (`keys/host_attest_ed25519.json`),
     giving tamper-evident linear history on Linux, FreeBSD, and Windows Server without
     requiring custom kernels or TPM hardware.
  2. Optional hardware TPM 2.0 detection (`/dev/tpmrm0`, `tpm2-tools`, Windows `Get-Tpm`/
     `tpmtool`, FreeBSD `/dev/tpm0`), safe PCR extension into Debug/Application PCR 16
     (refusing Secure Boot PCRs 0..7), live PCR reading, and optional TPM2 quote capture.
"""

import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

_EVENTLOG_THREAD_LOCK = threading.Lock()

from .provenance import (
    generate_ed25519_keypair,
    sign_ed25519_message,
    verify_ed25519_signature,
)
from .runtime_env import clean_host_env, resolve_host_binary

DEFAULT_TPM_PCR_INDEX = 16
GENESIS_CHAIN_DIGEST = "0" * 64
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_HEX_ANY_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _safe_run(argv: List[str], timeout: int = 5) -> Tuple[int, str, str]:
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
        return 124, "", f"timeout after {timeout}s"
    except Exception as exc:
        return 127, "", str(exc)


_CACHED_BOOT_ID: Optional[str] = None


def get_boot_id() -> str:
    """Returns a stable identifier for the current OS boot session when available."""
    global _CACHED_BOOT_ID
    sys_name = platform.system()
    if sys_name == "Linux":
        p = Path("/proc/sys/kernel/random/boot_id")
        try:
            if p.is_file():
                val = p.read_text(encoding="utf-8", errors="ignore").strip()
                if val:
                    return val
        except OSError:
            pass
    elif sys_name == "FreeBSD":
        sysctl_bin = resolve_host_binary("sysctl", ("/sbin/sysctl",)) or "sysctl"
        rc, out, _ = _safe_run([sysctl_bin, "-n", "kern.boottime"], timeout=3)
        if rc == 0 and out:
            return hashlib.sha256(out.encode("utf-8")).hexdigest()[:32]
    elif sys_name == "Windows":
        if _CACHED_BOOT_ID is not None:
            return _CACHED_BOOT_ID
        ps_bin = resolve_host_binary("powershell", (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",))
        if ps_bin:
            rc, out, _ = _safe_run(
                [ps_bin, "-NoProfile", "-Command", "try { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') } catch { '' }"],
                timeout=4,
            )
            if rc == 0 and out.strip():
                _CACHED_BOOT_ID = f"win-{hashlib.sha256(out.strip().encode('utf-8')).hexdigest()[:16]}"
                return _CACHED_BOOT_ID
        comp = os.environ.get("COMPUTERNAME") or platform.node() or "winhost"
        _CACHED_BOOT_ID = f"win-host-{hashlib.sha256(comp.encode('utf-8')).hexdigest()[:16]}"
        return _CACHED_BOOT_ID

    node_fallback = platform.node() or "unknown-host"
    return f"host-{hashlib.sha256(node_fallback.encode('utf-8')).hexdigest()[:16]}"


_TPM_CAPS_CACHE: Optional[Dict[str, Any]] = None


def probe_tpm_capabilities(force_refresh: bool = False) -> Dict[str, Any]:
    """
    Non-destructively inspects local TPM hardware & userspace tooling across Linux,
    FreeBSD, and Windows. Never fabricates TPM presence on virtual machines without TPM.
    """
    global _TPM_CAPS_CACHE
    if not force_refresh and _TPM_CAPS_CACHE is not None:
        return dict(_TPM_CAPS_CACHE)

    sys_name = platform.system()
    device_path: Optional[str] = None
    tpm_present = False
    tpm_version: Optional[str] = None

    if sys_name in ("Linux", "FreeBSD"):
        for cand in ("/dev/tpmrm0", "/dev/tpm0"):
            try:
                if Path(cand).exists():
                    device_path = cand
                    tpm_present = True
                    break
            except OSError:
                continue
        if sys_name == "Linux":
            ver_file = Path("/sys/class/tpm/tpm0/tpm_version_major")
            try:
                if ver_file.is_file():
                    tpm_present = True
                    v = ver_file.read_text(encoding="utf-8", errors="ignore").strip()
                    tpm_version = "2.0" if v == "2" else ("1.2" if v == "1" else v)
            except OSError:
                pass
        pcrread_bin = resolve_host_binary("tpm2_pcrread")
        pcrextend_bin = resolve_host_binary("tpm2_pcrextend")
        quote_bin = resolve_host_binary("tpm2_quote")
        result = {
            "tpm_present": tpm_present,
            "tpm_version": tpm_version or ("2.0" if (tpm_present and device_path == "/dev/tpmrm0") else None),
            "device_path": device_path,
            "tpm2_tools_available": bool(pcrread_bin),
            "pcr_read_supported": bool(tpm_present and pcrread_bin),
            "pcr_extend_supported": bool(tpm_present and pcrextend_bin),
            "quote_supported": bool(tpm_present and quote_bin),
            "default_pcr_index": DEFAULT_TPM_PCR_INDEX,
            "platform": sys_name,
        }
        _TPM_CAPS_CACHE = dict(result)
        return result

    if sys_name == "Windows":
        tpmtool_bin = resolve_host_binary("tpmtool", (r"C:\Windows\System32\tpmtool.exe",))
        if tpmtool_bin:
            rc, out, _ = _safe_run([tpmtool_bin, "getdeviceinformation"], timeout=4)
            low = out.lower()
            if rc == 0 and ("tpm present: true" in low or "manufacturer" in low):
                tpm_present = True
                if "spec version" in low or "2.0" in low:
                    tpm_version = "2.0"
        if not tpm_present:
            ps_bin = resolve_host_binary("powershell")
            if ps_bin:
                rc, out, _ = _safe_run(
                    [ps_bin, "-NoProfile", "-Command", "try { (Get-Tpm).TpmPresent } catch { $false }"],
                    timeout=4,
                )
                if rc == 0 and out.strip().lower() == "true":
                    tpm_present = True
                    tpm_version = "2.0"
        result = {
            "tpm_present": tpm_present,
            "tpm_version": tpm_version,
            "device_path": "Windows-TBS" if tpm_present else None,
            "tpm2_tools_available": False,
            "pcr_read_supported": False,
            "pcr_extend_supported": False,
            "quote_supported": False,
            "default_pcr_index": DEFAULT_TPM_PCR_INDEX,
            "platform": sys_name,
        }
        _TPM_CAPS_CACHE = dict(result)
        return result

    result = {
        "tpm_present": False,
        "tpm_version": None,
        "device_path": None,
        "tpm2_tools_available": False,
        "pcr_read_supported": False,
        "pcr_extend_supported": False,
        "quote_supported": False,
        "default_pcr_index": DEFAULT_TPM_PCR_INDEX,
        "platform": sys_name,
    }
    _TPM_CAPS_CACHE = dict(result)
    return result


def read_tpm_pcr_sha256(
    pcr_index: int = DEFAULT_TPM_PCR_INDEX,
    tpm2_pcrread_bin: Optional[str] = None,
) -> Optional[str]:
    """Reads a single SHA-256 TPM 2.0 PCR bank value via `tpm2_pcrread`."""
    if not isinstance(pcr_index, int) or pcr_index < 0 or pcr_index > 23:
        return None
    bin_path = tpm2_pcrread_bin or resolve_host_binary("tpm2_pcrread")
    if not bin_path:
        return None
    rc, out, _ = _safe_run([bin_path, f"sha256:{pcr_index}"], timeout=5)
    if rc != 0 or not out:
        return None
    m = re.search(rf"\b{pcr_index}\s*:\s*(?:0x)?([0-9a-fA-F]{{64}})\b", out)
    if m:
        return m.group(1).lower()
    m_any = re.search(r"0x([0-9a-fA-F]{64})", out)
    return m_any.group(1).lower() if m_any else None


def extend_tpm_pcr_sha256(
    digest_hex: str,
    pcr_index: int = DEFAULT_TPM_PCR_INDEX,
    tpm2_pcrextend_bin: Optional[str] = None,
    allow_boot_pcrs: bool = False,
) -> Tuple[bool, str]:
    """
    Extends `pcr_index` SHA-256 bank with `digest_hex`.
    Refuses PCRs 0..7 unless explicitly overridden so Secure Boot / firmware PCRs
    are never touched by userspace remediation events.
    """
    clean_digest = str(digest_hex or "").strip().lower()
    if not _HEX64_RE.fullmatch(clean_digest):
        return False, "Digest must be 64 lowercase hex characters"
    if not isinstance(pcr_index, int) or pcr_index < 0 or pcr_index > 23:
        return False, f"Invalid TPM PCR index: {pcr_index}"
    if pcr_index <= 7 and not allow_boot_pcrs:
        return False, f"Refusing to extend measured boot PCR {pcr_index} (only PCR 8..23 permitted; default 16)"

    bin_path = tpm2_pcrextend_bin or resolve_host_binary("tpm2_pcrextend")
    if not bin_path:
        return False, "tpm2_pcrextend binary not found"

    rc, out, err = _safe_run([bin_path, f"{pcr_index}:sha256={clean_digest}"], timeout=5)
    if rc == 0:
        return True, out or f"Extended PCR[{pcr_index}] sha256={clean_digest}"
    return False, err or out or f"tpm2_pcrextend exited rc={rc}"


def collect_tpm2_quote(
    ak_context: str,
    nonce_hex: str,
    pcr_index: int = DEFAULT_TPM_PCR_INDEX,
    tpm2_quote_bin: Optional[str] = None,
) -> Dict[str, Any]:
    """Collects an optional signed TPM 2.0 quote over `pcr_index` using an AK context."""
    bin_path = tpm2_quote_bin or resolve_host_binary("tpm2_quote")
    if not bin_path:
        return {"ok": False, "error": "tpm2_quote not installed"}
    if not ak_context or not Path(ak_context).exists():
        return {"ok": False, "error": "AK context file not found"}
    if not _HEX_ANY_RE.fullmatch(str(nonce_hex or "")):
        return {"ok": False, "error": "Invalid quote nonce hex"}

    import base64
    with tempfile.TemporaryDirectory(prefix="exultia-tpmq-") as tmp:
        msg_p = Path(tmp) / "quote.msg"
        sig_p = Path(tmp) / "quote.sig"
        pcr_p = Path(tmp) / "quote.pcr"
        rc, _, err = _safe_run(
            [
                bin_path,
                "-c", str(ak_context),
                "-l", f"sha256:{pcr_index}",
                "-q", str(nonce_hex),
                "-m", str(msg_p),
                "-s", str(sig_p),
                "-o", str(pcr_p),
            ],
            timeout=8,
        )
        if rc != 0 or not msg_p.is_file() or not sig_p.is_file():
            return {"ok": False, "error": err or f"tpm2_quote failed rc={rc}"}
        return {
            "ok": True,
            "pcr_index": pcr_index,
            "message_b64": base64.b64encode(msg_p.read_bytes()).decode("ascii"),
            "signature_b64": base64.b64encode(sig_p.read_bytes()).decode("ascii"),
            "pcrs_b64": base64.b64encode(pcr_p.read_bytes()).decode("ascii") if pcr_p.is_file() else "",
        }


class HashChainedEventLog:
    """
    Append-only linear SHA-256 hash-chained ledger (`remediation_eventlog.jsonl`)
    anchored at genesis `0000...0000`, optionally extended into TPM 2.0 PCR 16.
    """

    def __init__(self, state_dir: Union[str, Path]):
        self.state_dir = Path(state_dir)
        self.log_path = self.state_dir / "remediation_eventlog.jsonl"
        self.anchor_path = self.state_dir / ".remediation_eventlog.anchor.json"
        self.secondary_anchor_path = self.state_dir / "config" / ".remediation_eventlog.anchor.json"

    def _read_tail_state(self) -> Tuple[int, str]:
        if not self.log_path.exists():
            return 0, GENESIS_CHAIN_DIGEST
        try:
            with open(self.log_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 65536), os.SEEK_SET)
                tail_text = f.read().decode("utf-8", errors="ignore")
        except OSError:
            return 0, GENESIS_CHAIN_DIGEST
        lines = [ln.strip() for ln in tail_text.splitlines() if ln.strip()]
        if size > 65536 and len(lines) > 1:
            lines = lines[1:]
        for cand in reversed(lines):
            try:
                rec = json.loads(cand)
                return int(rec.get("seq") or 0), str(rec.get("chain_digest") or GENESIS_CHAIN_DIGEST)
            except Exception:
                continue
        return 0, GENESIS_CHAIN_DIGEST

    def _load_and_validate_anchors(self) -> Tuple[bool, List[Tuple[Path, int, str]], Optional[str], int]:
        anchors: List[Tuple[Path, int, str]] = []
        seen_by_seq: Dict[int, Tuple[Path, str]] = {}
        for anc_p in (self.anchor_path, self.secondary_anchor_path):
            if not anc_p.is_file():
                continue
            try:
                anc = json.loads(anc_p.read_text(encoding="utf-8"))
            except Exception as exc:
                return False, [], f"Corrupt eventlog anchor file {anc_p.name}: {exc}", 1
            if not isinstance(anc, dict):
                return False, [], f"Malformed eventlog anchor file {anc_p.name}", 1
            try:
                c_seq = int(anc.get("seq") or 0)
            except (TypeError, ValueError):
                return False, [], f"Invalid seq in eventlog anchor file {anc_p.name}", 1
            c_dig = str(anc.get("chain_digest") or "").strip().lower()
            if c_seq < 0:
                return False, [], f"Negative seq in eventlog anchor file {anc_p.name}", 1
            if c_seq > 0 and not _HEX64_RE.fullmatch(c_dig):
                return (
                    False,
                    [],
                    f"Eventlog anchor {anc_p.name} has seq={c_seq} with missing or malformed chain_digest",
                    c_seq,
                )
            if c_seq > 0:
                if c_seq in seen_by_seq and seen_by_seq[c_seq][1] != c_dig:
                    other_p = seen_by_seq[c_seq][0]
                    return (
                        False,
                        [],
                        f"Eventlog anchors disagree at seq={c_seq} ({other_p.name} vs {anc_p.name})",
                        c_seq,
                    )
                seen_by_seq[c_seq] = (anc_p, c_dig)
                anchors.append((anc_p, c_seq, c_dig))
        return True, anchors, None, 0

    def append_event(
        self,
        action: str,
        target_id: str,
        status: str,
        details: str = "",
        extend_tpm: bool = False,
        pcr_index: int = DEFAULT_TPM_PCR_INDEX,
    ) -> Dict[str, Any]:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        boot_id = get_boot_id()
        details_sha256 = hashlib.sha256(str(details or "").encode("utf-8")).hexdigest()
        lock_path = self.state_dir / ".remediation_eventlog.lock"

        with _EVENTLOG_THREAD_LOCK:
            with open(lock_path, "a+", encoding="utf-8") as lock_fh:
                if fcntl is not None:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    anc_ok, anchors, anc_err, _ = self._load_and_validate_anchors()
                    if not anc_ok:
                        raise RuntimeError(f"Eventlog anchor integrity check failed before append: {anc_err}")
                    prev_seq, prev_digest = self._read_tail_state()
                    if anchors:
                        max_anc_seq = max(a[1] for a in anchors)
                        max_anc_digest = next(a[2] for a in anchors if a[1] == max_anc_seq)
                        if not self.log_path.exists() or prev_seq < max_anc_seq:
                            raise RuntimeError(
                                f"Eventlog missing/truncated relative to anchor (anchor seq={max_anc_seq}, log tail seq={prev_seq}); refusing to overwrite anchors"
                            )
                        if prev_seq == max_anc_seq and prev_digest.lower() != max_anc_digest:
                            raise RuntimeError(
                                f"Eventlog tail digest mismatch at anchored seq={max_anc_seq}; refusing to overwrite anchors"
                            )
                        if prev_seq > max_anc_seq or len({a[1] for a in anchors}) > 1:
                            chk = self._verify_chain_with_anchors(anchors)
                            if not chk.get("intact"):
                                raise RuntimeError(
                                    f"Eventlog chain failed anchor verification before append: {chk.get('error')}"
                                )
                    seq = prev_seq + 1

                    event_measurement = hashlib.sha256(
                        _canonical_json_bytes(
                            {
                                "prev_chain_digest": prev_digest,
                                "seq": seq,
                                "timestamp": timestamp,
                                "boot_id": boot_id,
                                "action": str(action),
                                "target_id": str(target_id),
                                "status": str(status),
                                "details_sha256": details_sha256,
                            }
                        )
                    ).hexdigest()

                    tpm_extended = False
                    tpm_pcr: Optional[int] = None
                    if extend_tpm:
                        ok_ext, _ = extend_tpm_pcr_sha256(event_measurement, pcr_index=pcr_index)
                        tpm_extended = ok_ext
                        tpm_pcr = pcr_index if ok_ext else None

                    body = {
                        "seq": seq,
                        "timestamp": timestamp,
                        "boot_id": boot_id,
                        "action": str(action),
                        "target_id": str(target_id),
                        "status": str(status),
                        "details_sha256": details_sha256,
                        "tpm_measurement_sha256": event_measurement,
                        "tpm_extended": tpm_extended,
                        "tpm_pcr": tpm_pcr,
                    }
                    payload_sha256 = hashlib.sha256(_canonical_json_bytes(body)).hexdigest()
                    chain_digest = hashlib.sha256(f"{prev_digest}:{payload_sha256}".encode("utf-8")).hexdigest()

                    entry = {
                        **body,
                        "prev_chain_digest": prev_digest,
                        "payload_sha256": payload_sha256,
                        "chain_digest": chain_digest,
                        "tpm_fields_hashed": True,
                    }

                    line = json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n"
                    with open(self.log_path, "a", encoding="utf-8") as f:
                        f.write(line)
                        f.flush()
                        try:
                            os.fsync(f.fileno())
                        except OSError:
                            pass
                    if os.name != "nt":
                        try:
                            os.chmod(self.log_path, 0o600)
                        except OSError:
                            pass
                    anchor_blob = json.dumps({"seq": seq, "chain_digest": chain_digest}, separators=(",", ":"))
                    for anc_target in (self.anchor_path, self.secondary_anchor_path):
                        try:
                            anc_target.parent.mkdir(parents=True, exist_ok=True)
                            tmp_anchor = anc_target.with_name(anc_target.name + ".tmp")
                            tmp_anchor.write_text(anchor_blob, encoding="utf-8")
                            if os.name != "nt":
                                try:
                                    os.chmod(tmp_anchor, 0o600)
                                except OSError:
                                    pass
                            os.replace(tmp_anchor, anc_target)
                        except OSError:
                            pass
                    return entry
                finally:
                    if fcntl is not None:
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _verify_chain_with_anchors(self, anchors: List[Tuple[Path, int, str]]) -> Dict[str, Any]:
        anchor_seq = max((a[1] for a in anchors), default=0)
        watched_seqs = {a[1] for a in anchors}
        if not self.log_path.exists():
            if anchor_seq > 0:
                return {
                    "intact": False,
                    "entries": 0,
                    "chain_head": GENESIS_CHAIN_DIGEST,
                    "broken_at_seq": 1,
                    "error": f"Eventlog missing/deleted (anchored at seq {anchor_seq})",
                }
            return {
                "intact": True,
                "entries": 0,
                "chain_head": GENESIS_CHAIN_DIGEST,
                "broken_at_seq": None,
                "error": None,
            }

        prev_digest = GENESIS_CHAIN_DIGEST
        expected_seq = 1
        entries = 0
        observed_by_seq: Dict[int, str] = {}
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                for raw_line in f:
                    s = raw_line.strip()
                    if not s:
                        continue
                    try:
                        rec = json.loads(s)
                    except Exception as exc:
                        return {
                            "intact": False,
                            "entries": entries,
                            "chain_head": prev_digest,
                            "broken_at_seq": expected_seq,
                            "error": f"Corrupt JSON line at seq {expected_seq}: {exc}",
                        }

                    seq = rec.get("seq")
                    if seq != expected_seq:
                        return {
                            "intact": False,
                            "entries": entries,
                            "chain_head": prev_digest,
                            "broken_at_seq": expected_seq,
                            "error": f"Sequence mismatch: expected {expected_seq}, got {seq}",
                        }
                    if rec.get("prev_chain_digest") != prev_digest:
                        return {
                            "intact": False,
                            "entries": entries,
                            "chain_head": prev_digest,
                            "broken_at_seq": seq,
                            "error": f"Chain link mismatch at seq {seq}",
                        }

                    body = {
                        "seq": rec.get("seq"),
                        "timestamp": rec.get("timestamp"),
                        "boot_id": rec.get("boot_id"),
                        "action": rec.get("action"),
                        "target_id": rec.get("target_id"),
                        "status": rec.get("status"),
                        "details_sha256": rec.get("details_sha256"),
                    }
                    if rec.get("tpm_fields_hashed"):
                        if "tpm_measurement_sha256" in rec:
                            exp_meas = hashlib.sha256(
                                _canonical_json_bytes(
                                    {
                                        "prev_chain_digest": prev_digest,
                                        "seq": rec.get("seq"),
                                        "timestamp": rec.get("timestamp"),
                                        "boot_id": rec.get("boot_id"),
                                        "action": rec.get("action"),
                                        "target_id": rec.get("target_id"),
                                        "status": rec.get("status"),
                                        "details_sha256": rec.get("details_sha256"),
                                    }
                                )
                            ).hexdigest()
                            if rec.get("tpm_measurement_sha256") != exp_meas:
                                return {
                                    "intact": False,
                                    "entries": entries,
                                    "chain_head": prev_digest,
                                    "broken_at_seq": seq,
                                    "error": f"TPM measurement digest mismatch at seq {seq}",
                                }
                            body["tpm_measurement_sha256"] = rec.get("tpm_measurement_sha256")
                        body["tpm_extended"] = rec.get("tpm_extended")
                        body["tpm_pcr"] = rec.get("tpm_pcr")
                    expected_payload_sha = hashlib.sha256(_canonical_json_bytes(body)).hexdigest()
                    if rec.get("payload_sha256") != expected_payload_sha:
                        return {
                            "intact": False,
                            "entries": entries,
                            "chain_head": prev_digest,
                            "broken_at_seq": seq,
                            "error": f"Payload digest mismatch at seq {seq}",
                        }
                    expected_chain = hashlib.sha256(f"{prev_digest}:{expected_payload_sha}".encode("utf-8")).hexdigest()
                    if rec.get("chain_digest") != expected_chain:
                        return {
                            "intact": False,
                            "entries": entries,
                            "chain_head": prev_digest,
                            "broken_at_seq": seq,
                            "error": f"Chain digest mismatch at seq {seq}",
                        }

                    prev_digest = expected_chain
                    if seq in watched_seqs:
                        observed_by_seq[seq] = prev_digest
                    expected_seq += 1
                    entries += 1
        except OSError as exc:
            return {
                "intact": False,
                "entries": entries,
                "chain_head": prev_digest,
                "broken_at_seq": expected_seq,
                "error": str(exc),
            }

        for anc_p, a_seq, a_dig in anchors:
            if entries < a_seq or observed_by_seq.get(a_seq) != a_dig:
                return {
                    "intact": False,
                    "entries": entries,
                    "chain_head": prev_digest,
                    "broken_at_seq": a_seq if entries >= a_seq else entries + 1,
                    "error": f"Eventlog truncated/rewritten relative to {anc_p.name} (anchored at seq {a_seq}, found {entries})",
                }

        return {
            "intact": True,
            "entries": entries,
            "chain_head": prev_digest,
            "broken_at_seq": None,
            "error": None,
        }

    def verify_chain(self) -> Dict[str, Any]:
        anc_ok, anchors, anc_err, broken_seq = self._load_and_validate_anchors()
        if not anc_ok:
            return {
                "intact": False,
                "entries": 0,
                "chain_head": GENESIS_CHAIN_DIGEST,
                "broken_at_seq": broken_seq or 1,
                "error": anc_err,
            }
        return self._verify_chain_with_anchors(anchors)


def ensure_host_attestation_key(state_dir: Union[str, Path]) -> Tuple[str, str]:
    """
    Loads or creates the host's persistent RFC 8032 Ed25519 attestation keypair under
    `<state_dir>/keys/host_attest_ed25519.json` (`0600` owner-only).
    """
    sd = Path(state_dir)
    keys_dir = sd / "keys"
    key_file = keys_dir / "host_attest_ed25519.json"
    if key_file.is_file():
        try:
            data = json.loads(key_file.read_text(encoding="utf-8"))
            priv = str(data.get("private_seed_hex") or "").strip().lower()
            pub = str(data.get("public_key_hex") or "").strip().lower()
            if _HEX64_RE.fullmatch(priv) and _HEX64_RE.fullmatch(pub):
                return priv, pub
        except Exception:
            pass

    priv, pub = generate_ed25519_keypair()
    keys_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(keys_dir, 0o700)
        except OSError:
            pass
    key_payload = json.dumps(
        {
            "algorithm": "ed25519",
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "public_key_hex": pub,
            "private_seed_hex": priv,
        },
        indent=2,
    )
    tmp_key_path = keys_dir / f".host_attest_{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(tmp_key_path), flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as kf:
            kf.write(key_payload)
            kf.flush()
            try:
                os.fsync(kf.fileno())
            except OSError:
                pass
        if os.name != "nt":
            try:
                os.chmod(tmp_key_path, 0o600)
            except OSError:
                pass
        os.replace(tmp_key_path, key_file)
    except Exception:
        if tmp_key_path.exists():
            try:
                tmp_key_path.unlink()
            except OSError:
                pass
        raise
    return priv, pub


def generate_host_attestation(
    state_dir: Union[str, Path],
    nonce: Optional[str] = None,
    pcr_index: int = DEFAULT_TPM_PCR_INDEX,
    cbom_path: Optional[Union[str, Path]] = None,
    ak_context: Optional[str] = None,
    simulated_tpm_caps: Optional[Dict[str, Any]] = None,
    simulated_pcr_hex: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Generates an Ed25519-signed `exultia.attestation.v1` bundle binding the local
    hash-chained eventlog head, optional TPM 2.0 PCR 16 / quote, and optional CBOM
    digest to a caller-provided freshness nonce.
    """
    sd = Path(state_dir)
    priv_hex, pub_hex = ensure_host_attestation_key(sd)
    ev_verify = HashChainedEventLog(sd).verify_chain()
    tpm_caps = simulated_tpm_caps if simulated_tpm_caps is not None else probe_tpm_capabilities()

    live_pcr: Optional[str] = simulated_pcr_hex
    if live_pcr is None and tpm_caps.get("pcr_read_supported"):
        live_pcr = read_tpm_pcr_sha256(pcr_index=pcr_index)

    tpm_quote_doc: Optional[Dict[str, Any]] = None
    eff_nonce = (str(nonce).strip() if nonce else secrets.token_hex(16))
    if ak_context and tpm_caps.get("quote_supported"):
        quote_nonce_hex = hashlib.sha256(eff_nonce.encode("utf-8")).hexdigest()[:32]
        q_res = collect_tpm2_quote(ak_context=ak_context, nonce_hex=quote_nonce_hex, pcr_index=pcr_index)
        if q_res.get("ok"):
            tpm_quote_doc = q_res

    cbom_sha256: Optional[str] = None
    cbom_p = Path(cbom_path) if cbom_path else (sd / "activity_cbom.json")
    if cbom_p.is_file():
        try:
            cbom_sha256 = hashlib.sha256(cbom_p.read_bytes()).hexdigest()
        except OSError:
            cbom_sha256 = None

    pcr_clean = str(live_pcr or "").strip().lower()
    has_verified_quote = bool(
        isinstance(tpm_quote_doc, dict)
        and tpm_quote_doc.get("ok") is True
        and str(tpm_quote_doc.get("message_b64") or "").strip()
        and str(tpm_quote_doc.get("signature_b64") or "").strip()
    )
    has_hw_tpm = bool(
        tpm_caps.get("tpm_present") is True
        and _HEX64_RE.fullmatch(pcr_clean)
        and pcr_clean != ("0" * 64)
        and has_verified_quote
    )
    if has_hw_tpm:
        trust_tier = "hardware_tpm_pcr"
    else:
        trust_tier = "software_hash_chain_ed25519"

    payload = {
        "schema": "exultia.attestation.v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "nonce": eff_nonce,
        "host": platform.node(),
        "platform": platform.system(),
        "kernel_release": platform.release(),
        "boot_id": get_boot_id(),
        "trust_tier": trust_tier,
        "eventlog": ev_verify,
        "cbom_sha256": cbom_sha256,
        "tpm": {
            **tpm_caps,
            "pcr_index": pcr_index,
            "pcr_sha256": live_pcr,
            "quote": tpm_quote_doc,
        },
    }

    canonical = _canonical_json_bytes(payload)
    payload_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_bytes = sign_ed25519_message(bytes.fromhex(priv_hex), canonical)

    return {
        "schema": "exultia.attestation.v1",
        "payload": payload,
        "signature": {
            "algorithm": "ed25519",
            "public_key_hex": pub_hex,
            "signature_hex": sig_bytes.hex(),
            "payload_sha256": payload_sha256,
        },
    }


def verify_host_attestation(
    bundle: Dict[str, Any],
    expected_nonce: Optional[str] = None,
    expected_pubkey_hex: Optional[str] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Verifies an `exultia.attestation.v1` bundle's Ed25519 signature, canonical digest,
    freshness nonce, optional pinned public key, and eventlog integrity flag.
    """
    if not isinstance(bundle, dict) or bundle.get("schema") != "exultia.attestation.v1":
        return False, {"verified": False, "error": "Unsupported attestation schema"}

    payload = bundle.get("payload")
    sig_block = bundle.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig_block, dict):
        return False, {"verified": False, "error": "Missing attestation payload or signature block"}

    pub_hex = str(sig_block.get("public_key_hex") or "").strip().lower()
    sig_hex = str(sig_block.get("signature_hex") or "").strip().lower()
    claimed_sha = str(sig_block.get("payload_sha256") or "").strip().lower()

    if expected_pubkey_hex:
        exp_pk = expected_pubkey_hex.strip().lower()
        if pub_hex != exp_pk:
            return False, {"verified": False, "error": "Attestation public key mismatch"}

    if not _HEX64_RE.fullmatch(pub_hex) or not re.fullmatch(r"[0-9a-f]{128}", sig_hex):
        return False, {"verified": False, "error": "Malformed Ed25519 key or signature hex"}

    canonical = _canonical_json_bytes(payload)
    computed_sha = hashlib.sha256(canonical).hexdigest()
    if claimed_sha and claimed_sha != computed_sha:
        return False, {"verified": False, "error": "Attestation payload SHA-256 mismatch"}

    if not verify_ed25519_signature(bytes.fromhex(pub_hex), canonical, bytes.fromhex(sig_hex)):
        return False, {"verified": False, "error": "Ed25519 signature verification failed"}

    if expected_nonce is not None and str(payload.get("nonce") or "") != str(expected_nonce):
        return False, {"verified": False, "error": "Attestation freshness nonce mismatch"}

    allowed_trust_tiers = ("hardware_tpm_pcr", "software_hash_chain_ed25519")
    trust_tier = payload.get("trust_tier")
    if trust_tier not in allowed_trust_tiers:
        return False, {"verified": False, "error": f"Unsupported or untrusted trust_tier: {trust_tier!r}"}

    if trust_tier == "hardware_tpm_pcr":
        tpm_info = payload.get("tpm") or {}
        pcr_val = str(tpm_info.get("pcr_sha256") or "").strip().lower()
        if (
            tpm_info.get("tpm_present") is not True
            or not _HEX64_RE.fullmatch(pcr_val)
            or pcr_val == ("0" * 64)
        ):
            return False, {"verified": False, "error": "hardware_tpm_pcr trust tier requires tpm_present=True and non-zero 64-hex pcr_sha256"}
        q_doc = tpm_info.get("quote")
        if (
            not isinstance(q_doc, dict)
            or q_doc.get("ok") is not True
            or not str(q_doc.get("message_b64") or "").strip()
            or not str(q_doc.get("signature_b64") or "").strip()
        ):
            return False, {"verified": False, "error": "hardware_tpm_pcr trust tier requires verified TPM quote (ok=True, message_b64, signature_b64)"}

    ev_info = payload.get("eventlog") or {}
    if not ev_info.get("intact", False):
        return False, {"verified": False, "error": "Attested eventlog chain is not intact"}

    return True, {
        "verified": True,
        "schema": bundle.get("schema"),
        "trust_tier": payload.get("trust_tier"),
        "nonce": payload.get("nonce"),
        "public_key_hex": pub_hex,
        "payload_sha256": computed_sha,
        "eventlog_entries": ev_info.get("entries", 0),
        "eventlog_chain_head": ev_info.get("chain_head"),
        "tpm_present": bool((payload.get("tpm") or {}).get("tpm_present", False)),
    }
