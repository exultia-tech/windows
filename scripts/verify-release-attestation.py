#!/usr/bin/env python3
"""
Independent verifier for Exultia SLSA Build Level 2 / In-Toto DSSE release attestations.

Uses only Python stdlib + `cryptography` (or system `openssl`) — zero Exultia code imported.
Verifies:
  1. `SHA256SUMS.txt` on https://exultia.tech (or https://mirror.exultia.tech).
  2. `key_delegation.json` signature against the pinned Root Ed25519 key (`exultia-root-v1`).
  3. `exultia.provenance.json` / `exultia.exe.provenance.json` DSSEv1 PAE Ed25519 signature.
  4. Optional local binary SHA-256 comparison against the signed in-toto subject digest.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_ED25519_PUBKEY_HEX = "697387a02d023e171b2fc82d4d8b2cc2264816278caec71b191edad5fa570853"
PRIMARY_BASE = "https://exultia.tech"
MIRROR_BASE = "https://mirror.exultia.tech"
USER_AGENT = "Exultia-Release-Verify/1.0"


def fetch_bytes(urls: List[str], timeout: int = 30) -> bytes:
    last_err: Optional[Exception] = None
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    return resp.read()
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"All endpoints failed ({urls}): {last_err}")


def ed25519_verify(pub_hex: str, message: bytes, sig_bytes: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(sig_bytes, message)
        return True
    except Exception:
        return False


def resolve_trusted_keys(delegation_doc: Optional[Dict[str, Any]]) -> Dict[str, str]:
    trusted: Dict[str, str] = {f"ed25519:{ROOT_ED25519_PUBKEY_HEX[:16]}": ROOT_ED25519_PUBKEY_HEX}
    if not isinstance(delegation_doc, dict):
        return trusted

    revoked = {str(k).strip() for k in (delegation_doc.get("revokedKeyIds") or []) if str(k).strip()}
    body = {k: v for k, v in delegation_doc.items() if k not in ("delegationDigest", "rootSignature")}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    digest = "sha256:" + hashlib.sha256(canon).hexdigest()
    expected = str(delegation_doc.get("delegationDigest") or "").strip().lower()
    if digest != expected:
        raise AssertionError(f"Delegation digest mismatch: {digest} != {expected}")

    sig_str = str(delegation_doc.get("rootSignature") or "")
    if not sig_str.startswith("ed25519:"):
        raise AssertionError("Delegation missing ed25519 rootSignature")
    sig_bytes = bytes.fromhex(sig_str.split(":", 1)[1])
    msg = f"exultia-key-delegation-v1:{digest}".encode("utf-8")
    if not ed25519_verify(ROOT_ED25519_PUBKEY_HEX, msg, sig_bytes):
        raise AssertionError("Delegation failed Ed25519 root verification")

    exp_raw = str(delegation_doc.get("expiresAt") or "").strip()
    if exp_raw:
        exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > exp_dt:
            raise AssertionError(f"Delegation expired at {exp_raw}")

    now_utc = datetime.now(timezone.utc)
    for item in delegation_doc.get("delegatedKeys") or []:
        if not isinstance(item, dict):
            continue
        kid = str(item.get("keyId") or "").strip()
        pk = str(item.get("pubkeyHex") or "").strip().lower()
        roles = [str(r).strip().lower() for r in (item.get("roles") or [])]
        if not kid or kid in revoked or len(pk) != 64 or "attestation" not in roles:
            continue
        k_exp = str(item.get("expiresAt") or "").strip()
        if k_exp:
            k_dt = datetime.fromisoformat(k_exp.replace("Z", "+00:00"))
            if k_dt.tzinfo is None:
                k_dt = k_dt.replace(tzinfo=timezone.utc)
            if now_utc > k_dt:
                continue
        trusted[kid] = pk
    return trusted


def fetch_sha256sums_entry(artifact: str) -> Optional[str]:
    text = fetch_bytes([
        f"{PRIMARY_BASE}/releases/SHA256SUMS.txt",
        f"{PRIMARY_BASE}/downloads/exultia/SHA256SUMS.txt",
        f"{MIRROR_BASE}/releases/SHA256SUMS.txt",
    ]).decode("utf-8", errors="replace")
    for raw_line in text.splitlines():
        parts = raw_line.strip().split()
        if len(parts) >= 2:
            name = parts[1].lstrip("*")
            if name == artifact or name.endswith("/" + artifact):
                return parts[0].strip().lower()
    return None


def verify_artifact(artifact: str, trusted_keys: Dict[str, str], local_file: Optional[Path]) -> Dict[str, Any]:
    att_raw = fetch_bytes([
        f"{PRIMARY_BASE}/releases/{artifact}.provenance.json",
        f"{MIRROR_BASE}/releases/{artifact}.provenance.json",
    ])
    doc = json.loads(att_raw.decode("utf-8"))
    env = doc.get("dsseEnvelope") or {}
    payload_type = str(env.get("payloadType") or "")
    payload_b64 = str(env.get("payload") or "")
    sigs = env.get("signatures") or []
    if not payload_type or not payload_b64 or not sigs:
        raise AssertionError(f"{artifact}: malformed DSSE envelope")

    payload_bytes = base64.b64decode(payload_b64)
    pae = (
        f"DSSEv1 {len(payload_type.encode('utf-8'))} {payload_type} {len(payload_bytes)} ".encode("utf-8")
        + payload_bytes
    )

    verified_key = None
    for s_entry in sigs:
        if not isinstance(s_entry, dict):
            continue
        sig_bytes = base64.b64decode(str(s_entry.get("sig") or ""))
        hint_kid = str(s_entry.get("keyid") or "").strip()
        if hint_kid and hint_kid in trusted_keys:
            if ed25519_verify(trusted_keys[hint_kid], pae, sig_bytes):
                verified_key = hint_kid
                break
        for kid, pk_hex in trusted_keys.items():
            if ed25519_verify(pk_hex, pae, sig_bytes):
                verified_key = kid
                break
        if verified_key:
            break

    if not verified_key:
        raise AssertionError(f"{artifact}: DSSE signature rejected against pinned Root + delegation keys")

    stmt = json.loads(payload_bytes.decode("utf-8"))
    subjects = stmt.get("subject") or []
    expected_sha = str(((subjects[0].get("digest") or {}) if subjects else {}).get("sha256") or "").lower()
    if len(expected_sha) != 64:
        raise AssertionError(f"{artifact}: missing subject sha256 digest")

    sums_sha = fetch_sha256sums_entry(artifact)
    if not sums_sha or sums_sha != expected_sha:
        raise AssertionError(f"{artifact}: SHA256SUMS.txt digest mismatch ({sums_sha!r} != {expected_sha!r})")

    local_sha = ""
    local_matches: Optional[bool] = None
    if local_file and local_file.is_file():
        h = hashlib.sha256()
        with local_file.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1048576), b""):
                h.update(chunk)
        local_sha = h.hexdigest().lower()
        local_matches = local_sha == expected_sha

    return {
        "artifact": artifact,
        "verifiedKeyId": verified_key,
        "expectedSha256": expected_sha,
        "startedOn": ((stmt.get("predicate") or {}).get("runDetails") or {}).get("metadata", {}).get("startedOn"),
        "localSha256": local_sha or None,
        "localExactMatch": local_matches,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Exultia SLSA L2 DSSE attestations and compare local builds.")
    parser.add_argument("--platform", choices=("linux", "windows", "all"), default="all")
    parser.add_argument("--local-linux", default="")
    parser.add_argument("--local-windows", default="")
    parser.add_argument("--strict-hash-match", action="store_true", help="Fail if local rebuild SHA-256 differs from published release.")
    args = parser.parse_args()

    try:
        del_raw = fetch_bytes([
            f"{PRIMARY_BASE}/releases/key_delegation.json",
            f"{MIRROR_BASE}/releases/key_delegation.json",
        ])
        delegation_doc = json.loads(del_raw.decode("utf-8"))
    except Exception:
        delegation_doc = None

    trusted = resolve_trusted_keys(delegation_doc)
    targets = []
    if args.platform in ("linux", "all"):
        targets.append(("exultia", Path(args.local_linux) if args.local_linux else None))
    if args.platform in ("windows", "all"):
        targets.append(("exultia.exe", Path(args.local_windows) if args.local_windows else None))

    results = []
    for art, lp in targets:
        res = verify_artifact(art, trusted, lp)
        results.append(res)
        if args.strict_hash_match and not res["localExactMatch"]:
            raise AssertionError(
                f"{art}: strict hash mismatch or missing local file! local={res['localSha256']} != attested={res['expectedSha256']}"
            )

    print(json.dumps({"rootKeyHex": ROOT_ED25519_PUBKEY_HEX, "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
