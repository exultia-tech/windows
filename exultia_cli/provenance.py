# cython: annotation_typing=False
"""
Cryptographic Provenance, SLSA Build Level 2 Attestation, and Command Safety Verification.
"""

import base64
from collections import OrderedDict
try:
    import ctypes
    import ctypes.util
except Exception:
    ctypes = None  # type: ignore
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
from typing import Dict, Any, List, Optional, Tuple

from .models import KineticPatch
from .runtime_env import is_test_mode

# Pure-Python RFC 8032 Ed25519 signature verification constants (zero external deps)
_ED25519_Q = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_Q - 2, _ED25519_Q)) % _ED25519_Q
_ED25519_I = pow(2, (_ED25519_Q - 1) // 4, _ED25519_Q)


def _ed25519_xrecover(y):
    q = _ED25519_Q
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1, q - 2, q) % q
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * _ED25519_I) % q
    if x % 2 != 0:
        x = q - x
    return x


_ED25519_BY = 4 * pow(5, _ED25519_Q - 2, _ED25519_Q) % _ED25519_Q
_ED25519_BX = _ed25519_xrecover(_ED25519_BY)
_ED25519_B = (_ED25519_BX % _ED25519_Q, _ED25519_BY % _ED25519_Q, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_Q)


def _ed25519_add(P, R):
    q = _ED25519_Q
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = R
    A = ((y1 - x1) * (y2 - x2)) % q
    B = ((y1 + x1) * (y2 + x2)) % q
    C = (2 * t1 * t2 * _ED25519_D) % q
    D = (2 * z1 * z2) % q
    E = (B - A) % q
    F = (D - C) % q
    G = (D + C) % q
    H = (B + A) % q
    return ((E * F) % q, (G * H) % q, (F * G) % q, (E * H) % q)


def _ed25519_scalarmult(P, e):
    R = (0, 1, 1, 0)
    Qpt = P
    while e > 0:
        if e & 1:
            R = _ed25519_add(R, Qpt)
        Qpt = _ed25519_add(Qpt, Qpt)
        e >>= 1
    return R


def _ed25519_encode(P) -> bytes:
    q = _ED25519_Q
    x, y, z, _ = P
    zi = pow(z, q - 2, q)
    xp = (x * zi) % q
    yp = (y * zi) % q
    bits = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        bits[31] |= 0x80
    return bytes(bits)


def _ed25519_decode(s: bytes):
    q = _ED25519_Q
    if len(s) != 32:
        raise ValueError("Invalid Ed25519 point encoding length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= q:
        raise ValueError("Ed25519 y out of field bounds")
    sign = (s[31] >> 7) & 1
    x = _ed25519_xrecover(y)
    if x == 0 and sign == 1:
        raise ValueError("Non-canonical Ed25519 point encoding (x=0, sign=1)")
    if (x & 1) != sign:
        x = q - x
    if (-x * x + y * y - 1 - _ED25519_D * x * x * y * y) % q != 0:
        raise ValueError("Decoded point is not on Ed25519 curve")
    return (x, y, 1, (x * y) % q)


def generate_ed25519_keypair(seed: Optional[bytes] = None) -> Tuple[str, str]:
    """Generate an RFC 8032 Ed25519 (private_seed_hex, public_key_hex) pair."""
    raw_seed = seed if (seed is not None and len(seed) == 32) else os.urandom(32)
    h = hashlib.sha512(raw_seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub_bytes = _ed25519_encode(_ed25519_scalarmult(_ED25519_B, a))
    return (raw_seed.hex(), pub_bytes.hex())


def sign_ed25519_message(priv_seed_bytes: bytes, message: bytes) -> bytes:
    """Sign message using a 32-byte RFC 8032 Ed25519 private seed, returning 64-byte signature."""
    if len(priv_seed_bytes) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    h = hashlib.sha512(priv_seed_bytes).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub_bytes = _ed25519_encode(_ed25519_scalarmult(_ED25519_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    R_bytes = _ed25519_encode(_ed25519_scalarmult(_ED25519_B, r))
    k = int.from_bytes(hashlib.sha512(R_bytes + pub_bytes + message).digest(), "little") % _ED25519_L
    S = (r + k * a) % _ED25519_L
    return R_bytes + S.to_bytes(32, "little")


_ED25519_VERIFY_CACHE: "OrderedDict[Tuple[bytes, bytes, bytes], bool]" = OrderedDict()
_ED25519_VERIFY_CACHE_LOCK = threading.Lock()
_ED25519_VERIFY_CACHE_MAX = 32768
_ED25519_VERIFY_CACHE_EVICT_BATCH = 4096

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _CryptoEd25519PubKey
except Exception:
    _CryptoEd25519PubKey = None  # type: ignore

_OSSL_LIBCRYPTO = None
_OSSL_PKEY_CACHE: Dict[bytes, Any] = {}
_OSSL_LOCK = threading.Lock()
_OSSL_EVP_PKEY_ED25519 = 1087


def _init_openssl_ed25519():
    """
    Loads the bundled OpenSSL 3 / 1.1.1 libcrypto shared library via ctypes for native C
    Ed25519 signature verification (~100x faster than pure-Python scalar multiplication,
    with zero external Python package dependencies).
    """
    global _OSSL_LIBCRYPTO
    if _CryptoEd25519PubKey is not None or ctypes is None:
        return None
    cands: List[str] = []
    meipass = getattr(sys, "_MEIPASS", "") or ""
    if os.name == "nt":
        for d in (meipass, os.path.join(getattr(sys, "base_prefix", ""), "DLLs"), os.path.dirname(sys.executable)):
            if d:
                cands.append(os.path.join(d, "libcrypto-3-x64.dll"))
                cands.append(os.path.join(d, "libcrypto-3.dll"))
                cands.append(os.path.join(d, "libcrypto-1_1-x64.dll"))
        cands.extend(["libcrypto-3-x64.dll", "libcrypto-3.dll"])
    else:
        if meipass:
            cands.append(os.path.join(meipass, "libcrypto.so.3"))
            cands.append(os.path.join(meipass, "libcrypto.so.1.1"))
        cands.extend(["libcrypto.so.3", "libcrypto.so.1.1"])
        found = ctypes.util.find_library("crypto")
        if found:
            cands.append(found)
    for cand in cands:
        if not cand:
            continue
        try:
            lib = ctypes.CDLL(cand)
            if not (
                hasattr(lib, "EVP_PKEY_new_raw_public_key")
                and hasattr(lib, "EVP_MD_CTX_new")
                and hasattr(lib, "EVP_DigestVerifyInit")
                and hasattr(lib, "EVP_DigestVerify")
            ):
                continue
            lib.EVP_PKEY_new_raw_public_key.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
            lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
            lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
            lib.EVP_PKEY_free.restype = None
            lib.EVP_MD_CTX_new.argtypes = []
            lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
            lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_MD_CTX_free.restype = None
            lib.EVP_DigestVerifyInit.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            lib.EVP_DigestVerifyInit.restype = ctypes.c_int
            lib.EVP_DigestVerify.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
            lib.EVP_DigestVerify.restype = ctypes.c_int
            _OSSL_LIBCRYPTO = lib
            return lib
        except Exception:
            continue
    return None


_init_openssl_ed25519()


def _verify_ed25519_openssl(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> Optional[bool]:
    lib = _OSSL_LIBCRYPTO
    if lib is None:
        return None
    owns_pkey = False
    pkey = None
    try:
        with _OSSL_LOCK:
            pkey = _OSSL_PKEY_CACHE.get(pub_bytes)
            if not pkey:
                pkey = lib.EVP_PKEY_new_raw_public_key(_OSSL_EVP_PKEY_ED25519, None, pub_bytes, len(pub_bytes))
                if not pkey:
                    return False
                if len(_OSSL_PKEY_CACHE) < 64:
                    _OSSL_PKEY_CACHE[pub_bytes] = pkey
                else:
                    owns_pkey = True
        ctx = lib.EVP_MD_CTX_new()
        if not ctx:
            return None
        try:
            if lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
                return False
            return lib.EVP_DigestVerify(ctx, sig_bytes, len(sig_bytes), message, len(message)) == 1
        finally:
            lib.EVP_MD_CTX_free(ctx)
    except Exception:
        return None
    finally:
        if owns_pkey and pkey and hasattr(lib, "EVP_PKEY_free"):
            try:
                lib.EVP_PKEY_free(pkey)
            except Exception:
                pass


def verify_ed25519_signature(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature over message using 32-byte raw public key."""
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    cache_key = (pub_bytes, hashlib.sha256(message).digest(), sig_bytes)
    with _ED25519_VERIFY_CACHE_LOCK:
        cached = _ED25519_VERIFY_CACHE.get(cache_key)
        if cached is not None:
            _ED25519_VERIFY_CACHE.move_to_end(cache_key)
            return bool(cached)

    result = False
    if _CryptoEd25519PubKey is not None:
        try:
            _CryptoEd25519PubKey.from_public_bytes(pub_bytes).verify(sig_bytes, message)
            result = True
        except Exception:
            result = False
    else:
        ossl_res = _verify_ed25519_openssl(pub_bytes, message, sig_bytes)
        if ossl_res is not None:
            result = bool(ossl_res)
        else:
            try:
                A = _ed25519_decode(pub_bytes)
                R_bytes = sig_bytes[:32]
                R = _ed25519_decode(R_bytes)
                S = int.from_bytes(sig_bytes[32:], "little")
                if S < _ED25519_L:
                    k = int.from_bytes(hashlib.sha512(R_bytes + pub_bytes + message).digest(), "little") % _ED25519_L
                    lhs = _ed25519_encode(_ed25519_scalarmult(_ED25519_B, S))
                    rhs = _ed25519_encode(_ed25519_add(R, _ed25519_scalarmult(A, k)))
                    result = hmac.compare_digest(lhs, rhs)
            except Exception:
                result = False

    with _ED25519_VERIFY_CACHE_LOCK:
        if cache_key in _ED25519_VERIFY_CACHE:
            _ED25519_VERIFY_CACHE.move_to_end(cache_key)
        else:
            if len(_ED25519_VERIFY_CACHE) >= _ED25519_VERIFY_CACHE_MAX:
                for _ in range(min(_ED25519_VERIFY_CACHE_EVICT_BATCH, len(_ED25519_VERIFY_CACHE))):
                    _ED25519_VERIFY_CACHE.popitem(last=False)
        _ED25519_VERIFY_CACHE[cache_key] = result
    return result


class ProvenanceVerifier:
    """
    Validates SLSA Build Level 2 provenance attestations, canonical payload SHA-256 digests,
    Ed25519/HMAC cryptographic signatures, and command-level execution safety before
    root/SYSTEM invocation (DAEMON-CRIT-01 / BSD-01 remediation).
    """

    EXPECTED_SIGNER = "security@exultia.tech"
    NULL_DIGEST = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    DEFAULT_ED25519_PUBKEY_HEX = "697387a02d023e171b2fc82d4d8b2cc2264816278caec71b191edad5fa570853"
    DEFAULT_ED25519_ROOT_KEY_ID = "exultia-root-v1"
    _delegated_keys: Dict[str, Dict[str, Any]] = {}
    _delegated_keys_by_root: Dict[str, Dict[str, Dict[str, Any]]] = {}
    _revoked_key_ids: set[str] = set()
    _revoked_key_ids_by_root: Dict[str, set[str]] = {}
    _trusted_keys_lock = threading.Lock()
    _cli_allow_custom_pubkey: bool = False

    @classmethod
    def set_cli_allow_custom_pubkey(cls, allowed: bool) -> None:
        cls._cli_allow_custom_pubkey = bool(allowed)

    @classmethod
    def allows_custom_pubkey(cls) -> bool:
        """
        Implicit EXULTIA_PROVENANCE_PUBKEY overrides are rejected in normal production runs
        to protect the compiled-in trust root (H1); allowed only in test mode, explicit CLI
        opt-in, or unfrozen EXULTIA_ALLOW_CUSTOM_PUBKEY=1.
        """
        return bool(
            is_test_mode()
            or cls._cli_allow_custom_pubkey
            or (
                not getattr(sys, "frozen", False)
                and os.environ.get("EXULTIA_ALLOW_CUSTOM_PUBKEY") == "1"
            )
        )

    @classmethod
    def reset_delegated_keys(cls) -> None:
        with cls._trusted_keys_lock:
            cls._delegated_keys.clear()
            cls._delegated_keys_by_root.clear()
            cls._revoked_key_ids.clear()
            cls._revoked_key_ids_by_root.clear()

    @classmethod
    def load_trusted_keys_state(
        cls,
        state_path: Path,
        *,
        now_utc: Optional[datetime] = None,
    ) -> None:
        if not state_path or not state_path.is_file():
            return
        try:
            raw = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, dict):
            return
        ref_now = now_utc or datetime.now(timezone.utc)
        revoked = {
            str(kid).strip()
            for kid in (raw.get("revokedKeyIds") or [])
            if str(kid or "").strip()
        }
        # Always honor revocations even if the delegation document is expired or unsigned.
        if revoked:
            with cls._trusted_keys_lock:
                cls._revoked_key_ids.update(revoked)
                for pk_rm in [k for k, v in cls._delegated_keys.items() if str(v.get("keyId") or "").strip() in revoked]:
                    cls._delegated_keys.pop(pk_rm, None)

        top_exp_raw = str(raw.get("expiresAt") or "").strip()
        if top_exp_raw:
            try:
                top_exp_dt = datetime.fromisoformat(top_exp_raw.replace("Z", "+00:00"))
                if top_exp_dt.tzinfo is None:
                    top_exp_dt = top_exp_dt.replace(tzinfo=timezone.utc)
                if ref_now > top_exp_dt:
                    return
            except Exception:
                return
        else:
            top_exp_dt = None

        active_root = cls.DEFAULT_ED25519_PUBKEY_HEX
        env_pk = (os.environ.get("EXULTIA_PROVENANCE_PUBKEY") or "").strip().lower()
        if cls.allows_custom_pubkey() and re.fullmatch(r"[0-9a-f]{64}", env_pk):
            active_root = env_pk

        delegated_source = raw.get("delegatedKeys") or []
        signed_kd = raw.get("signedKeyDelegation")
        if isinstance(signed_kd, dict):
            kd_ok, _kd_msg, kd_info = cls._validate_key_delegation(
                {"keyDelegation": signed_kd},
                explicit_pubkey_hex=active_root,
                now_utc=ref_now,
            )
            if not kd_ok or kd_info is None:
                return
            if kd_info["revoked"]:
                revoked.update(kd_info["revoked"])
                with cls._trusted_keys_lock:
                    cls._revoked_key_ids.update(revoked)
            delegated_source = kd_info["delegated_list"]
        elif "rootSignature" in raw:
            kd_candidate = {k: v for k, v in raw.items() if k not in ("updatedAt", "rootPubkeyHex")}
            kd_ok, _kd_msg, kd_info = cls._validate_key_delegation(
                {"keyDelegation": kd_candidate},
                explicit_pubkey_hex=active_root,
                now_utc=ref_now,
            )
            if not kd_ok or kd_info is None:
                return
            if kd_info["revoked"]:
                revoked.update(kd_info["revoked"])
                with cls._trusted_keys_lock:
                    cls._revoked_key_ids.update(revoked)
            delegated_source = kd_info["delegated_list"]
        elif getattr(sys, "frozen", False) or not is_test_mode():
            # Refuse unsigned delegatedKeys outside test mode (revocations above were still applied).
            return

        delegated: Dict[str, Dict[str, Any]] = {}
        for item in delegated_source:
            if not isinstance(item, dict):
                continue
            kid = str(item.get("keyId") or "").strip()
            pk = str(item.get("pubkeyHex") or "").strip().lower()
            exp_raw = str(item.get("expiresAt") or "").strip()
            if not kid or kid in revoked or not re.fullmatch(r"[0-9a-f]{64}", pk) or not exp_raw:
                continue
            try:
                exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if top_exp_dt is not None and exp_dt > top_exp_dt:
                    exp_dt = top_exp_dt
                    exp_raw = top_exp_raw
                if ref_now > exp_dt:
                    continue
            except Exception:
                continue
            roles = {str(r).strip().lower() for r in (item.get("roles") or ["manifest", "feed", "patch", "attestation"])}
            delegated[pk] = {"keyId": kid, "pubkeyHex": pk, "expiresAt": exp_raw, "roles": roles}
        with cls._trusted_keys_lock:
            cls._revoked_key_ids.update(revoked)
            cls._delegated_keys.clear()
            cls._delegated_keys.update(delegated)
            cls._delegated_keys_by_root[active_root] = dict(delegated)

    @classmethod
    def _validate_key_delegation(
        cls,
        manifest: Dict[str, Any],
        *,
        state_path: Optional[Path] = None,
        explicit_pubkey_hex: Optional[str] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        kd = manifest.get("keyDelegation")
        if kd is None:
            return (True, "NO_KEY_DELEGATION", None)
        if not isinstance(kd, dict):
            return (False, "KEY_DELEGATION_MALFORMED", None)
        if str(kd.get("schemaVersion") or "") != "exultia-key-delegation-v1":
            return (False, f"KEY_DELEGATION_UNSUPPORTED_SCHEMA:{kd.get('schemaVersion')}", None)
        exp_raw = str(kd.get("expiresAt") or "").strip()
        gen_raw = str(kd.get("generatedAt") or "").strip()
        if not exp_raw or not gen_raw:
            return (False, "KEY_DELEGATION_MISSING_TIMESTAMPS", None)
        ref_now = now_utc or datetime.now(timezone.utc)
        try:
            exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        except Exception:
            return (False, f"KEY_DELEGATION_INVALID_EXPIRY:{exp_raw}", None)
        if ref_now > exp_dt:
            return (False, f"KEY_DELEGATION_EXPIRED:{exp_raw}", None)

        body_obj = {k: v for k, v in kd.items() if k not in ("delegationDigest", "rootSignature")}
        computed = "sha256:" + hashlib.sha256(
            json.dumps(body_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        claimed = str(kd.get("delegationDigest") or "").strip().lower()
        if not hmac.compare_digest(claimed, computed.lower()):
            return (False, f"KEY_DELEGATION_DIGEST_MISMATCH:{claimed}!={computed}", None)

        root_sig = str(kd.get("rootSignature") or "").strip()
        if not root_sig.lower().startswith("ed25519:"):
            return (False, "KEY_DELEGATION_MISSING_ROOT_SIGNATURE", None)
        root_hex_sig = root_sig.split(":", 1)[1].strip().lower()
        if not re.fullmatch(r"[0-9a-f]{128}", root_hex_sig):
            return (False, "KEY_DELEGATION_MALFORMED_ROOT_SIGNATURE", None)

        norm_explicit = ""
        if explicit_pubkey_hex and re.fullmatch(r"[0-9a-f]{64}", explicit_pubkey_hex.strip().lower()):
            norm_explicit = explicit_pubkey_hex.strip().lower()
        root_pub = cls.DEFAULT_ED25519_PUBKEY_HEX
        if norm_explicit:
            root_pub = norm_explicit
        elif cls.allows_custom_pubkey() and (os.environ.get("EXULTIA_PROVENANCE_PUBKEY") or "").strip():
            cand = os.environ["EXULTIA_PROVENANCE_PUBKEY"].strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", cand):
                root_pub = cand
        is_non_default_explicit = bool(norm_explicit and norm_explicit != cls.DEFAULT_ED25519_PUBKEY_HEX)

        msg = f"exultia-key-delegation-v1:{computed.lower()}".encode("utf-8")
        if not verify_ed25519_signature(bytes.fromhex(root_pub), msg, bytes.fromhex(root_hex_sig)):
            return (False, "KEY_DELEGATION_ROOT_SIGNATURE_INVALID", None)

        with cls._trusted_keys_lock:
            if is_non_default_explicit:
                revoked = set(cls._revoked_key_ids_by_root.get(root_pub, set()))
            else:
                revoked = set(cls._revoked_key_ids) | set(cls._revoked_key_ids_by_root.get(root_pub, set()))
        revoked.update(
            str(kid).strip()
            for kid in (kd.get("revokedKeyIds") or [])
            if str(kid or "").strip()
        )
        if state_path is not None:
            _tf_read = state_path.parent / "trusted_keys.json"
            if _tf_read.is_file():
                try:
                    prev_raw = json.loads(_tf_read.read_text(encoding="utf-8"))
                    if isinstance(prev_raw, dict):
                        prev_root = str(prev_raw.get("rootPubkeyHex") or "").strip().lower()
                        if (not is_non_default_explicit) or (prev_root == root_pub):
                            revoked.update(
                                str(x).strip()
                                for x in (prev_raw.get("revokedKeyIds") or [])
                                if str(x or "").strip()
                            )
                except Exception:
                    pass

        delegated_map: Dict[str, Dict[str, Any]] = {}
        delegated_list: List[Dict[str, Any]] = []
        for entry in (kd.get("delegatedKeys") or []):
            if not isinstance(entry, dict):
                return (False, "KEY_DELEGATION_INVALID_KEY_ENTRY", None)
            kid = str(entry.get("keyId") or "").strip()
            pk = str(entry.get("pubkeyHex") or "").strip().lower()
            k_exp_raw = str(entry.get("expiresAt") or exp_raw).strip()
            if not kid or not re.fullmatch(r"[0-9a-f]{64}", pk):
                return (False, f"KEY_DELEGATION_BAD_KEY:{kid}", None)
            try:
                k_exp_dt = datetime.fromisoformat(k_exp_raw.replace("Z", "+00:00"))
                if k_exp_dt.tzinfo is None:
                    k_exp_dt = k_exp_dt.replace(tzinfo=timezone.utc)
            except Exception:
                return (False, f"KEY_DELEGATION_INVALID_KEY_EXPIRY:{kid}", None)
            if k_exp_dt > exp_dt:
                k_exp_dt = exp_dt
                k_exp_raw = exp_raw
            if kid in revoked or ref_now > k_exp_dt:
                continue
            roles = [str(r).strip().lower() for r in (entry.get("roles") or ["manifest", "feed", "patch", "attestation"])]
            rec = {"keyId": kid, "pubkeyHex": pk, "expiresAt": k_exp_raw, "roles": roles}
            delegated_list.append(rec)
            delegated_map[pk] = {**rec, "roles": set(roles)}

        info: Dict[str, Any] = {
            "root_pub": root_pub,
            "is_non_default_explicit": is_non_default_explicit,
            "kd": kd,
            "gen_raw": gen_raw,
            "exp_raw": exp_raw,
            "delegation_digest": claimed,
            "root_signature": root_sig,
            "revoked": revoked,
            "delegated_map": delegated_map,
            "delegated_list": delegated_list,
        }
        return (True, f"Verified key delegation ({len(delegated_list)} active key(s))", info)

    @classmethod
    def _apply_validated_key_delegation(
        cls,
        kd_info: Dict[str, Any],
        *,
        state_path: Optional[Path] = None,
        persist: bool = True,
        apply_global: bool = True,
    ) -> None:
        root_pub = kd_info["root_pub"]
        is_non_default_explicit = bool(kd_info["is_non_default_explicit"])
        revoked = set(kd_info["revoked"])
        delegated_map = kd_info["delegated_map"]
        delegated_list = kd_info["delegated_list"]

        if apply_global:
            with cls._trusted_keys_lock:
                cls._revoked_key_ids_by_root.setdefault(root_pub, set()).update(revoked)
                cls._delegated_keys_by_root[root_pub] = dict(delegated_map)
                if not is_non_default_explicit:
                    cls._revoked_key_ids.update(revoked)
                    cls._delegated_keys.clear()
                    cls._delegated_keys.update(delegated_map)

        trusted_file = (state_path.parent / "trusted_keys.json") if (state_path is not None and persist) else None
        if trusted_file is not None:
            if is_non_default_explicit and getattr(sys, "frozen", False) and not cls.allows_custom_pubkey():
                return
            if is_non_default_explicit and trusted_file.is_file():
                try:
                    prev_raw = json.loads(trusted_file.read_text(encoding="utf-8"))
                    prev_root = str(prev_raw.get("rootPubkeyHex") or "").strip().lower() if isinstance(prev_raw, dict) else ""
                    if prev_root in ("", cls.DEFAULT_ED25519_PUBKEY_HEX):
                        return
                except Exception:
                    return
            trusted_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_tk: Optional[Path] = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=str(trusted_file.parent),
                    prefix=".trusted_keys.",
                    suffix=".tmp",
                    delete=False,
                ) as tf:
                    tmp_tk = Path(tf.name)
                    tf.write(
                        json.dumps(
                            {
                                "schemaVersion": "exultia-key-delegation-v1",
                                "rootPubkeyHex": root_pub,
                                "updatedAt": kd_info["gen_raw"],
                                "expiresAt": kd_info["exp_raw"],
                                "delegationDigest": kd_info["delegation_digest"],
                                "rootSignature": kd_info["root_signature"],
                                "revokedKeyIds": sorted(revoked),
                                "delegatedKeys": delegated_list,
                                "signedKeyDelegation": kd_info["kd"],
                            },
                            separators=(",", ":"),
                        )
                    )
                    tf.flush()
                    os.fsync(tf.fileno())
                os.replace(tmp_tk, trusted_file)
            except Exception:
                if tmp_tk and tmp_tk.exists():
                    try:
                        tmp_tk.unlink()
                    except Exception:
                        pass
                raise

    @classmethod
    def verify_and_apply_key_delegation(
        cls,
        manifest: Dict[str, Any],
        *,
        state_path: Optional[Path] = None,
        explicit_pubkey_hex: Optional[str] = None,
        now_utc: Optional[datetime] = None,
        persist: bool = True,
        apply_global: bool = True,
    ) -> Tuple[bool, str]:
        ok, msg, kd_info = cls._validate_key_delegation(
            manifest,
            state_path=state_path,
            explicit_pubkey_hex=explicit_pubkey_hex,
            now_utc=now_utc,
        )
        if not ok or kd_info is None:
            return (ok, msg)
        if apply_global or persist:
            cls._apply_validated_key_delegation(
                kd_info,
                state_path=state_path,
                persist=persist,
                apply_global=apply_global,
            )
        return (True, msg)

    @classmethod
    def _resolve_trusted_pubkeys(
        cls,
        *,
        role: str = "patch",
        key_id: Optional[str] = None,
        explicit_pubkey_hex: Optional[str] = None,
        candidate_delegated: Optional[Dict[str, Dict[str, Any]]] = None,
        candidate_revoked: Optional[set[str]] = None,
    ) -> Tuple[List[str], Optional[str]]:
        clean_kid = str(key_id or "").strip()
        if explicit_pubkey_hex:
            norm_exp = explicit_pubkey_hex.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", norm_exp):
                return ([], "Invalid Ed25519 provenance public key configuration")
            keys = [norm_exp]
            is_non_default_explicit = norm_exp != cls.DEFAULT_ED25519_PUBKEY_HEX
            with cls._trusted_keys_lock:
                scoped_revoked = set(cls._revoked_key_ids_by_root.get(norm_exp, set()))
                if not is_non_default_explicit:
                    scoped_revoked |= set(cls._revoked_key_ids)
                if candidate_revoked:
                    scoped_revoked |= set(candidate_revoked)
                if clean_kid and clean_kid in scoped_revoked:
                    return ([], f"Provenance signing key revoked: {clean_kid}")
                revoked_snap = scoped_revoked
                if candidate_delegated is not None:
                    delegated_snap = [dict(v) for v in candidate_delegated.values()]
                else:
                    delegated_snap = [dict(v) for v in cls._delegated_keys_by_root.get(norm_exp, {}).values()]
                    if not is_non_default_explicit and not delegated_snap:
                        delegated_snap = [dict(v) for v in cls._delegated_keys.values()]
            root_key_ids = {f"ed25519:{norm_exp[:16]}"}
            if not is_non_default_explicit:
                root_key_ids.add(cls.DEFAULT_ED25519_ROOT_KEY_ID)
        else:
            with cls._trusted_keys_lock:
                revoked_snap = set(cls._revoked_key_ids)
                if candidate_revoked:
                    revoked_snap |= set(candidate_revoked)
                if clean_kid and clean_kid in revoked_snap:
                    return ([], f"Provenance signing key revoked: {clean_kid}")
                if candidate_delegated is not None:
                    delegated_snap = [dict(v) for v in candidate_delegated.values()]
                else:
                    delegated_snap = [dict(v) for v in cls._delegated_keys.values()]

            env_pk = (os.environ.get("EXULTIA_PROVENANCE_PUBKEY") or "").strip().lower()
            if cls.allows_custom_pubkey() and env_pk:
                if not re.fullmatch(r"[0-9a-f]{64}", env_pk):
                    return ([], "Invalid Ed25519 provenance public key configuration")
                keys = [env_pk]
            else:
                keys = [cls.DEFAULT_ED25519_PUBKEY_HEX]
            root_key_ids = {
                cls.DEFAULT_ED25519_ROOT_KEY_ID,
                f"ed25519:{cls.DEFAULT_ED25519_PUBKEY_HEX[:16]}",
                f"ed25519:{keys[0][:16]}",
            }

        now_dt = datetime.now(timezone.utc)
        for d in delegated_snap:
            if str(d.get("keyId") or "").strip() in revoked_snap:
                continue
            roles = d.get("roles") or set()
            if role not in roles and "*" not in roles:
                continue
            if clean_kid and clean_kid not in root_key_ids and d.get("keyId") != clean_kid:
                continue
            try:
                exp_dt = datetime.fromisoformat(str(d.get("expiresAt") or "").replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt > exp_dt:
                    continue
            except Exception:
                continue
            pk = str(d.get("pubkeyHex") or "").lower()
            if pk and pk not in keys:
                keys.append(pk)
        return (keys, None)

    # Destructive / arbitrary RCE patterns forbidden in any feed remediation command
    FORBIDDEN_COMMAND_PATTERNS = [
        re.compile(r"rm\s+-rf\s+/(?:\s|$|\*)"),
        re.compile(r"mkfs\.[a-z0-9]+", re.IGNORECASE),
        re.compile(r"dd\s+if=.*of=/dev/(?:sd|nvme|vd|xvd|hd)", re.IGNORECASE),
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        re.compile(r"(?:curl|wget|fetch)\s+[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.IGNORECASE),
        re.compile(r"/dev/(?:tcp|udp)/[0-9a-zA-Z._-]+/\d+", re.IGNORECASE),
        re.compile(r"\b(?:nc|ncat|netcat|socat)\b[^;\n|&]*\s+(?:-e|EXEC:)", re.IGNORECASE),
        re.compile(r"\bbase64\s+(?:-d|--decode)[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE),
        re.compile(r">\s*/dev/(?:sd|nvme|vd|xvd)[a-z0-9]*", re.IGNORECASE),
        re.compile(r"chmod\s+-R\s+777\s+/(?:\s|$)"),
        re.compile(r"\b(?:python[23]?|perl|ruby|node)\s+(?:-c|-e)\b", re.IGNORECASE),
        re.compile(r"\bphp\s+-r\b", re.IGNORECASE),
        re.compile(r"authorized_keys", re.IGNORECASE),
        re.compile(r"/etc/(?:sudoers(?!\.d(?:/99-exultia-[a-z0-9._-]+|\s|$|;|&|\|))|shadow|ld\.so\.preload)\b", re.IGNORECASE),
        re.compile(r"NOPASSWD\s*:\s*ALL", re.IGNORECASE),
        re.compile(r"\b(?:pfctl|iptables|ip6tables)\s+-F\b", re.IGNORECASE),
    ]

    ALLOWED_PRIMITIVE_TYPES = frozenset({
        "package.ensure_version",
        "app_package.ensure_version",
        "proxy.install_guard",
        "file.install_dropin",
        "file.disable_service_entries",
        "service.reload",
        "sysctl.ensure",
        "firewall.ensure_rule",
        "registry.ensure_value",
        "kernel.verify_running_version",
    })

    @staticmethod
    def compute_canonical_digest(patch: KineticPatch, version: int = 2) -> str:
        """
        Computes a deterministic SHA-256 digest over the canonical remediation payload.
        Digest v2 (`version=2`, default) covers all executable remediation fields including
        `distro_commands`, `requires_reboot`, `package_name`, `version_before`, `version_target`,
        `package_manager`, `expected_outcome_state`, `expression_rule_id`, `affected_packages`,
        `affected_distros`, and `target_env` (`V253-01` remediation).
        """
        hm = patch.hot_mitigation
        pu = patch.package_upgrade
        if int(version) == 1:
            canonical_obj: Dict[str, Any] = {
                "id": str(patch.id or ""),
                "cve_id": str(patch.cve_id or ""),
                "commands": list(hm.commands or []) if hm else [],
                "primitives": list(getattr(patch, "primitives", None) or []),
                "upgrade_command": str(pu.upgrade_command or "") if pu else "",
                "verification_command": str(hm.verification_command or "") if hm else "",
                "rollback_command": str(hm.rollback_command or "") if hm else "",
            }
        else:
            raw_distro_cmds = getattr(pu, "distro_commands", None) if pu else None
            distro_cmds = (
                {str(k): str(v) for k, v in sorted(raw_distro_cmds.items()) if isinstance(v, str)}
                if isinstance(raw_distro_cmds, dict)
                else {}
            )
            canonical_obj = {
                "digestVersion": 2,
                "id": str(patch.id or ""),
                "cve_id": str(patch.cve_id or ""),
                "expression_rule_id": str(getattr(patch, "expression_rule_id", "") or ""),
                "expected_outcome_state": str(getattr(patch, "expected_outcome_state", "") or ""),
                "affected_packages": [str(x) for x in (getattr(patch, "affected_packages", None) or [])],
                "affected_distros": [str(x) for x in (getattr(patch, "affected_distros", None) or [])],
                "commands": list(hm.commands or []) if hm else [],
                "primitives": list(getattr(patch, "primitives", None) or []),
                "package_name": str(getattr(pu, "package_name", "") or "") if pu else "",
                "version_before": str(getattr(pu, "version_before", "") or "") if pu else "",
                "version_target": str(getattr(pu, "version_target", "") or "") if pu else "",
                "package_manager": str(getattr(pu, "package_manager", "apt") or "apt") if pu else "apt",
                "requires_reboot": bool(getattr(pu, "requires_reboot", False)) if pu else False,
                "upgrade_command": str(pu.upgrade_command or "") if pu else "",
                "distro_commands": distro_cmds,
                "verification_command": str(hm.verification_command or "") if hm else "",
                "rollback_command": str(hm.rollback_command or "") if hm else "",
                "target_env": str(getattr(getattr(patch, "provenance", None), "target_env", "") or ""),
            }
        serialized = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return "sha256:" + hashlib.sha256(serialized).hexdigest()

    @classmethod
    def sign_patch_ed25519(cls, patch: KineticPatch, priv_seed_hex: str) -> str:
        """Sign a patch canonical Digest v2 using a 64-hex RFC 8032 Ed25519 private seed."""
        digest = cls.compute_canonical_digest(patch, version=2).lower()
        msg = f"exultia-provenance-v2:{digest}".encode("utf-8")
        sig = sign_ed25519_message(bytes.fromhex(priv_seed_hex.strip()), msg)
        return f"ed25519:{sig.hex()}"

    @classmethod
    def sign_patch_hmac(cls, patch: KineticPatch, hmac_key: str) -> str:
        """Sign a patch canonical Digest v2 using a caller-supplied HMAC-SHA256 key."""
        digest = cls.compute_canonical_digest(patch, version=2)
        msg = f"exultia-provenance-v2:{digest}".encode("utf-8")
        mac = hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return f"hmac-sha256:{mac}"

    @classmethod
    def verify_signature(
        cls,
        digest: str,
        signature: str,
        hmac_key: Optional[str] = None,
        *,
        domain_prefix: str = "exultia-provenance-v1",
        role: str = "patch",
        key_id: Optional[str] = None,
        explicit_pubkey_hex: Optional[str] = None,
        candidate_delegated: Optional[Dict[str, Dict[str, Any]]] = None,
        candidate_revoked: Optional[set[str]] = None,
    ) -> Tuple[bool, str]:
        """Verify Ed25519 (pinned Root + non-revoked delegated keys) or HMAC-SHA256 provenance signature."""
        sig_str = (signature or "").strip()
        if not sig_str or ":" not in sig_str:
            return (False, "Missing cryptographic provenance signature (fail-closed)")

        scheme, hex_sig = sig_str.split(":", 1)
        scheme = scheme.strip().lower()
        hex_sig = hex_sig.strip().lower()
        msg = f"{domain_prefix}:{digest.lower()}".encode("utf-8")

        if scheme == "ed25519":
            if not re.fullmatch(r"[0-9a-f]{128}", hex_sig):
                return (False, "Malformed Ed25519 provenance signature")
            pub_keys, err_msg = cls._resolve_trusted_pubkeys(
                role=role,
                key_id=key_id,
                explicit_pubkey_hex=explicit_pubkey_hex,
                candidate_delegated=candidate_delegated,
                candidate_revoked=candidate_revoked,
            )
            if err_msg or not pub_keys:
                return (False, err_msg or "Invalid Ed25519 provenance public key configuration")
            sig_b = bytes.fromhex(hex_sig)
            for pub_hex in pub_keys:
                if verify_ed25519_signature(bytes.fromhex(pub_hex), msg, sig_b):
                    return (True, "Ed25519 attestation verified")
            return (False, "Ed25519 cryptographic signature verification failed")

        if scheme in ("hmac", "hmac-sha256"):
            if explicit_pubkey_hex:
                return (False, "HMAC signature rejected when explicit Ed25519 public key pinning is required")
            if getattr(sys, "frozen", False) and not cls.allows_custom_pubkey():
                return (False, "HMAC provenance signatures are disabled in official frozen binaries")
            resolved_hmac_key = (hmac_key or os.environ.get("EXULTIA_PROVENANCE_HMAC_KEY") or "").strip()
            if not resolved_hmac_key:
                return (False, "HMAC signature rejected because EXULTIA_PROVENANCE_HMAC_KEY is not configured")
            if not re.fullmatch(r"[0-9a-f]{64}", hex_sig):
                return (False, "Malformed HMAC-SHA256 provenance signature")
            expected_mac = hmac.new(resolved_hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected_mac, hex_sig):
                return (True, "HMAC-SHA256 private feed attestation verified")
            return (False, "HMAC-SHA256 provenance signature mismatch")

        return (False, f"Unsupported provenance signature scheme: {scheme}")

    @classmethod
    def verify_command_safety(cls, patch: KineticPatch) -> Tuple[bool, str]:
        """
        Inspects all executable command strings in the patch to block arbitrary pipe-to-shell,
        reverse shell, or destructive wiper commands injected via untrusted feeds.
        """
        candidate_cmds: List[str] = []
        if patch.hot_mitigation:
            candidate_cmds.extend(patch.hot_mitigation.commands or [])
            if patch.hot_mitigation.verification_command:
                candidate_cmds.append(patch.hot_mitigation.verification_command)
            if patch.hot_mitigation.rollback_command:
                candidate_cmds.append(patch.hot_mitigation.rollback_command)
        if patch.package_upgrade:
            if patch.package_upgrade.upgrade_command:
                candidate_cmds.append(patch.package_upgrade.upgrade_command)
            distro_cmds = getattr(patch.package_upgrade, "distro_commands", None)
            if isinstance(distro_cmds, dict):
                for _distro_key, _dcmd in distro_cmds.items():
                    if isinstance(_dcmd, str) and _dcmd.strip():
                        candidate_cmds.append(_dcmd)

        for cmd in candidate_cmds:
            for pattern in cls.FORBIDDEN_COMMAND_PATTERNS:
                if pattern.search(cmd):
                    return (
                        False,
                        f"Blocked unsafe/prohibited shell construct in patch {patch.cve_id}: matched '{pattern.pattern}'",
                    )

        for prim in getattr(patch, "primitives", None) or []:
            if not isinstance(prim, dict):
                return (False, f"Malformed primitive entry in patch {patch.cve_id}")
            ptype = str(prim.get("type") or "").strip()
            if ptype not in cls.ALLOWED_PRIMITIVE_TYPES:
                return (False, f"Disallowed primitive type '{ptype}' in patch {patch.cve_id}")
            params = prim.get("params")
            if params is not None and not isinstance(params, dict):
                return (False, f"Malformed primitive params in patch {patch.cve_id}")
            params_serialized = json.dumps(params or {}, sort_keys=True, ensure_ascii=False)
            for pattern in cls.FORBIDDEN_COMMAND_PATTERNS:
                if pattern.search(params_serialized):
                    return (
                        False,
                        f"Blocked unsafe primitive param in patch {patch.cve_id}: matched '{pattern.pattern}'",
                    )
            for path_key in ("path", "dropin_path", "persist_file", "target"):
                pval = str((params or {}).get(path_key) or "")
                if ".." in pval.split("/") or ".." in pval.split("\\"):
                    return (False, f"Path traversal rejected in primitive {ptype}.{path_key}: {pval}")
        return (True, "Command safety policy verified")

    @classmethod
    def verify_patch(cls, patch: KineticPatch) -> Tuple[bool, str]:
        """
        Verifies that the patch's SLSA Build Level >= 2 provenance, canonical SHA-256 digest match,
        Ed25519/HMAC cryptographic signature, and command/primitive safety policy are valid prior to
        staging or root execution. Fails closed on unsigned or tampered payloads.
        """
        if patch.provenance.slsa_level < 2:
            return (False, f"Insufficient SLSA level: {patch.provenance.slsa_level} (requires >= 2)")

        if cls.EXPECTED_SIGNER not in (patch.provenance.signed_by or ""):
            return (False, f"Untrusted signer identity: {patch.provenance.signed_by}")

        digest = (patch.provenance.cosign_digest or "").strip().lower()
        if not digest.startswith("sha256:"):
            return (False, f"Malformed cryptographic digest prefix: {digest}")

        hex_part = digest.split(":", 1)[-1]
        if len(hex_part) != 64 or not re.fullmatch(r"[0-9a-f]{64}", hex_part):
            return (False, f"Malformed cryptographic SHA-256 hex digest: {digest}")

        if digest == cls.NULL_DIGEST:
            return (False, "Rejected uninitialized all-zero cryptographic digest (sha256:0000...)")

        canonical_digest = cls.compute_canonical_digest(patch, version=2)
        if not hmac.compare_digest(digest, canonical_digest):
            return (
                False,
                f"Canonical digest mismatch for {patch.cve_id}: claimed {digest} != computed {canonical_digest}",
            )

        patch_kd = getattr(patch.provenance, "key_delegation", None)
        patch_kd_info: Optional[Dict[str, Any]] = None
        if isinstance(patch_kd, dict):
            kd_ok, kd_msg, patch_kd_info = cls._validate_key_delegation({"keyDelegation": patch_kd})
            if not kd_ok:
                return (False, f"Patch keyDelegation verification failed: {kd_msg}")

        sig_ok, sig_msg = cls.verify_signature(
            digest,
            getattr(patch.provenance, "signature", ""),
            domain_prefix="exultia-provenance-v2",
            role="patch",
            key_id=getattr(patch.provenance, "key_id", None) or None,
            candidate_delegated=patch_kd_info["delegated_map"] if patch_kd_info else None,
            candidate_revoked=patch_kd_info["revoked"] if patch_kd_info else None,
        )
        if not sig_ok:
            return (False, sig_msg)

        # Verify command safety invariants against arbitrary RCE/wiper patterns
        safe_ok, safe_msg = cls.verify_command_safety(patch)
        if not safe_ok:
            return (False, safe_msg)

        if patch_kd_info is not None:
            cls._apply_validated_key_delegation(patch_kd_info, persist=False, apply_global=True)

        return (True, f"Verified SLSA Build Level 2 & Cryptographic Provenance ({patch.provenance.signed_by}, {sig_msg})")

    @classmethod
    def verify_dsse_attestation(
        cls,
        attestation_doc: Dict[str, Any],
        artifact_path: Optional[str] = None,
        pubkey_hex: Optional[str] = None,
        expected_artifact_name: Optional[str] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Cryptographically verifies an In-Toto SLSA v1.0 DSSE envelope signed with Ed25519
        (RFC 8032 + DSSE PAE) and optionally confirms an on-disk file's SHA-256 matches
        the attested statement subject digest.
        """
        env = attestation_doc.get("dsseEnvelope") if isinstance(attestation_doc, dict) else None
        if not isinstance(env, dict):
            return (False, {"error": "Missing dsseEnvelope object in attestation document"})

        payload_type = str(env.get("payloadType") or "")
        payload_b64 = str(env.get("payload") or "")
        signatures = env.get("signatures") or []
        if not payload_type or not payload_b64 or not signatures:
            return (False, {"error": "Incomplete DSSE envelope (missing payloadType, payload, or signatures)"})

        try:
            payload_bytes = base64.b64decode(payload_b64)
            statement = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            return (False, {"error": f"Failed decoding DSSE payload: {exc}"})

        has_key_delegation = isinstance(attestation_doc, dict) and isinstance(attestation_doc.get("keyDelegation"), dict)
        att_kd_info: Optional[Dict[str, Any]] = None
        if has_key_delegation:
            kd_ok, kd_msg, att_kd_info = cls._validate_key_delegation(
                attestation_doc,
                explicit_pubkey_hex=pubkey_hex,
            )
            if not kd_ok:
                return (False, {"error": f"Attestation keyDelegation verification failed: {kd_msg}"})

        cand_del = att_kd_info["delegated_map"] if att_kd_info else None
        cand_rev = att_kd_info["revoked"] if att_kd_info else None

        # DSSE PAE: "DSSEv1 " + len(type_bytes) + " " + type + " " + len(body) + " " + body
        pae_prefix = f"DSSEv1 {len(payload_type.encode('utf-8'))} {payload_type} {len(payload_bytes)} ".encode("utf-8")
        pae_bytes = pae_prefix + payload_bytes

        sig_valid = False
        matched_keyid = None
        resolved_pub: Optional[str] = None
        last_pub_err: Optional[str] = None
        for sig_entry in signatures:
            if not isinstance(sig_entry, dict):
                continue
            raw_sig_b64 = str(sig_entry.get("sig") or "")
            try:
                sig_bytes = base64.b64decode(raw_sig_b64)
            except Exception:
                continue
            entry_kid = str(sig_entry.get("keyid") or "").strip()
            entry_pubs, entry_err = cls._resolve_trusted_pubkeys(
                role="attestation",
                key_id=entry_kid or None,
                explicit_pubkey_hex=pubkey_hex,
                candidate_delegated=cand_del,
                candidate_revoked=cand_rev,
            )
            if entry_err or not entry_pubs:
                last_pub_err = entry_err or last_pub_err
                continue
            if resolved_pub is None:
                resolved_pub = entry_pubs[0]
            for pub_cand in entry_pubs:
                if verify_ed25519_signature(bytes.fromhex(pub_cand), pae_bytes, sig_bytes):
                    sig_valid = True
                    matched_keyid = sig_entry.get("keyid")
                    resolved_pub = pub_cand
                    break
            if sig_valid:
                break

        if not sig_valid:
            return (
                False,
                {
                    "error": last_pub_err if resolved_pub is None and last_pub_err else "DSSE Ed25519 signature verification FAILED",
                    "publicKeyHex": resolved_pub,
                },
            )

        if str(statement.get("_type") or "") != "https://in-toto.io/Statement/v1":
            return (False, {"error": f"Unexpected DSSE statement _type: {statement.get('_type')!r}"})
        pred_type = str(statement.get("predicateType") or "")
        if not pred_type.startswith("https://slsa.dev/provenance/"):
            return (False, {"error": f"Unexpected DSSE predicateType: {pred_type!r}"})

        subjects = statement.get("subject") or []
        if expected_artifact_name:
            name_matched_subjects = [
                s for s in subjects
                if isinstance(s, dict) and str(s.get("name") or "") == expected_artifact_name
            ]
            if not name_matched_subjects:
                return (False, {"error": f"DSSE subject name mismatch: expected {expected_artifact_name!r}"})
            subject_digests = [
                str((s.get("digest") or {}).get("sha256") or "").lower()
                for s in name_matched_subjects
            ]
        else:
            subject_digests = [
                str((s.get("digest") or {}).get("sha256") or "").lower()
                for s in subjects
                if isinstance(s, dict)
            ]

        artifact_verified: Optional[bool] = None
        computed_sha: Optional[str] = None
        if artifact_path:
            h = hashlib.sha256()
            try:
                with open(artifact_path, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                computed_sha = h.hexdigest().lower()
                artifact_verified = computed_sha in subject_digests
            except Exception as exc:
                return (False, {"error": f"Failed hashing artifact '{artifact_path}': {exc}"})
            if not artifact_verified:
                return (
                    False,
                    {
                        "error": "Artifact SHA-256 does NOT match attested SLSA subject digest",
                        "computedSha256": computed_sha,
                        "attestedSubjects": subject_digests,
                    },
                )

        if att_kd_info is not None:
            cls._apply_validated_key_delegation(att_kd_info, persist=False, apply_global=True)

        return (
            True,
            {
                "verified": True,
                "algorithm": "Ed25519-DSSE-PAE",
                "keyId": matched_keyid,
                "publicKeyHex": resolved_pub,
                "predicateType": statement.get("predicateType"),
                "subjects": subjects,
                "artifactPath": artifact_path,
                "artifactSha256": computed_sha,
                "artifactMatchesSubject": artifact_verified,
            },
        )

    @classmethod
    def verify_feed_metadata(
        cls,
        feed_metadata: Any,
        *,
        expected_feed: Optional[str] = None,
        state_path: Optional[Path] = None,
        allow_unkeyed: bool = False,
        now_utc: Optional[datetime] = None,
        item_ids: Optional[List[str]] = None,
    ) -> Tuple[bool, str]:
        """
        Verifies TUF-style feed snapshot metadata: canonical metadataDigest match,
        expiration timestamp, monotonic anti-rollback snapshotSeq, and signature.
        """
        if not isinstance(feed_metadata, dict):
            return (False, "Missing or malformed feedMetadata object")

        feed_name = str(feed_metadata.get("feedName") or "")
        if expected_feed and feed_name != expected_feed:
            return (False, f"FEED_METADATA_NAME_MISMATCH:{feed_name}!={expected_feed}")

        schema_ver = str(feed_metadata.get("schemaVersion") or "")
        if schema_ver != "tuf-feed-v1":
            return (False, f"FEED_METADATA_UNSUPPORTED_SCHEMA:{schema_ver}")

        expires_raw = str(feed_metadata.get("expiresAt") or "").strip()
        generated_raw = str(feed_metadata.get("generatedAt") or "").strip()
        if not expires_raw or not generated_raw:
            return (False, "FEED_METADATA_MISSING_TIMESTAMPS")

        try:
            exp_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        except Exception:
            return (False, f"FEED_METADATA_INVALID_EXPIRY:{expires_raw}")

        ref_now = now_utc or datetime.now(timezone.utc)
        if ref_now > exp_dt:
            return (False, f"FEED_METADATA_EXPIRED:{expires_raw}")

        try:
            snapshot_seq = int(feed_metadata.get("snapshotSeq"))
            item_count = int(feed_metadata.get("itemCount"))
        except Exception:
            return (False, "FEED_METADATA_INVALID_SEQ_OR_COUNT")

        if snapshot_seq < 0 or item_count < 0:
            return (False, "FEED_METADATA_NEGATIVE_SEQ_OR_COUNT")

        items_digest = str(feed_metadata.get("itemsDigest") or "").lower()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", items_digest):
            return (False, "FEED_METADATA_MALFORMED_ITEMS_DIGEST")

        if item_ids is not None:
            if len(item_ids) != item_count:
                return (False, f"FEED_METADATA_ITEM_COUNT_MISMATCH:{len(item_ids)}!={item_count}")
            computed_items_digest = "sha256:" + hashlib.sha256(
                "\n".join(str(x) for x in item_ids).encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(computed_items_digest.lower(), items_digest):
                return (False, f"FEED_METADATA_ITEMS_DIGEST_MISMATCH:{computed_items_digest}!={items_digest}")

        canonical_obj = {
            "expiresAt": expires_raw,
            "feedName": feed_name,
            "generatedAt": generated_raw,
            "itemCount": item_count,
            "itemsDigest": str(feed_metadata.get("itemsDigest") or ""),
            "schemaVersion": schema_ver,
            "snapshotSeq": snapshot_seq,
        }
        canonical_json = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        computed_digest = "sha256:" + hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
        claimed_digest = str(feed_metadata.get("metadataDigest") or "").strip().lower()
        if not hmac.compare_digest(claimed_digest, computed_digest.lower()):
            return (False, f"FEED_METADATA_DIGEST_MISMATCH:{claimed_digest}!={computed_digest}")

        # Validate keyDelegation purely without mutating global or persisted trust state until
        # feedMetadata signature AND snapshotSeq anti-rollback checks have passed.
        has_feed_kd = isinstance(feed_metadata.get("keyDelegation"), dict)
        feed_kd_info: Optional[Dict[str, Any]] = None
        if has_feed_kd:
            kd_ok, kd_msg, feed_kd_info = cls._validate_key_delegation(
                feed_metadata,
                state_path=state_path,
                now_utc=ref_now,
            )
            if not kd_ok:
                return (False, kd_msg)

        sig = str(feed_metadata.get("signature") or "").strip()
        if sig:
            sig_ok, sig_msg = cls.verify_signature(
                computed_digest,
                sig,
                role="feed",
                key_id=str(feed_metadata.get("keyId") or "") or None,
                candidate_delegated=feed_kd_info["delegated_map"] if feed_kd_info else None,
                candidate_revoked=feed_kd_info["revoked"] if feed_kd_info else None,
            )
            if not sig_ok:
                return (False, f"FEED_METADATA_SIG_INVALID:{sig_msg}")
        elif not allow_unkeyed:
            return (False, "FEED_METADATA_UNSIGNED")

        if state_path is not None:
            if state_path.exists():
                try:
                    prev_data = json.loads(state_path.read_text(encoding="utf-8"))
                    if not isinstance(prev_data, dict):
                        return (False, "FEED_METADATA_STATE_CORRUPT")
                    prev_seq = int(prev_data.get("snapshotSeq", -1))
                    if snapshot_seq < prev_seq:
                        return (False, f"FEED_METADATA_ROLLBACK_REPLAY:{snapshot_seq}<{prev_seq}")
                except Exception:
                    return (False, "FEED_METADATA_STATE_CORRUPT")
            if feed_kd_info is not None:
                cls._apply_validated_key_delegation(
                    feed_kd_info,
                    state_path=state_path,
                    persist=True,
                    apply_global=True,
                )
            state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_st_path: Optional[Path] = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=str(state_path.parent),
                    prefix=f".{state_path.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as tf:
                    tmp_st_path = Path(tf.name)
                    tf.write(
                        json.dumps(
                            {
                                "feedName": feed_name,
                                "snapshotSeq": snapshot_seq,
                                "metadataDigest": computed_digest,
                            },
                            separators=(",", ":"),
                        )
                    )
                    tf.flush()
                    os.fsync(tf.fileno())
                os.replace(tmp_st_path, state_path)
            except Exception:
                if tmp_st_path and tmp_st_path.exists():
                    try:
                        tmp_st_path.unlink()
                    except Exception:
                        pass
                raise
        elif feed_kd_info is not None:
            cls._apply_validated_key_delegation(
                feed_kd_info,
                persist=False,
                apply_global=True,
            )

        return (True, f"Verified feedMetadata seq={snapshot_seq}")

    @classmethod
    def verify_mirror_manifest(
        cls,
        manifest: Any,
        *,
        state_path: Optional[Path] = None,
        allow_unkeyed: bool = False,
        explicit_pubkey_hex: Optional[str] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[bool, str]:
        """
        Verifies an Exultia static mirror manifest (`exultia-mirror-manifest-v1`):
        canonical manifestDigest match, expiration timestamp (anti-freeze),
        monotonic snapshotSeq (anti-rollback), and Ed25519 signature.
        """
        if not isinstance(manifest, dict):
            return (False, "MIRROR_MANIFEST_MALFORMED")

        schema_ver = str(manifest.get("schemaVersion") or "")
        if schema_ver != "exultia-mirror-manifest-v1":
            return (False, f"MIRROR_MANIFEST_UNSUPPORTED_SCHEMA:{schema_ver}")

        expires_raw = str(manifest.get("expiresAt") or "").strip()
        generated_raw = str(manifest.get("generatedAt") or "").strip()
        if not expires_raw or not generated_raw:
            return (False, "MIRROR_MANIFEST_MISSING_TIMESTAMPS")

        try:
            exp_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        except Exception:
            return (False, f"MIRROR_MANIFEST_INVALID_EXPIRY:{expires_raw}")

        ref_now = now_utc or datetime.now(timezone.utc)
        if ref_now > exp_dt:
            return (False, f"MIRROR_MANIFEST_EXPIRED:{expires_raw}")

        try:
            snapshot_seq = int(manifest.get("snapshotSeq"))
        except Exception:
            return (False, "MIRROR_MANIFEST_INVALID_SEQ")
        if snapshot_seq < 0:
            return (False, "MIRROR_MANIFEST_NEGATIVE_SEQ")

        feeds = manifest.get("feeds")
        if not isinstance(feeds, dict) or not feeds:
            return (False, "MIRROR_MANIFEST_MISSING_FEEDS")

        body_obj = {
            k: v
            for k, v in manifest.items()
            if k not in ("manifestDigest", "signature")
        }
        canonical_json = json.dumps(body_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        computed_digest = "sha256:" + hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
        claimed_digest = str(manifest.get("manifestDigest") or "").strip().lower()
        if not hmac.compare_digest(claimed_digest, computed_digest.lower()):
            return (False, f"MIRROR_MANIFEST_DIGEST_MISMATCH:{claimed_digest}!={computed_digest}")

        has_manifest_kd = isinstance(manifest.get("keyDelegation"), dict)
        manifest_kd_info: Optional[Dict[str, Any]] = None
        if has_manifest_kd:
            kd_ok, kd_msg, manifest_kd_info = cls._validate_key_delegation(
                manifest,
                state_path=state_path,
                explicit_pubkey_hex=explicit_pubkey_hex,
                now_utc=ref_now,
            )
            if not kd_ok:
                return (False, kd_msg)

        sig = str(manifest.get("signature") or "").strip()
        if sig:
            sig_ok, sig_msg = cls.verify_signature(
                computed_digest,
                sig,
                role="manifest",
                key_id=str(manifest.get("keyId") or "") or None,
                explicit_pubkey_hex=explicit_pubkey_hex,
                candidate_delegated=manifest_kd_info["delegated_map"] if manifest_kd_info else None,
                candidate_revoked=manifest_kd_info["revoked"] if manifest_kd_info else None,
            )
            if not sig_ok:
                return (False, f"MIRROR_MANIFEST_SIG_INVALID:{sig_msg}")
        elif not allow_unkeyed:
            return (False, "MIRROR_MANIFEST_UNSIGNED")

        if state_path is not None:
            if state_path.exists():
                try:
                    prev_data = json.loads(state_path.read_text(encoding="utf-8"))
                    if not isinstance(prev_data, dict):
                        return (False, "MIRROR_MANIFEST_STATE_CORRUPT")
                    prev_seq = int(prev_data.get("snapshotSeq", -1))
                    if snapshot_seq < prev_seq:
                        return (False, f"MIRROR_MANIFEST_ROLLBACK_REPLAY:{snapshot_seq}<{prev_seq}")
                except Exception:
                    return (False, "MIRROR_MANIFEST_STATE_CORRUPT")
            if manifest_kd_info is not None:
                cls._apply_validated_key_delegation(
                    manifest_kd_info,
                    state_path=state_path,
                    persist=True,
                    apply_global=True,
                )
            state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_st_path: Optional[Path] = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=str(state_path.parent),
                    prefix=f".{state_path.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as tf:
                    tmp_st_path = Path(tf.name)
                    tf.write(
                        json.dumps(
                            {
                                "schemaVersion": schema_ver,
                                "snapshotSeq": snapshot_seq,
                                "manifestDigest": computed_digest,
                            },
                            separators=(",", ":"),
                        )
                    )
                    tf.flush()
                    os.fsync(tf.fileno())
                os.replace(tmp_st_path, state_path)
            except Exception:
                if tmp_st_path and tmp_st_path.exists():
                    try:
                        tmp_st_path.unlink()
                    except Exception:
                        pass
                raise
        elif manifest_kd_info is not None:
            cls._apply_validated_key_delegation(
                manifest_kd_info,
                persist=False,
                apply_global=True,
            )

        return (True, f"Verified mirror manifest seq={snapshot_seq}")

