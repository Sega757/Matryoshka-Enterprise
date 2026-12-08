"""ADR-0017 Capability Token v2 (Asymmetric Ed25519, 4-segment format).

Wire format:
    v2.<kid>.<b64url_payload>.<b64url_sig>

Signing input:
    ASCII("v2." + kid + "." + b64url_payload)

Security guarantees:
- Asymmetric Zero-Trust: Control Plane holds Ed25519PrivateKey; Execution Plane
  and Layer 0 Go Bridge hold ONLY Ed25519PublicKey keyring (cannot forge tokens).
- Key rotation without unauthenticated JSON parsing: `kid` sits in the signed
  header segment (dot-free alphabet) so the verifier resolves `keyring[kid]`
  BEFORE decoding payload JSON.
- Version & kid confusion defense: both "v2." and `kid` are cryptographically
  covered by the Ed25519 signature.
- Zero cross-language JCS drift on Go side: Go verifies Ed25519 directly over
  the raw ASCII signing_input bytes and checks SHA256(action_json) == claims.action_hash.
- Base64url malleability defense: strict canonical re-encoding rejects non-zero
  unused low bits in the 86th character of an Ed25519 signature.

Hash length separation:
- action_hash / WorkerResult.evidence = SHA-256 (64 lowercase hex)
- VaultChain ledger digest            = SHA-512 (128 lowercase hex)
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import threading
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..domain.errors import TokenRejectedError
from ..domain.jcs import canonicalize

PREFIX = "v2."
_B64U = re.compile(r"[A-Za-z0-9_-]+")
_KID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HEX64 = re.compile(r"[0-9a-f]{64}")

CLAIM_KEYS = frozenset({"jti", "iat", "exp", "aud", "kid", "run_id", "node_id", "action_hash"})
MIN_TTL_S = 30
MAX_TTL_S = 60
MAX_SKEW_S = 5
MAX_SAFE_INT = 2**53 - 1
ED25519_SIG_LEN = 64


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode_strict(segment: str) -> bytes:
    """Strict canonical base64url decode rejecting padding, len%4==1, and bit malleability."""
    if not _B64U.fullmatch(segment):
        raise TokenRejectedError("malformed_token", "invalid base64url characters")
    if len(segment) % 4 == 1:
        raise TokenRejectedError("malformed_token", "invalid base64url length")
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except binascii.Error as exc:
        raise TokenRejectedError("malformed_token", "base64url decode failed") from exc
    if b64u_encode(raw) != segment:
        raise TokenRejectedError("malformed_token", "non-canonical base64url encoding")
    return raw


def compute_action_hash(tool_name: str, args: dict[str, Any]) -> tuple[bytes, str]:
    """Return (canonical_action_bytes, sha256_hex_digest)."""
    action_bytes = canonicalize({"tool_name": tool_name, "args": args})
    return action_bytes, hashlib.sha256(action_bytes).hexdigest()


def issue_token(priv: Ed25519PrivateKey, claims: dict[str, Any]) -> str:
    """Sign claims with Ed25519 private key (Control Plane only)."""
    if set(claims.keys()) != CLAIM_KEYS:
        raise TokenRejectedError("bad_claims", "claims key set mismatch")
    kid = claims["kid"]
    if not isinstance(kid, str) or not _KID.fullmatch(kid):
        raise TokenRejectedError("bad_claims", "invalid kid format")
    payload_seg = b64u_encode(canonicalize(claims))
    signing_input = f"{PREFIX}{kid}.{payload_seg}".encode("ascii")
    sig = priv.sign(signing_input)
    return f"{PREFIX}{kid}.{payload_seg}.{b64u_encode(sig)}"


class ReplayCache:
    """Bounded allow-once jti cache with injected clock and fail-closed cap."""

    def __init__(self, max_entries: int = 10_000) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be > 0")
        self._max_entries = max_entries
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def admit(self, jti: str, exp: int, now: int) -> None:
        with self._lock:
            expired_keys = [k for k, e in self._seen.items() if now >= e]
            for k in expired_keys:
                del self._seen[k]
            if jti in self._seen:
                raise TokenRejectedError("replay", f"jti already used: {jti}")
            if len(self._seen) >= self._max_entries:
                raise TokenRejectedError("replay_cache_full", "fail-closed capacity reached")
            self._seen[jti] = exp


def verify_token(
    keyring: dict[str, Ed25519PublicKey],
    token: str,
    *,
    expected_aud: str,
    expected_action_hash: str,
    now: int,
    replay: ReplayCache,
) -> dict[str, Any]:
    """Verify Ed25519 signature BEFORE JSON decoding, then enforce claims + replay."""
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != "v2":
        raise TokenRejectedError("malformed_token", "expected 4-segment v2 token")

    header_kid, payload_seg, sig_seg = parts[1], parts[2], parts[3]
    if not _KID.fullmatch(header_kid):
        raise TokenRejectedError("malformed_token", "invalid header kid")

    pub = keyring.get(header_kid)
    if pub is None:
        raise TokenRejectedError("unknown_kid", f"key not in keyring: {header_kid}")

    if not _B64U.fullmatch(payload_seg):
        raise TokenRejectedError("malformed_token", "invalid payload segment")
    sig = b64u_decode_strict(sig_seg)
    if len(sig) != ED25519_SIG_LEN:
        raise TokenRejectedError("bad_signature", "signature length != 64")

    signing_input = f"{PREFIX}{header_kid}.{payload_seg}".encode("ascii")
    try:
        pub.verify(sig, signing_input)
    except InvalidSignature as exc:
        raise TokenRejectedError("bad_signature", "Ed25519 verification failed") from exc

    payload_bytes = b64u_decode_strict(payload_seg)
    try:
        claims = json.loads(payload_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TokenRejectedError("bad_claims", "invalid JSON payload") from exc

    if not isinstance(claims, dict) or set(claims.keys()) != CLAIM_KEYS:
        raise TokenRejectedError("bad_claims", "unexpected claim keys")
    if not isinstance(claims["jti"], str) or not _UUID.fullmatch(claims["jti"]):
        raise TokenRejectedError("bad_claims", "invalid jti")
    for ts_key in ("iat", "exp"):
        if type(claims[ts_key]) is not int or not (0 <= claims[ts_key] <= MAX_SAFE_INT):
            raise TokenRejectedError("bad_claims", f"invalid {ts_key}")
    if not isinstance(claims["kid"], str) or not _KID.fullmatch(claims["kid"]):
        raise TokenRejectedError("bad_claims", "invalid claim kid")
    for id_key in ("aud", "run_id", "node_id"):
        if not isinstance(claims[id_key], str) or not _ID.fullmatch(claims[id_key]):
            raise TokenRejectedError("bad_claims", f"invalid {id_key}")
    if not isinstance(claims["action_hash"], str) or not _HEX64.fullmatch(claims["action_hash"]):
        raise TokenRejectedError("bad_claims", "invalid action_hash")
    if claims["kid"] != header_kid:
        raise TokenRejectedError("kid_mismatch", "header kid != claim kid")

    ttl = claims["exp"] - claims["iat"]
    if not (MIN_TTL_S <= ttl <= MAX_TTL_S):
        raise TokenRejectedError("ttl_out_of_range", f"ttl={ttl}s outside [{MIN_TTL_S}, {MAX_TTL_S}]")
    if claims["iat"] > now + MAX_SKEW_S:
        raise TokenRejectedError("not_yet_valid", "iat in future beyond clock skew")
    if now >= claims["exp"]:
        raise TokenRejectedError("expired", "token expired")
    if claims["aud"] != expected_aud:
        raise TokenRejectedError("audience_mismatch", "aud mismatch")
    if not hmac.compare_digest(claims["action_hash"], expected_action_hash):
        raise TokenRejectedError("action_hash_mismatch", "action digest mismatch")

    replay.admit(claims["jti"], claims["exp"], now)
    return claims
