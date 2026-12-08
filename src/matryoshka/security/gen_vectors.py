"""Deterministic Ed25519 Token v2 cross-language test vector generator.

Emits `bridge/internal/guard/testdata/token_v2_vector.json` consumed by `go test -race`.
Run: python -m matryoshka.security.gen_vectors
"""
from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .capability import ReplayCache, compute_action_hash, issue_token, verify_token

KID1 = "bridge-key-01"
KID2 = "bridge-key-02"
AUD = "bridge-node-01"
NOW = 1765000000


def _pub_hex(priv: Ed25519PrivateKey) -> str:
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    ).hex()


def generate_vector(output_path: Path | None = None) -> dict:
    priv1 = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    priv2 = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    action = {
        "tool_name": "shell.exec",
        "args": {"command": "pytest", "args": ["-q", "tests/"], "cwd": "/workspace"},
    }
    action_bytes, ah = compute_action_hash(action["tool_name"], action["args"])
    claims = {
        "jti": "0192f3a4-5b6c-4d7e-8f90-a1b2c3d4e5f6",
        "iat": NOW,
        "exp": NOW + 45,
        "aud": AUD,
        "kid": KID1,
        "run_id": "run-001",
        "node_id": "n3",
        "action_hash": ah,
    }
    token = issue_token(priv1, claims)
    keyring = {KID1: priv1.public_key(), KID2: priv2.public_key()}
    verified = verify_token(
        keyring,
        token,
        expected_aud=AUD,
        expected_action_hash=ah,
        now=NOW + 10,
        replay=ReplayCache(),
    )
    assert verified == claims

    vector = {
        "schema": "matryoshka-token-v2-vector/1.0",
        "algo": "Ed25519",
        "token_format": "v2.<kid>.<b64url_payload>.<b64url_sig>",
        "signing_input": "ASCII('v2.' + kid + '.' + b64url_payload)",
        "hash_note": "action_hash/evidence = SHA-256 (64 hex); VaultChain = SHA-512 (128 hex)",
        "keyring": {KID1: _pub_hex(priv1), KID2: _pub_hex(priv2)},
        "kid": KID1,
        "token": token,
        "action_json": action_bytes.decode("utf-8"),
        "expected_action_hash": ah,
        "expected_claims": claims,
        "verify_now": NOW + 10,
        "expected_aud": AUD,
    }
    if output_path is None:
        output_path = (
            Path(__file__).resolve().parents[3]
            / "bridge"
            / "internal"
            / "guard"
            / "testdata"
            / "token_v2_vector.json"
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(vector, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return vector


if __name__ == "__main__":
    v = generate_vector()
    print(f"OK generated Ed25519 vector (kid={v['kid']}, action_hash={v['expected_action_hash'][:16]}...)")
