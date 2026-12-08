"""Risk-driven security tests for ADR-0017 Ed25519 Token v2 and Draft 2020-12 Contracts."""
from __future__ import annotations

import base64
import unittest
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from matryoshka.domain.contracts import validate_decision_packet, validate_worker_result
from matryoshka.domain.errors import TokenRejectedError
from matryoshka.domain.jcs import canonicalize
from matryoshka.security.capability import (
    PREFIX,
    ReplayCache,
    b64u_decode_strict,
    b64u_encode,
    compute_action_hash,
    issue_token,
    verify_token,
)

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


class TestEd25519CapabilityTokenV2(unittest.TestCase):
    """Risk: Token forgery, version/kid confusion, replay, base64url malleability, action swap."""

    def setUp(self) -> None:
        self.priv1 = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.priv2 = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        self.pub1 = self.priv1.public_key()
        self.pub2 = self.priv2.public_key()
        self.kid1 = "bridge-key-01"
        self.kid2 = "bridge-key-02"
        self.aud = "bridge-node-01"
        self.now = 1765000000
        self.keyring = {self.kid1: self.pub1, self.kid2: self.pub2}
        _, self.ah = compute_action_hash(
            "shell.exec", {"command": "pytest", "args": ["-q"], "cwd": "/workspace"}
        )
        self.claims = {
            "jti": "0192f3a4-5b6c-4d7e-8f90-a1b2c3d4e5f6",
            "iat": self.now,
            "exp": self.now + 45,
            "aud": self.aud,
            "kid": self.kid1,
            "run_id": "run-001",
            "node_id": "n3",
            "action_hash": self.ah,
        }
        self.token = issue_token(self.priv1, self.claims)

    def _verify(self, tok: str | None = None, **kwargs):
        return verify_token(
            kwargs.pop("keyring", self.keyring),
            tok if tok is not None else self.token,
            expected_aud=kwargs.pop("aud", self.aud),
            expected_action_hash=kwargs.pop("ah", self.ah),
            now=kwargs.pop("now", self.now + 10),
            replay=kwargs.pop("replay", ReplayCache()),
        )

    def test_valid_public_only_verify_and_cannot_forge(self) -> None:
        c = self._verify()
        self.assertEqual(c["jti"], self.claims["jti"])
        self.assertFalse(hasattr(self.pub1, "sign"))

    def test_key_rotation_two_active_keys(self) -> None:
        tok2 = issue_token(self.priv2, {**self.claims, "kid": self.kid2, "jti": str(uuid.uuid4())})
        c = self._verify(tok2)
        self.assertEqual(c["kid"], self.kid2)

    def test_kid_header_swap_unknown_and_revoked_rejected(self) -> None:
        p = self.token.split(".")
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(f"v2.{self.kid2}.{p[2]}.{p[3]}")
        self.assertEqual(ctx.exception.code, "bad_signature")

        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(f"v2.bridge-key-99.{p[2]}.{p[3]}")
        self.assertEqual(ctx.exception.code, "unknown_kid")

        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(keyring={self.kid2: self.pub2})
        self.assertEqual(ctx.exception.code, "unknown_kid")

    def test_header_kid_vs_claims_kid_mismatch_rejected(self) -> None:
        pl = b64u_encode(canonicalize(self.claims))  # claims still say kid1
        sig = self.priv2.sign(f"{PREFIX}{self.kid2}.{pl}".encode("ascii"))
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(f"v2.{self.kid2}.{pl}.{b64u_encode(sig)}")
        self.assertEqual(ctx.exception.code, "kid_mismatch")

    def test_prefix_and_kid_bound_in_signature(self) -> None:
        p = self.token.split(".")
        sig_payload_only = self.priv1.sign(p[2].encode("ascii"))
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(f"v2.{self.kid1}.{p[2]}.{b64u_encode(sig_payload_only)}")
        self.assertEqual(ctx.exception.code, "bad_signature")

    def test_action_hash_binding_blocks_args_tampering(self) -> None:
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(ah="f" * 64)
        self.assertEqual(ctx.exception.code, "action_hash_mismatch")

    def test_base64url_len_mod4_eq1_and_signature_malleability_rejected(self) -> None:
        with self.assertRaises(TokenRejectedError) as ctx:
            b64u_decode_strict("A")
        self.assertEqual(ctx.exception.code, "malformed_token")

        p = self.token.split(".")
        last = p[3][-1]
        idx = ALPHABET.index(last)
        alt = ALPHABET[(idx // 16) * 16 + ((idx % 16) + 1) % 16]
        # Confirm naive stdlib decode would accept the flipped unused low bits
        self.assertEqual(
            base64.urlsafe_b64decode(p[3] + "=="),
            base64.urlsafe_b64decode(p[3][:-1] + alt + "=="),
        )
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(f"v2.{self.kid1}.{p[2]}.{p[3][:-1]}{alt}")
        self.assertEqual(ctx.exception.code, "malformed_token")

    def test_dot_in_kid_rejected(self) -> None:
        with self.assertRaises(TokenRejectedError) as ctx:
            issue_token(self.priv1, {**self.claims, "kid": "key.1"})
        self.assertEqual(ctx.exception.code, "bad_claims")

    def test_replay_expiry_ttl_and_bool_iat_rejected(self) -> None:
        rc = ReplayCache(max_entries=2)
        self._verify(replay=rc)
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(now=self.now + 11, replay=rc)
        self.assertEqual(ctx.exception.code, "replay")

        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(now=self.now + 45)
        self.assertEqual(ctx.exception.code, "expired")

        tok_long = issue_token(self.priv1, {**self.claims, "exp": self.now + 3600})
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(tok_long)
        self.assertEqual(ctx.exception.code, "ttl_out_of_range")

        tok_bool = issue_token(self.priv1, {**self.claims, "iat": True})
        with self.assertRaises(TokenRejectedError) as ctx:
            self._verify(tok_bool)
        self.assertEqual(ctx.exception.code, "bad_claims")


class TestDraft202012Contracts(unittest.TestCase):
    """Risk: Schema drift, unknown fields, trailing-newline regex bypass, invalid WorkerResult."""

    def setUp(self) -> None:
        priv = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        _, ah = compute_action_hash("shell.exec", {"command": "pytest", "args": ["-q"], "cwd": "/workspace"})
        tok = issue_token(
            priv,
            {
                "jti": "0192f3a4-5b6c-4d7e-8f90-a1b2c3d4e5f6",
                "iat": 1765000000,
                "exp": 1765000045,
                "aud": "bridge-node-01",
                "kid": "bridge-key-01",
                "run_id": "run-001",
                "node_id": "n3",
                "action_hash": ah,
            },
        )
        self.dp = {
            "packet_id": "0192f3a4-5b6c-4d7e-8f90-a1b2c3d4e5f6",
            "run_id": "run-001",
            "node_id": "n3",
            "tool_name": "shell.exec",
            "args": {"command": "pytest", "args": ["-q"], "cwd": "/workspace"},
            "action_hash": ah,
            "capability_token": tok,
        }
        self.wr = {
            "worker": "coder",
            "success": True,
            "payload": {"diff": "ok"},
            "error": None,
            "evidence": ["b" * 64],
        }

    def test_valid_decision_packet_and_worker_result(self) -> None:
        self.assertEqual(validate_decision_packet(self.dp), [])
        self.assertEqual(validate_worker_result(self.wr), [])

    def test_trailing_newline_regex_bypass_blocked(self) -> None:
        self.assertTrue(validate_decision_packet({**self.dp, "action_hash": "a" * 64 + "\n"}))
        self.assertTrue(validate_decision_packet({**self.dp, "run_id": "run-001\n"}))
        self.assertTrue(validate_worker_result({**self.wr, "worker": "coder\n"}))
        self.assertTrue(validate_worker_result({**self.wr, "evidence": ["b" * 64 + "\n"]}))

    def test_rejects_v1_3seg_tokens_and_worker_invariants(self) -> None:
        self.assertTrue(validate_decision_packet({**self.dp, "capability_token": "v1.abc.def"}))
        self.assertTrue(validate_decision_packet({**self.dp, "capability_token": "v2.abc.def"}))
        self.assertTrue(validate_decision_packet({**self.dp, "admin": True}))
        self.assertTrue(validate_worker_result({**self.wr, "success": True, "error": {"code": "E", "message": "x"}}))
        self.assertTrue(validate_worker_result({**self.wr, "success": False, "error": None}))
        self.assertTrue(validate_worker_result({**self.wr, "evidence": []}))


if __name__ == "__main__":
    unittest.main()
