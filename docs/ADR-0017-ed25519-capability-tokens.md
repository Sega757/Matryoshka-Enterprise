# ADR-0017: Asymmetric Ed25519 Capability Tokens v2 (Superseding Symmetric HMAC)

- **Status**: ACCEPTED (L4 verified on Python; Go cross-check test vector exported)
- **Date**: 2026-12-08

## Context & Conflict
Symmetric HMAC-SHA256 tokens require sharing the exact same secret key between the Control Plane (issuer) and the Layer 0 Go Bridge (verifier). If the Execution Plane or Bridge is compromised, the attacker extracts the shared HMAC secret and can forge arbitrary capability tokens, breaking Zero-Trust isolation.

## Decision
Adopt asymmetric **Ed25519 4-segment capability tokens**:
```text
v2.<kid>.<b64url_payload>.<b64url_sig>
signing_input = ASCII("v2." + kid + "." + b64url_payload)
```
1. **Asymmetric Key Isolation**: Control Plane holds `Ed25519PrivateKey`; Layer 0 Bridge receives ONLY `BRIDGE_PUBLIC_KEYRING_JSON` (`kid -> 32-byte hex Ed25519PublicKey`).
2. **Signed `kid` Header (Zero-Downtime Key Rotation)**: `kid` is placed in the signed header segment (dot-free alphabet `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`). Verifier looks up `keyring[kid]` and verifies Ed25519 signature **before** decoding any untrusted JSON.
3. **Zero Cross-Language JCS Drift on Go**: Go verifies Ed25519 over raw ASCII `signing_input` bytes and binds `SHA256(action_json) == claims.action_hash` (constant-time). Go never re-canonicalizes JSON.
4. **Strict Base64url**: Both Python (`b64u_decode_strict`) and Go (`base64.RawURLEncoding.Strict()`) reject padding `=`, `len % 4 == 1`, and non-zero unused trailing bits in the 86-char signature (blocking token malleability).
5. **Action Binding (R1 Closed)**: `action_hash` (SHA-256 of RFC 8785 JCS `{"tool_name": ..., "args": ...}`) is mandatory inside signed claims.

## Hash Length Convention (Strict Separation)
- `action_hash` and `WorkerResult.evidence`: **SHA-256** (64 lowercase hex)
- `VaultChainLedger` block digest & genesis anchor (`"0" * 128`): **SHA-512** (128 lowercase hex)
