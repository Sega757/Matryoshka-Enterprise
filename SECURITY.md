# Security Policy

## Trust Boundaries

1. **Control Plane (Python)** holds the `Ed25519PrivateKey` for signing capability tokens (`ADR-0017`) and audit ledger blocks (`VaultChainLedger`).
2. **Execution Plane / Layer 0 Host Bridge (Go)** holds **only** the `Ed25519PublicKey` keyring (`BRIDGE_PUBLIC_KEYRING_JSON`). Compromise of the bridge or any worker inside `/workspace` cannot forge capability tokens.
3. **OS / Container Isolation** is the hard security boundary for interpreter execution (`python3`, `pytest`, `git`). Regex or substring filters on Control Plane are explicitly documented as advisory defense-in-depth, never a sandbox.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report privately via repository Security Advisories with reproduction steps, threat model assumptions, and affected file paths.
