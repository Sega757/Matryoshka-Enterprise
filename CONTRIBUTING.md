# Contributing to AAA+ Matryoshka Enterprise Platform

## Engineering Standards (Master Prompt v6)

- **Zero-Placeholder Policy**: No `TODO`, `pass` stubs, or skipped imports in PRs.
- **Honest Evidence**: Never claim a Go build, race check, or Docker probe passed unless executed in CI or locally.
- **Layer Purity**: `src/matryoshka/domain/` must remain pure Python stdlib (zero SQLite, HTTP, Redis, or gRPC imports).
- **Risk-Driven Tests**: Every test must state the concrete failure mode or security risk it verifies.

## Local Verification

```bash
make test      # Python unit + integration + schema + Ed25519 vector generation
make go-test   # Go vet + go test -race (consumes Python-generated vector)
make verify    # Full end-to-end Linux + Docker hardened Layer 0 harness
```
