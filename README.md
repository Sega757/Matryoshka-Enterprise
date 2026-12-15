# AAA+ Matryoshka Enterprise Platform

> **Deterministic, Zero-Trust Multi-Agent Execution Core with Asymmetric Ed25519 Capability Tokens, Crash-Safe SQLite WAL Persistence, and Hardened Layer 0 Go Isolation.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Go 1.22+](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![JSON Schema 2020-12](https://img.shields.io/badge/JSON%20Schema-Draft%202020--12-000000)](schemas/)
[![RFC 8785 JCS](https://img.shields.io/badge/canonicalization-RFC%208785%20JCS-4B32C3)](src/matryoshka/domain/jcs.py)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2E7D32)](LICENSE)
[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25241518-024DAD?logo=zenodo&logoColor=white)](https://doi.org/10.5281/zenodo.25241518)
---

## Executive Overview

**AAA+ Matryoshka Enterprise Platform (v2.2)** is an industrial-grade reference architecture for autonomous multi-agent execution built under strict **BigTech Principal/Staff engineering standards**:

1. **Physical Control Plane vs. Execution Plane Decoupling** — Cognitive planning, policy evaluation, FinOps accounting, and Ed25519 signing run in Python (`src/matryoshka/`), while physical OS command execution is isolated in a static Go Layer 0 daemon (`bridge/`) inside a hardened, network-isolated container.
2. **Asymmetric Zero-Trust Capability Tokens (`ADR-0017`)** — Control Plane signs 4-segment Ed25519 tokens (`v2.<kid>.<b64url_payload>.<b64url_sig>`) binding every execution to an RFC 8785 canonical `action_hash`. Layer 0 holds **only public keys** and cannot forge tokens even if compromised.
3. **Crash-Safe Deterministic Persistence** — SQLite WAL with `isolation_level=None`, explicit `BEGIN IMMEDIATE` write locks before reads (eliminating TOCTOU chain forks), monotonic `AUTOINCREMENT` checkpoints (`resume_goal()`), and Ed25519-signed SHA-512 `VaultChainLedger`.
4. **Atomic Micro-USD FinOps (`ADR-0016`)** — Exact integer micro-dollar arithmetic (zero IEEE-754 float drift), zero-broker default (`SQLiteFinOpsGateway`), and optional multi-node atomic Redis Lua (`RedisFinOpsGateway` with `register_script()` and fail-closed outage protection).
5. **Honest Security Boundaries** — No regex "sandbox theater". Interpreter isolation (`python3`, `pytest`, `git`) is enforced at the **OS/Container layer** (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, UID `65534:65534`, `noexec /tmp`, PIDs/RAM/CPU cgroups) and verified via an automated combat probe harness (`harness/verify.sh`).

---

## Architecture

### Matryoshka Concentric Topology & Trust Boundary

```mermaid
flowchart TB
    subgraph CP["Control Plane (Python Modular Monolith) — Holds Ed25519PrivateKey"]
        direction TB
        RTR["RightToRefuse Gate (Pre-Planning)"]
        PLAN["MetaPlanner + Kahn O(V+E) Validator"]
        CORE["MetaCore Closed-Loop Orchestrator<br/>(Upstream Data Flow + Deadlock Breaker + Resume)"]
        POL["SixFieldPolicy + KillSwitch"]
        FIN["Atomic FinOps Gateway<br/>(SQLite WAL Default / Redis Lua Multi-Node)"]
        TOK["ADR-0017 Ed25519 Token v2 Signer<br/>v2.&lt;kid&gt;.&lt;payload&gt;.&lt;sig&gt;"]
        HEAL["SelfHealingLoop<br/>(3-Retry Constraint Feedback + HITL)"]
        STORE[("SQLite WAL<br/>VaultChainLedger (SHA-512 + Ed25519)<br/>CheckpointStore (Monotonic ID)")]

        RTR --> PLAN --> CORE
        CORE <--> POL
        CORE <--> FIN
        CORE --> TOK
        CORE <--> HEAL
        CORE --> STORE
    end

    subgraph IPC["Zero-Trust Boundary: mTLS 1.3 gRPC (internal_net)"]
        WIRE["ExecutionRequest { command_id, capability_token, action_json }"]
    end

    subgraph L0["Layer 0 Execution Plane (Go Daemon) — Holds ONLY Ed25519PublicKey Keyring"]
        direction TB
        VER["1. Verify Ed25519 over 'v2.'+kid+'.'+payload<br/>(BEFORE JSON decode)"]
        BIND["2. SHA256(action_json) == claims.action_hash<br/>+ Allow-Once ReplayCache"]
        PIN["3. Pinned System Binary Policy + SafeEnv Whitelist"]
        EXEC["4. exec.CommandContext (Setpgid + kill(-pid) + WaitDelay)<br/>Container: ro-rootfs | no-net | cap-drop=ALL | UID 65534"]

        VER --> BIND --> PIN --> EXEC
    end

    TOK --> WIRE --> VER
    EXEC -->|"Bounded Stdout/Stderr + ExitCode + Truncated"| HEAL
```

### Critical Execution Sequence

```mermaid
sequenceDiagram
    participant Op as Operator / Trigger
    participant MC as MetaCore (Control Plane)
    participant Fin as FinOps Gateway
    participant L0 as Go Host Bridge (Layer 0)
    participant VC as VaultChainLedger (SQLite WAL)

    Op->>MC: execute_goal(goal, run_id)
    MC->>MC: RightToRefuse.assess(goal)
    MC->>MC: MetaPlanner + Kahn O(V+E) acyclicity proof
    MC->>VC: append(dag_built) [BEGIN IMMEDIATE + SHA-512 + Ed25519]
    loop Ready DAG Nodes (with Upstream Context)
        MC->>MC: KillSwitch + Deadlock Breaker + SixFieldPolicy
        MC->>Fin: allow(cost_micro_usd) [Atomic BEGIN IMMEDIATE / Lua]
        MC->>MC: Mint Ed25519 Token v2 + validate DecisionPacket (Draft 2020-12)
        MC->>L0: StreamExecution(capability_token, canonical action_json)
        L0->>L0: Lookup keyring[header_kid] -> Ed25519.Verify -> BindAction -> ReplayCache
        L0->>L0: Run pinned binary (Setpgid, SafeEnv, 30s timeout, WaitDelay)
        L0-->>MC: Stdout/Stderr chunks + exit_code + truncated
        MC->>MC: CriticWorker.verify() (if failed -> inject feedback, max 3 tries)
        MC->>VC: append(node_succeeded | node_escalated) + save monotonic checkpoint
    end
    MC-->>Op: { status: SUCCESS | ESCALATED | HALTED | REFUSED }
```

---

## Verification Evidence Matrix (Honest Status)

Every claim in this repository strictly separates **executed measurements (`L4`)** from **static/unexecuted components (`UNVERIFIED`)** that require local Go/Docker toolchain execution:

| Subsystem / Gate | Status | Evidence Level | How to Verify Locally |
|---|---|---|---|
| RFC 8785 JCS Canonicalization (`-0.0`, `1e21`, UTF-16-BE, surrogates) | **PASS** | `L4` (executed) | `make test` |
| Kahn $O(V+E)$ DAG Validation (cycles, self-loops, empty, duplicates, depth) | **PASS** | `L4` (executed) | `make test` |
| JSON Schema Draft 2020-12 (`DecisionPacket`, `WorkerResult`, `\n` guard) | **PASS** | `L4` (executed) | `make test` |
| ADR-0017 Ed25519 Token v2 (4-segment, `kid` rotation, `action_hash`, malleability, replay) | **PASS** | `L4` (executed) | `make test` |
| `VaultChainLedger` (concurrent threads, `BEGIN IMMEDIATE`, SHA-512 + Ed25519 tamper trap) | **PASS** | `L4` (executed) | `make test` |
| `CheckpointStore` & `MetaCore.resume_goal()` crash recovery (same-second monotonic ID) | **PASS** | `L4` (executed) | `make test` |
| `SQLiteFinOpsGateway` (integer micro-USD, RPM window, concurrent atomicity) & `RedisFinOpsGateway` (fail-closed + `register_script` mock) | **PASS** | `L4` (executed) | `make test` |
| `SkillsRegistry` Level 1–3 + symlink-escape blocking | **PASS** | `L4` (executed) | `make test` |
| Go Layer 0 Bridge (`go vet`, `go test -race`, Ed25519 vector cross-check, `Setpgid`/`WaitDelay`) | **UNVERIFIED** | Pending local Go 1.22+ | `make go-test` |
| Hardened Docker Layer 0 Combat Probes (`--network=none`, `--read-only`, `noexec`, UID `65534`) | **UNVERIFIED** | Pending local Docker | `make verify` |

---

## Quick Start

### 1. Prerequisites
- **Python 3.10+** (Control Plane & Python tests)
- **Go 1.22+** (Layer 0 Bridge unit/race tests)
- **Docker + Docker Compose v2** (Hardened Layer 0 container execution & combat probe harness)

### 2. Install & Run Python Control Plane Tests

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Generate deterministic Ed25519 cross-language test vector & run full Python test suite
make test
```

### 3. Run Local Reference CLI Demo

```bash
cp .env.example .env
make run
```

This boots `MetaCore` with zero external daemons (`FINOPS_BACKEND=sqlite`), executes a 5-node incident remediation DAG with upstream artifact passing, persists monotonic checkpoints, signs every `VaultChainLedger` block with Ed25519, and outputs the verified audit status.

### 4. Run Full Layer 0 Verification Harness (Linux / WSL2 + Go + Docker)

```bash
bash harness/verify.sh
```

`harness/verify.sh` executes five sequential acceptance gates:
- **Gate A**: Python test suite + Ed25519 cross-language vector generation (`bridge/internal/guard/testdata/token_v2_vector.json`).
- **Gate B**: `go vet ./internal/...` and `go test -race -v ./internal/...` (validating Ed25519 cross-language vector parity, strict base64url, replay cache, binary pinning, `Setpgid` group kill, and `exec.ErrWaitDelay` pipe bounding).
- **Gate C–E**: Builds the Alpine 3.20 Layer 0 probe container, runs negative combat probes inside `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --user 65534:65534 --tmpfs /tmp:rw,noexec,nosuid,size=16m --pids-limit 64 --memory 256m`, and asserts the applied container security profile via `docker inspect`.

### 5. Deploy Stack with Docker Compose

```bash
# Generate local mTLS certificates WITH X.509v3 SAN extensions
make certs-dev

# Single-node default (SQLite WAL FinOps — zero Redis)
docker compose -f deploy/docker-compose.yml up -d --build

# Multi-node FinOps profile (enables Redis 7 Alpine)
docker compose -f deploy/docker-compose.yml --profile multi-node up -d --build
```

---

## Configuration Reference

All settings are validated fail-fast at startup (`src/matryoshka/infrastructure/config.py`). Invalid values abort boot before any side effect occurs.

| Variable | Default | Scope | Description |
|---|---|---|---|
| `MATRYOSHKA_DATA_DIR` | `./data` | Control Plane | Directory for SQLite WAL stores (`vaultchain.sqlite`, `checkpoints.sqlite`, `finops.sqlite`) |
| `MATRYOSHKA_ED25519_SEED_HEX` | *(ephemeral)* | Control Plane | 64-char hex (32-byte) Ed25519 private signing seed. **Never pass to Layer 0 Bridge** |
| `FINOPS_BACKEND` | `sqlite` | Control Plane | `sqlite` (default single-node) or `redis` (multi-node Lua) |
| `FINOPS_DAILY_BUDGET_USD` | `10.0` | Control Plane | Hard 24h UTC spend ceiling converted to integer micro-USD |
| `FINOPS_VELOCITY_CAP_RPM` | `60` | Control Plane | Sliding 60-second request velocity cap |
| `FINOPS_FAIL_CLOSED` | `true` | Control Plane | Halt execution immediately if Redis backend is unavailable |
| `BRIDGE_PUBLIC_KEYRING_JSON` | *(required)* | Layer 0 Bridge | JSON map `{"kid": "<64-hex-ed25519-pubkey>"}` for zero-downtime key rotation |
| `HOST_BRIDGE_AUD` | `bridge-node-01` | Both | Audience claim verified by Bridge |
| `HOST_BRIDGE_TLS` | `true` | Both | Enforce TLS 1.3 mTLS (`RequireAndVerifyClientCert`) |
| `EXEC_TIMEOUT_MS` | `30000` | Layer 0 Bridge | Hard execution timeout triggering process-group `SIGKILL` |
| `MAX_OUTPUT_BYTES` | `1048576` | Layer 0 Bridge | Per-stream output cap (sets `truncated=true` in response) |
| `MAX_CONCURRENT_EXECS` | `4` | Layer 0 Bridge | Semaphore limit on concurrent subprocess executions |

---

## Repository Structure

```text
aaa-matryoshka-enterprise/
├── README.md                                  # Architecture, verification matrix, quick start
├── LICENSE                                    # Apache-2.0
├── SECURITY.md                                # Trust boundaries & vulnerability reporting
├── CONTRIBUTING.md                            # Engineering standards & PR gates
├── Makefile                                   # Unified test, vector, protoc, mTLS cert & verify targets
├── Dockerfile                                 # Non-root Python Control Plane container
├── pyproject.toml                             # Packaging & tool config
├── requirements.txt                           # Minimal core runtime dependencies (3 packages)
├── .env.example                               # Fail-fast configuration template
├── .github/workflows/ci.yml                   # GitHub Actions CI (Python L4 + Go -race + Docker harness)
├── docs/
│   ├── ADR-0000-stack-and-budget.md           # NFRs, Cost Gate, MVP Reduction Pass, Exit Strategies
│   ├── ADR-0001-architecture-and-data-physics.md # Layering, Data Physics, Blast Radius, 1x->100x Path
│   ├── ADR-0017-ed25519-capability-tokens.md  # Asymmetric Ed25519 4-segment Token v2 specification
│   └── RUNBOOK.md                             # Key rotation, crash recovery, hot SQLite backup/restore
├── schemas/
│   ├── decision_packet.v2.json                # JSON Schema Draft 2020-12: Control -> Execution contract
│   └── worker_result.v2.json                  # JSON Schema Draft 2020-12: Worker output + SHA-256 evidence
├── src/matryoshka/
│   ├── domain/                                # Pure stdlib: jcs.py (RFC 8785), dag.py (Kahn), contracts.py, errors.py
│   ├── security/                              # capability.py (Ed25519 v2), governance.py, gen_vectors.py
│   ├── infrastructure/                        # sqlite_store.py (WAL), finops.py, skills_registry.py, bridge_client.py, config.py
│   └── application/                           # orchestrator.py (MetaCore), planner.py, self_healing.py, workers.py, ports.py, cli.py
├── bridge/                                    # Layer 0 Go Secure Host Bridge (stdlib security core)
│   ├── go.mod
│   ├── main.go                                # Fail-fast ENV, mTLS 1.3, Ed25519 keyring, gRPC StreamExecution
│   ├── Dockerfile                             # Multi-stage Alpine 3.20 non-root runtime (UID 65534)
│   ├── proto/bridge.proto                     # v2 gRPC contract (no env map, truncated flag)
│   └── internal/guard/                        # token.go, action.go, replay.go, sandbox.go, executor.go + unit/race tests + vector
├── harness/
│   ├── probe.py                               # Negative combat probes inside hardened container
│   ├── Dockerfile.probe                       # Hardened probe image
│   └── verify.sh                              # 5-gate local/CI acceptance harness
├── deploy/
│   └── docker-compose.yml                     # Internal-network, read-only, non-root deployment stack
├── skills/
│   └── incident_response.md                   # Progressive Disclosure reference skill
└── tests/                                     # Risk-driven unittest suite (Domain, Security, Infra, Application)
```

---

## Known Residual Risks & Next Milestones

1. **Go & Docker Verification Pending Local Host Execution**: The Go security core (`bridge/internal/guard/`) and container probe harness (`harness/verify.sh`) require a Linux/WSL2 host with Go 1.22+ and Docker (or GitHub Actions `ci.yml`) to promote their status from `UNVERIFIED` to `L4 PASS`.
2. **External KMS / WORM Anchoring for `VaultChainLedger`**: Ed25519 block signing blocks local SQLite tampering by any attacker lacking the private key; if the Control Plane host itself is compromised, root hashes should additionally be anchored to an external append-only WORM store or HSM.
3. **Deterministic Reference Planner**: `DeterministicIncidentPlanner` executes offline with zero API keys. Plugging in an external LLM provider implements `ReasoningEnginePort` behind `MetaPlanner` (already protected by `FinOpsPort` and Kahn's $O(V+E)$ validation).

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
