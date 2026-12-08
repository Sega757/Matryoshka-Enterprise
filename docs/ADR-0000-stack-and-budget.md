# ADR-0000: Stack as a Decision, NFR Baseline & Architecture Budget

- **Status**: ACCEPTED
- **Date**: 2026-12-08
- **Decision Drivers**: Master Prompt v6 (§6 STACK AS A DECISION, Cost Gate, MVP Reduction Pass)

## 1. Requirements, NFR Targets & Unknowns

### Measurable NFR Baseline (Assumed Defaults — Explicit)
| Dimension | Target | Priority | Basis |
|---|---|---|---|
| Concurrency | 1–3 parallel DAG runs, <= 60 tool calls/min | P1 | Single-node developer / small-team SRE workload |
| Step Latency | P95 <= 30 s (bounded by LLM/tool timeout), Control Plane overhead < 50 ms | P2 | `EXEC_TIMEOUT_MS=30000` |
| Budget Cap | Hard daily spend <= $10.00 USD (exact integer micro-USD accounting) | P0 | Zero uncontrolled LLM API burn |
| Reliability | RPO = 0 for committed VaultChain events & DAG checkpoints (`WAL + FULL`), RTO <= 5 min | P0 | Crash recovery without repeating side effects |
| Threat Model | Prompt-injected agent executing untrusted Python/pytest/git code inside `/workspace` | P0 | Zero-Trust Control Plane vs Execution Plane boundary |

### Explicit UNKNOWNs & Assumptions
| ID | Unknown / Assumption | What breaks if false |
|---|---|---|
| A1 | Team size = 1 Principal Engineer + AI collaborators; Python & Go proficiency confirmed | Cost Gate fails if org cannot maintain 2 runtimes (Python + Go) |
| A2 | Primary deployment is single-node Linux / WSL2 + Docker (multi-node out of 6-month horizon) | SQLite WAL single-writer bottleneck; requires enabling `--profile multi-node` Redis + Postgres migration |
| A3 | No mandatory PCI-DSS / SOC2 / HIPAA certification today; audit log is for internal forensics | Law field compliance hook requires external legal rule engine & HSM-backed KMS |

## 2. Architecture Budget

Derived directly from NFRs and single-operator Cost Gate:
- **Services**: `2` max (`control-plane` in Python + `bridge` in Go) — *Used: 2/2*
- **Datastores**: `1` default engine (`SQLite 3 WAL`) — *Used: 1/1* (Redis is **NOT NEEDED** on single-node; gated behind `--profile multi-node`)
- **Brokers**: `0` — *Used: 0/0*
- **External Runtime Dependencies (Python Core)**: `3` (`cryptography`, `jsonschema`, `pydantic`)

## 3. MVP Reduction Pass (§7.2)

Components explicitly cut or gated as **NOT NEEDED** for V2.2 single-node production:
- **Mandatory Redis**: Cut from default path. Replaced by atomic `SQLiteFinOpsGateway` (integer micro-USD + `BEGIN IMMEDIATE`). Redis Lua adapter (`RedisFinOpsGateway`) retained as opt-in `--profile multi-node` trigger.
- **REGEX `SHELL_EXEC_SCHEMA`**: Cut permanently. Regex flag-blocking over `python3`/`pytest`/`git` is bypassed by `python3 -uc`, `conftest.py`, and `.git/config`. Hard isolation moved to Layer 0 OS/Container profile.
- **Speculative Phase 3 modules** (Wide Research MapReduce, Vision Loop, PoSP Arbiter, Mutation Engine): Cut until measurable NFR trigger exists.

## 4. Key Component Profiles & Exit Strategies

### 4.1 Control Plane Runtime: Python 3.10+ (Modular Layered Monolith)
- **Why (NFR)**: Fast iteration for DAG planning, native `cryptography` (Ed25519), `jsonschema` Draft 2020-12, and zero-dependency `sqlite3`.
- **Alternatives Rejected**:
  - *Node.js / TypeScript*: Higher friction for Python data/ML tooling and native SQLite WAL transactional control.
  - *Pure Go Control Plane*: Higher iteration cost for LLM orchestration and dynamic schema workflows.
- **Trade-off**: GIL limits CPU-bound concurrency (acceptable; workload is I/O and LLM-bound).
- **Exit Strategy**: Low lock-in. Domain contracts are language-neutral JSON Schema 2020-12 + RFC 8785 JCS + gRPC `.proto`.
- **Cost Gate**: Ops=1, People=1, Failure Blast=2 (PASS).

### 4.2 Execution Plane Runner (Layer 0): Go 1.22 Daemon (`bridge/`)
- **Why (NFR)**: Static single binary (`CGO_ENABLED=0`), native `syscall.SysProcAttr{Setpgid: true}`, `cmd.Cancel` + `cmd.WaitDelay`, strict stdlib `crypto/ed25519` with zero third-party security dependencies.
- **Alternatives Rejected**:
  - *Python `subprocess` inside Control Plane*: Shares memory space and Ed25519 signing key with untrusted code execution (violates Zero-Trust).
  - *Rust*: Higher build-time and contributor onboarding People-cost for a small team.
- **Trade-off**: Two-language repository requires cross-language test vectors (`token_v2_vector.json`).
- **Exit Strategy**: Low lock-in; bounded strictly by `bridge/proto/bridge.proto`.
- **Cost Gate**: Ops=1, People=2, Failure Blast=1 (PASS).

### 4.3 Persistence Engine: SQLite 3 (WAL + `synchronous=FULL` + `isolation_level=None`)
- **Why (NFR)**: Zero external daemon Ops-cost, ACID `BEGIN IMMEDIATE` serialization, non-blocking concurrent reads in WAL mode, sub-millisecond local latency, RPO=0 on single-host disk.
- **Alternatives Rejected**:
  - *PostgreSQL*: Unnecessary Ops overhead on single-node local deployment (Evolution Path target at 10x).
  - *Redis-only*: Volatile by default; poor fit for append-only audit chains.
- **Trade-off**: Single writer per database file; cannot share across NFS/multi-host nodes.
- **Exit Strategy**: Standard SQL tables + JSON snapshots; exportable via `.dump` directly into PostgreSQL (`Evolution Path` in ADR-0001).
- **Cost Gate**: Ops=1, People=1, Failure Blast=2 (PASS).
