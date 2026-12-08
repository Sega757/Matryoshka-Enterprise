# ADR-0001: Layered Architecture, Data Physics, Blast Radius & Evolution Path

- **Status**: ACCEPTED
- **Date**: 2026-12-08

## 1. Architectural Style
Clean Layered Modular Monolith for the Control Plane (`Application -> Domain <- Infrastructure`) paired with a physically separated Layer 0 Execution Plane (`bridge/`) over mTLS gRPC:
- **`domain/`**: Pure Python stdlib (`jcs.py`, `dag.py`, `errors.py`, `contracts.py`). Zero SQLite, Redis, HTTP, or gRPC imports.
- **`security/`**: Asymmetric Ed25519 Capability Tokens v2 (`ADR-0017`) and Control Plane governance gates (`RightToRefuse`, `KillSwitch`, `SixFieldPolicy`).
- **`infrastructure/`**: SQLite WAL adapters (`VaultChainLedger`, `CheckpointStore`, `SQLiteFinOpsGateway`), optional `RedisFinOpsGateway`, `SkillsRegistry`, `BridgeClient`, fail-fast `PlatformConfig`.
- **`application/`**: `MetaCore` orchestrator, `MetaPlanner`, `SelfHealingLoop` (with constraint feedback injection), `WorkerRegistry`, and CLI entrypoint.

## 2. Control vs Execution Planes (Hot Path & Isolation)
- **Control Plane (Python)**: Owns `Ed25519PrivateKey`, DAG planning, policy evaluation, FinOps accounting, checkpointing, and audit signing. Never spawns untrusted OS shells directly.
- **Execution Plane (Go Layer 0)**: Runs in a locked-down container (`--network=none` or `internal: true`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges:true`, UID `65534:65534`, `noexec` `/tmp`, `pids_limit=64`, `mem_limit=256m`). Holds ONLY `Ed25519PublicKey` keyring.

## 3. Data Physics
- **Mutation Model**: Explicit pessimistic write serialization (`BEGIN IMMEDIATE`) on autocommit SQLite connections (`isolation_level=None`) + intra-process `threading.Lock`. Prevents TOCTOU hash-chain forks in `VaultChainLedger` and spend races in `SQLiteFinOpsGateway`.
- **Canonicalization**: Single RFC 8785 (JCS) implementation (`domain/jcs.py`) across all trust boundaries.
- **Financial Arithmetic**: Exact integer micro-USD (`1 USD = 1_000_000 micro-USD`) — eliminates IEEE-754 float accumulation drift in both SQLite (`INTEGER`) and Redis (`INCRBY`).
- **Idempotency & Replay Protection**: Bounded `ReplayCache` (allow-once `jti` up to `exp`, fail-closed at capacity); monotonic `AUTOINCREMENT id` in `CheckpointStore` (eliminates 1-second `CURRENT_TIMESTAMP` ties).
- **Backpressure**: Go bridge enforces `grpc.MaxRecvMsgSize(2 MiB)`, `grpc.MaxConcurrentStreams(16)`, bounded execution semaphore (`MAX_CONCURRENT_EXECS=4`), and per-stream `cappedBuffer` (`MAX_OUTPUT_BYTES=1 MiB`) with explicit `truncated` signaling.

## 4. Blast Radius Matrix
| Dependency | 10x Latency Behavior | Outage Behavior | Recovery Mode |
|---|---|---|---|
| Layer 0 Go Bridge | `stream.Context()` + `EXEC_TIMEOUT_MS=30000` kills entire process group (`Setpgid` + `kill(-pid, SIGKILL)`) + `WaitDelay=2s` bounds escaped pipes | `BridgeClient` returns typed failure -> `SelfHealingLoop` injects error feedback (max 3 attempts) -> `ESCALATED` | Fail-Closed per node; checkpoint preserved for `resume_goal()` |
| SQLite Storage (`WAL`) | `PRAGMA busy_timeout=5000` absorbs transient write contention | Exception aborts transaction (`ROLLBACK`); no partial state committed | Restore from verified SQLite backup (`sqlite3 .backup`); verify with `VaultChainLedger.verify_chain()` |
| Optional Redis (`multi-node`) | `socket_timeout=2.0s` prevents thread hang; `register_script()` self-heals `NOSCRIPT` after `SCRIPT FLUSH` | `FINOPS_FAIL_CLOSED=true` denies all tool/LLM execution immediately | Fail-Closed (safety over unmonitored spend) |
| KillSwitch Signal | Checked before every DAG batch, before every node, and before every retry inside `SelfHealingLoop` | Immediately transitions run to `HALTED` and checkpoints remaining nodes as `PENDING` | Operator inspects `VaultChainLedger`, resets switch, calls `resume_goal()` |

## 5. Evolution Path (1x -> 10x -> 100x)
- **1x (Current — Single Host)**: Modular Python Control Plane + SQLite WAL + local Go Bridge container.
- **10x (Multi-Worker Control Plane)**: First physical bottleneck is single-file SQLite writer contention across hosts. Resolution without touching `domain/` or `application/`: switch `FINOPS_BACKEND=redis` (`--profile multi-node`) and implement `PostgresCheckpointStore` / `PostgresVaultChainLedger` behind existing `CheckpointPort` and `AuditLedgerPort`.
- **100x (Fleet Orchestration)**: Partition runs by `tenant_id` across stateless Control Plane replicas + autoscaled gVisor/Firecracker Layer 0 Bridge pools + external KMS/HSM for Ed25519 signing.
