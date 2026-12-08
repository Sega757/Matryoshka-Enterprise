"""CLI entrypoint for local reference execution and audit verification."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..infrastructure.config import PlatformConfig
from ..infrastructure.finops import RedisFinOpsGateway, SQLiteFinOpsGateway
from ..infrastructure.sqlite_store import CheckpointStore, VaultChainLedger
from .orchestrator import MetaCore
from .planner import MetaPlanner
from .workers import (
    BrowserNavWorker,
    CoderWorker,
    CriticWorker,
    ShellOpWorker,
    WorkerRegistry,
)


def build_platform(cfg: PlatformConfig) -> tuple[MetaCore, VaultChainLedger, CheckpointStore, object]:
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    priv = (
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cfg.signing_seed_hex))
        if cfg.signing_seed_hex
        else Ed25519PrivateKey.generate()
    )

    if cfg.finops_backend == "redis":
        finops = RedisFinOpsGateway(
            redis_url=cfg.redis_url,
            daily_budget_usd=cfg.daily_budget_usd,
            velocity_cap_rpm=cfg.velocity_cap_rpm,
            fail_closed=cfg.finops_fail_closed,
        )
    else:
        finops = SQLiteFinOpsGateway(
            db_path=cfg.data_dir / "finops.sqlite",
            daily_budget_usd=cfg.daily_budget_usd,
            velocity_cap_rpm=cfg.velocity_cap_rpm,
        )

    ledger = VaultChainLedger(cfg.data_dir / "vaultchain.sqlite", signing_key=priv)
    checkpoints = CheckpointStore(cfg.data_dir / "checkpoints.sqlite")

    workers = WorkerRegistry()
    for w in (CoderWorker(), BrowserNavWorker(), ShellOpWorker(), CriticWorker()):
        workers.register(w)

    core = MetaCore(
        workers=workers,
        planner=MetaPlanner(finops=finops),
        finops=finops,
        ledger=ledger,
        checkpoints=checkpoints,
        signing_key=priv,
        bridge_aud=cfg.bridge_aud,
        bridge_kid=cfg.bridge_kid,
    )
    return core, ledger, checkpoints, finops


def main() -> int:
    cfg = PlatformConfig.from_env()
    core, ledger, checkpoints, finops = build_platform(cfg)
    try:
        goal = " ".join(sys.argv[1:]).strip() or "patch database connection pooling defect"
        result = core.execute_goal(goal, run_id="demo-run-001")
        verified = ledger.verify_chain(require_signatures=True)
        out = {
            "config": cfg.safe_dict(),
            "result": result,
            "vaultchain_events": ledger.count(),
            "vaultchain_verified_with_ed25519": verified,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if result["status"] == "SUCCESS" and verified else 1
    finally:
        ledger.close()
        checkpoints.close()
        if hasattr(finops, "close"):
            finops.close()


if __name__ == "__main__":
    raise SystemExit(main())
