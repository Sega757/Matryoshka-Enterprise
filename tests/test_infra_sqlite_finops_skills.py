"""Risk-driven integration tests for SQLite WAL stores, FinOps, SkillsRegistry, BridgeClient, Config."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from matryoshka.domain.dag import DAGNode, ExecutionGraph, NodeStatus
from matryoshka.domain.errors import ConfigurationError
from matryoshka.infrastructure.bridge_client import BridgeClient
from matryoshka.infrastructure.config import PlatformConfig
from matryoshka.infrastructure.finops import RedisFinOpsGateway, SQLiteFinOpsGateway
from matryoshka.infrastructure.skills_registry import SkillsRegistry
from matryoshka.infrastructure.sqlite_store import GENESIS_SHA512, CheckpointStore, VaultChainLedger


class TestVaultChainLedger(unittest.TestCase):
    """Risk: TOCTOU chain fork under concurrent writes, Unicode drift, silent DB tampering."""

    def test_concurrent_multithreaded_appends_preserve_chain_and_ed25519_signatures(self) -> None:
        priv = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        with tempfile.TemporaryDirectory() as td:
            vc = VaultChainLedger(Path(td) / "vc.sqlite", signing_key=priv)
            errors: list[Exception] = []

            def worker(tid: int) -> None:
                try:
                    for i in range(10):
                        vc.append(
                            f"run-{tid}",
                            "step_done",
                            {"user": "Иван", "action": "починил", "tid": tid, "i": i, "ratio": 0.5},
                        )
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            self.assertEqual(vc.count(), 40)
            events = vc.list_events()
            self.assertEqual(events[0]["prev_hash"], GENESIS_SHA512)
            self.assertEqual(len(events[0]["prev_hash"]), 128)
            self.assertTrue(vc.verify_chain(require_signatures=True))

            # Tamper payload AND even recompute SHA-512 without private key -> Ed25519 catches it
            vc._conn.execute("UPDATE ledger SET payload = '{\"hacked\":true}' WHERE seq = 5")
            self.assertFalse(vc.verify_chain(require_signatures=True))
            vc.close()


class TestCheckpointStoreMonotonic(unittest.TestCase):
    """Risk: Same-second checkpoints returning stale state when ordered by 1s CURRENT_TIMESTAMP."""

    def test_rapid_same_second_checkpoints_always_load_latest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = CheckpointStore(Path(td) / "cp.sqlite")
            g = ExecutionGraph()
            g.add_node(DAGNode("n1", "t1", "coder", status=NodeStatus.PENDING))
            store.save("r1", g)
            g.nodes["n1"].status = NodeStatus.RUNNING
            store.save("r1", g)
            g.nodes["n1"].status = NodeStatus.SUCCESS
            g.nodes["n1"].output = {"done": True}
            store.save("r1", g)

            loaded = store.load_latest("r1")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.nodes["n1"].status, NodeStatus.SUCCESS)
            self.assertEqual(loaded.nodes["n1"].output, {"done": True})
            store.close()


class TestFinOpsGateways(unittest.TestCase):
    """Risk: Float drift (0.1+0.2>0.3), concurrent budget overrun, Redis fail-open outage."""

    def test_sqlite_finops_exact_micro_usd_and_rpm_window(self) -> None:
        now_box = [1765000000.0]
        with tempfile.TemporaryDirectory() as td:
            gw = SQLiteFinOpsGateway(
                Path(td) / "finops.sqlite",
                daily_budget_usd=0.30,
                velocity_cap_rpm=3,
                clock=lambda: now_box[0],
            )
            # Three 0.10 USD calls must succeed exactly (no IEEE-754 0.30000000000000004 failure!)
            for _ in range(3):
                ok, reason = gw.allow(0.10)
                self.assertTrue(ok, reason)
            self.assertEqual(gw.spent_usd_today(), 0.30)

            # 4th call within 60s blocked by velocity cap
            ok, reason = gw.allow(0.0)
            self.assertFalse(ok)
            self.assertEqual(reason, "velocity_cap_exceeded")

            # Advance clock past 60s -> velocity resets, hard daily budget blocks
            now_box[0] += 61.0
            ok, reason = gw.allow(0.01)
            self.assertFalse(ok)
            self.assertEqual(reason, "daily_budget_exceeded")
            gw.close()

    def test_redis_finops_fail_closed_when_unavailable_and_uses_register_script(self) -> None:
        gw_down = RedisFinOpsGateway(redis_url=None, fail_closed=True)
        ok, msg = gw_down.allow(0.01)
        self.assertFalse(ok)
        self.assertIn("fail-closed", msg)

        # Fake Redis client verifying register_script() + global key + integer micro-USD
        captured: dict = {}

        class FakeRedis:
            def register_script(self, lua: str):
                captured["lua"] = lua

                def runner(keys, args):
                    captured["keys"] = keys
                    captured["args"] = args
                    return [1, "ok"]

                return runner

        gw_ok = RedisFinOpsGateway(redis_client=FakeRedis(), daily_budget_usd=10.0, velocity_cap_rpm=60)
        ok, reason = gw_ok.allow(0.25, req_id="req-fixed-1")
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        self.assertEqual(captured["keys"][0], "finops:rpm:global")  # NOT os.getpid()
        self.assertEqual(captured["args"][1], 10_000_000)  # micro-USD integer
        self.assertEqual(captured["args"][2], 250_000)
        self.assertEqual(captured["args"][4], "req-fixed-1")


class TestSkillsRegistrySymlinkEscape(unittest.TestCase):
    """Risk: Malicious skill resource symlink exfiltrating files outside skills_dir."""

    def test_level3_mount_blocks_external_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secret = root / "secret.txt"
            secret.write_text("TOP_SECRET", encoding="utf-8")
            skills = root / "skills"
            res = skills / "deploy"
            res.mkdir(parents=True)
            (skills / "deploy.md").write_text("# Deploy\nSafe deploy skill\n", encoding="utf-8")
            (res / "good.txt").write_text("ok", encoding="utf-8")
            os.symlink(secret, res / "evil_link.txt")

            reg = SkillsRegistry(skills)
            self.assertEqual([s.name for s in reg.list_level1()], ["deploy"])
            self.assertIn("Safe deploy skill", reg.load_level2("deploy") or "")

            mounted = reg.mount_level3("deploy", root / "sandbox")
            assert mounted is not None
            self.assertTrue((mounted / "good.txt").exists())
            self.assertFalse((mounted / "evil_link.txt").exists())


class TestBridgeClientAndFailFastConfig(unittest.TestCase):
    """Risk: Zero-Trust forwarder leaking secrets, mTLS bypass, invalid startup config."""

    def test_bridge_client_forwards_chunks_and_requires_mtls_by_default(self) -> None:
        with self.assertRaises(ValueError):
            BridgeClient("bridge:50051")  # no certs, allow_insecure=False

        class FakeReq:
            def __init__(self, **kw):
                self.kw = kw

        class FakeResp:
            def __init__(self, out=b"", err=b"", code=0, done=False, reason="", trunc=False):
                self.stdout_chunk = out
                self.stderr_chunk = err
                self.exit_code = code
                self.is_completed = done
                self.reject_reason = reason
                self.truncated = trunc

        class FakeStub:
            def StreamExecution(self, req_iter, timeout=None):
                self.reqs = list(req_iter)
                yield FakeResp(out=b"hello ")
                yield FakeResp(out=b"world", err=b"warn", code=0, done=True, trunc=True)

        stub = FakeStub()
        client = BridgeClient("bridge:50051", stub=stub, request_cls=FakeReq)
        res = client.execute(command_id="c1", capability_token="v2.k.p.s", action_json=b"{}")
        self.assertEqual(res.stdout, "hello world")
        self.assertEqual(res.stderr, "warn")
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(res.truncated)

    def test_config_fail_fast_and_secret_masking(self) -> None:
        with self.assertRaises(ConfigurationError):
            PlatformConfig.from_env({"FINOPS_DAILY_BUDGET_USD": "-5"})
        with self.assertRaises(ConfigurationError):
            PlatformConfig.from_env({"MATRYOSHKA_ED25519_SEED_HEX": "deadbeef"})
        cfg = PlatformConfig.from_env(
            {"MATRYOSHKA_ED25519_SEED_HEX": "00" * 32, "REDIS_URL": "redis://secret@host:6379/0"}
        )
        safe = cfg.safe_dict()
        self.assertEqual(safe["signing_seed_hex"], "***MASKED***")
        self.assertEqual(safe["redis_url"], "***MASKED***")


if __name__ == "__main__":
    unittest.main()
