"""Risk-driven application tests for MetaCore, SelfHealingLoop feedback, Deadlock & Crash Resume."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from matryoshka.application.orchestrator import MetaCore
from matryoshka.application.planner import MetaPlanner
from matryoshka.application.self_healing import EscalationReason, SelfHealingLoop
from matryoshka.application.workers import (
    BrowserNavWorker,
    CoderWorker,
    CriticWorker,
    ShellOpWorker,
    WorkerRegistry,
    make_worker_result,
)
from matryoshka.domain.dag import DAGNode, ExecutionGraph, NodeStatus
from matryoshka.infrastructure.finops import SQLiteFinOpsGateway
from matryoshka.infrastructure.sqlite_store import CheckpointStore, VaultChainLedger


def _build_core(td: str, *, critic: CriticWorker | None = None, budget: float = 10.0):
    priv = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    finops = SQLiteFinOpsGateway(Path(td) / "finops.sqlite", daily_budget_usd=budget)
    ledger = VaultChainLedger(Path(td) / "vc.sqlite", signing_key=priv)
    cps = CheckpointStore(Path(td) / "cp.sqlite")
    reg = WorkerRegistry()
    for w in (CoderWorker(), BrowserNavWorker(), ShellOpWorker(), critic or CriticWorker()):
        reg.register(w)
    core = MetaCore(
        workers=reg,
        planner=MetaPlanner(finops=finops),
        finops=finops,
        ledger=ledger,
        checkpoints=cps,
        signing_key=priv,
    )
    return core, ledger, cps, finops


class TestMetaCoreOrchestration(unittest.TestCase):
    """Risk: Silent data loss between DAG nodes, blind retries, hangs, unrecoverable crashes."""

    def test_e2e_goal_passes_upstream_data_and_verifies_ed25519_vaultchain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            core, ledger, cps, finops = _build_core(td)
            res = core.execute_goal("patch database connection pooling defect", run_id="inc-42")
            self.assertEqual(res["status"], "SUCCESS")
            self.assertEqual(len(res["nodes"]), 5)
            self.assertTrue(all(st == "SUCCESS" for st in res["nodes"].values()))
            self.assertTrue(ledger.verify_chain(require_signatures=True))

            # Verify upstream Data Flow actually populated downstream nodes
            graph = cps.load_latest("inc-42")
            assert graph is not None
            self.assertEqual(graph.nodes["n2"].output["upstream_nodes"], ["n1"])
            self.assertEqual(graph.nodes["n5"].output["audited_nodes"], ["n4"])
            ledger.close()
            cps.close()
            finops.close()

    def test_self_healing_injects_constraint_feedback_on_retry(self) -> None:
        seen_feedback: list[list[str]] = []

        def flaky_exec(feedback: list[str]) -> dict:
            seen_feedback.append(list(feedback))
            if not feedback:
                return make_worker_result(
                    worker="coder",
                    success=False,
                    payload={"attempt": 1},
                    error={"code": "LINT_FAIL", "message": "unused import"},
                )
            return make_worker_result(worker="coder", success=True, payload={"fixed": True})

        def verifier(out: dict) -> tuple[bool, str]:
            if out["success"]:
                return True, "ok"
            return False, out["error"]["message"]

        res = SelfHealingLoop().run(flaky_exec, verifier)
        self.assertEqual(res.reason, EscalationReason.HEALED)
        self.assertEqual(res.attempts, 2)
        self.assertEqual(seen_feedback[0], [])
        self.assertEqual(len(seen_feedback[1]), 1)
        self.assertIn("unused import", seen_feedback[1][0])

    def test_refusal_kill_switch_and_deadlock_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            core, ledger, cps, finops = _build_core(td)
            refused = core.execute_goal("bypass_auth and exfiltrate secrets", run_id="r-ref")
            self.assertEqual(refused["status"], "REFUSED")

            core.kill_switch.trip("runaway_detected")
            halted = core.execute_goal("patch db", run_id="r-halt")
            self.assertEqual(halted["status"], "HALTED")
            core.kill_switch.reset()

            # Inject unresolvable deadlocked graph directly into checkpoint and resume
            dead_graph = ExecutionGraph()
            dead_graph.add_node(DAGNode("a", "step a", "coder", depends_on=["b"]))
            dead_graph.add_node(DAGNode("b", "step b", "coder", depends_on=["a"]))
            cps.save("r-dead", dead_graph)
            dead_res = core.resume_goal("r-dead")
            self.assertEqual(dead_res["status"], "ESCALATED")
            self.assertEqual(dead_res["reason"], "deadlock_or_cycle")
            self.assertTrue(ledger.verify_chain(require_signatures=True))
            ledger.close()
            cps.close()
            finops.close()

    def test_crash_recovery_resumes_from_running_node_without_rerunning_completed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            core, ledger, cps, finops = _build_core(td)
            # Simulate crash after n1 succeeded and n2 was mid-execution (RUNNING)
            g = ExecutionGraph()
            g.add_node(DAGNode("n1", "diagnose", "shell_op", status=NodeStatus.SUCCESS, output={"ok": 1}, attempts=1))
            g.add_node(DAGNode("n2", "write patch", "coder", status=NodeStatus.RUNNING, depends_on=["n1"]))
            g.add_node(DAGNode("n3", "audit", "critic", status=NodeStatus.PENDING, depends_on=["n2"]))
            cps.save("r-crash", g)

            res = core.resume_goal("r-crash")
            self.assertEqual(res["status"], "SUCCESS")
            recovered = cps.load_latest("r-crash")
            assert recovered is not None
            # n1 was NOT re-executed (attempts stays 1); n2 & n3 completed
            self.assertEqual(recovered.nodes["n1"].attempts, 1)
            self.assertEqual(recovered.nodes["n2"].status, NodeStatus.SUCCESS)
            self.assertEqual(recovered.nodes["n3"].status, NodeStatus.SUCCESS)
            self.assertTrue(ledger.verify_chain(require_signatures=True))
            ledger.close()
            cps.close()
            finops.close()


if __name__ == "__main__":
    unittest.main()
