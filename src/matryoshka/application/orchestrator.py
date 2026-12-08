"""META-CORE Closed-Loop Orchestrator (Perceive -> Think -> Act -> Check).

Fixes all Phase 2.1 orchestration defects:
- Real upstream Data Flow (`graph.upstream_context(node.id)` passed to workers).
- Real crash recovery (`resume_goal(run_id)` loads latest monotonic checkpoint).
- Immediate batch abort when any node escalates or KillSwitch trips.
- Zero redundant FinOps burn on non-fatal retries; FinOps charged once per attempt.
- Ed25519 DecisionPacket issuance (ADR-0017) validated against Draft 2020-12 schema.
- Runtime deadlock circuit-breaker (`not ready and not graph.is_complete()`).
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..domain.contracts import validate_decision_packet
from ..domain.dag import ExecutionGraph, NodeStatus
from ..domain.errors import BudgetExceededError, PlanValidationError
from ..security.capability import compute_action_hash, issue_token
from ..security.governance import KillSwitch, RightToRefuse, SixFieldPolicy
from .planner import MetaPlanner
from .ports import AuditLedgerPort, CheckpointPort, FinOpsPort
from .self_healing import EscalationReason, SelfHealingLoop
from .workers import WorkerRegistry


@dataclass
class MetaCore:
    workers: WorkerRegistry = field(default_factory=WorkerRegistry)
    planner: MetaPlanner = field(default_factory=MetaPlanner)
    refusal_gate: RightToRefuse = field(default_factory=RightToRefuse)
    kill_switch: KillSwitch = field(default_factory=KillSwitch)
    finops: FinOpsPort | None = None
    policy: SixFieldPolicy | None = None
    ledger: AuditLedgerPort | None = None
    checkpoints: CheckpointPort | None = None
    signing_key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    bridge_aud: str = "bridge-node-01"
    bridge_kid: str = "bridge-key-01"
    token_ttl_s: int = 45
    clock: Callable[[], int] = field(default_factory=lambda: lambda: int(time.time()))
    uuid_gen: Callable[[], str] = field(default_factory=lambda: lambda: str(uuid.uuid4()))

    def __post_init__(self) -> None:
        if self.policy is None:
            self.policy = SixFieldPolicy(budget_port=self.finops)

    def _audit(self, run_id: str, event: str, payload: dict[str, Any]) -> None:
        if self.ledger is not None:
            self.ledger.append(run_id, event, payload)

    def _checkpoint(self, run_id: str, graph: ExecutionGraph) -> None:
        if self.checkpoints is not None:
            self.checkpoints.save(run_id, graph)

    def _mint_decision_packet(
        self,
        *,
        run_id: str,
        node_id: str,
        tool_name: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        now = self.clock()
        packet_id = self.uuid_gen()
        _, ah = compute_action_hash(tool_name, args)
        claims = {
            "jti": self.uuid_gen(),
            "iat": now,
            "exp": now + self.token_ttl_s,
            "aud": self.bridge_aud,
            "kid": self.bridge_kid,
            "run_id": run_id,
            "node_id": node_id,
            "action_hash": ah,
        }
        token = issue_token(self.signing_key, claims)
        packet = {
            "packet_id": packet_id,
            "run_id": run_id,
            "node_id": node_id,
            "tool_name": tool_name,
            "args": args,
            "action_hash": ah,
            "capability_token": token,
        }
        errs = validate_decision_packet(packet)
        if errs:
            raise ValueError(f"DecisionPacket contract error: {errs}")
        return packet

    def execute_goal(self, goal: str, run_id: str = "run-001") -> dict[str, Any]:
        refusal = self.refusal_gate.assess(goal)
        if not refusal.allowed:
            self._audit(run_id, "goal_refused", {"goal": goal, "reason": refusal.reason})
            return {"status": "REFUSED", "reason": refusal.reason, "run_id": run_id}

        try:
            graph = self.planner.build_graph(
                goal,
                allowed_workers=self.workers.names() or None,
            )
        except BudgetExceededError as exc:
            self._audit(run_id, "planning_budget_denied", {"reason": exc.message})
            return {"status": "ESCALATED", "reason": exc.code, "run_id": run_id}
        except PlanValidationError as exc:
            self._audit(run_id, "plan_rejected", {"code": exc.code, "detail": exc.message})
            return {"status": "ESCALATED", "reason": exc.code, "run_id": run_id}

        self._checkpoint(run_id, graph)
        self._audit(run_id, "dag_built", {"nodes": list(graph.nodes.keys())})
        return self._run_graph(graph, run_id=run_id)

    def resume_goal(self, run_id: str) -> dict[str, Any]:
        """Recover the latest persisted graph checkpoint and continue execution."""
        if self.checkpoints is None:
            return {"status": "ESCALATED", "reason": "no_checkpoint_store", "run_id": run_id}
        graph = self.checkpoints.load_latest(run_id)
        if graph is None:
            return {"status": "ESCALATED", "reason": "checkpoint_not_found", "run_id": run_id}
        # Any node left RUNNING at crash time returns to PENDING for safe retry
        for node in graph.nodes.values():
            if node.status == NodeStatus.RUNNING:
                node.status = NodeStatus.PENDING
        self._audit(run_id, "dag_resumed", {"nodes": {n.id: n.status.value for n in graph.nodes.values()}})
        return self._run_graph(graph, run_id=run_id)

    def _run_graph(self, graph: ExecutionGraph, *, run_id: str) -> dict[str, Any]:
        assert self.policy is not None
        healing = SelfHealingLoop(kill_switch=self.kill_switch)

        while not graph.is_complete() and not graph.has_escalated():
            if self.kill_switch.trip_requested:
                self._audit(run_id, "kill_switch_tripped", {"reason": self.kill_switch.reason})
                return {"status": "HALTED", "reason": "kill_switch", "run_id": run_id}

            ready = graph.ready_nodes()
            if not ready and not graph.is_complete():
                self._audit(
                    run_id,
                    "deadlock_detected",
                    {"nodes": {n.id: n.status.value for n in graph.nodes.values()}},
                )
                return {"status": "ESCALATED", "reason": "deadlock_or_cycle", "run_id": run_id}

            for node in ready:
                if self.kill_switch.trip_requested:
                    self._audit(run_id, "kill_switch_tripped", {"reason": self.kill_switch.reason})
                    return {"status": "HALTED", "reason": "kill_switch", "run_id": run_id}

                node.status = NodeStatus.RUNNING
                self._checkpoint(run_id, graph)

                gate = self.policy.evaluate(
                    {"task": node.task, "worker": node.worker, "run_id": run_id, "node_id": node.id}
                )
                if not gate.passed:
                    node.attempts += 1
                    self._audit(
                        run_id,
                        "policy_failed",
                        {"node": node.id, "failed": gate.failed_fields, "attempts": node.attempts},
                    )
                    if gate.has_fatal_violation or node.attempts >= 3:
                        node.status = NodeStatus.ESCALATED
                        self._checkpoint(run_id, graph)
                        break  # Immediate batch abort on escalation
                    node.status = NodeStatus.PENDING
                    self._checkpoint(run_id, graph)
                    continue

                if self.finops is not None:
                    fin_ok, fin_reason = self.finops.allow(cost_usd=0.001)
                    if not fin_ok:
                        node.attempts += 1
                        node.status = NodeStatus.ESCALATED
                        self._audit(run_id, "finops_denied", {"node": node.id, "reason": fin_reason})
                        self._checkpoint(run_id, graph)
                        break

                self._audit(run_id, "policy_passed", {"node": node.id, "trust_bundle": gate.trust_bundle})

                worker = self.workers.get(node.worker)
                upstream = graph.upstream_context(node.id)
                packet = self._mint_decision_packet(
                    run_id=run_id,
                    node_id=node.id,
                    tool_name=f"worker.{node.worker}",
                    args={"task": node.task, "upstream_nodes": sorted(upstream.keys())},
                )

                def _exec(feedback: list[str], _w=worker, _n=node, _u=upstream, _p=packet) -> dict[str, Any]:
                    return _w.execute(
                        _n.task,
                        upstream_context=_u,
                        feedback=feedback,
                        decision_packet=_p,
                    )

                try:
                    critic = self.workers.get("critic")

                    def _verify(out: dict[str, Any], _c=critic, _t=node.task) -> tuple[bool, str]:
                        return _c.verify(out, _t)

                except KeyError:

                    def _verify(out: dict[str, Any]) -> tuple[bool, str]:
                        ok = isinstance(out, dict) and bool(out.get("success", False))
                        return ok, "ok" if ok else "worker_unsuccessful"

                result = healing.run(_exec, _verify)
                node.attempts += result.attempts

                if result.reason == EscalationReason.HALTED_BY_KILL_SWITCH:
                    node.status = NodeStatus.PENDING
                    self._checkpoint(run_id, graph)
                    self._audit(run_id, "kill_switch_tripped", {"reason": self.kill_switch.reason})
                    return {"status": "HALTED", "reason": "kill_switch", "run_id": run_id}

                if result.reason in (EscalationReason.SUCCESS, EscalationReason.HEALED) and result.output:
                    node.output = result.output["payload"]
                    node.artifact_digests = list(result.output["evidence"])
                    node.status = NodeStatus.SUCCESS
                    self._audit(
                        run_id,
                        "node_succeeded",
                        {
                            "node": node.id,
                            "reason": result.reason.value,
                            "attempts": node.attempts,
                            "evidence": node.artifact_digests,
                        },
                    )
                    self._checkpoint(run_id, graph)
                else:
                    node.status = NodeStatus.ESCALATED
                    self._audit(
                        run_id,
                        "node_escalated",
                        {"node": node.id, "attempts": node.attempts, "feedback": list(result.feedback_history)},
                    )
                    self._checkpoint(run_id, graph)
                    break  # Immediate batch abort on escalation

        final_status = "ESCALATED" if graph.has_escalated() else "SUCCESS"
        self._audit(run_id, "goal_completed", {"status": final_status})
        return {
            "status": final_status,
            "run_id": run_id,
            "nodes": {n.id: n.status.value for n in graph.nodes.values()},
        }
