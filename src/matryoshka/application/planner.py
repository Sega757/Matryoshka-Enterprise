"""Validated Meta-Planner enforcing Kahn O(V+E) acyclicity and FinOps budgeting."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..domain.dag import (
    DEFAULT_ALLOWED_WORKERS,
    DAGNode,
    ExecutionGraph,
    PlanStepSpec,
    validate_plan_steps,
)
from ..domain.errors import BudgetExceededError
from .ports import FinOpsPort, ReasoningEnginePort


class DeterministicIncidentPlanner:
    """Deterministic reference planner for offline tests and dry-runs."""

    def decompose(self, goal: str, *, allowed_workers: set[str]) -> list[PlanStepSpec]:
        low = goal.lower()
        if ("patch" in low or "fix" in low) and {"shell_op", "coder", "browser_nav", "critic"}.issubset(
            allowed_workers
        ):
            return [
                PlanStepSpec("n1", "diagnose root cause", "shell_op", ()),
                PlanStepSpec("n2", "write code patch", "coder", ("n1",)),
                PlanStepSpec("n3", "run unit tests", "shell_op", ("n2",)),
                PlanStepSpec("n4", "verify UI", "browser_nav", ("n3",)),
                PlanStepSpec("n5", "final audit", "critic", ("n4",)),
            ]
        return [
            PlanStepSpec("n1", goal, "coder", ()),
            PlanStepSpec("n2", "verify output", "critic", ("n1",)),
        ]


@dataclass
class MetaPlanner:
    engine: ReasoningEnginePort = field(default_factory=DeterministicIncidentPlanner)
    finops: FinOpsPort | None = None
    planning_cost_usd: float = 0.01

    def build_graph(
        self,
        goal: str,
        *,
        allowed_workers: set[str] | None = None,
    ) -> ExecutionGraph:
        if self.finops is not None:
            ok, reason = self.finops.allow(cost_usd=self.planning_cost_usd)
            if not ok:
                raise BudgetExceededError("finops_planning_denied", reason)

        workers = allowed_workers if allowed_workers is not None else set(DEFAULT_ALLOWED_WORKERS)
        steps = self.engine.decompose(goal, allowed_workers=workers)
        validate_plan_steps(steps, allowed_workers=workers)

        graph = ExecutionGraph()
        for step in steps:
            graph.add_node(
                DAGNode(
                    id=step.id,
                    task=step.task,
                    worker=step.worker,
                    depends_on=list(step.deps),
                )
            )
        return graph
