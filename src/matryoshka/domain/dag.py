"""Directed Acyclic Graph (DAG) domain model and Kahn O(V+E) validation.

Pure stdlib domain module: zero SQLite, HTTP, or framework dependencies.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .errors import PlanValidationError

DEFAULT_ALLOWED_WORKERS = frozenset({"coder", "shell_op", "browser_nav", "critic"})
MAX_PLAN_STEPS = 20


class NodeStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    ESCALATED = "ESCALATED"


@dataclass
class DAGNode:
    id: str
    task: str
    worker: str
    status: NodeStatus = NodeStatus.PENDING
    output: Any = None
    attempts: int = 0
    depends_on: list[str] = field(default_factory=list)
    artifact_digests: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "task": self.task,
            "worker": self.worker,
            "status": self.status.value,
            "output": self.output,
            "attempts": self.attempts,
            "depends_on": list(self.depends_on),
            "artifact_digests": list(self.artifact_digests),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DAGNode:
        return cls(
            id=str(data["id"]),
            task=str(data["task"]),
            worker=str(data["worker"]),
            status=NodeStatus(data["status"]),
            output=data.get("output"),
            attempts=int(data.get("attempts", 0)),
            depends_on=list(data.get("depends_on", [])),
            artifact_digests=list(data.get("artifact_digests", [])),
        )


@dataclass(frozen=True)
class PlanStepSpec:
    id: str
    task: str
    worker: str
    deps: tuple[str, ...] = ()


def validate_plan_steps(
    steps: list[PlanStepSpec],
    *,
    allowed_workers: frozenset[str] | set[str] | None = None,
    max_steps: int = MAX_PLAN_STEPS,
) -> list[str]:
    """Validate structural invariants and prove acyclicity via Kahn's algorithm O(V+E).

    Returns topological execution order of step IDs on success.
    Raises PlanValidationError on empty plan, max-depth overflow, duplicate IDs,
    unknown workers, dangling dependencies, self-loops, or cycles.
    """
    if not steps:
        raise PlanValidationError("empty_plan", "plan must contain at least 1 step")
    if len(steps) > max_steps:
        raise PlanValidationError(
            "max_depth_exceeded",
            f"plan has {len(steps)} steps, max allowed is {max_steps}",
        )

    valid_workers = set(allowed_workers) if allowed_workers is not None else set(DEFAULT_ALLOWED_WORKERS)
    seen_ids: set[str] = set()
    for step in steps:
        if not step.id or not step.id.strip():
            raise PlanValidationError("invalid_step_id", "step id must be non-empty")
        if step.id in seen_ids:
            raise PlanValidationError("duplicate_step_id", f"duplicate step id: {step.id}")
        seen_ids.add(step.id)
        if step.worker not in valid_workers:
            raise PlanValidationError("unknown_worker", f"unknown worker: {step.worker}")

    in_degree: dict[str, int] = {s.id: 0 for s in steps}
    adj: dict[str, list[str]] = {s.id: [] for s in steps}

    for step in steps:
        dedup_deps: set[str] = set()
        for dep in step.deps:
            if dep not in seen_ids:
                raise PlanValidationError("missing_dependency", f"step {step.id} depends on missing {dep}")
            if dep == step.id:
                raise PlanValidationError("cyclic_dependency", f"self-loop on step {step.id}")
            if dep not in dedup_deps:
                dedup_deps.add(dep)
                adj[dep].append(step.id)
                in_degree[step.id] += 1

    queue: deque[str] = deque(s.id for s in steps if in_degree[s.id] == 0)
    topo_order: list[str] = []

    while queue:
        current = queue.popleft()
        topo_order.append(current)
        for neighbor in adj[current]:
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                queue.append(neighbor)

    if len(topo_order) != len(steps):
        raise PlanValidationError("cyclic_dependency", "cyclic dependency detected in DAG")

    return topo_order


class ExecutionGraph:
    """In-memory DAG aggregate root enforcing node transitions and upstream Data Flow."""

    def __init__(self, nodes: dict[str, DAGNode] | None = None) -> None:
        self.nodes: dict[str, DAGNode] = dict(nodes) if nodes else {}

    def add_node(self, node: DAGNode) -> None:
        if node.id in self.nodes:
            raise PlanValidationError("duplicate_step_id", f"node {node.id} already exists")
        self.nodes[node.id] = node

    def ready_nodes(self) -> list[DAGNode]:
        done = {n.id for n in self.nodes.values() if n.status == NodeStatus.SUCCESS}
        return [
            n
            for n in self.nodes.values()
            if n.status == NodeStatus.PENDING and set(n.depends_on).issubset(done)
        ]

    def upstream_context(self, node_id: str) -> dict[str, Any]:
        """Collect typed outputs and evidence digests from direct dependencies."""
        node = self.nodes[node_id]
        ctx: dict[str, Any] = {}
        for dep_id in node.depends_on:
            dep = self.nodes.get(dep_id)
            if dep is not None and dep.status == NodeStatus.SUCCESS:
                ctx[dep_id] = {
                    "worker": dep.worker,
                    "output": dep.output,
                    "artifact_digests": list(dep.artifact_digests),
                }
        return ctx

    def is_complete(self) -> bool:
        return bool(self.nodes) and all(n.status == NodeStatus.SUCCESS for n in self.nodes.values())

    def has_escalated(self) -> bool:
        return any(n.status == NodeStatus.ESCALATED for n in self.nodes.values())

    def snapshot_dict(self) -> dict[str, dict[str, Any]]:
        return {nid: node.to_dict() for nid, node in self.nodes.items()}

    @classmethod
    def from_snapshot_dict(cls, data: dict[str, dict[str, Any]]) -> ExecutionGraph:
        return cls(nodes={nid: DAGNode.from_dict(nd) for nid, nd in data.items()})
