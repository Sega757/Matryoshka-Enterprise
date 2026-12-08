"""Consumer-side ports (Hexagonal / Clean Architecture boundaries)."""
from __future__ import annotations

from typing import Any, Protocol

from ..domain.dag import ExecutionGraph, PlanStepSpec


class ReasoningEnginePort(Protocol):
    def decompose(self, goal: str, *, allowed_workers: set[str]) -> list[PlanStepSpec]: ...


class WorkerPort(Protocol):
    name: str

    def execute(
        self,
        task: str,
        *,
        upstream_context: dict[str, Any],
        feedback: list[str],
        decision_packet: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


class VerifierPort(Protocol):
    def verify(self, result: dict[str, Any], task: str) -> tuple[bool, str]: ...


class FinOpsPort(Protocol):
    def allow(self, cost_usd: float = 0.001, *, req_id: str | None = None) -> tuple[bool, str]: ...
    def has_remaining_budget(self, cost_usd: float = 0.001) -> bool: ...


class AuditLedgerPort(Protocol):
    def append(self, run_id: str, event: str, payload: Any) -> str: ...
    def verify_chain(self, *, require_signatures: bool = False) -> bool: ...


class CheckpointPort(Protocol):
    def save(self, run_id: str, graph: ExecutionGraph) -> int: ...
    def load_latest(self, run_id: str) -> ExecutionGraph | None: ...
