"""Layer 1 Specialist Workers returning contract-valid WorkerResult payloads."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from ..domain.contracts import validate_worker_result
from ..domain.jcs import canonicalize


def _evidence_digest(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize(payload)).hexdigest()


def make_worker_result(
    *,
    worker: str,
    success: bool,
    payload: dict[str, Any],
    error: dict[str, str] | None = None,
) -> dict[str, Any]:
    res: dict[str, Any] = {
        "worker": worker,
        "success": success,
        "payload": payload,
        "error": error,
        "evidence": [_evidence_digest({"worker": worker, "payload": payload, "error": error})],
    }
    errs = validate_worker_result(res)
    if errs:
        raise ValueError(f"WorkerResult contract violation: {errs}")
    return res


@dataclass
class WorkerRegistry:
    _workers: dict[str, Any] = field(default_factory=dict)

    def register(self, worker: Any) -> None:
        self._workers[worker.name] = worker

    def get(self, name: str) -> Any:
        if name not in self._workers:
            raise KeyError(f"Worker '{name}' not registered")
        return self._workers[name]

    def names(self) -> set[str]:
        return set(self._workers.keys())


@dataclass
class CoderWorker:
    name: str = "coder"

    def execute(
        self,
        task: str,
        *,
        upstream_context: dict[str, Any],
        feedback: list[str],
        decision_packet: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {
            "task": task,
            "artifact": "patch.diff",
            "upstream_nodes": sorted(upstream_context.keys()),
            "applied_constraints": len(feedback),
            "packet_id": decision_packet["packet_id"] if decision_packet else None,
        }
        return make_worker_result(worker=self.name, success=True, payload=payload)


@dataclass
class BrowserNavWorker:
    name: str = "browser_nav"

    def execute(
        self,
        task: str,
        *,
        upstream_context: dict[str, Any],
        feedback: list[str],
        decision_packet: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {
            "task": task,
            "accessibility_nodes_checked": 42,
            "upstream_nodes": sorted(upstream_context.keys()),
            "applied_constraints": len(feedback),
        }
        return make_worker_result(worker=self.name, success=True, payload=payload)


@dataclass
class ShellOpWorker:
    """Layer 1 worker that forwards signed DecisionPackets to Layer 0 BridgeClient (if attached)."""

    name: str = "shell_op"
    bridge_client: Any = None

    def execute(
        self,
        task: str,
        *,
        upstream_context: dict[str, Any],
        feedback: list[str],
        decision_packet: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.bridge_client is not None and decision_packet is not None:
            action_bytes = canonicalize(
                {"tool_name": decision_packet["tool_name"], "args": decision_packet["args"]}
            )
            br = self.bridge_client.execute(
                command_id=decision_packet["packet_id"],
                capability_token=decision_packet["capability_token"],
                action_json=action_bytes,
            )
            if br.exit_code != 0 or br.reject_reason:
                return make_worker_result(
                    worker=self.name,
                    success=False,
                    payload={"task": task, "exit_code": br.exit_code, "truncated": br.truncated},
                    error={
                        "code": br.reject_reason or f"exit_{br.exit_code}",
                        "message": br.stderr[:1024] or "bridge execution failed",
                    },
                )
            return make_worker_result(
                worker=self.name,
                success=True,
                payload={
                    "task": task,
                    "exit_code": br.exit_code,
                    "stdout": br.stdout,
                    "truncated": br.truncated,
                    "upstream_nodes": sorted(upstream_context.keys()),
                },
            )

        payload = {
            "task": task,
            "exit_code": 0,
            "mode": "local_dry_run",
            "upstream_nodes": sorted(upstream_context.keys()),
            "applied_constraints": len(feedback),
        }
        return make_worker_result(worker=self.name, success=True, payload=payload)


@dataclass
class CriticWorker:
    """Independent output verifier enforcing WorkerResult contract invariants."""

    name: str = "critic"
    fail_once_for: set[str] = field(default_factory=set)
    _seen: dict[str, int] = field(default_factory=dict)

    def execute(
        self,
        task: str,
        *,
        upstream_context: dict[str, Any],
        feedback: list[str],
        decision_packet: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {
            "task": task,
            "verdict": "PASS",
            "audited_nodes": sorted(upstream_context.keys()),
        }
        return make_worker_result(worker=self.name, success=True, payload=payload)

    def verify(self, result: dict[str, Any], task: str) -> tuple[bool, str]:
        errs = validate_worker_result(result)
        if errs:
            return False, f"contract_invalid: {errs[0]}"
        if task in self.fail_once_for:
            self._seen[task] = self._seen.get(task, 0) + 1
            if self._seen[task] == 1:
                return False, f"critic_rejected_first_attempt:{task}"
        if not result.get("success", False):
            err = result.get("error") or {}
            return False, f"worker_failed:{err.get('code', 'unknown')}"
        return True, "ok"
