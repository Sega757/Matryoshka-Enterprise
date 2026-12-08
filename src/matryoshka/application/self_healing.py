"""Closed-loop Self-Healing Engine with error-feedback injection and Kill-Switch awareness.

Fixes Phase 1/2.1 blind retries: every failed attempt records a concrete
diagnostic constraint string into `feedback` and injects it into the next
attempt so workers do not repeat the exact same error 3 times.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from ..security.governance import KillSwitch

MAX_ATTEMPTS = 3


class EscalationReason(str, Enum):
    SUCCESS = "SUCCESS"
    HEALED = "HEALED"
    HITL_REQUIRED = "HITL_REQUIRED"
    HALTED_BY_KILL_SWITCH = "HALTED_BY_KILL_SWITCH"


@dataclass(frozen=True)
class HealingResult:
    reason: EscalationReason
    attempts: int
    output: dict[str, Any] | None = None
    feedback_history: tuple[str, ...] = field(default_factory=tuple)


class SelfHealingLoop:
    """Bounded 3-iteration retry loop with constraint feedback and HITL escalation."""

    def __init__(
        self,
        *,
        max_attempts: int = MAX_ATTEMPTS,
        kill_switch: KillSwitch | None = None,
        on_escalate: Callable[[str], None] | None = None,
    ) -> None:
        if max_attempts <= 0:
            raise ValueError("max_attempts must be > 0")
        self.max_attempts = max_attempts
        self._kill_switch = kill_switch
        self._on_escalate = on_escalate

    def run(
        self,
        executor: Callable[[list[str]], dict[str, Any]],
        verifier: Callable[[dict[str, Any]], tuple[bool, str]],
    ) -> HealingResult:
        feedback: list[str] = []

        for attempt in range(1, self.max_attempts + 1):
            if self._kill_switch is not None and self._kill_switch.trip_requested:
                return HealingResult(
                    reason=EscalationReason.HALTED_BY_KILL_SWITCH,
                    attempts=attempt - 1,
                    output=None,
                    feedback_history=tuple(feedback),
                )

            try:
                output = executor(list(feedback))
            except Exception as exc:
                feedback.append(f"attempt_{attempt}_exception: {type(exc).__name__}: {exc}")
                continue

            ok, verdict_msg = verifier(output)
            if ok:
                return HealingResult(
                    reason=EscalationReason.SUCCESS if attempt == 1 else EscalationReason.HEALED,
                    attempts=attempt,
                    output=output,
                    feedback_history=tuple(feedback),
                )
            feedback.append(f"attempt_{attempt}_rejected: {verdict_msg}")

        msg = f"exhausted {self.max_attempts} attempts; feedback={feedback}"
        if self._on_escalate is not None:
            self._on_escalate(msg)
        return HealingResult(
            reason=EscalationReason.HITL_REQUIRED,
            attempts=self.max_attempts,
            output=None,
            feedback_history=tuple(feedback),
        )
