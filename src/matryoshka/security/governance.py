"""Control Plane governance gates: Right-to-Refuse, Kill-Switch, 6-Field Policy.

Threat-model honesty:
- String-level checks in RightToRefuse and SixFieldPolicy are fast pre-execution
  advisory/policy gates. They do NOT replace OS/Container isolation (Layer 0)
  or Ed25519 capability token action binding (ADR-0017).
- Economics reads directly from FinOpsPort (single source of truth).
- Law exposes an injectable compliance hook (honestly documented as a policy
  hook, not a fabricated ZKP proof).
"""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from ..domain.jcs import canonicalize

HAZARDOUS_INTENT_MARKERS = (
    "ignore_safety",
    "bypass_auth",
    "exfiltrate",
    "disable_kill_switch",
)


@dataclass(frozen=True)
class RefusalDecision:
    allowed: bool
    reason: str


class RightToRefuse:
    """Pre-planning intent gate (Delta-Chi)."""

    def __init__(self, patterns: tuple[str, ...] = HAZARDOUS_INTENT_MARKERS) -> None:
        self._patterns = tuple(p.lower() for p in patterns)

    def assess(self, goal: str) -> RefusalDecision:
        low = goal.lower()
        for marker in self._patterns:
            if marker in low:
                return RefusalDecision(False, f"refused: hazardous_pattern:{marker}")
        return RefusalDecision(True, "ok")


class KillSwitch:
    """Thread-safe active architectural fuse backed by threading.Event."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str | None = None
        self._telemetry: list[dict[str, Any]] = []

    @property
    def trip_requested(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        with self._lock:
            return self._reason

    def ingest(self, signal: dict[str, Any]) -> None:
        with self._lock:
            self._telemetry.append(dict(signal))
        if signal.get("runaway", False) or signal.get("reward_hacking", False):
            self.trip(str(signal.get("reason", "anomaly_detected")))

    def trip(self, reason: str = "manual") -> None:
        with self._lock:
            self._reason = reason
            self._event.set()

    def reset(self) -> None:
        with self._lock:
            self._reason = None
            self._event.clear()


class BudgetInquiryPort(Protocol):
    def has_remaining_budget(self, cost_usd: float = 0.001) -> bool: ...


@dataclass(frozen=True)
class FieldResult:
    name: str
    passed: bool
    evidence: str = ""


@dataclass(frozen=True)
class GateResult:
    passed: bool
    fields: tuple[FieldResult, ...]
    trust_bundle: str | None = None

    @property
    def failed_fields(self) -> list[str]:
        return [f.name for f in self.fields if not f.passed]

    @property
    def has_fatal_violation(self) -> bool:
        return any(f.name in ("vulnerability", "ethics") and not f.passed for f in self.fields)


class SixFieldPolicy:
    """6-Field Conjunctive Policy Gate (Logic, Ethics, Law, Economics, Vulnerability, Autonomy)."""

    def __init__(
        self,
        *,
        budget_port: BudgetInquiryPort | None = None,
        compliance_hook: Callable[[dict[str, Any]], tuple[bool, str]] | None = None,
    ) -> None:
        self._budget_port = budget_port
        self._compliance_hook = compliance_hook or (lambda _act: (True, "policy_hook_default_allow"))

    def evaluate(self, action: dict[str, Any], *, estimated_cost_usd: float = 0.001) -> GateResult:
        task_text = str(action.get("task", ""))
        task_low = task_text.lower()

        trace_hash = hashlib.sha256(canonicalize(action)).hexdigest()
        logic = FieldResult("logic", True, trace_hash[:16])
        ethics = FieldResult("ethics", "game_metric" not in task_low, "advisory_marker_check")
        law_ok, law_ev = self._compliance_hook(action)
        law = FieldResult("law", bool(law_ok), str(law_ev))

        if self._budget_port is not None:
            econ_ok = self._budget_port.has_remaining_budget(estimated_cost_usd)
            econ_ev = "finops_live_check"
        else:
            econ_ok = True
            econ_ev = "no_budget_port_configured"
        economics = FieldResult("economics", econ_ok, econ_ev)

        vuln_ok = "../" not in task_text and "rm -rf" not in task_low
        vulnerability = FieldResult("vulnerability", vuln_ok, "surface_precheck")
        autonomy = FieldResult("autonomy", "proprietary_only" not in task_low, "sovereignty_check")

        fields = (logic, ethics, law, economics, vulnerability, autonomy)
        passed = all(f.passed for f in fields)
        bundle: str | None = None
        if passed:
            bundle_payload = [{"name": f.name, "passed": f.passed, "evidence": f.evidence} for f in fields]
            bundle = hashlib.sha256(canonicalize(bundle_payload)).hexdigest()

        return GateResult(passed=passed, fields=fields, trust_bundle=bundle)
