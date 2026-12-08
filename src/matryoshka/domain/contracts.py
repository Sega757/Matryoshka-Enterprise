"""Contract validation for DecisionPacket and WorkerResult (JSON Schema Draft 2020-12).

Uses full `jsonschema.Draft202012Validator` paired with strict ECMA-262
end-of-string enforcement (Python's re '$' matches before a trailing '\n').
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

_SCHEMAS_DIR = Path(__file__).resolve().parents[3] / "schemas"

DECISION_PACKET_SCHEMA: dict[str, Any] = json.loads(
    (_SCHEMAS_DIR / "decision_packet.v2.json").read_text(encoding="utf-8")
)
WORKER_RESULT_SCHEMA: dict[str, Any] = json.loads(
    (_SCHEMAS_DIR / "worker_result.v2.json").read_text(encoding="utf-8")
)

_DP_VALIDATOR = Draft202012Validator(DECISION_PACKET_SCHEMA)
_WR_VALIDATOR = Draft202012Validator(WORKER_RESULT_SCHEMA)


def _check_no_trailing_newline(inst: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Enforce ECMA-262 '$' semantics (rejecting trailing '\\n' matched by Python's '$')."""
    errs: list[str] = []
    if isinstance(inst, str):
        pat = schema.get("pattern")
        if pat and pat.endswith("$") and inst.endswith("\n"):
            errs.append(f"{path}: trailing newline rejected by ECMA-262 '$'")
    elif isinstance(inst, dict):
        props = schema.get("properties", {})
        for k, v in inst.items():
            if k in props:
                errs.extend(_check_no_trailing_newline(v, props[k], f"{path}.{k}"))
    elif isinstance(inst, list) and "items" in schema:
        for i, v in enumerate(inst):
            errs.extend(_check_no_trailing_newline(v, schema["items"], f"{path}[{i}]"))
    return errs


def validate_decision_packet(packet: dict[str, Any]) -> list[str]:
    errs = [
        f"{'.'.join(str(p) for p in e.absolute_path) or '$'}: {e.message}"
        for e in _DP_VALIDATOR.iter_errors(packet)
    ]
    errs.extend(_check_no_trailing_newline(packet, DECISION_PACKET_SCHEMA))
    return errs


def validate_worker_result(result: dict[str, Any]) -> list[str]:
    errs = [
        f"{'.'.join(str(p) for p in e.absolute_path) or '$'}: {e.message}"
        for e in _WR_VALIDATOR.iter_errors(result)
    ]
    errs.extend(_check_no_trailing_newline(result, WORKER_RESULT_SCHEMA))
    if isinstance(result, dict):
        if result.get("success") is True and result.get("error") is not None:
            errs.append("invariant: success=true requires error=null")
        if result.get("success") is False and result.get("error") is None:
            errs.append("invariant: success=false requires non-null error object")
    return errs
