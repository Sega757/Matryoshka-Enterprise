"""RFC 8785 JSON Canonicalization Scheme (JCS).

Pure standard-library implementation used as the single canonicalizer across
all trust boundaries (Capability Token action_hash, VaultChain envelopes).
Handles ECMAScript float formatting via Decimal(repr()), UTF-16-BE key sorting,
IEEE-754 safe integer bounds, and lone surrogate rejection.
"""
from __future__ import annotations

import math
from decimal import Decimal
from typing import Any

from .errors import CanonicalizationError

MAX_SAFE_INT = 2**53 - 1
MAX_DEPTH = 64
_SHORT_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _fmt_str(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("lone surrogate in string") from exc
    out = ['"']
    for ch in value:
        esc = _SHORT_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _fmt_float(value: float) -> str:
    if not math.isfinite(value):
        raise CanonicalizationError("NaN/Infinity is invalid in RFC 8785")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    _, digits_tuple, exp = Decimal(repr(abs(value))).as_tuple()
    digits = "".join(map(str, digits_tuple))
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    digits = stripped
    k = len(digits)
    n = exp + k
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        ep = f"e{'+' if e >= 0 else '-'}{abs(e)}"
        body = digits + ep if k == 1 else f"{digits[0]}.{digits[1:]}{ep}"
    return sign + body


def _serialize(value: Any, depth: int, out: list[str]) -> None:
    if depth > MAX_DEPTH:
        raise CanonicalizationError(f"nesting exceeds max depth {MAX_DEPTH}")
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, str):
        out.append(_fmt_str(value))
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonicalizationError("integer exceeds IEEE-754 safe bound; encode as string")
        out.append(str(value))
    elif isinstance(value, float):
        out.append(_fmt_float(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _serialize(item, depth + 1, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError("object keys must be strings")
        out.append("{")
        sorted_keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        for i, key in enumerate(sorted_keys):
            if i:
                out.append(",")
            out.append(_fmt_str(key))
            out.append(":")
            _serialize(value[key], depth + 1, out)
        out.append("}")
    else:
        raise CanonicalizationError(f"unsupported type: {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return RFC 8785 canonical UTF-8 JSON bytes."""
    out: list[str] = []
    _serialize(value, 0, out)
    return "".join(out).encode("utf-8")
