"""Typed domain exception hierarchy."""
from __future__ import annotations


class MatryoshkaError(Exception):
    """Base error for all platform invariants."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


class CanonicalizationError(MatryoshkaError):
    def __init__(self, detail: str) -> None:
        super().__init__("canonicalization_error", detail)


class TokenRejectedError(MatryoshkaError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code, detail)


class PlanValidationError(MatryoshkaError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code, detail)


class GovernanceError(MatryoshkaError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code, detail)


class BudgetExceededError(MatryoshkaError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code, detail)


class LedgerIntegrityError(MatryoshkaError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code, detail)


class ConfigurationError(MatryoshkaError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code, detail)
