"""Fail-fast startup configuration loader with secret masking."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..domain.errors import ConfigurationError


@dataclass(frozen=True)
class PlatformConfig:
    data_dir: Path
    skills_dir: Path
    daily_budget_usd: float
    velocity_cap_rpm: int
    finops_backend: str  # "sqlite" | "redis"
    finops_fail_closed: bool
    redis_url: str | None
    bridge_addr: str
    bridge_aud: str
    bridge_kid: str
    bridge_tls_enabled: bool
    signing_seed_hex: str | None

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> PlatformConfig:
        env = environ if environ is not None else os.environ
        data_dir = Path(env.get("MATRYOSHKA_DATA_DIR", "./data"))
        skills_dir = Path(env.get("MATRYOSHKA_SKILLS_DIR", "./skills"))

        try:
            daily_budget = float(env.get("FINOPS_DAILY_BUDGET_USD", "10.0"))
        except ValueError as exc:
            raise ConfigurationError("invalid_config", "FINOPS_DAILY_BUDGET_USD must be numeric") from exc
        if daily_budget <= 0:
            raise ConfigurationError("invalid_config", "FINOPS_DAILY_BUDGET_USD must be > 0")

        try:
            velocity_rpm = int(env.get("FINOPS_VELOCITY_CAP_RPM", "60"))
        except ValueError as exc:
            raise ConfigurationError("invalid_config", "FINOPS_VELOCITY_CAP_RPM must be integer") from exc
        if velocity_rpm <= 0:
            raise ConfigurationError("invalid_config", "FINOPS_VELOCITY_CAP_RPM must be > 0")

        redis_url = env.get("REDIS_URL") or None
        backend = env.get("FINOPS_BACKEND", "redis" if redis_url else "sqlite").lower()
        if backend not in ("sqlite", "redis"):
            raise ConfigurationError("invalid_config", f"unsupported FINOPS_BACKEND: {backend}")

        fc_raw = env.get("FINOPS_FAIL_CLOSED", "true").lower()
        if fc_raw not in ("true", "false", "1", "0"):
            raise ConfigurationError("invalid_config", f"invalid FINOPS_FAIL_CLOSED: {fc_raw}")
        fail_closed = fc_raw in ("true", "1")

        if backend == "redis" and not redis_url and fail_closed:
            raise ConfigurationError(
                "invalid_config",
                "FINOPS_BACKEND=redis requires REDIS_URL when FINOPS_FAIL_CLOSED=true",
            )

        tls_raw = env.get("HOST_BRIDGE_TLS", "true").lower()
        tls_enabled = tls_raw in ("true", "1")

        seed_hex = env.get("MATRYOSHKA_ED25519_SEED_HEX") or None
        if seed_hex is not None:
            try:
                raw_seed = bytes.fromhex(seed_hex)
            except ValueError as exc:
                raise ConfigurationError("invalid_config", "MATRYOSHKA_ED25519_SEED_HEX must be valid hex") from exc
            if len(raw_seed) != 32:
                raise ConfigurationError("invalid_config", "MATRYOSHKA_ED25519_SEED_HEX must be 32 bytes (64 hex)")

        return cls(
            data_dir=data_dir,
            skills_dir=skills_dir,
            daily_budget_usd=daily_budget,
            velocity_cap_rpm=velocity_rpm,
            finops_backend=backend,
            finops_fail_closed=fail_closed,
            redis_url=redis_url,
            bridge_addr=env.get("HOST_BRIDGE_ADDR", "bridge:50051"),
            bridge_aud=env.get("HOST_BRIDGE_AUD", "bridge-node-01"),
            bridge_kid=env.get("HOST_BRIDGE_KID", "bridge-key-01"),
            bridge_tls_enabled=tls_enabled,
            signing_seed_hex=seed_hex,
        )

    def safe_dict(self) -> dict[str, Any]:
        """Return log-safe configuration dictionary with all secrets masked."""
        return {
            "data_dir": str(self.data_dir),
            "skills_dir": str(self.skills_dir),
            "daily_budget_usd": self.daily_budget_usd,
            "velocity_cap_rpm": self.velocity_cap_rpm,
            "finops_backend": self.finops_backend,
            "finops_fail_closed": self.finops_fail_closed,
            "redis_url": "***MASKED***" if self.redis_url else None,
            "bridge_addr": self.bridge_addr,
            "bridge_aud": self.bridge_aud,
            "bridge_kid": self.bridge_kid,
            "bridge_tls_enabled": self.bridge_tls_enabled,
            "signing_seed_hex": "***MASKED***" if self.signing_seed_hex else None,
        }
