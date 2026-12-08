"""Atomic Financial Governance Gateways (ADR-0016).

Two production backends sharing the exact same integer micro-USD arithmetic
(1 USD = 1_000_000 micro-USD, zero IEEE-754 float accumulation drift):
1. SQLiteFinOpsGateway (default single-node, zero-broker per v6 ADR-0):
   Atomic BEGIN IMMEDIATE SQLite WAL transaction with sliding 60s RPM window
   and UTC calendar-date budget key. Persists across restarts with zero Redis.
2. RedisFinOpsGateway (optional multi-node distributed trigger):
   Single atomic Redis Lua script using `register_script()` (resilient to
   SCRIPT FLUSH / NOSCRIPT), global/tenant RPM key (NEVER os.getpid()),
   integer micro-USD INCRBY, unique req_id passed via ARGV (NEVER Lua math.random),
   and strict fail-closed denial on Redis outage.
"""
from __future__ import annotations

import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .sqlite_store import _open_wal_sqlite

MICRO_USD_SCALE = 1_000_000
WINDOW_SECONDS = 60

# Atomic Redis Lua script: integer micro-USD + deterministic req_id + global RPM key
REDIS_FINOPS_LUA = """
local rpm_key = KEYS[1]
local budget_key = KEYS[2]
local velocity_cap = tonumber(ARGV[1])
local daily_budget_micro = tonumber(ARGV[2])
local cost_micro = tonumber(ARGV[3])
local now_ms = tonumber(ARGV[4])
local req_id = ARGV[5]
local window_ms = 60000

redis.call('ZREMRANGEBYSCORE', rpm_key, '-inf', now_ms - window_ms)
if redis.call('ZCARD', rpm_key) >= velocity_cap then
    return {0, 'velocity_cap_exceeded'}
end

local spent_micro = tonumber(redis.call('GET', budget_key) or '0')
if spent_micro + cost_micro > daily_budget_micro then
    return {0, 'daily_budget_exceeded'}
end

redis.call('ZADD', rpm_key, now_ms, req_id)
redis.call('EXPIRE', rpm_key, 65)
redis.call('INCRBY', budget_key, cost_micro)
redis.call('EXPIRE', budget_key, 172800)
return {1, 'ok'}
"""


def usd_to_micro(amount_usd: float) -> int:
    if amount_usd < 0:
        raise ValueError("cost_usd must be >= 0")
    return int(round(amount_usd * MICRO_USD_SCALE))


def _utc_day(now_s: float) -> str:
    return datetime.fromtimestamp(now_s, tz=timezone.utc).strftime("%Y-%m-%d")


class SQLiteFinOpsGateway:
    """Default zero-broker atomic FinOps gateway backed by SQLite WAL."""

    def __init__(
        self,
        db_path: str | Path = "data/finops.sqlite",
        *,
        daily_budget_usd: float = 10.0,
        velocity_cap_rpm: int = 60,
        scope: str = "global",
        clock: Callable[[], float] | None = None,
    ) -> None:
        if daily_budget_usd <= 0 or velocity_cap_rpm <= 0:
            raise ValueError("budget and velocity cap must be positive")
        self.db_path = str(db_path)
        self.daily_budget_micro = usd_to_micro(daily_budget_usd)
        self.velocity_cap_rpm = velocity_cap_rpm
        self.scope = scope
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._conn = _open_wal_sqlite(self.db_path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS finops_budget ("
            "  scope TEXT NOT NULL,"
            "  day_utc TEXT NOT NULL,"
            "  spent_micro INTEGER NOT NULL DEFAULT 0,"
            "  PRIMARY KEY (scope, day_utc)"
            ")"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS finops_rpm ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  scope TEXT NOT NULL,"
            "  req_id TEXT NOT NULL UNIQUE,"
            "  ts_ms INTEGER NOT NULL"
            ")"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_finops_rpm_scope_ts ON finops_rpm (scope, ts_ms)"
        )

    def has_remaining_budget(self, cost_usd: float = 0.001) -> bool:
        cost_micro = usd_to_micro(cost_usd)
        day = _utc_day(self._clock())
        with self._lock:
            row = self._conn.execute(
                "SELECT spent_micro FROM finops_budget WHERE scope = ? AND day_utc = ?",
                (self.scope, day),
            ).fetchone()
        spent = int(row[0]) if row else 0
        return spent + cost_micro <= self.daily_budget_micro

    def allow(self, cost_usd: float = 0.001, *, req_id: str | None = None) -> tuple[bool, str]:
        cost_micro = usd_to_micro(cost_usd)
        now_s = self._clock()
        now_ms = int(now_s * 1000)
        cutoff_ms = now_ms - WINDOW_SECONDS * 1000
        day = _utc_day(now_s)
        rid = req_id or uuid.uuid4().hex

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM finops_rpm WHERE scope = ? AND ts_ms <= ?",
                    (self.scope, cutoff_ms),
                )
                rpm_count = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM finops_rpm WHERE scope = ?",
                        (self.scope,),
                    ).fetchone()[0]
                )
                if rpm_count >= self.velocity_cap_rpm:
                    self._conn.execute("ROLLBACK")
                    return False, "velocity_cap_exceeded"

                row = self._conn.execute(
                    "SELECT spent_micro FROM finops_budget WHERE scope = ? AND day_utc = ?",
                    (self.scope, day),
                ).fetchone()
                spent_micro = int(row[0]) if row else 0
                if spent_micro + cost_micro > self.daily_budget_micro:
                    self._conn.execute("ROLLBACK")
                    return False, "daily_budget_exceeded"

                self._conn.execute(
                    "INSERT INTO finops_rpm (scope, req_id, ts_ms) VALUES (?, ?, ?)",
                    (self.scope, rid, now_ms),
                )
                self._conn.execute(
                    "INSERT INTO finops_budget (scope, day_utc, spent_micro) VALUES (?, ?, ?) "
                    "ON CONFLICT(scope, day_utc) DO UPDATE SET spent_micro = spent_micro + excluded.spent_micro",
                    (self.scope, day, cost_micro),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return True, "ok"

    def spent_usd_today(self) -> float:
        day = _utc_day(self._clock())
        with self._lock:
            row = self._conn.execute(
                "SELECT spent_micro FROM finops_budget WHERE scope = ? AND day_utc = ?",
                (self.scope, day),
            ).fetchone()
        return (int(row[0]) if row else 0) / MICRO_USD_SCALE

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class RedisFinOpsGateway:
    """Multi-node atomic FinOps gateway using Redis `register_script` and strict fail-closed."""

    def __init__(
        self,
        *,
        redis_url: str | None = None,
        redis_client: Any = None,
        daily_budget_usd: float = 10.0,
        velocity_cap_rpm: int = 60,
        scope: str = "global",
        fail_closed: bool = True,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.daily_budget_micro = usd_to_micro(daily_budget_usd)
        self.velocity_cap_rpm = velocity_cap_rpm
        self.scope = scope
        self.fail_closed = fail_closed
        self._clock = clock or time.time
        self._redis = redis_client
        self._script = None

        if self._redis is None and redis_url:
            try:
                import redis as redis_lib

                client = redis_lib.from_url(redis_url, decode_responses=True, socket_timeout=2.0)
                client.ping()
                self._redis = client
            except Exception:
                self._redis = None

        if self._redis is not None:
            self._script = self._redis.register_script(REDIS_FINOPS_LUA)

    def has_remaining_budget(self, cost_usd: float = 0.001) -> bool:
        if self._redis is None:
            return not self.fail_closed
        day = _utc_day(self._clock())
        try:
            raw = self._redis.get(f"finops:budget:{self.scope}:{day}")
            spent = int(raw) if raw is not None else 0
            return spent + usd_to_micro(cost_usd) <= self.daily_budget_micro
        except Exception:
            return not self.fail_closed

    def allow(self, cost_usd: float = 0.001, *, req_id: str | None = None) -> tuple[bool, str]:
        if self._redis is None or self._script is None:
            if self.fail_closed:
                return False, "finops: redis unavailable (fail-closed)"
            return True, "degraded_fail_open"

        now_s = self._clock()
        now_ms = int(now_s * 1000)
        day = _utc_day(now_s)
        rpm_key = f"finops:rpm:{self.scope}"
        budget_key = f"finops:budget:{self.scope}:{day}"
        rid = req_id or uuid.uuid4().hex
        cost_micro = usd_to_micro(cost_usd)

        try:
            res = self._script(
                keys=[rpm_key, budget_key],
                args=[self.velocity_cap_rpm, self.daily_budget_micro, cost_micro, now_ms, rid],
            )
            allowed = int(res[0]) == 1
            reason = str(res[1])
            return allowed, reason
        except Exception as exc:
            if self.fail_closed:
                return False, f"finops: redis error (fail-closed): {type(exc).__name__}"
            return True, "degraded_fail_open"
