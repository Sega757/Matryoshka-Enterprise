"""Crash-safe SQLite WAL persistence: VaultChainLedger & CheckpointStore.

Fixes all Phase 2.1 P0 defects:
1. isolation_level=None (autocommit) + explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
   to eliminate sqlite3 implicit-transaction state conflicts.
2. BEGIN IMMEDIATE acquired strictly BEFORE reading prev_hash (fixes TOCTOU fork).
3. Intra-process threading.Lock + PRAGMA busy_timeout=5000 + PRAGMA synchronous=FULL.
4. True 128-char SHA-512 genesis anchor ("0" * 128) + RFC 8785 JCS canonicalization.
5. Optional Ed25519 external block signature so local SQLite compromise cannot
   silently recompute hashes from a modified block to the tail.
6. CheckpointStore uses monotonic `id INTEGER PRIMARY KEY AUTOINCREMENT` and
   `ORDER BY id DESC LIMIT 1` (eliminates 1-second CURRENT_TIMESTAMP collision).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..domain.dag import ExecutionGraph
from ..domain.jcs import canonicalize

GENESIS_SHA512 = "0" * 128


def _open_wal_sqlite(db_path: str | Path) -> sqlite3.Connection:
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        path_str,
        timeout=5.0,
        isolation_level=None,  # Explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK only
        check_same_thread=False,
    )
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA synchronous = FULL")
    if path_str != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    return conn


class VaultChainLedger:
    """SHA-512 hash-chained append-only audit ledger with optional Ed25519 block signing."""

    def __init__(
        self,
        db_path: str | Path = "data/vaultchain.sqlite",
        *,
        signing_key: Ed25519PrivateKey | None = None,
        verify_key: Ed25519PublicKey | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self._signing_key = signing_key
        self._verify_key = verify_key or (signing_key.public_key() if signing_key else None)
        self._lock = threading.Lock()
        self._conn = _open_wal_sqlite(self.db_path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS ledger ("
            "  seq INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  run_id TEXT NOT NULL,"
            "  event TEXT NOT NULL,"
            "  payload TEXT NOT NULL,"
            "  hash TEXT NOT NULL,"
            "  prev_hash TEXT NOT NULL,"
            "  sig_hex TEXT NOT NULL DEFAULT '',"
            "  ts DATETIME DEFAULT CURRENT_TIMESTAMP"
            ")"
        )

    def append(self, run_id: str, event: str, payload: Any) -> str:
        payload_canon = canonicalize(payload).decode("utf-8")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = row[0] if row is not None else GENESIS_SHA512

                envelope_bytes = canonicalize(
                    {
                        "event": event,
                        "payload": payload_canon,
                        "prev": prev_hash,
                        "run_id": run_id,
                    }
                )
                digest = hashlib.sha512(envelope_bytes).hexdigest()
                sig_hex = (
                    self._signing_key.sign(digest.encode("ascii")).hex()
                    if self._signing_key is not None
                    else ""
                )

                self._conn.execute(
                    "INSERT INTO ledger (run_id, event, payload, hash, prev_hash, sig_hex) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (run_id, event, payload_canon, digest, prev_hash, sig_hex),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return digest

    def verify_chain(self, *, require_signatures: bool = False) -> bool:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, run_id, event, payload, hash, prev_hash, sig_hex "
                "FROM ledger ORDER BY seq ASC"
            ).fetchall()

        for i, (_seq, run_id, event, payload_canon, stored_hash, stored_prev, sig_hex) in enumerate(rows):
            expected_prev = rows[i - 1][4] if i > 0 else GENESIS_SHA512
            if stored_prev != expected_prev:
                return False

            envelope_bytes = canonicalize(
                {
                    "event": event,
                    "payload": payload_canon,
                    "prev": stored_prev,
                    "run_id": run_id,
                }
            )
            computed = hashlib.sha512(envelope_bytes).hexdigest()
            if computed != stored_hash:
                return False

            if self._verify_key is not None and (sig_hex or require_signatures):
                if not sig_hex:
                    return False
                try:
                    sig_bytes = bytes.fromhex(sig_hex)
                    self._verify_key.verify(sig_bytes, stored_hash.encode("ascii"))
                except (ValueError, InvalidSignature):
                    return False
            elif require_signatures and self._verify_key is None:
                return False

        return True

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM ledger").fetchone()
            return int(row[0]) if row else 0

    def list_events(self, run_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if run_id is not None:
                rows = self._conn.execute(
                    "SELECT seq, run_id, event, payload, hash, prev_hash, sig_hex, ts "
                    "FROM ledger WHERE run_id = ? ORDER BY seq ASC",
                    (run_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT seq, run_id, event, payload, hash, prev_hash, sig_hex, ts "
                    "FROM ledger ORDER BY seq ASC"
                ).fetchall()
        return [
            {
                "seq": r[0],
                "run_id": r[1],
                "event": r[2],
                "payload": json.loads(r[3]),
                "hash": r[4],
                "prev_hash": r[5],
                "sig_hex": r[6],
                "ts": r[7],
            }
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class CheckpointStore:
    """Monotonic SQLite WAL checkpoint store enabling deterministic crash recovery."""

    def __init__(self, db_path: str | Path = "data/checkpoints.sqlite") -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = _open_wal_sqlite(self.db_path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS checkpoints ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  run_id TEXT NOT NULL,"
            "  snapshot TEXT NOT NULL,"
            "  ts DATETIME DEFAULT CURRENT_TIMESTAMP"
            ")"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_checkpoints_run_id ON checkpoints (run_id, id DESC)"
        )

    def save(self, run_id: str, graph: ExecutionGraph) -> int:
        snapshot = canonicalize(graph.snapshot_dict()).decode("utf-8")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "INSERT INTO checkpoints (run_id, snapshot) VALUES (?, ?)",
                    (run_id, snapshot),
                )
                checkpoint_id = int(cur.lastrowid)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return checkpoint_id

    def load_latest(self, run_id: str) -> ExecutionGraph | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT snapshot FROM checkpoints WHERE run_id = ? ORDER BY id DESC LIMIT 1",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return ExecutionGraph.from_snapshot_dict(json.loads(row[0]))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
