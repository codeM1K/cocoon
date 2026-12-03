"""Persistence for the governance plane (SQLite). Holds no per-person content by design."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS enrol_tokens (
    token_hash TEXT PRIMARY KEY, params TEXT NOT NULL, expires_at INTEGER NOT NULL,
    used_at INTEGER);
CREATE TABLE IF NOT EXISTS ribosomes (
    ribosome_id TEXT PRIMARY KEY, host_id TEXT NOT NULL, host_kind TEXT NOT NULL,
    role TEXT NOT NULL, principal_id TEXT NOT NULL, principal_key TEXT NOT NULL, cert TEXT NOT NULL,
    seed TEXT NOT NULL, enrolled_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS facts (
    subject_host TEXT NOT NULL, fact_key TEXT NOT NULL, kind TEXT NOT NULL, writer TEXT NOT NULL,
    observed_at INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (subject_host, fact_key));
CREATE TABLE IF NOT EXISTS usage (
    role TEXT NOT NULL, service TEXT NOT NULL, period TEXT NOT NULL, token TEXT NOT NULL,
    PRIMARY KEY (role, service, period, token));
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY, ribosome_id TEXT NOT NULL, action_class TEXT NOT NULL,
    type TEXT NOT NULL, confidence_permille INTEGER NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS rungs (
    ribosome_id TEXT NOT NULL, action_class TEXT NOT NULL, rung INTEGER NOT NULL,
    changed_at INTEGER NOT NULL, PRIMARY KEY (ribosome_id, action_class));
CREATE TABLE IF NOT EXISTS used_ids (id TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY, kind TEXT NOT NULL, obj TEXT NOT NULL, issued_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS issued_certs (
    serial TEXT PRIMARY KEY, ribosome_id TEXT NOT NULL, issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS issued_certs_ribosome ON issued_certs(ribosome_id);
CREATE TABLE IF NOT EXISTS revoked_ribosomes (ribosome_id TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_anchors (
    ribosome_id TEXT NOT NULL, seq INTEGER NOT NULL, head TEXT NOT NULL, at INTEGER NOT NULL,
    PRIMARY KEY (ribosome_id, seq));
"""


class GovStore:
    """Thread-safe SQLite store. Use ``:memory:`` for tests."""

    def __init__(self, path: Path | str) -> None:
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL") if str(path) != ":memory:" else None
        self._db.executescript(SCHEMA)

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        with self._lock:
            return list(self._db.execute(sql, params).fetchall())

    # kv -------------------------------------------------------------------------------

    def get_json(self, key: str) -> Any | None:
        rows = self.query("SELECT value FROM kv WHERE key = ?", (key,))
        return json.loads(rows[0][0]) if rows else None

    def set_json(self, key: str, value: Any) -> None:
        with self.tx() as db:
            db.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
                       (key, json.dumps(value)))

    def next_seq(self, key: str) -> int:
        with self.tx() as db:
            row = db.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
            n = (int(json.loads(row[0])) if row else 0) + 1
            db.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, json.dumps(n)))
        return n

    def use_once(self, ident: str, now: int) -> bool:
        """Record a single-use identifier. Returns False if it was already used."""
        with self.tx() as db:
            row = db.execute("SELECT 1 FROM used_ids WHERE id = ?", (ident,)).fetchone()
            if row:
                return False
            db.execute("INSERT INTO used_ids (id, at) VALUES (?, ?)", (ident, now))
        return True

    def close(self) -> None:
        with self._lock:
            self._db.close()
