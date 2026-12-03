"""Encrypted local store (ADR-0005; PRV-1, PRV-2, CRY-2, SEE-3, SEE-6).

Every record body and every state value is sealed with AES-256-GCM under the store key, with the
record identity as associated data, so rows cannot be swapped between ids or kinds unnoticed.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ribosome.clock import Clock, system_clock
from ribosome.crypto import KEY_BYTES, aead_decrypt, aead_encrypt, random_id
from ribosome.errors import StoreError, VerificationError
from ribosome.keys import destroy, read_secret, write_secret

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, tier TEXT NOT NULL, source TEXT NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER, pinned INTEGER NOT NULL DEFAULT 0,
    nonce BLOB NOT NULL, ct BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS records_kind ON records(kind, created_at);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, nonce BLOB NOT NULL, ct BLOB NOT NULL);
"""

RECORD_KINDS = frozenset({
    "fact", "note", "proposal", "action", "notification", "outcome",
})


@dataclass
class Record:
    id: str
    kind: str
    tier: str
    source: str
    created_at: int
    expires_at: int | None
    pinned: bool
    body: dict[str, Any]


class LocalStore:
    def __init__(self, db_path: Path | str, key: bytes, clock: Clock = system_clock) -> None:
        if len(key) != KEY_BYTES:
            raise StoreError("store key must be 32 bytes")
        self._key = key
        self.clock = clock
        self.path = db_path
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA secure_delete=ON")  # PRV-2
        self._db.executescript(SCHEMA)

    # construction -----------------------------------------------------------------------

    @classmethod
    def open(cls, home: Path, clock: Clock = system_clock) -> LocalStore:
        key_path = home / "store.key"
        if key_path.exists():
            key = read_secret(key_path)
        else:
            key = os.urandom(KEY_BYTES)
            write_secret(key_path, key)
        return cls(home / "store.db", key, clock)

    @staticmethod
    def wipe(home: Path) -> None:
        """Crypto-shred: destroy the key first, then the database files (LC-3)."""
        destroy(home / "store.key")
        for suffix in ("", "-wal", "-shm", "-journal"):
            destroy(home / f"store.db{suffix}")

    def secure_delete_enabled(self) -> bool:
        with self._lock:
            return int(self._db.execute("PRAGMA secure_delete").fetchone()[0]) == 1

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # sealing ----------------------------------------------------------------------------

    def _seal(self, value: Any, aad: bytes) -> tuple[bytes, bytes]:
        return aead_encrypt(self._key, json.dumps(value).encode("utf-8"), aad)

    def _open(self, nonce: bytes, ct: bytes, aad: bytes) -> Any:
        try:
            return json.loads(aead_decrypt(self._key, nonce, ct, aad))
        except VerificationError as exc:
            raise StoreError("record failed authentication (tampered or wrong key)") from exc

    @staticmethod
    def _aad(rec_id: str, kind: str) -> bytes:
        return f"rec|{rec_id}|{kind}".encode()

    # records ----------------------------------------------------------------------------

    def put(self, kind: str, body: dict[str, Any], *, tier: str = "S0", source: str = "",
            expires_at: int | None = None, rec_id: str | None = None) -> str:
        if kind not in RECORD_KINDS:
            raise StoreError(f"unknown record kind {kind!r}")
        rid = rec_id or f"{kind[:3]}-{random_id(8)}"
        nonce, ct = self._seal(body, self._aad(rid, kind))
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO records (id, kind, tier, source, created_at, expires_at, "
                "pinned, nonce, ct) VALUES (?, ?, ?, ?, ?, ?, "
                "COALESCE((SELECT pinned FROM records WHERE id = ?), 0), ?, ?)",
                (rid, kind, tier, source, self.clock(), expires_at, rid, nonce, ct))
        return rid

    def update(self, rec_id: str, body: dict[str, Any]) -> None:
        rec = self.get(rec_id)
        nonce, ct = self._seal(body, self._aad(rec_id, rec.kind))
        with self._lock:
            self._db.execute("UPDATE records SET nonce = ?, ct = ? WHERE id = ?",
                             (nonce, ct, rec_id))

    def _row(self, row: tuple[Any, ...]) -> Record:
        rid, kind, tier, source, created, expires, pinned, nonce, ct = row
        return Record(rid, kind, tier, source, int(created),
                      None if expires is None else int(expires), bool(pinned),
                      self._open(nonce, ct, self._aad(rid, kind)))

    def get(self, rec_id: str) -> Record:
        with self._lock:
            row = self._db.execute(
                "SELECT id, kind, tier, source, created_at, expires_at, pinned, nonce, ct "
                "FROM records WHERE id = ?", (rec_id,)).fetchone()
        if row is None:
            raise StoreError(f"no record {rec_id}")
        return self._row(row)

    def records(self, kind: str | None = None, limit: int = 10_000) -> list[Record]:
        with self._lock:
            if kind is None:
                rows = self._db.execute(
                    "SELECT id, kind, tier, source, created_at, expires_at, pinned, nonce, ct "
                    "FROM records ORDER BY created_at DESC, id LIMIT ?", (limit,)).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT id, kind, tier, source, created_at, expires_at, pinned, nonce, ct "
                    "FROM records WHERE kind = ? ORDER BY created_at DESC, id LIMIT ?",
                    (kind, limit)).fetchall()
        return [self._row(r) for r in rows]

    def count(self, kind: str | None = None) -> int:
        with self._lock:
            if kind is None:
                return int(self._db.execute("SELECT COUNT(*) FROM records").fetchone()[0])
            return int(self._db.execute("SELECT COUNT(*) FROM records WHERE kind = ?",
                                        (kind,)).fetchone()[0])

    def delete(self, rec_id: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM records WHERE id = ?", (rec_id,))
        return cur.rowcount > 0

    def pin(self, rec_id: str, pinned: bool = True) -> None:
        with self._lock:
            self._db.execute("UPDATE records SET pinned = ? WHERE id = ?", (int(pinned), rec_id))

    def purge_expired(self) -> int:
        """SEE-6: delete unpinned records whose retention has passed."""
        with self._lock:
            cur = self._db.execute(
                "DELETE FROM records WHERE pinned = 0 AND expires_at IS NOT NULL "
                "AND expires_at < ?", (self.clock(),))
        return cur.rowcount

    def raw_bytes(self) -> bytes:
        """The database file as stored on disk (used by tests to prove encryption at rest)."""
        with self._lock:
            self._db.execute("PRAGMA wal_checkpoint(FULL)")
        return Path(self.path).read_bytes() if str(self.path) != ":memory:" else b""

    # state values -----------------------------------------------------------------------

    def kv_get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._db.execute("SELECT nonce, ct FROM kv WHERE key = ?", (key,)).fetchone()
        if row is None:
            return default
        return self._open(row[0], row[1], f"kv|{key}".encode())

    def kv_set(self, key: str, value: Any) -> None:
        nonce, ct = self._seal(value, f"kv|{key}".encode())
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO kv (key, nonce, ct) VALUES (?, ?, ?)",
                             (key, nonce, ct))

    def kv_delete(self, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM kv WHERE key = ?", (key,))
