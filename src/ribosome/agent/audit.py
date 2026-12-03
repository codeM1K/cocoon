"""Hash-chained, append-only audit log (AUD-1..AUD-3, VIS-2).

Entries carry identifiers, kinds, tiers and counts only. The value checker refuses free text, so
observation content cannot enter the log even by mistake (AUD-3).

Several processes may append to one log: the running ribosome and the principal's commands. Each
append holds an exclusive lock on ``<log>.lock`` and continues the chain from the log's last
line, not from what this process last wrote (RIB-TR-015 TR-V2).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ribosome.clock import Clock, system_clock
from ribosome.crypto import canonical, sha256_hex
from ribosome.errors import VerificationError

GENESIS = "0" * 64
_TAIL_BYTES = 64 * 1024  # far more than one entry: values are short and lists bounded (AUD-3)
_SAFE = re.compile(r"^[A-Za-z0-9._:@/+=-]{0,128}$")
_EVENT = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _check_value(key: str, value: Any) -> None:
    if value is None or isinstance(value, bool | int):
        return
    if isinstance(value, str) and _SAFE.match(value):
        return
    if isinstance(value, list) and len(value) <= 64:
        for v in value:
            _check_value(key, v)
        return
    raise ValueError(f"audit field {key!r} must be an identifier, number or list of them (AUD-3)")


@contextlib.contextmanager
def _exclusive(lock_path: Path) -> Iterator[None]:
    """An exclusive lock between processes, held for the duration of one append."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+b") as fh:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)  # retries for about 10 s
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class AuditLog:
    def __init__(self, path: Path, clock: Clock = system_clock) -> None:
        self.path = path
        self.lock_path = path.with_name(path.name + ".lock")
        self.clock = clock
        self._lock = threading.Lock()
        self._size = -1  # size of the log when _seq and _head were last read or written
        self._seq, self._head = -1, GENESIS
        self._seq, self._head = self._tail()

    def _tail(self) -> tuple[int, str]:
        """Sequence number and hash of the log's last entry, re-read if the log has changed
        size since this process last read or wrote it (another process appended)."""
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            self._size = 0
            return -1, GENESIS
        if size == self._size:
            return self._seq, self._head
        with open(self.path, "rb") as fh:
            fh.seek(max(0, size - _TAIL_BYTES))
            lines = [ln for ln in fh.read().splitlines() if ln.strip()]
        self._size = size
        if not lines:
            return -1, GENESIS
        rec = json.loads(lines[-1])
        return int(rec["entry"]["seq"]), str(rec["hash"])

    def append(self, event: str, **data: Any) -> str:
        if not _EVENT.match(event):
            raise ValueError(f"bad audit event name {event!r}")
        for k, v in data.items():
            _check_value(k, v)
        with self._lock, _exclusive(self.lock_path):
            last_seq, prev = self._tail()
            seq = last_seq + 1
            entry = {"seq": seq, "ts": self.clock(), "event": event, "data": data,
                     "prev": prev}
            h = sha256_hex(canonical(entry))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"entry": entry, "hash": h}, sort_keys=True) + "\n")
                fh.flush()
                self._size = os.fstat(fh.fileno()).st_size
            self._seq, self._head = seq, h
            return h

    def head(self) -> tuple[int, str]:
        with self._lock:
            self._seq, self._head = self._tail()
            return self._seq, self._head

    @staticmethod
    def verify(path: Path) -> int:
        """AUD-2: recompute the chain; return the last sequence number or raise."""
        prev, expect_seq = GENESIS, 0
        if not path.exists():
            return -1
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    entry, h = rec["entry"], rec["hash"]
                except (ValueError, KeyError, TypeError) as exc:
                    raise VerificationError(f"audit line {n} unreadable") from exc
                if entry.get("seq") != expect_seq:
                    raise VerificationError(f"audit line {n}: sequence break")
                if entry.get("prev") != prev:
                    raise VerificationError(f"audit line {n}: chain break")
                if sha256_hex(canonical(entry)) != h:
                    raise VerificationError(f"audit line {n}: hash mismatch")
                prev, expect_seq = h, expect_seq + 1
        return expect_seq - 1

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with open(self.path, encoding="utf-8") as fh:
            return [json.loads(line)["entry"] for line in fh if line.strip()]

    def export_soc(self) -> list[dict[str, Any]]:
        """VIS-2: entries for security operations. They hold no content by construction."""
        AuditLog.verify(self.path)
        return self.entries()
