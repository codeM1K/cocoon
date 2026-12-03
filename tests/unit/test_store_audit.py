from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from ribosome.agent.audit import AuditLog
from ribosome.agent.store import LocalStore
from ribosome.clock import DAY, ManualClock
from ribosome.errors import StoreError, VerificationError


@pytest.fixture
def store(tmp_path: Path) -> Iterator[LocalStore]:
    s = LocalStore.open(tmp_path, ManualClock())
    yield s
    s.close()


@pytest.mark.req("PRV-1", "CRY-2")
def test_records_are_encrypted_at_rest(store: LocalStore) -> None:
    rid = store.put("fact", {"subject": "SUPER-SECRET-SUBJECT-LINE"}, tier="S2")
    store.kv_set("state", {"x": "ANOTHER-SECRET-VALUE"})
    raw = store.raw_bytes()
    assert b"SUPER-SECRET-SUBJECT-LINE" not in raw
    assert b"ANOTHER-SECRET-VALUE" not in raw
    assert store.get(rid).body["subject"] == "SUPER-SECRET-SUBJECT-LINE"


@pytest.mark.req("CRY-2")
def test_rows_cannot_be_swapped(store: LocalStore) -> None:
    a = store.put("fact", {"v": "a"})
    b = store.put("fact", {"v": "b"})
    db = store._db
    row_a = db.execute("SELECT nonce, ct FROM records WHERE id = ?", (a,)).fetchone()
    db.execute("UPDATE records SET nonce = ?, ct = ? WHERE id = ?", (row_a[0], row_a[1], b))
    with pytest.raises(StoreError):
        store.get(b)


@pytest.mark.req("PRV-2", "SEE-3")
def test_secure_delete_and_deletion(store: LocalStore) -> None:
    assert store.secure_delete_enabled()
    rid = store.put("fact", {"v": 1})
    assert store.delete(rid)
    with pytest.raises(StoreError):
        store.get(rid)


@pytest.mark.req("SEE-6")
def test_retention_purge_respects_pins(tmp_path: Path) -> None:
    clock = ManualClock()
    s = LocalStore.open(tmp_path, clock)
    old = s.put("fact", {"v": 1}, expires_at=clock() + DAY)
    pinned = s.put("fact", {"v": 2}, expires_at=clock() + DAY)
    keep = s.put("fact", {"v": 3}, expires_at=clock() + 10 * DAY)
    s.pin(pinned)
    clock.advance(2 * DAY)
    assert s.purge_expired() == 1
    ids = {r.id for r in s.records()}
    s.close()
    assert old not in ids and pinned in ids and keep in ids


@pytest.mark.req("LC-3")
def test_wipe_destroys_key_and_db(tmp_path: Path) -> None:
    s = LocalStore.open(tmp_path, ManualClock())
    s.put("fact", {"v": 1})
    s.close()
    LocalStore.wipe(tmp_path)
    assert not (tmp_path / "store.key").exists() and not (tmp_path / "store.db").exists()


@pytest.mark.req("AUD-1", "AUD-2")
def test_audit_chain_detects_modification_deletion_reordering(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, ManualClock())
    for i in range(5):
        log.append("observed", fact_id=f"f{i}", tier="S1")
    assert AuditLog.verify(path) == 4
    lines = path.read_text().splitlines()

    def check(new_lines: list[str]) -> None:
        path.write_text("\n".join(new_lines) + "\n")
        with pytest.raises(VerificationError):
            AuditLog.verify(path)

    mod = json.loads(lines[2])
    mod["entry"]["data"]["tier"] = "S0"
    check(lines[:2] + [json.dumps(mod)] + lines[3:])
    check(lines[:2] + lines[3:])
    check([lines[1], lines[0], *lines[2:]])
    path.write_text("\n".join(lines) + "\n")
    log2 = AuditLog(path, ManualClock())  # resumes the chain from the file
    log2.append("observed", fact_id="f5")
    assert AuditLog.verify(path) == 5


_APPENDER = """
import sys
sys.path.insert(0, sys.argv[3])
from pathlib import Path
from ribosome.agent.audit import AuditLog
log = AuditLog(Path(sys.argv[1]))
for i in range(int(sys.argv[2])):
    log.append("observed", fact_id=f"f{i}", tier="S1")
"""


@pytest.mark.req("AUD-1", "AUD-2")
def test_audit_chain_survives_concurrent_writers(tmp_path: Path) -> None:
    # TR-V2: a principal command run while the ribosome was running forked the chain, because
    # each process continued from the sequence number and hash it held in memory
    import subprocess
    import sys

    path = tmp_path / "audit.jsonl"
    here = AuditLog(path, ManualClock())
    here.append("observed", fact_id="start", tier="S1")  # this process holds seq 0 in memory
    src = str(Path(__file__).resolve().parents[2] / "src")
    procs = [subprocess.Popen([sys.executable, "-c", _APPENDER, str(path), "40", src])
             for _ in range(4)]
    for _ in range(40):
        here.append("observed", fact_id="here", tier="S1")
    assert all(p.wait(timeout=120) == 0 for p in procs)
    assert AuditLog.verify(path) == 1 + 40 + 4 * 40 - 1
    assert here.head()[0] == 4 * 40 + 40


@pytest.mark.req("AUD-3", "VIS-2")
def test_audit_refuses_content(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl", ManualClock())
    with pytest.raises(ValueError):
        log.append("observed", subject="Please wire the money to account 123 today")
    with pytest.raises(ValueError):
        log.append("Bad Event")
    log.append("observed", fact_id="abc", tier="S2", count=3, ok=True, ids=["a", "b"])
    soc = log.export_soc()
    assert soc[0]["data"]["fact_id"] == "abc"
