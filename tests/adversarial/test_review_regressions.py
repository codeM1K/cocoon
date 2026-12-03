"""Regression tests for the defects found by the independent security review (RIB-AD-005 §8)."""

from __future__ import annotations

import gzip
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ribosome.agent import actions
from ribosome.agent.actions import CompressOldLogsHandler
from ribosome.clock import DAY, ManualClock
from ribosome.errors import PolicyError
from tests.conftest import World, make_old_logs


def _handler(d: Path, clock: ManualClock) -> CompressOldLogsHandler:
    return CompressOldLogsHandler([str(d)], clock)


def _symlink_or_skip(target: Path, link: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not permitted on this host")


def _dir_link(target: Path, link: Path) -> None:
    """A link to a directory: a symbolic link, or on Windows without the privilege for one, a
    junction, which any user may create."""
    try:
        os.symlink(target, link, target_is_directory=True)
    except OSError:
        if sys.platform != "win32":
            raise
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True,
                       capture_output=True)


@pytest.mark.req("ACT-4", "ACT-9")
def test_descriptor_relative_operations_are_used_on_posix() -> None:
    # TR-L1: a wrong capability test left this off on Linux, so the POSIX protection never ran
    posix = os.name == "posix"
    assert actions._USE_DIR_FD is posix


@pytest.mark.req("ACT-4", "ACT-9", "INJ-6")
def test_managed_directory_replaced_by_link_is_refused(tmp_path: Path) -> None:
    # TR-L1: the containment check compares resolved paths, so a link put in place of a managed
    # directory resolved to the same place as the root and passed it
    clock = ManualClock()
    elsewhere = tmp_path / "elsewhere"
    make_old_logs(elsewhere, clock, n=2)
    before = sorted(p.name for p in elsewhere.iterdir())
    managed = tmp_path / "logs"
    _dir_link(elsewhere, managed)
    h = _handler(managed, clock)
    with pytest.raises(PolicyError, match="link"):
        h.execute({"dir": str(managed), "older_than_days": 14})
    with pytest.raises(PolicyError, match="link"):
        h.undo({"dir": str(managed), "files": []})
    assert sorted(p.name for p in elsewhere.iterdir()) == before


@pytest.mark.req("ACT-4", "ACT-9")
def test_directory_swapped_while_open_does_not_redirect(tmp_path: Path) -> None:
    clock = ManualClock()
    managed = tmp_path / "logs"
    make_old_logs(managed, clock, n=1)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "victim.log").write_text("x", encoding="utf-8")
    sd = actions.SafeDir(str(managed))
    try:
        if sys.platform == "win32":  # held open without delete sharing: it cannot be swapped
            with pytest.raises(PermissionError):
                os.rename(managed, tmp_path / "moved")
            with pytest.raises(PermissionError):
                os.rename(tmp_path, tmp_path.with_name(tmp_path.name + "-moved"))
        else:  # operations stay on the directory that was opened
            os.rename(managed, tmp_path / "moved")
            _dir_link(elsewhere, managed)
            assert sd.names() == ["app-00.log"]
            with pytest.raises(FileNotFoundError):
                sd.lstat("victim.log")
    finally:
        sd.close()


@pytest.mark.req("ACT-4", "ACT-6", "ACT-9")
def test_planted_temp_names_cannot_redirect_writes(tmp_path: Path) -> None:
    clock = ManualClock()
    d = tmp_path / "logs"
    make_old_logs(d, clock, n=2)
    victim = tmp_path / "anchor.json"
    victim.write_text("ORIGINAL", encoding="utf-8")
    for name in ("app-00.log.gz.tmp", "app-00.log.undo.tmp", "app-01.log.gz.tmp"):
        os.link(victim, d / name)  # the old, predictable temporary names
    h = _handler(d, clock)
    undo = h.execute({"dir": str(d), "older_than_days": 14})
    assert undo is not None and {f["name"] for f in undo["files"]} == {"app-00.log", "app-01.log"}
    h.undo(undo)
    assert victim.read_text(encoding="utf-8") == "ORIGINAL"


@pytest.mark.req("ACT-4", "ACT-9")
def test_hardlinked_and_symlinked_sources_are_skipped(tmp_path: Path) -> None:
    clock = ManualClock()
    d = tmp_path / "logs"
    d.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP SECRET " * 100, encoding="utf-8")
    t = clock() - 30 * DAY
    os.utime(secret, (t, t))
    os.link(secret, d / "hardlinked.log")
    h = _handler(d, clock)
    out = h.execute({"dir": str(d), "older_than_days": 14})
    assert out is not None and out["files"] == []
    assert secret.exists() and (d / "hardlinked.log").exists()
    _symlink_or_skip(secret, d / "symlinked.log")
    out = h.execute({"dir": str(d), "older_than_days": 14})
    assert out is not None and out["files"] == []


@pytest.mark.req("ACT-6", "ACT-9")
def test_undo_refuses_links_bad_names_and_bombs(tmp_path: Path) -> None:
    clock = ManualClock()
    d = tmp_path / "logs"
    make_old_logs(d, clock, n=1, size=1000)
    h = _handler(d, clock)
    undo = h.execute({"dir": str(d), "older_than_days": 14})
    assert undo is not None
    with pytest.raises(PolicyError):
        h.undo({"dir": undo["dir"], "files": [{**undo["files"][0], "name": "../escape"}]})
    # a decompression bomb in place of the archive is cut off at the recorded size
    bomb = d / "app-00.log.gz"
    bomb.unlink()
    with gzip.open(bomb, "wb") as fh:
        fh.write(b"\x00" * 5_000_000)
    with pytest.raises(PolicyError, match="recorded size"):
        h.undo(undo)
    assert not (d / "app-00.log").exists()
    assert not [p for p in d.iterdir() if p.name.startswith(".ribosome-")]
    # a hardlinked archive is refused
    bomb.unlink()
    other = tmp_path / "other.gz"
    other.write_bytes(b"x")
    os.link(other, bomb)
    with pytest.raises(PolicyError):
        h.undo(undo)


@pytest.mark.req("GOV-2", "GOV-8", "GOV-15")
def test_resume_lifts_only_the_named_halt(world: World) -> None:
    from ribosome.governance.authority import make_halt, sign_halt, sign_resume
    from ribosome.schemas.governance import HaltScope

    c = world.enrol("srv1")
    h1 = sign_halt(make_halt(HaltScope(all=True), False, "fleet", world.clock()), world.keys.halt)
    h2 = sign_halt(make_halt(HaltScope(ribosome_ids=[c.ribosome_id]), False, "one", world.clock()),
                   world.keys.halt)
    id1, id2 = (c.state.verifier.halt(h).halt_id for h in (h1, h2))
    c.accept_object(h1)
    c.accept_object(h2)
    assert c.state.accept_resume(sign_resume(id2, world.keys.genome[:2], world.clock()))
    assert c.state.halted  # H1 still stands
    assert c.state.accept_resume(sign_resume(id1, world.keys.genome[:2], world.clock()))
    assert not c.state.halted


@pytest.mark.req("GOV-2", "GOV-8", "GOV-15", "HIV-10")
def test_replayed_resumed_halt_cannot_unhalt_or_rehalt(world: World) -> None:
    from ribosome.governance.authority import make_halt, sign_halt, sign_resume
    from ribosome.schemas.governance import HaltScope

    c = world.enrol("srv1")
    h0 = sign_halt(make_halt(HaltScope(all=True), False, "old", world.clock()), world.keys.halt)
    r0 = sign_resume(c.state.verifier.halt(h0).halt_id, world.keys.genome[:2], world.clock())
    h1 = sign_halt(make_halt(HaltScope(all=True), False, "current", world.clock()),
                   world.keys.halt)
    c.accept_object(h1)  # this ribosome never saw H0
    c.accept_object(h0)  # a peer replays the old pair
    c.accept_object(r0)
    assert c.state.halted  # H1 is untouched
    c.accept_object(h0)  # and H0 cannot come back once resumed
    assert set(c.state._active_halts()) == {c.state.verifier.halt(h1).halt_id}


@pytest.mark.req("GOV-7", "GOV-12", "GOV-13")
def test_revocation_cannot_be_bypassed_with_an_older_certificate(world: World) -> None:
    from ribosome.crypto import random_id
    from ribosome.errors import VerificationError
    from ribosome.schemas.governance import GovRequest
    from ribosome.signing import sign_object

    c = world.enrol("srv1")
    older = c.state.cert_obj
    world.clock.advance(DAY // 2 + 1)
    assert c.sync()  # routine renewal
    assert c.state.cert_obj.body["serial"] != older.body["serial"]

    def request(op: str, cert: object) -> object:
        body = GovRequest.model_validate({"op": op, "request_id": random_id(16),
                                          "sent_at": world.clock(), "args": {}})
        return world.plane.handle_request(sign_object("gov_request", body, [c.sign_key],
                                                      cert=cert))  # type: ignore[arg-type]

    with pytest.raises(VerificationError, match="latest"):
        request("fetch_grants", older)  # a superseded certificate does not speak
    world.plane.revoke([c.state.cert.serial])
    for cert in (older, c.state.cert_obj):
        with pytest.raises(VerificationError):
            request("renew", cert)
    assert older.body["serial"] in world.plane.revoked()  # hive peers reject it too


@pytest.mark.req("TRU-1", "TRU-4", "GOV-14")
def test_replayed_pre_incident_grants_cannot_restore_a_rung(world: World) -> None:
    c = world.enrol("srv1", managed_dirs=[str(world.tmp / "logs")])
    world.promote_to(c, "logs.compress_old", 4)
    before = world.plane.ledger.grants(c.ribosome_id)  # what an on-path attacker captured
    c.sync()
    world.add_evidence(c, "logs.compress_old", "incident", 1)  # ledger: 4 -> 3
    c.sync()
    assert c.state.effective_rung("logs.compress_old") == 3
    assert c.state.accept_grants(before) == 0  # every replayed grant is stale
    assert c.state.effective_rung("logs.compress_old") == 3
    world.add_evidence(c, "report.note", "incident", 1)
    for _ in range(3):
        world.add_evidence(c, "logs.compress_old", "incident", 1)
    c.sync()  # explicit rung-0 grants carry fresh sequence numbers
    assert c.state.effective_rung("logs.compress_old") == 0
    assert c.state.accept_grants(before) == 0
    assert c.state.effective_rung("logs.compress_old") == 0


@pytest.mark.req("LC-4")
def test_hostile_commits_and_mail_cannot_crash_the_cycle(world: World) -> None:
    from tests.system.test_pilot import git_repo

    repo = world.tmp / "repo"
    git_repo(repo, ["normal commit",
                    "forged\x1erecord\x1fdeadbeef\x1f\u00b2\x1fx\x1fy\x1fz",
                    "deploy \x01 with control characters"], world.clock())
    mail = world.tmp / "mail"
    mail.mkdir()
    (mail / "a.eml").write_bytes(
        b'Content-Type: text/plain; charset="x-bogus"\nSubject: hi\n\nbody\n')
    (mail / "b.eml").write_bytes(b"Content-Type: multipart/mixed\nSubject: no boundary\n\nx\n")
    (mail / "c.eml").write_bytes(b"Subject: fine\n\nreadable\n")
    c = world.enrol("ep1", host_kind="endpoint", role="Developer")
    world.grant(c, {"source_id": "repo", "kind": "git", "location": str(repo), "tier": "S1"},
                {"source_id": "mail", "kind": "maildir", "location": str(mail), "tier": "S3"})
    r = c.cycle()
    assert r.skipped == ""
    facts = [f.body for f in c.store.records("fact")]
    shas = [f["fields"]["sha"]["v"] for f in facts if f["kind"] == "commit"]
    assert len(shas) == 3 and all(len(s) == 40 and int(s, 16) >= 0 for s in shas)
    assert any(f["kind"] == "mail" for f in facts)
    assert c.cycle().skipped == ""  # and the next cycle runs too


@pytest.mark.req("SEE-8")
def test_one_ribosome_cannot_reach_k_alone(world: World) -> None:
    from ribosome.schemas.facts import UsageContribution

    c = world.enrol("ep1", host_kind="endpoint", role="Developer")
    items = [UsageContribution(role="Developer", service="jira", period="2026-W49").dump()
             for _ in range(10)]
    for _ in range(3):
        c.gov.request("contribute_usage", {"contributions": items})
    assert world.plane.repo.released_usage() == []
    rows = world.plane.store.query("SELECT COUNT(*) FROM usage")
    assert rows[0][0] == 1


@pytest.mark.req("SEE-5", "SEE-10")
def test_linked_log_files_are_not_read(world: World) -> None:
    secret = world.tmp / "keys" / "sign.key"
    secret.parent.mkdir()
    secret.write_text("PRIVATE KEY MATERIAL\n", encoding="utf-8")
    logs = world.tmp / "logs"
    logs.mkdir()
    os.link(secret, logs / "app.log")
    c = world.enrol("ep1", host_kind="endpoint", role="Developer")
    world.grant(c, {"source_id": "log", "kind": "logfile", "location": str(logs / "app.log"),
                    "tier": "S2"})
    assert c.cycle().sensed == 0
    assert all("PRIVATE" not in str(r.body) for r in c.store.records())


def test_anchor_enforces_cr2() -> None:
    from ribosome.governance.authority import AnchorKeys, anchor_from_keys

    keys = AnchorKeys.generate(n_genome=3, n_halt=3)
    with pytest.raises(ValueError, match="CR-2"):
        anchor_from_keys(keys, "ACME", 1, "http://x", halt_threshold=2)
    assert anchor_from_keys(keys, "ACME", 2, "http://x", halt_threshold=2).halt_threshold == 2
