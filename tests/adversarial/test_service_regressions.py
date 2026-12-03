"""Regression tests for the defects found running Ribosome as a service on Linux (RIB-TR-015)."""

from __future__ import annotations

import stat
import subprocess
import sys
from pathlib import Path

import pytest

from ribosome.agent.actions import CompressOldLogsHandler
from ribosome.agent.intents import ActionRequest
from ribosome.agent.mirror import MirrorServer
from ribosome.agent.runtime import Ribosome
from ribosome.clock import DAY, ManualClock
from ribosome.governance.authority import make_halt, sign_halt
from ribosome.provenance import PV, Provenance
from ribosome.schemas.governance import HaltScope
from tests.adversarial.test_mirror import mirror, request
from tests.conftest import PASSPHRASE, World, make_old_logs
from tests.system.test_pilot import git_repo

__all__ = ["mirror"]  # the Mirror fixture, shared with test_mirror.py


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.mark.req("SEE-13", "INJ-1")
def test_a_repository_cannot_make_the_git_sensor_run_its_commands(world: World) -> None:
    # TR-V3: a text-conversion driver named in the repository's own configuration ran while
    # the git sensor read the repository
    repo = world.tmp / "repo"
    git_repo(repo, ["first"], world.clock())
    marker = world.tmp / "DRIVER_RAN"
    command = f"sh -c 'echo ran > {marker.as_posix()}; cat \"$1\"' --"
    _git(repo, "config", "diff.evil.textconv", command)
    _git(repo, "config", "diff.evil.command", command)
    _git(repo, "config", "core.fsmonitor", command)
    (repo / ".gitattributes").write_text("*.txt diff=evil\n", encoding="utf-8")
    (repo / "data.txt").write_text("one\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add data")
    (repo / "data.txt").write_text("one\ntwo\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "change data")
    marker.unlink(missing_ok=True)
    subprocess.run(["git", "-C", str(repo), "show", "--patch", "HEAD"], capture_output=True,
                   check=False)
    assert marker.exists()  # the driver does run for a plain git command: the test is live
    marker.unlink()
    c = world.enrol("dev1", host_kind="endpoint", role="Developer")
    world.grant(c, {"source_id": "repo", "kind": "git", "location": str(repo), "tier": "S2"})
    world.clock.advance(DAY)
    c.sync()
    c.cycle()
    facts = [f for f in c.store.records("fact") if f.body["kind"] == "commit"]
    assert len(facts) == 3  # the repository was read, commit bodies and diffs included (S2)
    assert not marker.exists()


@pytest.mark.req("LC-4", "AUD-1")
def test_an_unreadable_source_is_reported_once_and_its_recovery_too(
        world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # TR-V3: a git source the ribosome's user could not read yielded nothing, silently.
    # Git's ownership check must not be lifted by the machine's own configuration (CI runners
    # trust every repository with safe.directory = *), so the test isolates it.
    empty = world.tmp / "gitconfig-empty"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    plain = world.tmp / "not-a-repo"
    plain.mkdir()
    owned = world.tmp / "owned"
    git_repo(owned, ["one"], world.clock())
    log = world.tmp / "missing.log"
    c = world.enrol("srv1")
    world.grant(c, {"source_id": "plain", "kind": "git", "location": str(plain), "tier": "S1"},
                {"source_id": "owned", "kind": "git", "location": str(owned), "tier": "S1"},
                {"source_id": "log", "kind": "logfile", "location": str(log), "tier": "S2"})
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")  # git's own test switch
    for _ in range(3):
        world.clock.advance(DAY)
        c.cycle()
    errors = [e["data"] for e in c.audit.entries() if e["event"] == "sensor_error"]
    assert sorted((e["source_id"], e["reason"]) for e in errors) == [
        ("log", "missing"), ("owned", "untrusted_owner"), ("plain", "not_a_repository")]
    assert "source owned cannot be read: untrusted_owner" in capsys.readouterr().err
    monkeypatch.delenv("GIT_TEST_ASSUME_DIFFERENT_OWNER")
    log.write_text("started\n", encoding="utf-8")
    world.clock.advance(DAY)
    c.cycle()
    recovered = {e["data"]["source_id"] for e in c.audit.entries()
                 if e["event"] == "sensor_recovered"}
    assert recovered == {"owned", "log"}
    assert "source owned is readable again" in capsys.readouterr().err


@pytest.mark.req("ACT-2", "ACT-6", "ACT-9")
def test_compression_and_undo_keep_the_files_permissions(tmp_path: Path) -> None:
    # TR-V4: compressed and restored files were owner-only, so readers of the logs lost access
    clock = ManualClock()
    d = tmp_path / "logs"
    files = make_old_logs(d, clock, n=2)
    for f in files:
        f.chmod(0o640)
    h = CompressOldLogsHandler([str(d)], clock)
    undo = h.execute({"dir": str(d), "older_than_days": 14})
    assert undo is not None and len(undo["files"]) == 2
    if sys.platform != "win32":
        assert {f["mode"] for f in undo["files"]} == {0o640}
        assert {stat.S_IMODE((d / (f.name + ".gz")).stat().st_mode) for f in files} == {0o640}
    h.undo(undo)
    if sys.platform != "win32":
        assert {stat.S_IMODE(f.stat().st_mode) for f in files} == {0o640}
    assert all(f.exists() for f in files)


def _compress_request(logs: Path) -> ActionRequest:
    return ActionRequest("logs.compress_old", "execute",
                         {"dir": PV(str(logs), Provenance.TRUSTED),
                          "older_than_days": PV(14, Provenance.TRUSTED)}, 900, "", "x", 0)


def _publish_halt(world: World) -> None:
    world.plane.publish_order(sign_halt(
        make_halt(HaltScope(all=True), False, "drill", world.clock()), world.keys.halt))


@pytest.mark.req("GOV-2", "ACT-3")
def test_a_halt_published_since_the_last_cycle_stops_a_mirror_approval(
        mirror: tuple[World, Ribosome, MirrorServer, Path]) -> None:
    # TR-V8: approvals ran with the halt state of the last cycle, up to an interval old
    world, c, m, logs = mirror
    world.promote_to(c, "logs.compress_old", 3)
    d = c.gateway.submit(_compress_request(logs))
    assert d.status == "pending_approval"
    _publish_halt(world)  # the ribosome has not synced since
    request(m, "POST", "/actions/approve",
            form={"csrf": m.csrf, "id": d.record_id, "passphrase": PASSPHRASE})
    assert c.state.halted
    assert c.store.get(d.record_id).body["status"] != "executed"
    assert not any(p.suffix == ".gz" for p in logs.iterdir())


@pytest.mark.req("GOV-2", "ACT-3")
def test_a_halt_published_since_the_last_cycle_stops_a_cli_approval(
        world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    import ribosome.cli as cli
    from ribosome.cli import main

    logs = world.tmp / "logs"
    make_old_logs(logs, world.clock)
    c = world.enrol("srv1", managed_dirs=[str(logs)])
    world.promote_to(c, "logs.compress_old", 3)
    d = c.gateway.submit(_compress_request(logs))
    assert d.status == "pending_approval"
    _publish_halt(world)
    monkeypatch.setattr(cli, "_ribosome", lambda home: Ribosome(
        Path(home), clock=world.clock, transport=world.transport, check_host_busy=False))
    monkeypatch.setenv("RIBOSOME_PASSPHRASE", PASSPHRASE)
    main(["principal", "approve", "--home", str(c.home), "--action", d.record_id])
    assert c.state.halted  # the command stored the order it fetched
    assert c.store.get(d.record_id).body["status"] != "executed"
    assert not any(p.suffix == ".gz" for p in logs.iterdir())
