"""End-to-end pilot scenarios (RIB-CON-001 §8; RIB-VVP-010 §8).

Phase 3 (the hive) is exercised over real sockets in tests/integration/test_hive.py.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ribosome.clock import DAY
from tests.conftest import FakeProbe, World, make_old_logs


def git_repo(path: Path, messages: list[str], when: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_AUTHOR_DATE": f"@{when} +0000",
           "GIT_COMMITTER_DATE": f"@{when} +0000"}

    def run(*args: str) -> None:
        subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, env=env)

    if not (path / ".git").exists():
        run("init", "-q")
        run("config", "user.email", "dev@example.invalid")
        run("config", "user.name", "Dev")
        run("config", "commit.gpgsign", "false")
    for i, msg in enumerate(messages):
        f = path / f"file{len(list(path.glob('file*')))}_{i}.txt"
        f.write_text(msg, encoding="utf-8")
        run("add", f.name)
        run("commit", "-q", "-m", msg)


@pytest.mark.req("MEA-1", "MEA-2", "LC-1", "AUD-1")
def test_phase1_workstation_proposals(world: World) -> None:
    repo = world.tmp / "repo"
    git_repo(repo, [f"Deploy release {i} to staging" for i in range(4)] +
             ["Fix flaky test", "Add search endpoint"], world.clock())
    log = world.tmp / "n8n.log"
    log.write_text("\n".join(
        [f'Workflow execution failed workflowId="wf_billing" executionId="{i}"' for i in range(4)]
        + ['Workflow execution finished workflowId="wf_ok"']) + "\n", encoding="utf-8")
    c = world.enrol("ws1", host_kind="endpoint", role="Head of SaaS Development")
    world.grant(c, {"source_id": "repo", "kind": "git", "location": str(repo), "tier": "S1"},
                {"source_id": "n8n", "kind": "logfile", "location": str(log), "tier": "S2",
                 "profile": "n8n"})
    assert c.stage() == "INCUBATING"
    r = c.cycle()
    assert r.sensed == 11 and not r.decisions  # rung 0: observe only
    world.promote(c, "report.note", 1)
    world.promote(c, "propose.automation", 1)
    world.promote(c, "propose.automation", 2)
    assert c.stage() == "EMERGED"
    world.clock.advance(DAY)
    c.sync()  # as run_forever does before every cycle (grants live one day)
    r = c.cycle()
    assert "report.note:reported" in r.decisions
    assert r.decisions.count("propose.automation:proposed") == 2  # deployments, failing workflow
    proposals = c.store.records("proposal")
    titles = {p.body["request"]["params"]["title"]["v"] for p in proposals}
    assert titles == {"Automate the manual deployment steps",
                      "Investigate a repeatedly failing workflow"}
    for p in proposals:
        req = p.body["request"]
        assert req["expected_effect"] and req["metric_key"] and req["evidence"]  # MEA-1
    c.gateway.decide_proposal(proposals[0].id, True)
    c.gateway.decide_proposal(proposals[1].id, False, "not_now")
    assert c.sync()
    led = world.plane.store.query("SELECT type FROM events WHERE ribosome_id = ?", (c.ribosome_id,))
    assert sorted(t for (t,) in led) == ["proposal_accepted", "proposal_rejected"]
    events = [e["event"] for e in c.audit.entries()]
    assert "observed" in events and "proposal_created" in events and "proposal_decided" in events
    world.clock.advance(DAY)
    c.sync()
    assert not [d for d in c.cycle().decisions if d.endswith("proposed")]  # deduplicated


@pytest.mark.req("REP-1", "REP-2", "DSC-1")
def test_phase2_discovery_against_hand_built_model(world: World) -> None:
    db = world.enrol("db1", probe=FakeProbe(hostname="db1", addresses=["10.0.0.2"]))
    app = world.enrol("app1", probe=FakeProbe(
        hostname="app1", addresses=["10.0.0.3"],
        listens=[{"proto": "tcp", "address": "0.0.0.0", "port": 8080, "process": "java"}],
        flows=[{"process": "java", "remote_addr": "10.0.0.2", "remote_port": 5432,
                "proto": "tcp", "count": 7}]))
    for c in (db, app):
        world.grant(c, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
        c.cycle()
        c.sync()
    hand_built = [("Node", "db1"), ("Node", "app1"), ("SystemSoftware", "postgresql"),
                  ("SystemSoftware", "sshd")]
    world.plane.repo.set_target({"elements": [
        {"id": f"e{i}", "type": t, "name": n} for i, (t, n) in enumerate(hand_built)],
        "relationships": [], "roles": []})
    gaps = world.plane.repo.gaps()
    covered = len(gaps.included) / len(hand_built)
    assert covered >= 0.8  # RIB-VVP-010 §8 phase 2 criterion
    assert "Serving" in world.plane.repo.baseline().to_xml()


@pytest.mark.req("TRU-1", "TRU-2", "GOV-4", "ACT-3", "ACT-4", "ACT-5", "ACT-6", "QR-10")
def test_phase4_first_graduation_earned_in_the_loop(world: World) -> None:
    logs = world.tmp / "applogs"
    c = world.enrol("srv1", managed_dirs=[str(logs)])
    world.grant(c, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
    world.promote(c, "logs.compress_old", 1)
    world.promote(c, "logs.compress_old", 2)

    def day() -> list[str]:
        world.clock.advance(DAY)
        if world.genome().expires_at - world.clock() < 5 * DAY:
            world.publish_genome()
        c.sync()
        make_old_logs(logs / f"d{world.clock()}", world.clock, n=0)  # keep dir tree simple
        make_old_logs(logs, world.clock, n=12)
        for p in logs.glob("*.gz"):
            p.unlink()
        return c.cycle().decisions

    led = world.plane.ledger
    # rung 2: proposals, accepted by the principal, until eligible for rung 3
    for _ in range(60):
        for d in day():
            if d == "logs.compress_old:proposed":
                [rec] = [r for r in c.store.records("proposal") if r.body["status"] == "open"]
                c.gateway.decide_proposal(rec.id, True)
        c.sync()
        if led.eligibility(c.ribosome_id, "logs.compress_old").eligible:
            break
    assert led.eligibility(c.ribosome_id, "logs.compress_old").eligible
    world.promote(c, "logs.compress_old", 3)
    # rung 3: every action needs the principal's signed approval
    for _ in range(60):
        for d in day():
            if d == "logs.compress_old:pending_approval":
                [rec] = [r for r in c.store.records("action")
                         if r.body["status"] == "pending_approval"]
                assert world.approve(c, rec.id).status == "executed"
        c.sync()
        if led.eligibility(c.ribosome_id, "logs.compress_old").eligible:
            break
    assert led.eligibility(c.ribosome_id, "logs.compress_old").eligible
    world.promote(c, "logs.compress_old", 4)
    assert c.stage() == "GRADUATE"
    # rung 4: acts alone inside the envelope, notifies, can be undone
    assert "logs.compress_old:executed" in day()
    [rec] = [r for r in c.store.records("action")
             if r.body["status"] == "executed" and not r.body.get("approved")]
    assert any(n.body["record_id"] == rec.id for n in c.store.records("notification"))
    c.gateway.undo(rec.id)
    assert not list(logs.glob("*.gz"))
    c.gateway.flag_incident(rec.id)
    assert c.state.effective_rung("logs.compress_old") == 3  # immediate (TRU-1)
    assert c.stage() == "EMERGED"
    c.sync()
    assert led.rung(c.ribosome_id, "logs.compress_old") == 3
    # every executed action is in the hash-chained audit log
    from ribosome.agent.audit import AuditLog

    AuditLog.verify(c.home / "audit.jsonl")
    executed = [r.id for r in c.store.records("action") if r.body["status"] in
                ("executed", "undone")]
    audited = {e["data"].get("record_id") for e in c.audit.entries()
               if e["event"] == "action_executed"}
    assert set(executed) <= audited
