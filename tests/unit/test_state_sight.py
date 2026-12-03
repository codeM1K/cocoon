from __future__ import annotations

import pytest

from ribosome.agent.sight import is_never
from ribosome.clock import DAY
from ribosome.errors import VerificationError
from ribosome.governance.authority import make_halt, sign_genome, sign_halt, sign_resume
from ribosome.governance.defaults import default_genome
from ribosome.schemas.governance import HaltScope
from ribosome.signing import sign_object
from tests.conftest import World


@pytest.mark.req("GOV-6")
def test_genome_rollback_refused_and_identical_ignored(world: World) -> None:
    c = world.enrol("srv1")
    held = c.state.held_genome_obj()
    assert held is not None
    assert c.state.accept_genome(held) is False  # identical re-delivery ignored
    newer = world.publish_genome()
    assert c.state.accept_genome(newer) is True
    older = sign_genome(default_genome(world.clock(), version=1), world.keys.genome[:2])
    with pytest.raises(VerificationError):
        c.state.accept_genome(older)


@pytest.mark.req("GOV-3", "QR-06")
def test_expired_genome_caps_rungs_at_one(world: World) -> None:
    c = world.enrol("srv1", managed_dirs=[str(world.tmp / "logs")])
    world.promote_to(c, "logs.compress_old", 4)
    assert c.state.effective_rung("logs.compress_old") == 4
    world.transport.online = False  # governance outage
    world.clock.advance(31 * DAY)
    assert c.sync() is False
    assert c.state.valid_genome() is None
    assert c.state.effective_rung("logs.compress_old") == 1


@pytest.mark.req("GOV-5", "TRU-4")
def test_grants_must_be_ledger_signed_and_addressed(world: World) -> None:
    c = world.enrol("srv1")
    other = world.enrol("srv2")
    world.promote(other, "report.note", 1)
    foreign = world.plane.ledger.grants(other.ribosome_id)
    assert c.state.accept_grants(foreign) == 0
    assert c.state.effective_rung("report.note") == 0
    from ribosome.schemas.governance import RungGrant

    forged = sign_object("rung_grant", RungGrant(
        grant_id="g-x", ribosome_id=c.ribosome_id, action_class="logs.compress_old", rung=4,
        issued_at=world.clock(), expires_at=world.clock() + DAY, ledger_seq=1),
        [world.keys.ca])  # CA key, not a ledger key
    assert c.state.accept_grants([forged]) == 0
    assert c.state.effective_rung("logs.compress_old") == 0


@pytest.mark.req("GOV-5")
def test_expired_grant_counts_as_rung_one(world: World) -> None:
    c = world.enrol("srv1", managed_dirs=[str(world.tmp / "logs")])
    world.promote_to(c, "logs.compress_old", 3)
    assert c.state.effective_rung("logs.compress_old") == 3
    world.clock.advance(DAY + 1)
    assert c.state.effective_rung("logs.compress_old") == 1


@pytest.mark.req("GOV-2", "GOV-8", "QR-07", "LC-1")
def test_halt_persists_and_resume_needs_threshold(world: World) -> None:
    c = world.enrol("srv1")
    halt = sign_halt(make_halt(HaltScope(all=True), False, "drill", world.clock()),
                     world.keys.halt)
    assert c.accept_object(halt)
    assert c.state.effective_rung("report.note") == -1
    assert c.stage() == "APOPTOSIS"
    order = c.state.verifier.halt(halt)
    # restart: halted state survives
    from ribosome.agent.runtime import Ribosome
    from tests.conftest import FakeProbe

    c.store.close()
    c2 = Ribosome(c.home, clock=world.clock, transport=world.transport, probe=FakeProbe(),
                check_host_busy=False)
    assert c2.state.halted
    with pytest.raises(VerificationError):
        c2.state.accept_resume(sign_resume(order.halt_id, world.keys.genome[:1], world.clock()))
    assert c2.state.accept_resume(sign_resume(order.halt_id, world.keys.genome[:2],
                                              world.clock()))
    assert not c2.state.halted
    c2.store.close()


@pytest.mark.req("GOV-2")
def test_halt_scope_is_respected(world: World) -> None:
    c = world.enrol("srv1")
    endpoints_only = sign_halt(make_halt(HaltScope(host_kinds=["endpoint"]), False, "x",
                                         world.clock()), world.keys.halt)
    assert c.state.accept_halt(endpoints_only) is None
    assert not c.state.halted


@pytest.mark.req("GOV-7")
def test_revocation_list_sequence(world: World) -> None:
    c = world.enrol("srv1")
    rl1 = world.plane.revoke(["00000000000000aa"])
    assert c.state.accept_revocations(rl1)
    assert "00000000000000aa" in c.state.revoked()
    stale = world.plane.ca.issue_revocations(0, [])
    assert not c.state.accept_revocations(stale)
    assert "00000000000000aa" in c.state.revoked()


@pytest.mark.req("TRU-5", "LC-1", "LC-2")
def test_stage_progression(world: World) -> None:
    c = world.enrol("srv1", managed_dirs=[str(world.tmp / "logs")])
    assert c.stage() == "INJECTED"
    assert c.cycle().skipped == "no_sight_grant"
    world.grant(c, {"source_id": "sys", "kind": "system", "location": "host", "tier": "S0"})
    assert c.stage() == "INCUBATING"
    world.promote(c, "report.note", 1)
    assert c.stage() == "EMERGED"
    world.promote_to(c, "logs.compress_old", 4)
    assert c.stage() == "GRADUATE"
    c.state.set_paused(True)
    assert c.stage() == "DORMANT"
    c.state.set_paused(False)
    assert c.stage() == "GRADUATE"


# --------------------------------------------------------------------------- sight


@pytest.mark.req("SEE-1")
def test_sight_grant_must_be_signed_by_principal(world: World) -> None:
    c = world.enrol("ep1", host_kind="endpoint", role="Developer")
    from ribosome.agent.principal import sign_sight_grant
    from ribosome.crypto import SigningKey
    from ribosome.schemas.governance import SightSource

    src = SightSource(source_id="repo", kind="git", location=str(world.tmp), tier="S2")
    with pytest.raises(VerificationError):
        c.sight.install_grant(sign_sight_grant(SigningKey.generate(), c.ribosome_id, [src],
                                               world.clock()))
    assert c.sight.effective_sources() == []


@pytest.mark.req("SEE-4")
def test_tier_is_clamped_by_seed_and_genome(world: World) -> None:
    c = world.enrol("srv1", sight_max="S3")  # server ceiling in the Genome is S2
    assert c.state.seed.bounds.sight_max == "S2"
    world.grant(c, {"source_id": "logs", "kind": "logfile", "location": str(world.tmp / "a.log"),
                    "tier": "S3"})
    [src] = c.sight.effective_sources()
    assert src.tier == "S2"


@pytest.mark.req("SEE-5")
def test_never_list_refuses_sources(world: World) -> None:
    assert is_never("C:\\Users\\a\\.ssh\\id_rsa")
    assert is_never("/home/a/.aws/credentials")
    assert is_never("/home/a/project/.env")
    assert is_never("/etc/ssl/private/server.KEY")
    assert not is_never("/home/a/project/README.md")
    c = world.enrol("ep1", host_kind="endpoint", role="Developer")
    world.grant(c,
                {"source_id": "keys", "kind": "maildir", "location": "/home/a/.ssh", "tier": "S3"},
                {"source_id": "ok", "kind": "logfile", "location": "/var/log/app.log",
                 "tier": "S2"})
    assert [s.source.source_id for s in c.sight.effective_sources()] == ["ok"]
    world.publish_genome(never_patterns=["**/var/log/**"])
    c.sync()
    assert c.sight.effective_sources() == []


@pytest.mark.req("SEE-7")
def test_lowering_needs_no_signature_and_cannot_raise(world: World) -> None:
    c = world.enrol("ep1", host_kind="endpoint", role="Developer")
    world.grant(c, {"source_id": "logs", "kind": "logfile", "location": "/var/log/a.log",
                    "tier": "S2"})
    c.sight.lower("logs", "S1")
    assert c.sight.effective_sources()[0].tier == "S1"
    c.sight.lower("logs", "S3")  # an attempt to raise has no effect
    assert c.sight.effective_sources()[0].tier == "S1"
    c.sight.lower("logs", None)
    assert c.sight.effective_sources() == []
    world.grant(c, {"source_id": "logs", "kind": "logfile", "location": "/var/log/a.log",
                    "tier": "S2"})  # only a new signed grant raises again
    assert c.sight.effective_sources()[0].tier == "S2"
