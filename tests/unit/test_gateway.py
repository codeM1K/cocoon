from __future__ import annotations

import gzip
from pathlib import Path
from typing import Any

import pytest

from ribosome.agent.actions import Handler
from ribosome.agent.intents import ActionRequest
from ribosome.agent.principal import load_principal_key, sign_action_approval
from ribosome.agent.runtime import Ribosome
from ribosome.clock import DAY
from ribosome.errors import PolicyError, VerificationError
from ribosome.governance.authority import make_halt, sign_halt
from ribosome.governance.defaults import DEFAULT_ACTION_CLASSES
from ribosome.provenance import PV, Provenance, UntrustedContent
from ribosome.schemas.governance import HaltScope
from tests.conftest import PASSPHRASE, World, make_old_logs


def compress(d: str, prov: Provenance = Provenance.TRUSTED, days: int = 14,
             mode: str = "execute") -> ActionRequest:
    return ActionRequest("logs.compress_old", mode,  # type: ignore[arg-type]
                         {"dir": PV(d, prov), "older_than_days": PV(days, Provenance.TRUSTED)},
                         confidence_permille=900, expected_effect="frees space",
                         metric_key="managed_dir_old_bytes", metric_baseline=0)


@pytest.fixture
def setup(world: World) -> tuple[World, Ribosome, Path]:
    logs = world.tmp / "logs"
    make_old_logs(logs, world.clock)
    c = world.enrol("srv1", managed_dirs=[str(logs)])
    return world, c, logs


@pytest.mark.req("ACT-8")
def test_rung_minimums(setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    assert c.gateway.submit(compress(str(logs), mode="propose")).reason == "rung_too_low"
    world.promote_to(c, "logs.compress_old", 2)
    assert c.gateway.submit(compress(str(logs), mode="propose")).status == "proposed"
    assert c.gateway.submit(compress(str(logs))).reason == "rung_too_low"


@pytest.mark.req("ACT-3", "ACT-2")
def test_rung_three_needs_bound_signed_single_use_approval(
        setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 3)
    d = c.gateway.submit(compress(str(logs)))
    assert d.status == "pending_approval" and "rung_3" in d.reason
    rec = c.store.get(d.record_id)
    key = load_principal_key(c.home, PASSPHRASE)
    wrong_digest = sign_action_approval(key, c.ribosome_id, d.record_id, "logs.compress_old",
                                        "0" * 64, world.clock())
    with pytest.raises(PolicyError):
        c.gateway.approve(d.record_id, wrong_digest)
    from ribosome.crypto import SigningKey

    impostor = sign_action_approval(SigningKey.generate(), c.ribosome_id, d.record_id,
                                    "logs.compress_old", rec.body["params_digest"], world.clock())
    with pytest.raises(VerificationError):
        c.gateway.approve(d.record_id, impostor)
    good = sign_action_approval(key, c.ribosome_id, d.record_id, "logs.compress_old",
                                rec.body["params_digest"], world.clock())
    assert c.gateway.approve(d.record_id, good).status == "executed"
    assert all(p.suffix == ".gz" for p in logs.iterdir())
    with pytest.raises(PolicyError):  # not pending any more; approvals are single use
        c.gateway.approve(d.record_id, good)
    assert c.store.get(d.record_id).body["undo"]["files"]


@pytest.mark.req("ACT-3")
def test_expired_approval_refused(setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 3)
    d = c.gateway.submit(compress(str(logs)))
    rec = c.store.get(d.record_id)
    key = load_principal_key(c.home, PASSPHRASE)
    a = sign_action_approval(key, c.ribosome_id, d.record_id, "logs.compress_old",
                             rec.body["params_digest"], world.clock())
    world.clock.advance(3601)
    with pytest.raises(PolicyError):
        c.gateway.approve(d.record_id, a)


@pytest.mark.req("ACT-4", "ACT-5", "ACT-6", "QR-16")
def test_rung_four_envelope_notify_and_undo(setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    originals = {p.name: p.read_bytes() for p in logs.iterdir()}
    world.promote_to(c, "logs.compress_old", 4)
    out = c.gateway.submit(compress(str(logs), days=3))  # below the envelope minimum of 7
    assert out.status == "pending_approval" and "outside_envelope" in out.reason
    d = c.gateway.submit(compress(str(logs)))
    assert d.status == "executed"
    assert any(n.body["record_id"] == d.record_id for n in c.store.records("notification"))
    assert all(p.suffix == ".gz" for p in logs.iterdir())
    with gzip.open(logs / "app-00.log.gz") as fh:
        assert fh.read() == originals["app-00.log"]
    c.gateway.undo(d.record_id)
    assert {p.name: p.read_bytes() for p in logs.iterdir()} == originals
    with pytest.raises(PolicyError):
        c.gateway.undo(d.record_id)


@pytest.mark.req("ACT-6")
def test_undo_window(setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 4)
    d = c.gateway.submit(compress(str(logs)))
    world.clock.advance(8 * DAY)
    with pytest.raises(PolicyError):
        c.gateway.undo(d.record_id)


@pytest.mark.req("ACT-4", "INJ-6")
def test_paths_outside_managed_dirs_and_low_provenance(setup: tuple[World, Ribosome, Path],
                                                       tmp_path: Path) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 4)
    elsewhere = tmp_path / "elsewhere"
    make_old_logs(elsewhere, world.clock, n=2)
    d = c.gateway.submit(compress(str(elsewhere)))
    assert d.status == "pending_approval" and "outside_envelope" in d.reason
    traversal = c.gateway.submit(compress(str(logs / ".." / "elsewhere")))
    assert traversal.status == "pending_approval"
    for prov in (Provenance.SYSTEM, Provenance.DERIVED, Provenance.TAINTED):
        r = c.gateway.submit(compress(str(logs), prov=prov))
        assert r.status == "rejected" and r.reason == "parameter_provenance:dir"


@pytest.mark.req("INJ-2")
def test_tainted_parameter_forces_approval_at_rung_four(world: World) -> None:
    from ribosome.governance.defaults import DEFAULT_ACTION_CLASSES

    cls = {"name": "ticket.comment", "kind": "act", "max_rung": 4, "reversible": True,
           "undo_window_s": 3600, "params": {"text": {"type": "str", "min_provenance": "TAINTED"}}}
    world.publish_genome(action_classes=[*DEFAULT_ACTION_CLASSES, cls])

    class Comment(Handler):
        action_class = "ticket.comment"
        ran: list[str] = []

        def execute(self, params: dict[str, Any]) -> dict[str, Any] | None:
            self.ran.append(params["text"])
            return {}

        def undo(self, undo: dict[str, Any]) -> None:
            return None

    c = world.enrol("srv1")
    c.gateway._handlers["ticket.comment"] = Comment()
    world.promote_to(c, "ticket.comment", 4)
    clean = ActionRequest("ticket.comment", "execute", {"text": PV("done", Provenance.DERIVED)},
                          900, "", "none", 0)
    assert c.gateway.submit(clean).status == "executed"
    dirty = ActionRequest("ticket.comment", "execute", {"text": PV("x", Provenance.TAINTED)},
                          900, "", "none", 0)
    d = c.gateway.submit(dirty)
    assert d.status == "pending_approval" and "tainted_parameter" in d.reason
    assert Comment.ran == ["done"]


@pytest.mark.req("ACT-7")
def test_unknown_or_unregistered_classes_rejected(world: World) -> None:
    extra = {"name": "db.drop", "kind": "act", "max_rung": 3, "reversible": False,
             "undo_window_s": 0, "params": {}}
    world.publish_genome(action_classes=[*DEFAULT_ACTION_CLASSES, extra])
    c = world.enrol("srv1")
    r = c.gateway.submit(ActionRequest("db.drop", "execute", {}, 1, "", "none", 0))
    assert r.reason == "unknown_action_class"  # in the Genome but no handler
    r = c.gateway.submit(ActionRequest("nope.nope", "execute", {}, 1, "", "none", 0))
    assert r.reason == "unknown_action_class"


@pytest.mark.req("ACT-1", "INJ-1")
def test_gateway_refuses_untrusted_content(setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 4)
    req = compress(str(logs))
    req.params["dir"] = PV(UntrustedContent(str(logs), "s", "S2"), Provenance.TRUSTED)
    assert c.gateway.submit(req).reason == "untrusted_content"


@pytest.mark.req("GOV-2", "HIV-5")
def test_halt_blocks_execution_and_pending_approvals(setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 3)
    d = c.gateway.submit(compress(str(logs)))
    halt = sign_halt(make_halt(HaltScope(all=True), False, "x", world.clock()), world.keys.halt)
    c.accept_object(halt)
    assert c.gateway.submit(compress(str(logs))).reason == "halted_or_paused"
    rec = c.store.get(d.record_id)
    key = load_principal_key(c.home, PASSPHRASE)
    a = sign_action_approval(key, c.ribosome_id, d.record_id, "logs.compress_old",
                             rec.body["params_digest"], world.clock())
    assert c.gateway.approve(d.record_id, a).status == "rejected"
    assert not any(p.suffix == ".gz" for p in logs.iterdir())


@pytest.mark.req("TRU-1")
def test_incident_demotes_immediately_and_cap_lifts_after_ledger_ack(
        setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 4)
    d = c.gateway.submit(compress(str(logs)))
    c.gateway.undo(d.record_id)
    assert c.gateway.flag_incident(d.record_id) == 3
    assert c.state.effective_rung("logs.compress_old") == 3
    c.sync()  # incident delivered; the ledger demotes 4 → 3 and issues new grants
    assert world.plane.ledger.rung(c.ribosome_id, "logs.compress_old") == 3
    world.clock.advance(1)
    c.sync()
    assert c.state.caps() == {}
    assert c.state.effective_rung("logs.compress_old") == 3


@pytest.mark.req("MEA-2")
def test_proposal_decisions_need_reasons(setup: tuple[World, Ribosome, Path]) -> None:
    world, c, logs = setup
    world.promote_to(c, "logs.compress_old", 2)
    d = c.gateway.submit(compress(str(logs), mode="propose"))
    with pytest.raises(PolicyError):
        c.gateway.decide_proposal(d.record_id, accepted=False, reason="meh")
    c.gateway.decide_proposal(d.record_id, accepted=False, reason="not_now")
    assert c.store.get(d.record_id).body["reason"] == "not_now"
    assert c.gateway.outbox()[-1]["type"] == "proposal_rejected"
