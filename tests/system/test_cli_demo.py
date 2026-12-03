from __future__ import annotations

import json
from pathlib import Path

import pytest

from ribosome.cli import declaration, main
from ribosome.clock import DAY
from tests.conftest import World


@pytest.mark.req("VIS-1", "HOST-3")
def test_declaration_manifest(world: World) -> None:
    c = world.enrol("srv1")
    d = declaration(c.home)
    assert d["ribosome_id"] == c.ribosome_id
    assert d["code_sha256"] and all(len(h) == 64 for h in d["code_sha256"].values())
    assert {"purpose": "mirror", "address": "127.0.0.1", "port": 8742} in d["listening"]
    assert d["outbound"]["governance"] == world.anchor.governance_url
    assert d["kernel_components"] == []


def test_cli_status_and_audit(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    c = world.enrol("srv1")
    c.store.close()
    import ribosome.cli as cli

    original = cli._ribosome

    def local(home: str) -> object:
        from ribosome.agent.runtime import Ribosome

        return Ribosome(Path(home), clock=world.clock, transport=world.transport,
                      check_host_busy=False)

    cli._ribosome = local  # type: ignore[assignment]
    try:
        assert main(["status", "--home", str(c.home)]) == 0
        status = json.loads(capsys.readouterr().out)
        assert status["stage"] == "INJECTED" and status["ribosome_id"] == c.ribosome_id
        assert main(["audit", "verify", "--home", str(c.home)]) == 0
        assert "intact" in capsys.readouterr().out
    finally:
        cli._ribosome = original  # type: ignore[assignment]


def test_facts_survive_certificate_renewal(world: World) -> None:
    """Regression: facts sensed before a renewal must still be accepted after it."""
    c = world.enrol("srv1")
    world.clock.advance(DAY)  # the one-day certificate has expired
    world.grant(c, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
    c.cycle()
    c.sync()  # renews first, then publishes
    assert world.plane.store.query("SELECT COUNT(*) FROM facts")[0][0] > 0
    assert not [e for e in c.audit.entries() if e["event"] == "facts_rejected"]


def test_sync_steps_are_independent(world: World) -> None:
    """A refused step (renewal beyond the grace period) must not skip the others."""
    c = world.enrol("srv1")
    world.grant(c, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
    world.clock.advance(40 * DAY)
    world.publish_genome()
    c.cycle()
    assert c.sync()
    steps = [e["data"].get("step") for e in c.audit.entries() if e["event"] == "sync_error"]
    assert "renew" in steps
    assert c.state.held_genome().version == world.genome_version  # type: ignore[union-attr]


def test_demo_runs_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "--dir", str(tmp_path / "demo")]) == 0
    out = capsys.readouterr().out
    assert "stage: GRADUATE" in out
    assert "actions executed from the planted instruction: 0" in out
    assert "'APOPTOSIS', 'APOPTOSIS', 'APOPTOSIS'" in out
    assert (tmp_path / "demo" / "baseline.xml").exists()
