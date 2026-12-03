from __future__ import annotations

from xml.etree import ElementTree as ET

import pytest

from ribosome.agent.principal import load_principal_key, sign_promotion
from ribosome.clock import DAY
from ribosome.crypto import SigningKey
from ribosome.errors import PolicyError, VerificationError
from ribosome.governance.ledger import brier_permille
from ribosome.governance.repository import ARCHIMATE_NS, ELEMENT_LAYERS, RELATIONSHIP_TYPES
from ribosome.schemas.facts import UsageContribution
from tests.conftest import PASSPHRASE, FakeProbe, World


@pytest.mark.req("TRU-6")
def test_brier_score() -> None:
    assert brier_permille([(1000, 1), (0, 0)]) == 0
    assert brier_permille([(1000, 0)]) == 1000
    assert brier_permille([(700, 1), (700, 0)]) == round(((0.3**2 + 0.7**2) / 2) * 1000)


@pytest.mark.req("GOV-4")
def test_promotion_needs_registered_principal_signature(world: World) -> None:
    c = world.enrol("srv1")
    stranger = SigningKey.generate()
    bad = sign_promotion(stranger, c.ribosome_id, "report.note", 1, world.clock())
    with pytest.raises(VerificationError):
        c.gov.request("promote", {"approval": bad.to_json()})
    key = load_principal_key(c.home, PASSPHRASE)
    other = world.enrol("srv2")
    wrong_ribosome = sign_promotion(key, other.ribosome_id, "report.note", 1, world.clock())
    with pytest.raises(VerificationError):
        c.gov.request("promote", {"approval": wrong_ribosome.to_json()})
    good = sign_promotion(key, c.ribosome_id, "report.note", 1, world.clock())
    c.gov.request("promote", {"approval": good.to_json()})
    world.add_evidence(c, "report.note", "incident", 1)  # back to rung 0
    assert world.plane.ledger.rung(c.ribosome_id, "report.note") == 0
    with pytest.raises(VerificationError, match="already used"):  # single use
        c.gov.request("promote", {"approval": good.to_json()})


@pytest.mark.req("GOV-11")
def test_promotion_one_rung_at_a_time_within_ceiling(world: World) -> None:
    c = world.enrol("srv1")
    key = load_principal_key(c.home, PASSPHRASE)
    skip = sign_promotion(key, c.ribosome_id, "propose.automation", 2, world.clock())
    with pytest.raises(PolicyError):
        c.gov.request("promote", {"approval": skip.to_json()})
    world.promote(c, "report.note", 1)
    over = sign_promotion(key, c.ribosome_id, "report.note", 2, world.clock())
    with pytest.raises(PolicyError):  # report.note ceiling is rung 1
        c.gov.request("promote", {"approval": over.to_json()})


@pytest.mark.req("GOV-11", "ACT-2")
def test_irreversible_class_never_reaches_rung_four(world: World) -> None:
    from ribosome.governance.defaults import DEFAULT_ACTION_CLASSES

    irreversible = {"name": "service.restart", "kind": "act", "max_rung": 3, "reversible": False,
                    "undo_window_s": 0, "params": {"unit": {"type": "str",
                                                            "min_provenance": "TRUSTED"}}}
    world.publish_genome(action_classes=[*DEFAULT_ACTION_CLASSES, irreversible])
    c = world.enrol("srv1")
    world.promote_to(c, "service.restart", 3)
    world.add_evidence(c, "service.restart", "action_succeeded", 50)
    e = world.plane.ledger.eligibility(c.ribosome_id, "service.restart")
    assert not e.eligible and any("ceiling" in r or "irreversible" in r for r in e.reasons)
    with pytest.raises(ValueError):  # the Genome schema itself refuses an irreversible rung 4
        world.publish_genome(action_classes=[*DEFAULT_ACTION_CLASSES,
                                             {**irreversible, "max_rung": 4}])


@pytest.mark.req("TRU-2")
def test_eligibility_formula(world: World) -> None:
    c = world.enrol("srv1")
    world.promote(c, "logs.compress_old", 1)
    world.promote(c, "logs.compress_old", 2)
    led = world.plane.ledger
    g = world.genome()
    world.add_evidence(c, "logs.compress_old", "proposal_accepted", g.promotion.n_min - 1)
    assert not led.eligibility(c.ribosome_id, "logs.compress_old").eligible  # n too small
    world.add_evidence(c, "logs.compress_old", "proposal_rejected", 5, confidence=900)
    e = led.eligibility(c.ribosome_id, "logs.compress_old")
    assert not e.eligible and any("acceptance" in r for r in e.reasons)
    world.add_evidence(c, "logs.compress_old", "proposal_accepted", 30)
    e = led.eligibility(c.ribosome_id, "logs.compress_old")
    assert e.eligible, e.reasons
    world.add_evidence(c, "logs.compress_old", "incident", 1)
    assert led.rung(c.ribosome_id, "logs.compress_old") == 1  # incident demotes in the ledger
    world.promote(c, "logs.compress_old", 2)
    assert not led.eligibility(c.ribosome_id, "logs.compress_old").eligible  # incident in window
    world.clock.advance(31 * DAY)  # incident and old evidence leave the window
    world.publish_genome()  # the first Genome has expired by now
    world.add_evidence(c, "logs.compress_old", "proposal_accepted", g.promotion.n_min)
    assert led.eligibility(c.ribosome_id, "logs.compress_old").eligible


@pytest.mark.req("TRU-2", "TRU-6")
def test_poor_calibration_blocks_promotion(world: World) -> None:
    c = world.enrol("srv1")
    world.promote(c, "logs.compress_old", 1)
    world.promote(c, "logs.compress_old", 2)
    # always right, but claims 10% confidence: Brier = 0.81
    world.add_evidence(c, "logs.compress_old", "proposal_accepted", 20, confidence=100)
    e = world.plane.ledger.eligibility(c.ribosome_id, "logs.compress_old")
    assert not e.eligible and any("Brier" in r for r in e.reasons)


@pytest.mark.req("TRU-3")
def test_trust_decays_without_evidence(world: World) -> None:
    c = world.enrol("srv1")
    world.promote(c, "report.note", 1)
    led = world.plane.ledger
    def granted(name: str) -> int:
        return next(int(g.body["rung"]) for g in led.grants(c.ribosome_id)
                    if g.body["action_class"] == name)

    world.clock.advance(29 * DAY)
    assert granted("report.note") == 1
    world.clock.advance(2 * DAY)
    world.publish_genome()  # keep a valid Genome
    assert granted("report.note") == 0
    assert led.rung(c.ribosome_id, "report.note") == 0


# --------------------------------------------------------------------------- repository


@pytest.mark.req("HIV-1", "DSC-1")
def test_facts_only_about_own_host(world: World) -> None:
    c = world.enrol("srv1")
    world.grant(c, {"source_id": "sys", "kind": "system", "location": "host", "tier": "S0"})
    c.cycle()
    c.sync()
    kinds = {r[0] for r in world.plane.store.query("SELECT kind FROM facts")}
    assert kinds <= {"node", "service", "listen", "flow"} and "node" in kinds
    from ribosome.schemas.facts import Fact
    from ribosome.signing import sign_object

    body = Fact.model_validate({"fact_id": "a" * 64, "writer": c.ribosome_id,
                                "subject_host": "srv-other", "kind": "node", "observed_at": 1,
                                "data": FakeProbe().node()})
    forged = sign_object("fact", body, [c.sign_key], cert=c.state.cert_obj)
    out = c.gov.request("publish_facts", {"facts": [forged.to_json()]})
    assert out["accepted"] == 0 and "HIV-1" in out["rejected"][0]


@pytest.mark.req("SEE-9")
def test_endpoint_does_not_publish_flows(world: World) -> None:
    probe = FakeProbe(host_kind="endpoint", flows=[
        {"process": "chrome", "remote_addr": "10.0.0.9", "remote_port": 443, "proto": "tcp",
         "count": 3}])
    c = world.enrol("ep1", host_kind="endpoint", role="Developer", probe=probe)
    world.grant(c, {"source_id": "sys", "kind": "system", "location": "host", "tier": "S0"})
    c.cycle()
    c.sync()
    kinds = {r[0] for r in world.plane.store.query(
        "SELECT kind FROM facts WHERE subject_host = 'ep1'")}
    assert "flow" not in kinds and "node" in kinds


@pytest.mark.req("SEE-8", "REP-5")
def test_usage_released_only_at_k_without_identity(world: World) -> None:
    server = world.enrol("jira", probe=FakeProbe(hostname="jira", addresses=["10.0.0.50"],
                                                 listens=[{"proto": "tcp", "address": "0.0.0.0",
                                                           "port": 8080, "process": "jira"}]))
    world.grant(server, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
    server.cycle()
    server.sync()
    flows = [{"process": "chrome", "remote_addr": "10.0.0.50", "remote_port": 8080,
              "proto": "tcp", "count": 1}]
    eps = []
    for i in range(5):
        ep = world.enrol(f"ep{i}", host_kind="endpoint", role="Developer",
                         probe=FakeProbe(host_kind="endpoint", flows=flows))
        world.grant(ep, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S1"})
        eps.append(ep)
    for ep in eps[:4]:
        ep.cycle()
        ep.sync()
    assert world.plane.repo.released_usage() == []  # 4 < k_min = 5
    eps[4].cycle()
    eps[4].sync()
    released = world.plane.repo.released_usage()
    assert released and released[0][0] == "Developer" and released[0][3] == 5
    cols = [r[1] for r in world.plane.store.query("PRAGMA table_info(usage)")]
    assert cols == ["role", "service", "period", "token"]  # no identity column
    xml = world.plane.repo.baseline().to_xml()
    assert "BusinessRole" in xml and "ApplicationService" in xml
    # a ribosome cannot contribute usage for a role it does not hold
    bad = UsageContribution(role="Finance", service="jira", period="2026-W49")
    with pytest.raises(VerificationError):
        eps[0].gov.request("contribute_usage", {"contributions": [bad.dump()]})


@pytest.mark.req("REP-1", "QR-04")
def test_archimate_export_well_formed(world: World) -> None:
    db = world.enrol("db1", probe=FakeProbe(hostname="db1", addresses=["10.0.0.2"]))
    app = world.enrol("app1", probe=FakeProbe(
        hostname="app1", addresses=["10.0.0.3"], listens=[],
        flows=[{"process": "java", "remote_addr": "10.0.0.2", "remote_port": 5432,
                "proto": "tcp", "count": 4}]))
    for c in (db, app):
        world.grant(c, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
        c.cycle()
        c.sync()
    xml = world.plane.repo.baseline().to_xml()
    root = ET.fromstring(xml)
    ns = {"a": ARCHIMATE_NS}
    xsi = "{http://www.w3.org/2001/XMLSchema-instance}type"
    els = root.findall("a:elements/a:element", ns)
    rels = root.findall("a:relationships/a:relationship", ns)
    ids = {e.get("identifier") for e in els}
    assert all(e.get(xsi) in ELEMENT_LAYERS for e in els)
    assert all(r.get(xsi) in RELATIONSHIP_TYPES for r in rels)
    assert all(r.get("source") in ids and r.get("target") in ids for r in rels)
    assert all(i is not None and i[0].isalpha() for i in ids)
    assert any(r.get(xsi) == "Serving" for r in rels)  # db1 serves app1 over tcp/5432


@pytest.mark.req("REP-2", "REP-3", "REP-4")
def test_gaps_and_seed_derivation(world: World) -> None:
    db = world.enrol("db1", probe=FakeProbe(hostname="db1"))
    world.grant(db, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
    db.cycle()
    db.sync()
    world.plane.repo.set_target({
        "elements": [
            {"id": "n1", "type": "Node", "name": "db1"},
            {"id": "s1", "type": "SystemSoftware", "name": "postgresql"},
            {"id": "s2", "type": "SystemSoftware", "name": "pgbouncer"},
            {"id": "g1", "type": "Goal", "name": "Reliable data platform"},
            {"id": "o1", "type": "Outcome", "name": "Fewer database incidents"},
        ],
        "relationships": [{"type": "Influence", "source": "o1", "target": "g1"}],
        "roles": [{"name": "Service owner", "why": [
            {"goal": "g1", "outcome": "o1", "indicator": "db_incidents"}]}],
    })
    gaps = world.plane.repo.gaps()
    assert {"type": "SystemSoftware", "name": "postgresql"} in gaps.included
    assert {"type": "SystemSoftware", "name": "pgbouncer"} in gaps.new
    assert {"type": "SystemSoftware", "name": "sshd"} in gaps.potentially_eliminated
    assert len(gaps.work_packages) == len(gaps.new) + len(gaps.potentially_eliminated)
    # motivation never appears in the discovered baseline
    assert all(e.layer != "motivation" for e in world.plane.repo.baseline().elements.values())
    with pytest.raises(PolicyError):
        world.plane.repo.set_target({"elements": [{"id": "x", "type": "Dragon", "name": "x"}]})
    # a server enrolled after discovery gets What from the baseline and Why from the target
    token = world.plane.enrol_token({
        "host_id": "db1", "host_kind": "server", "role": "Service owner", "principal_id": "p",
        "principal_name": "P", "principal_kind": "service_owner"})
    from ribosome.crypto import KxKey
    from ribosome.schemas.common import PublicKey
    from ribosome.signing import Verifier

    sk, kx, pk = SigningKey.generate(), KxKey.generate(), SigningKey.generate()
    out = world.plane.enrol(token, "db1", PublicKey.ed25519(sk.public_raw()),
                            PublicKey.x25519(kx.public_raw()), PublicKey.ed25519(pk.public_raw()))
    from ribosome.schemas.common import SignedObject

    seed = Verifier(world.anchor).seed(SignedObject.parse(out["seed"]), "r-" + sk.kid)
    assert "postgresql" in seed.what.realizes
    assert seed.why[0].goal == "Reliable data platform" and seed.why[0].indicator == "db_incidents"
    assert any("sshd" in m.work_package for m in seed.missions)
