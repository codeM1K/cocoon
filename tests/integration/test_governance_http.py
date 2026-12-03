from __future__ import annotations

import json
import urllib.request
from collections.abc import Iterator

import pytest

from ribosome.agent.govclient import HttpTransport
from ribosome.agent.runtime import Ribosome
from ribosome.clock import DAY
from ribosome.errors import VerificationError
from ribosome.governance.server import serve
from tests.conftest import OPERATOR_TOKEN, PASSPHRASE, FakeProbe, World


@pytest.fixture
def http_world(world: World) -> Iterator[tuple[World, HttpTransport]]:
    httpd = serve(world.plane, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield world, HttpTransport(url)
    httpd.shutdown()
    httpd.server_close()


def operator(t: HttpTransport, op: str, args: dict[str, object],
             token: str = OPERATOR_TOKEN) -> tuple[int, dict[str, object]]:
    status, payload = t("POST", f"/v1/operator/{op}", args,
                        {"Authorization": f"Bearer {token}"})
    return status, payload


@pytest.mark.req("GOV-10")
def test_enrolment_over_http_and_single_use_tokens(http_world: tuple[World, HttpTransport]) -> None:
    world, t = http_world
    status, out = operator(t, "enrol_token", {
        "host_id": "srv9", "host_kind": "server", "role": "Ops", "principal_id": "p9",
        "principal_name": "P", "principal_kind": "service_owner"})
    assert status == 200
    token = str(out["token"])
    home = world.tmp / "srv9"
    cid = Ribosome.enrol(home, t, token=token, host_id="srv9", anchor=world.anchor,
                       principal_passphrase=PASSPHRASE, clock=world.clock)
    assert cid.startswith("r-")
    with pytest.raises(VerificationError):
        Ribosome.enrol(world.tmp / "again", t, token=token, host_id="srv9", anchor=world.anchor,
                     principal_passphrase=PASSPHRASE, clock=world.clock)
    status, out = operator(t, "enrol_token", {
        "host_id": "srv10", "host_kind": "server", "role": "Ops", "principal_id": "p",
        "principal_name": "P", "principal_kind": "service_owner"})
    world.clock.advance(DAY + 1)
    world.publish_genome()
    with pytest.raises(VerificationError):  # expired token
        Ribosome.enrol(world.tmp / "late", t, token=str(out["token"]), host_id="srv10",
                     anchor=world.anchor, principal_passphrase=PASSPHRASE, clock=world.clock)


def test_operator_auth_and_public_endpoints(http_world: tuple[World, HttpTransport]) -> None:
    world, t = http_world
    status, _ = operator(t, "gaps", {}, token="wrong" * 10)
    assert status == 401
    status, out = t("GET", "/v1/anchor", None)
    assert status == 200 and len(str(out["fingerprint"])) == 64
    status, out = t("GET", "/v1/genome", None)
    assert status == 200 and out["genome"]["kind"] == "genome"  # type: ignore[index]
    req = urllib.request.Request(t.base + "/v1/request", data=b"x" * 10, method="POST",
                                 headers={"Content-Type": "application/json"})
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=5)
    assert exc.value.code in (400, 401)
    exc.value.close()


@pytest.mark.req("GOV-7")
def test_ribosome_requests_replay_and_revocation(http_world: tuple[World, HttpTransport]) -> None:
    world, t = http_world
    c = world.enrol("srv1")
    c.gov.transport = t
    assert c.sync()
    from ribosome.crypto import random_id
    from ribosome.schemas.governance import GovRequest
    from ribosome.signing import sign_object

    body = GovRequest.model_validate({"op": "fetch_grants", "request_id": random_id(16),
                                      "sent_at": world.clock(), "args": {}})
    obj = sign_object("gov_request", body, [c.sign_key], cert=c.state.cert_obj)
    assert t("POST", "/v1/request", obj.to_json())[0] == 200
    assert t("POST", "/v1/request", obj.to_json())[0] == 401  # replay
    status, _ = operator(t, "revoke", {"serials": [c.state.cert.serial]})
    assert status == 200
    with pytest.raises(VerificationError):
        c.gov.request("fetch_grants")


@pytest.mark.req("GOV-9", "GOV-12")
def test_expired_certificate_may_only_renew(world: World) -> None:
    c = world.enrol("srv1")
    old_serial = c.state.cert.serial
    world.clock.advance(2 * DAY)
    with pytest.raises(VerificationError, match="only be used to renew"):
        c.gov.request("fetch_grants")
    assert c.sync()  # renews, then works
    assert c.state.cert.serial != old_serial
    assert c.state.cert.expires_at > world.clock()
    # renewal accepts the latest certificate and the one before it (crash recovery), no older
    from ribosome.crypto import random_id
    from ribosome.schemas.common import SignedObject
    from ribosome.schemas.governance import GovRequest
    from ribosome.signing import sign_object

    old_cert = SignedObject.parse(json.loads((c.home / "certificate.json").read_text()))
    assert old_cert.body["serial"] != old_serial
    two_back = c.state.cert_obj
    for _ in range(2):
        world.clock.advance(DAY)
        c.sync()
    assert c.state.cert_obj.body["serial"] != two_back.body["serial"]
    body = GovRequest.model_validate({"op": "renew", "request_id": random_id(16),
                                      "sent_at": world.clock(), "args": {}})
    with pytest.raises(Exception, match="latest certificate"):
        world.plane.handle_request(sign_object("gov_request", body, [c.sign_key],
                                               cert=two_back))
    # beyond the grace period even the latest certificate cannot renew
    world.clock.advance(40 * DAY)
    world.publish_genome()
    assert c.sync() is True  # sync reports reachability; the renewal itself is refused
    assert c.state.cert.expires_at < world.clock()


def test_disconnected_mode(world: World) -> None:
    c = world.enrol("srv1", probe=FakeProbe())
    world.transport.online = False
    assert c.sync() is False
    assert c.audit.entries()[-1]["event"] == "governance_unreachable"
    world.grant(c, {"source_id": "sys", "kind": "system", "location": "h", "tier": "S0"})
    assert c.cycle().skipped == ""  # work continues without the governance plane
