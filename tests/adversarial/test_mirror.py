"""Mirror over real HTTP: loopback binding, Host check, CSRF, CSP and principal operations."""

from __future__ import annotations

import http.client
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlencode

import pytest

from ribosome.agent.intents import ActionRequest
from ribosome.agent.mirror import MirrorServer
from ribosome.agent.runtime import Ribosome
from ribosome.provenance import PV, Provenance
from tests.conftest import PASSPHRASE, World, make_old_logs


@pytest.fixture
def mirror(world: World) -> Iterator[tuple[World, Ribosome, MirrorServer, Path]]:
    logs = world.tmp / "logs"
    make_old_logs(logs, world.clock)
    c = world.enrol("srv1", managed_dirs=[str(logs)])
    world.grant(c, {"source_id": "app", "kind": "logfile", "location": str(world.tmp / "a.log"),
                    "tier": "S2"})
    m = MirrorServer(c)
    m.start()
    yield world, c, m, logs
    m.stop()


def request(m: MirrorServer, method: str, path: str, form: dict[str, str] | None = None,
            host: str | None = None, origin: str | None = None,
            signed_in: bool = True) -> http.client.HTTPResponse:
    conn = http.client.HTTPConnection("127.0.0.1", m.port, timeout=10)
    headers = {"Host": host or f"127.0.0.1:{m.port}"}
    if signed_in:
        headers["Cookie"] = f"ribosome_session={m.session}"
    body = None
    if form is not None:
        body = urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if origin:
        headers["Origin"] = origin
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    resp.read()
    return resp


@pytest.mark.req("MIR-1", "MIR-2", "QR-05")
def test_loopback_host_check_csrf_and_csp(mirror: tuple[World, Ribosome, MirrorServer,
                                                        Path]) -> None:
    world, c, m, logs = mirror
    assert m.httpd.server_address[0] == "127.0.0.1"
    ok = request(m, "GET", "/")
    assert ok.status == 200
    assert "default-src 'none'" in (ok.getheader("Content-Security-Policy") or "")
    assert ok.getheader("X-Content-Type-Options") == "nosniff"
    assert request(m, "GET", "/", host="evil.example:80").status == 421  # DNS rebinding
    assert request(m, "POST", "/pause", form={}).status == 403  # no CSRF token
    assert request(m, "POST", "/pause", form={"csrf": "guess"}).status == 403
    assert request(m, "POST", "/pause", form={"csrf": m.csrf},
                   origin="https://evil.example").status == 403
    assert not c.state.paused
    assert request(m, "POST", "/pause", form={"csrf": m.csrf}).status == 303
    assert c.state.paused and c.stage() == "DORMANT"
    request(m, "POST", "/unpause", form={"csrf": m.csrf})
    assert not c.state.paused


@pytest.mark.req("SEE-3", "SEE-7")
def test_principal_deletes_and_lowers_from_the_mirror(
        mirror: tuple[World, Ribosome, MirrorServer, Path]) -> None:
    world, c, m, logs = mirror
    rid = c.store.put("fact", {"fact_id": "f", "kind": "commit", "source_id": "app", "tier": "S2",
                               "observed_at": 1, "fields": {}}, tier="S2")
    assert request(m, "POST", "/records/delete", form={"csrf": m.csrf, "id": rid}).status == 303
    assert all(r.id != rid for r in c.store.records())
    request(m, "POST", "/sight/lower", form={"csrf": m.csrf, "source_id": "app", "tier": "S1"})
    assert c.sight.effective_sources()[0].tier == "S1"


@pytest.mark.req("ACT-3", "ACT-6", "CRY-4", "QR-05")
def test_approve_and_undo_from_the_mirror(mirror: tuple[World, Ribosome, MirrorServer,
                                                        Path]) -> None:
    world, c, m, logs = mirror
    world.promote_to(c, "logs.compress_old", 3)
    req = ActionRequest("logs.compress_old", "execute",
                        {"dir": PV(str(logs), Provenance.TRUSTED),
                         "older_than_days": PV(14, Provenance.TRUSTED)}, 900, "", "x", 0)
    d = c.gateway.submit(req)
    assert d.status == "pending_approval"
    request(m, "POST", "/actions/approve",
            form={"csrf": m.csrf, "id": d.record_id, "passphrase": "wrong passphrase"})
    assert c.store.get(d.record_id).body["status"] == "pending_approval"
    request(m, "POST", "/actions/approve",
            form={"csrf": m.csrf, "id": d.record_id, "passphrase": PASSPHRASE})
    assert c.store.get(d.record_id).body["status"] == "executed"
    assert all(p.suffix == ".gz" for p in logs.iterdir())
    request(m, "POST", "/actions/undo", form={"csrf": m.csrf, "id": d.record_id})
    assert c.store.get(d.record_id).body["status"] == "undone"
    assert not any(p.suffix == ".gz" for p in logs.iterdir())


@pytest.mark.req("MIR-2", "MIR-3")
def test_mirror_requires_the_login_link(mirror: tuple[World, Ribosome, MirrorServer,
                                                      Path]) -> None:
    world, c, m, logs = mirror
    assert request(m, "GET", "/", signed_in=False).status == 401
    assert request(m, "GET", "/records", signed_in=False).status == 401
    assert request(m, "POST", "/unpause", form={"csrf": m.csrf}, signed_in=False).status == 401
    assert request(m, "GET", "/login?key=guess", signed_in=False).status == 401
    resp = request(m, "GET", "/login?key=" + m.login_secret, signed_in=False)
    assert resp.status == 303
    cookie = resp.getheader("Set-Cookie") or ""
    assert m.session in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie


@pytest.mark.req("SEE-7")
def test_invalid_tier_is_refused_and_never_crashes_the_cycle(
        mirror: tuple[World, Ribosome, MirrorServer, Path]) -> None:
    world, c, m, logs = mirror
    request(m, "POST", "/sight/lower", form={"csrf": m.csrf, "source_id": "app", "tier": "S9"})
    assert c.sight.effective_sources()[0].tier == "S2"
    c.store.kv_set("sight_overrides", {"app": "S9"})  # a corrupted override
    assert c.sight.effective_sources() == []  # fails toward less sight
    assert c.cycle().skipped == "no_sight_grant"
