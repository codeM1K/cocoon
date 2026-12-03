from __future__ import annotations

import hashlib
import json
import socket
import struct
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from ribosome.agent.runtime import Ribosome
from ribosome.crypto import SigningKey
from ribosome.governance.authority import make_halt, sign_genome, sign_halt, sign_resume
from ribosome.governance.defaults import default_genome
from ribosome.hive.node import HiveNode
from ribosome.hive.protocol import build_message, encode_frame
from ribosome.models import StubProvider
from ribosome.schemas.governance import HaltScope
from ribosome.schemas.hive import Advert, Relay
from ribosome.signing import sign_object
from tests.conftest import World


class EchoProvider(StubProvider):
    def generate(self, system: str, prompt: str, max_tokens: int = 512,
                 json_mode: bool = False, classification: str = "S3") -> str:
        self.calls.append((system, prompt))
        return json.dumps({"summary": f"seen {len(prompt)} chars", "category": "other"})


def wait_until(cond, timeout: float = 5.0) -> bool:  # type: ignore[no-untyped-def]
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return bool(cond())


@pytest.fixture
def hive(world: World) -> Iterator[tuple[World, dict[str, Ribosome], dict[str, HiveNode]]]:
    world.clock.t = int(time.time())  # hive messages are checked against wall-clock skew
    world.publish_genome()
    ribosomes = {
        "srv1": world.enrol("srv1"),
        "ep1": world.enrol("ep1", host_kind="endpoint", role="Developer"),
        "gpu1": world.enrol("gpu1", host_kind="compute", role="Platform", clearance="S2",
                            serves_inference=True),
    }
    providers = {"gpu1": {"qwen-big": EchoProvider()}}
    nodes = {name: HiveNode(c, providers=providers.get(name)) for name, c in ribosomes.items()}
    for n in nodes.values():
        n.start()
    for name, n in nodes.items():
        n.peers = [m.address for other, m in nodes.items() if other != name]
    for n in nodes.values():
        n.advertise()
    assert wait_until(lambda: len(nodes["ep1"].adverts) == 2)
    yield world, ribosomes, nodes
    for n in nodes.values():
        n.stop()


def raw_send(addr: str, data: bytes) -> None:
    host, port = addr.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=5) as s:
        s.sendall(data)
        s.settimeout(2)
        try:
            s.recv(1)
        except OSError:
            pass


@pytest.mark.req("HIV-3", "HIV-4", "INJ-3", "HIV-9")
def test_frames_are_verified_in_order(hive: tuple[World, dict[str, Ribosome],
                                                  dict[str, HiveNode]]) -> None:
    world, c, n = hive
    target = n["srv1"]
    ep = c["ep1"]
    good = build_message("ADVERT", Advert(accepts_inference=False, clearance=None, models=[],
                                          queue_len=0, hive_host="127.0.0.1", hive_port=1),
                         ep.sign_key, ep.state.cert_obj, ep.ribosome_id, int(time.time()))
    before = target.rejected
    raw_send(target.address, encode_frame(good))
    assert wait_until(lambda: target.received.count("ADVERT") >= 1)
    raw_send(target.address, encode_frame(good))  # replay
    assert wait_until(lambda: target.rejected == before + 1)
    impostor = sign_object("hive_message", good.body | {"msg_id": "f" * 32},
                           [SigningKey.generate()], cert=ep.state.cert_obj)
    raw_send(target.address, encode_frame(impostor))
    assert wait_until(lambda: target.rejected == before + 2)
    extra = build_message("ADVERT", {"accepts_inference": False, "clearance": None, "models": [],
                                     "queue_len": 0, "hive_host": "127.0.0.1", "hive_port": 1},
                          ep.sign_key, ep.state.cert_obj, ep.ribosome_id, int(time.time()))
    extra.body["payload"]["exec"] = "rm -rf /"
    resigned = sign_object("hive_message", extra.body, [ep.sign_key], cert=ep.state.cert_obj)
    raw_send(target.address, encode_frame(resigned))
    assert wait_until(lambda: target.rejected == before + 3)
    stale = build_message("ADVERT", Advert(accepts_inference=False, clearance=None, models=[],
                                           queue_len=0, hive_host="127.0.0.1", hive_port=1),
                          ep.sign_key, ep.state.cert_obj, ep.ribosome_id, int(time.time()) - 3600)
    raw_send(target.address, encode_frame(stale))
    assert wait_until(lambda: target.rejected == before + 4)
    raw_send(target.address, struct.pack(">I", 50 * 1024 * 1024))  # HIV-9: header only
    assert wait_until(lambda: target.rejected == before + 5)


@pytest.mark.req("GOV-7")
def test_revoked_sender_rejected(hive: tuple[World, dict[str, Ribosome],
                                             dict[str, HiveNode]]) -> None:
    world, c, n = hive
    world.plane.revoke([c["ep1"].state.cert.serial])
    c["srv1"].sync()
    before = n["srv1"].rejected
    n["ep1"].peers = [n["srv1"].address]
    n["ep1"].advertise()
    assert wait_until(lambda: n["srv1"].rejected == before + 1)


@pytest.mark.req("HIV-5", "HIV-10", "GOV-2", "QR-02")
def test_halt_floods_and_forged_genome_does_not(hive: tuple[World, dict[str, Ribosome],
                                                            dict[str, HiveNode]]) -> None:
    world, c, n = hive
    forged = sign_genome(default_genome(world.clock(), version=99), world.keys.genome[:1])
    n["srv1"].relay(forged)
    time.sleep(0.5)
    assert all(x.state.held_genome().version < 99 for x in c.values())  # type: ignore[union-attr]
    halt = sign_halt(make_halt(HaltScope(all=True), False, "drill", world.clock()),
                     world.keys.halt)
    t0 = time.monotonic()
    n["srv1"].relay(halt)  # srv1 itself has not seen it; peers forward it on
    assert wait_until(lambda: c["ep1"].state.halted and c["gpu1"].state.halted, 5)
    assert time.monotonic() - t0 < 5
    assert c["ep1"].state.effective_rung("report.note") == -1


@pytest.mark.req("HIV-6", "HIV-8", "CRY-3", "INJ-9", "SEE-2")
def test_encrypted_brokered_inference_with_clearance(hive: tuple[World, dict[str, Ribosome],
                                                                 dict[str, HiveNode]]) -> None:
    world, c, n = hive
    secret = "PERSONAL-CONTENT-7f3a: salary review notes for colleague"
    text = n["ep1"].infer("qwen-big", "S2", "summarise", secret, json_mode=True)
    assert json.loads(text)["summary"].startswith("seen")
    assert all(secret.encode() not in f for f in n["ep1"].sent_frames)  # end-to-end encrypted
    with pytest.raises(OSError):
        n["ep1"].infer("qwen-big", "S3", "summarise", secret)  # above the host's clearance
    # a non-compute host refuses inference requests even if asked directly
    from ribosome.hive.inference import seal_request

    pending = seal_request(c["srv1"].state.cert.kx_key.raw(), "a" * 32, "qwen-big", "S1",
                           {"prompt": "x"}, int(time.time()) + 60)
    replies = n["ep1"]._run(n["ep1"]._exchange(n["srv1"].address,
                                               n["ep1"]._msg("INFER_REQUEST", pending.request),
                                               True, 10), 15)
    _, payload, _ = n["ep1"].mv.verify(replies[0])
    assert payload.status == "refused"  # type: ignore[attr-defined]
    # INJ-9: as a reader provider, brokered output is stored only as TAINTED text
    from ribosome.agent.reader import Reader
    from ribosome.hive.inference import HiveProvider
    from tests.unit.test_reader_planner import commit_obs

    reader = Reader(HiveProvider(n["ep1"], "qwen-big"), c["ep1"].audit)
    fact = reader.read(commit_obs("deploy"))
    assert fact.fields["summary"].prov.name == "TAINTED"


@pytest.mark.req("HIV-7")
def test_compute_host_persists_nothing(hive: tuple[World, dict[str, Ribosome],
                                                   dict[str, HiveNode]]) -> None:
    world, c, n = hive
    marker = "UNIQUE-MARKER-0b5e1d"
    n["ep1"].infer("qwen-big", "S1", "s", marker)
    for p in Path(c["gpu1"].home).rglob("*"):
        if p.is_file():
            assert marker.encode() not in p.read_bytes(), p
    c["gpu1"].store.raw_bytes()


@pytest.mark.req("HIV-2")
def test_artifacts_only_if_allow_listed_and_hash_verified(
        hive: tuple[World, dict[str, Ribosome], dict[str, HiveNode]], tmp_path: Path) -> None:
    world, c, n = hive
    blob = (b"model weights " * 50_000)[:600_000]  # spans several chunks
    sha = hashlib.sha256(blob).hexdigest()
    src = tmp_path / "model.gguf"
    src.write_bytes(blob)
    from ribosome.errors import PolicyError, RibosomeError

    with pytest.raises(PolicyError):
        n["gpu1"].artifacts.add_file(src)  # not yet on the allowlist
    world.publish_genome(artifacts=[{"name": "model.gguf", "kind": "model", "sha256": sha,
                                     "size": len(blob)}])
    for x in c.values():
        x.sync()
    n["gpu1"].artifacts.add_file(src)
    assert n["ep1"].fetch_artifact(sha, n["gpu1"].address)
    assert n["ep1"].artifacts.has(sha)
    other = hashlib.sha256(b"not allowed").hexdigest()
    with pytest.raises(RibosomeError):
        n["ep1"].fetch_artifact(other, n["gpu1"].address)
    # a peer serving tampered content is caught by the hash check
    (n["gpu1"].artifacts.path(sha)).write_bytes(blob[:-1] + b"X")
    assert not n["gpu1"].artifacts.has(sha)


def test_relay_payload_must_be_relayable(hive: tuple[World, dict[str, Ribosome],
                                                     dict[str, HiveNode]]) -> None:
    world, c, n = hive
    ep = c["ep1"]
    cert_as_object = ep.state.cert_obj  # a certificate is not a relayable governance object
    msg = build_message("RELAY", Relay(object=cert_as_object), ep.sign_key, ep.state.cert_obj,
                        ep.ribosome_id, int(time.time()))
    raw_send(n["srv1"].address, encode_frame(msg))
    time.sleep(0.3)
    assert not c["srv1"].state.halted


@pytest.mark.req("SEE-11", "HIV-6")
def test_compute_host_passes_the_payload_tier_to_its_runtime(
        hive: tuple[World, dict[str, Ribosome], dict[str, HiveNode]]) -> None:
    """A compute host's runtime sees the tier of each payload, so a runtime that is not on the
    compute host itself refuses S1-S3 content there too (SEE-12)."""
    _world, c, _n = hive
    seen: list[str] = []

    class TierSpy(StubProvider):
        def generate(self, system: str, prompt: str, max_tokens: int = 512,
                     json_mode: bool = False, classification: str = "S3") -> str:
            seen.append(classification)
            return "ok"

    from ribosome.hive.inference import InferenceService, seal_request
    from ribosome.models import OllamaProvider

    gpu = c["gpu1"]
    service = InferenceService(gpu.state.cert, gpu.kx_key, {
        "spy": TierSpy(), "remote": OllamaProvider("http://10.255.255.1:9", "m")})
    now = int(time.time())
    for tier in ("S0", "S2"):
        req = seal_request(gpu.state.cert.kx_key.raw(), "b" * 31 + tier[1], "spy", tier,
                           {"prompt": "x"}, now + 60).request
        assert service.handle(req, now).status == "ok"
    assert seen == ["S0", "S2"]
    req = seal_request(gpu.state.cert.kx_key.raw(), "c" * 32, "remote", "S2",
                       {"prompt": "x"}, now + 60).request
    assert service.handle(req, now).status == "error"  # refused before any connection


@pytest.mark.req("SEE-2", "HIV-6", "SEE-11")
def test_reader_never_sends_content_above_the_hosts_clearance(
        hive: tuple[World, dict[str, Ribosome], dict[str, HiveNode]]) -> None:
    from ribosome.agent.reader import Reader
    from ribosome.hive.inference import HiveProvider
    from tests.unit.test_reader_planner import commit_obs

    world, c, n = hive
    reader = Reader(HiveProvider(n["ep1"], "qwen-big"), c["ep1"].audit)
    before = len(n["ep1"].sent_frames)
    mail_like = commit_obs("salary details", tier="S3")
    fact = reader.read(mail_like)  # the only compute host is cleared for S2
    assert "summary" not in fact.fields
    assert len(n["ep1"].sent_frames) == before  # nothing left the host


@pytest.mark.req("HIV-4", "HIV-11")
def test_replay_cache_cannot_be_flushed_and_adverts_bind_to_their_address(
        hive: tuple[World, dict[str, Ribosome], dict[str, HiveNode]]) -> None:
    from ribosome.errors import VerificationError
    from ribosome.hive.protocol import MessageVerifier

    world, c, n = hive
    ep = c["ep1"]
    mv = MessageVerifier(ep.anchor, ep.state.revoked, ep.state.held_genome, world.clock,
                         cache_size=3)
    msgs = [build_message("ADVERT", Advert(accepts_inference=False, clearance=None, models=[],
                                           queue_len=0, hive_host="127.0.0.1", hive_port=1),
                          ep.sign_key, ep.state.cert_obj, ep.ribosome_id, world.clock())
            for _ in range(4)]
    frames = [encode_frame(m)[4:] for m in msgs]
    for f in frames[:3]:
        mv.verify(f)
    with pytest.raises(VerificationError, match="full"):
        mv.verify(frames[3])  # flooding cannot evict fresh entries ...
    with pytest.raises(VerificationError, match="replayed"):
        mv.verify(frames[0])  # ... so a fresh message cannot be replayed
    # an advert whose signed address differs from the connection is ignored
    target = n["srv1"]
    redirected = build_message("ADVERT", Advert(
        accepts_inference=False, clearance=None, models=[], queue_len=0,
        hive_host="10.66.66.66", hive_port=9), ep.sign_key, ep.state.cert_obj, ep.ribosome_id,
        world.clock())
    target.addr_of.pop(ep.ribosome_id, None)
    raw_send(target.address, encode_frame(redirected))
    time.sleep(0.3)
    assert ep.ribosome_id not in target.addr_of


@pytest.mark.req("HIV-5")
def test_stop_leaves_no_handler_or_relay_in_flight(hive: tuple[World, dict[str, Ribosome],
                                                               dict[str, HiveNode]]) -> None:
    # TR-L2: on Python 3.11 a connection still being handled outlived stop() and was destroyed
    # later with the stopped loop; stop() now waits briefly for such work, then cancels it
    _world, _c, n = hive
    node = n["srv1"]
    host, port = node.address.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=5) as s:  # sends nothing
        assert wait_until(lambda: len(node._tasks) == 1)
        t0 = time.monotonic()
        node.stop()  # without the fix: 3.11 leaves the handler, 3.12+ times out waiting for it
        assert time.monotonic() - t0 < 5
        s.settimeout(2)
        assert s.recv(1) == b""  # the handler finished and closed the connection
    assert not node._tasks
    assert not node._thread.is_alive()


@pytest.mark.req("HIV-12", "GOV-2")
def test_a_halted_compute_host_serves_no_inference(hive: tuple[World, dict[str, Ribosome],
                                                                dict[str, HiveNode]]) -> None:
    # TR-M1: a compute host kept answering inference requests after its halt
    world, c, n = hive
    assert n["ep1"].infer("qwen-big", "S2", "summarise", "before the halt")
    halt = sign_halt(make_halt(HaltScope(all=False, ribosome_ids=[c["gpu1"].ribosome_id]), False,
                               "compute host only", world.clock()), world.keys.halt)
    assert c["gpu1"].accept_object(halt)
    with pytest.raises(OSError):
        n["ep1"].infer("qwen-big", "S2", "summarise", "after the halt")


@pytest.mark.req("HIV-5", "GOV-2")
def test_a_halt_naming_one_host_floods_through_hosts_it_does_not_name(
        hive: tuple[World, dict[str, Ribosome], dict[str, HiveNode]]) -> None:
    # TR-M5: a host forwarded only the halts it accepted itself, so a halt naming one host
    # reached it only through its own sync, never through its peers
    world, c, n = hive
    gpu = c["gpu1"]
    halt = sign_halt(make_halt(HaltScope(all=False, ribosome_ids=[gpu.ribosome_id]), False,
                               "compute host only", world.clock()), world.keys.halt)
    assert c["ep1"].accept_object(halt)  # new here, though it does not name this host ...
    assert not c["ep1"].state.halted
    assert not c["ep1"].accept_object(halt)  # ... and forwarded once only
    n["ep1"].relay(halt)  # what the sync does with an object that was new (runtime._relay)
    assert wait_until(lambda: gpu.state.halted, 5)
    assert not c["srv1"].state.halted and not c["ep1"].state.halted
    resume = sign_resume(gpu.state.verifier.halt(halt).halt_id, world.keys.genome[:2],
                         world.clock())
    assert c["srv1"].accept_object(resume)
    n["srv1"].relay(resume)
    assert wait_until(lambda: not gpu.state.halted, 5)


@pytest.mark.req("HIV-6")
def test_adverts_are_refreshed_before_peers_forget_them(world: World,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    # TR-M2: a compute host advertised once at start; peers dropped it after ADVERT_TTL_S
    import ribosome.hive.node as node_module

    monkeypatch.setattr(node_module, "ADVERT_REFRESH_S", 0.2, raising=False)
    monkeypatch.setattr(node_module, "ADVERT_CHECK_S", 0.05, raising=False)
    world.clock.t = int(time.time())
    world.publish_genome()
    gpu = world.enrol("gpu1", host_kind="compute", role="Platform", clearance="S2",
                      serves_inference=True)
    ep = world.enrol("ep1", host_kind="endpoint", role="Developer")
    nodes = {"gpu1": HiveNode(gpu, providers={"m": EchoProvider()}), "ep1": HiveNode(ep)}
    try:
        for n in nodes.values():
            n.start()
        nodes["gpu1"].peers = [nodes["ep1"].address]
        assert not nodes["ep1"].compute_hosts("S2", "m")  # no advert sent yet by hand
        assert wait_until(lambda: bool(nodes["ep1"].compute_hosts("S2", "m")))
        nodes["ep1"].adverts.clear()  # as after a restart of the peer
        assert wait_until(lambda: bool(nodes["ep1"].compute_hosts("S2", "m")))
    finally:
        for n in nodes.values():
            n.stop()


@pytest.mark.req("HIV-12", "HIV-6")
def test_peers_learn_of_a_halt_and_a_resume_without_waiting_for_the_refresh(
        world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    # TR-M4: a resumed compute host was offered to peers again only at its next advert refresh,
    # up to ADVERT_REFRESH_S later; content read in between was filed without a summary
    import ribosome.hive.node as node_module

    monkeypatch.setattr(node_module, "ADVERT_REFRESH_S", 3600, raising=False)  # never, here
    monkeypatch.setattr(node_module, "ADVERT_CHECK_S", 0.05, raising=False)
    world.clock.t = int(time.time())
    world.publish_genome()
    gpu = world.enrol("gpu1", host_kind="compute", role="Platform", clearance="S2",
                      serves_inference=True)
    ep = world.enrol("ep1", host_kind="endpoint", role="Developer")
    nodes = {"gpu1": HiveNode(gpu, providers={"m": EchoProvider()}), "ep1": HiveNode(ep)}
    try:
        for n in nodes.values():
            n.start()
        nodes["gpu1"].peers = [nodes["ep1"].address]
        nodes["gpu1"].advertise()  # handled asynchronously by the peer, as in the hive fixture
        assert wait_until(lambda: bool(nodes["ep1"].compute_hosts("S2", "m")))
        halt = sign_halt(make_halt(HaltScope(all=False, ribosome_ids=[gpu.ribosome_id]), False,
                                   "compute host only", world.clock()), world.keys.halt)
        assert gpu.accept_object(halt)
        assert wait_until(lambda: not nodes["ep1"].compute_hosts("S2", "m"))
        halt_id = gpu.state.verifier.halt(halt).halt_id
        assert gpu.accept_object(sign_resume(halt_id, world.keys.genome[:2], world.clock()))
        assert wait_until(lambda: bool(nodes["ep1"].compute_hosts("S2", "m")))
        assert nodes["ep1"].infer("m", "S2", "summarise", "after the resume")
    finally:
        for n in nodes.values():
            n.stop()
