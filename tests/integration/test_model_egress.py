"""SEE-2 and SEE-12: a model runtime on another host is a plaintext egress path. It receives S0
content only; S1-S3 content reaches another host only as encrypted inference through the hive."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from typing import Any

import pytest

from ribosome.agent.audit import AuditLog
from ribosome.agent.reader import Reader
from ribosome.cli import start_hive
from ribosome.errors import PolicyError
from ribosome.hive.inference import HiveProvider
from ribosome.models import OllamaProvider, OpenAICompatProvider, is_loopback, provider_from_config
from tests.conftest import World
from tests.integration.test_hive import wait_until
from tests.integration.test_models_cli import fake_runtime  # noqa: F401 (fixture)
from tests.unit.test_reader_planner import commit_obs

REMOTE = "http://10.255.255.1:9"  # never contacted: the refusal comes before any connection


@pytest.mark.req("SEE-12")
def test_runtime_on_another_host_receives_s0_only() -> None:
    assert is_loopback("http://127.0.0.1:11434") and is_loopback("http://localhost:1")
    assert is_loopback("http://[::1]:1")
    assert not is_loopback(REMOTE) and not is_loopback("http://ollama-host:11434")
    for p in (OllamaProvider(REMOTE, "m"), OpenAICompatProvider(REMOTE, "m")):
        assert p.clearance == "S0"
        for tier in ("S1", "S2", "S3", "bogus"):
            t0 = time.monotonic()
            with pytest.raises(PolicyError, match="SEE-2"):
                p.generate("sys", "personal content", classification=tier)
            assert time.monotonic() - t0 < 1  # refused locally, nothing was sent
    assert OllamaProvider("http://127.0.0.1:1", "m").clearance == "S3"


@pytest.mark.req("SEE-12")
def test_loopback_runtime_and_explicit_clearance(
        fake_runtime: tuple[str, list[dict[str, Any]]]) -> None:  # noqa: F811
    url, seen = fake_runtime
    assert json.loads(OllamaProvider(url, "m").generate("s", "p", json_mode=True,
                                                         classification="S3"))["summary"] == "ok"
    limited = OllamaProvider(url, "m", clearance="S0")  # code may lower or raise; config may not
    limited.generate("s", "p", classification="S0")
    with pytest.raises(PolicyError):
        limited.generate("s", "p", classification="S1")
    assert len(seen) == 2


@pytest.mark.req("SEE-12")
def test_configuration_cannot_clear_a_runtime() -> None:
    with pytest.raises(ValueError, match="cannot be configured"):
        provider_from_config({"provider": "ollama", "url": REMOTE, "model": "m",
                              "clearance": "S3"})
    with pytest.raises(ValueError, match="hive"):
        provider_from_config({"provider": "hive", "model": "m"})
    assert provider_from_config({"provider": "ollama", "url": REMOTE,
                                 "model": "m"}).clearance == "S0"  # type: ignore[attr-defined]


@pytest.mark.req("SEE-12", "SEE-2")
def test_reader_and_planner_degrade_when_the_runtime_is_not_cleared(world: World) -> None:
    c = world.enrol("ep1", host_kind="endpoint", role="Developer",
                    planner_provider=OllamaProvider(REMOTE, "m"))
    reader = Reader(OllamaProvider(REMOTE, "m"), c.audit)
    fact = reader.read(commit_obs("deploy to staging", tier="S2"))
    assert "summary" not in fact.fields and fact.value("category") == "deploy"
    AuditLog.verify(c.home / "audit.jsonl")
    events = [json.loads(line)["entry"]["event"]
              for line in (c.home / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert "reader_model_refused" in events
    # the planner falls back to its template instead of failing the cycle
    from ribosome.agent.reader import LocalFact
    from ribosome.provenance import PV, Provenance

    world.promote(c, "propose.automation", 1)
    world.promote(c, "propose.automation", 2)
    facts = [LocalFact(f"f{i}", "commit", "repo", "S1", world.clock(), {
        "category": PV("deploy", Provenance.DERIVED, f"f{i}/category")}) for i in range(4)]
    reqs = c.planner.plan(facts, {}, {"propose.automation": 2})
    [req] = [r for r in reqs if r.action_class == "propose.automation"]
    assert req.params["draft"].value


@pytest.fixture
def compute_and_endpoint(world: World) -> Iterator[tuple[World, Any, Any, Any, Any]]:
    world.clock.t = int(time.time())  # hive messages are checked against wall-clock skew
    world.publish_genome()
    gpu = world.enrol("gpu1", host_kind="compute", role="Platform", clearance="S2",
                      serves_inference=True)
    ep = world.enrol("ep1", host_kind="endpoint", role="Developer")
    gpu_node = start_hive(gpu, {"hive": {"enabled": True, "listen_port": 0,
                                         "serve": {"m": {"provider": "stub"}}}})
    ep_node = start_hive(ep, {"hive": {"enabled": True, "listen_port": 0,
                                       "peers": [gpu_node.address]},
                              "models": {"reader": {"provider": "hive", "model": "m"}}})
    gpu_node.peers = [ep_node.address]
    gpu_node.advertise()
    assert wait_until(lambda: bool(ep_node.compute_hosts("S2", "m")))
    yield world, gpu, ep, gpu_node, ep_node
    for n in (gpu_node, ep_node):
        n.stop()


@pytest.mark.req("SEE-2", "HIV-6")
def test_ribosome_run_wires_served_models_and_the_hive_reader(
        compute_and_endpoint: tuple[World, Any, Any, Any, Any]) -> None:
    _world, _gpu, ep, gpu_node, ep_node = compute_and_endpoint
    assert set(gpu_node.providers) == {"m"} and gpu_node.service is not None
    assert isinstance(ep.reader.provider, HiveProvider)
    secret = "PERSONAL-CONTENT-41c2 in a commit body"
    fact = ep.reader.read(commit_obs(f"deploy {secret}", tier="S2"))
    assert "summary" in fact.fields  # answered by the compute host's model
    assert all(secret.encode() not in f for f in ep_node.sent_frames)  # encrypted in transit
    assert ep_node.stop() is None and ep.relay_hook is None  # a stopped node relays nothing


def test_start_hive_is_off_unless_enabled(world: World) -> None:
    c = world.enrol("srv1")
    assert start_hive(c, {}) is None and start_hive(c, {"hive": {"enabled": False}}) is None
