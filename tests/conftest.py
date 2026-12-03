"""Shared test harness: a governance plane, enrolment helper and a fake host probe."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from ribosome.agent.govclient import LocalTransport
from ribosome.agent.principal import (
    load_principal_key,
    sign_action_approval,
    sign_promotion,
    sign_sight_grant,
)
from ribosome.agent.runtime import Ribosome
from ribosome.clock import DAY, ManualClock
from ribosome.governance.authority import AnchorKeys, anchor_from_keys, sign_genome
from ribosome.governance.defaults import default_genome
from ribosome.governance.repository import ArchModel
from ribosome.governance.server import GovernancePlane
from ribosome.governance.store import GovStore
from ribosome.models import ModelProvider
from ribosome.schemas.common import SignedObject
from ribosome.schemas.governance import Genome, SightSource

PASSPHRASE = "correct horse battery staple"
OPERATOR_TOKEN = "op-" + "x" * 40


class FakeProbe:
    def __init__(self, hostname: str = "host", addresses: list[str] | None = None,
                 listens: list[dict[str, Any]] | None = None,
                 flows: list[dict[str, Any]] | None = None, host_kind: str = "server") -> None:
        self.hostname = hostname
        self.addresses = addresses or ["10.0.0.1"]
        self._listens = listens if listens is not None else [
            {"proto": "tcp", "address": "0.0.0.0", "port": 5432, "process": "postgres"}]
        self._flows = flows or []
        self.host_kind = host_kind

    def node(self) -> dict[str, Any]:
        return {"hostname": self.hostname, "os": "Linux", "os_version": "6.8", "cpu_count": 4,
                "memory_mb": 8192, "host_kind": self.host_kind, "addresses": self.addresses}

    def services(self) -> list[dict[str, Any]]:
        return [{"name": "postgresql", "status": "running"}, {"name": "sshd", "status": "running"}]

    def listens(self) -> list[dict[str, Any]]:
        return self._listens

    def flows(self) -> list[dict[str, Any]]:
        return self._flows


@dataclass
class World:
    tmp: Path
    clock: ManualClock = field(default_factory=ManualClock)
    keys: AnchorKeys = field(default_factory=lambda: AnchorKeys.generate(n_genome=3, n_halt=1))

    def __post_init__(self) -> None:
        self._pkeys: dict[Path, Any] = {}
        self.ribosomes: list[Ribosome] = []  # closed by close()
        self.anchor = anchor_from_keys(self.keys, "ACME", 2, "http://127.0.0.1:9")
        self.plane = GovernancePlane(GovStore(":memory:"), self.anchor, self.keys.ca,
                                     self.keys.ledger, OPERATOR_TOKEN, self.clock)
        self.transport = LocalTransport(self.plane)
        self.genome_version = 0
        self.publish_genome()

    def publish_genome(self, **overrides: Any) -> SignedObject:
        self.genome_version += 1
        g = default_genome(self.clock(), version=self.genome_version, **overrides)
        obj = sign_genome(g, self.keys.genome[:2])
        self.plane.publish_genome(obj)
        return obj

    def genome(self) -> Genome:
        g = self.plane.current_genome()
        assert g is not None
        return g

    def enrol(self, host_id: str, host_kind: str = "server", role: str = "Service owner",
              managed_dirs: list[str] | None = None, probe: Any = None,
              reader_provider: ModelProvider | None = None,
              planner_provider: ModelProvider | None = None, **params: Any) -> Ribosome:
        token = self.plane.enrol_token({
            "host_id": host_id, "host_kind": host_kind, "role": role,
            "principal_id": "p-" + host_id, "principal_name": "Principal " + host_id,
            "principal_kind": "person" if host_kind == "endpoint" else "service_owner",
            "managed_dirs": managed_dirs or [], **params})
        home = self.tmp / host_id
        Ribosome.enrol(home, self.transport, token=token, host_id=host_id, anchor=self.anchor,
                     principal_passphrase=PASSPHRASE, clock=self.clock)
        c = Ribosome(home, clock=self.clock, transport=self.transport,
                   probe=probe or FakeProbe(hostname=host_id, host_kind=host_kind),
                   reader_provider=reader_provider, planner_provider=planner_provider,
                   check_host_busy=False)
        self.ribosomes.append(c)
        c.sync()
        return c

    def close(self) -> None:
        """Close every database the world opened (sqlite3 warns about any left open)."""
        for c in self.ribosomes:
            c.store.close()
        self.plane.store.close()

    # principal helpers ------------------------------------------------------------------

    def pkey(self, c: Ribosome) -> Any:
        """The principal key, unsealed once per ribosome (scrypt is deliberately slow)."""
        if c.home not in self._pkeys:
            self._pkeys[c.home] = load_principal_key(c.home, PASSPHRASE)
        return self._pkeys[c.home]

    def grant(self, c: Ribosome, *sources: dict[str, Any]) -> None:
        key = self.pkey(c)
        srcs = [SightSource.model_validate(s) for s in sources]
        c.sight.install_grant(sign_sight_grant(key, c.ribosome_id, srcs, self.clock()))

    def promote(self, c: Ribosome, action_class: str, rung: int) -> dict[str, Any]:
        key = self.pkey(c)
        c.sync()  # as the runtime does: renew the certificate first if needed
        approval = sign_promotion(key, c.ribosome_id, action_class, rung, self.clock())
        out = c.gov.request("promote", {"approval": approval.to_json()})
        c.sync()
        return out

    def promote_to(self, c: Ribosome, action_class: str, rung: int) -> None:
        """Promote step by step, recording enough evidence for each step that needs it."""
        g = self.genome()
        while self.plane.ledger.rung(c.ribosome_id, action_class) < rung:
            target = self.plane.ledger.rung(c.ribosome_id, action_class) + 1
            if target >= 3:
                evidence_type = "proposal_accepted" if target == 3 else "action_succeeded"
                self.add_evidence(c, action_class, evidence_type, g.promotion.n_min)
            self.promote(c, action_class, target)

    def add_evidence(self, c: Ribosome, action_class: str, type_: str, n: int,
                     confidence: int = 900) -> None:
        from ribosome.crypto import random_id
        from ribosome.schemas.facts import LedgerEvent

        self.plane.ledger.record_events(c.ribosome_id, [
            LedgerEvent(event_id=random_id(16), action_class=action_class, type=type_,
                        confidence_permille=confidence, at=self.clock()) for _ in range(n)])

    def approve(self, c: Ribosome, record_id: str) -> Any:
        rec = c.store.get(record_id)
        key = self.pkey(c)
        approval = sign_action_approval(key, c.ribosome_id, record_id,
                                        rec.body["request"]["action_class"],
                                        rec.body["params_digest"], self.clock())
        return c.gateway.approve(record_id, approval)


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    w = World(tmp_path)
    yield w
    w.close()


def make_old_logs(directory: Path, clock: ManualClock, n: int = 12, size: int = 200_000,
                  age_days: int = 30) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    files = []
    for i in range(n):
        p = directory / f"app-{i:02d}.log"
        p.write_bytes((f"line {i} ".encode() * (size // 8 + 1))[:size])
        t = clock() - age_days * DAY
        os.utime(p, (t, t))
        files.append(p)
    return files


def sample_arch_model() -> ArchModel:
    """Three hosts with parts, two Serving flows and a role served by a service."""
    m = ArchModel("Sample baseline")
    db, app, ws = (m.add("Node", n, f"node|{n}") for n in ("db1", "app1", "ws1"))
    for name in ("postgresql", "sshd", "cron"):
        m.relate("Composition", db, m.add("SystemSoftware", name, f"sw|db1|{name}"))
    for port in (22, 5432):
        m.relate("Composition", db, m.add("TechnologyInterface", f"p tcp/{port}",
                                          f"ti|db1|tcp|{port}"))
    m.relate("Composition", app, m.add("SystemSoftware", "tomcat", "sw|app1|tomcat"))
    m.relate("Serving", db, app, "tcp/5432")
    m.relate("Serving", app, ws, "tcp/8080")
    m.relate("Serving", m.add("ApplicationService", "jira", "appsvc|jira"),
             m.add("BusinessRole", "Developer", "role|Developer"))
    return m


__all__ = ["DAY", "OPERATOR_TOKEN", "PASSPHRASE", "FakeProbe", "World", "make_old_logs",
           "sample_arch_model"]
