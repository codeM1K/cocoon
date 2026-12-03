"""Published architecture facts, usage contributions and ledger events (RIB-ICD-006 §4.5, §6)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from ribosome.schemas.common import Ident, Model, Permille, ShortText, UnixTime

FactKind = Literal["node", "service", "listen", "flow"]
ENDPOINT_FACT_KINDS: frozenset[str] = frozenset({"node", "service", "listen"})  # SEE-9

Port = Annotated[int, Field(ge=0, le=65535)]
Name = Annotated[str, Field(min_length=1, max_length=128)]


class NodeData(Model):
    hostname: Name
    os: Name
    os_version: Annotated[str, Field(max_length=128)]
    cpu_count: Annotated[int, Field(ge=0, le=4096)]
    memory_mb: Annotated[int, Field(ge=0)]
    host_kind: Literal["endpoint", "server", "compute"]
    addresses: Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=64)]


class ServiceData(Model):
    name: Name
    status: Annotated[str, Field(max_length=32)]


class ListenData(Model):
    proto: Literal["tcp", "udp"]
    address: Annotated[str, Field(max_length=64)]
    port: Port
    process: Name


class FlowData(Model):
    process: Name
    remote_addr: Annotated[str, Field(max_length=64)]
    remote_port: Port
    proto: Literal["tcp", "udp"]
    count: Annotated[int, Field(ge=1)]


FACT_DATA_MODELS: dict[str, type[Model]] = {
    "node": NodeData,
    "service": ServiceData,
    "listen": ListenData,
    "flow": FlowData,
}


class Fact(Model):
    fact_id: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    writer: Ident
    subject_host: Ident
    kind: FactKind
    observed_at: UnixTime
    data: dict[str, Any]

    @model_validator(mode="after")
    def _check(self) -> Fact:
        FACT_DATA_MODELS[self.kind].model_validate(self.data)
        return self

    def key(self) -> str:
        """Identity of the fact within its host, used for upserts."""
        d = self.data
        if self.kind == "node":
            return "node"
        if self.kind == "service":
            return f"service:{d['name']}"
        if self.kind == "listen":
            return f"listen:{d['proto']}:{d['port']}"
        return f"flow:{d['process']}:{d['remote_addr']}:{d['remote_port']}"


class UsageContribution(Model):
    role: ShortText
    service: ShortText
    period: Annotated[str, Field(pattern=r"^\d{4}-W\d{2}$")]


EventType = Literal[
    "proposal_accepted", "proposal_rejected", "action_succeeded", "action_failed",
    "action_undone", "incident",
]
POSITIVE_EVENTS: frozenset[str] = frozenset({"proposal_accepted", "action_succeeded"})
PROPOSAL_EVENTS: frozenset[str] = frozenset({"proposal_accepted", "proposal_rejected"})
ACTION_EVENTS: frozenset[str] = frozenset({"action_succeeded", "action_failed", "action_undone"})


class LedgerEvent(Model):
    event_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    action_class: Annotated[str, Field(max_length=64)]
    type: EventType
    confidence_permille: Permille
    at: UnixTime


class AuditAnchor(Model):
    seq: Annotated[int, Field(ge=0)]
    head: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class CatalogEntry(Model):
    host_id: Ident
    address: Annotated[str, Field(max_length=64)]
    port: Port
    service: Name
