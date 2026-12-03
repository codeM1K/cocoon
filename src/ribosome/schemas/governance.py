"""Bodies of governance objects (RIB-ICD-006 §3, §4)."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from ribosome.schemas.common import (
    Hex64,
    HostKind,
    Ident,
    LongText,
    Model,
    Permille,
    ProvenanceName,
    PublicKey,
    Rung,
    ShortText,
    Tier,
    UnixTime,
)

# --------------------------------------------------------------------------- trust anchor


class TrustAnchor(Model):
    anchor_version: Literal[1]
    enterprise: ShortText
    genome_keys: Annotated[list[PublicKey], Field(min_length=1, max_length=16)]
    genome_threshold: Annotated[int, Field(ge=1, le=16)]
    halt_keys: Annotated[list[PublicKey], Field(min_length=1, max_length=16)]
    halt_threshold: Annotated[int, Field(ge=1, le=16)]
    ca_keys: Annotated[list[PublicKey], Field(min_length=1, max_length=8)]
    ledger_keys: Annotated[list[PublicKey], Field(min_length=1, max_length=8)]
    governance_url: ShortText

    @model_validator(mode="after")
    def _check(self) -> TrustAnchor:
        if self.genome_threshold > len(self.genome_keys):
            raise ValueError("genome_threshold exceeds number of genome keys")
        if self.halt_threshold > len(self.halt_keys):
            raise ValueError("halt_threshold exceeds number of halt keys")
        if self.halt_threshold > self.genome_threshold:
            raise ValueError("lowering authority may not need more signatures than raising it "
                             "(CR-2: halt_threshold <= genome_threshold)")
        for group in (self.genome_keys, self.halt_keys, self.ca_keys, self.ledger_keys):
            if any(k.alg != "Ed25519" for k in group):
                raise ValueError("anchor keys must be Ed25519")
            if len({k.kid for k in group}) != len(group):
                raise ValueError("duplicate key in anchor group")
        return self


# --------------------------------------------------------------------------- genome


class ParamSpec(Model):
    type: Literal["str", "int", "path"]
    min_provenance: ProvenanceName


class EnvelopeSpec(Model):
    min: int | None = None
    max: int | None = None
    within_managed_dirs: bool = False


class ActionClass(Model):
    name: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$", max_length=64)]
    kind: Literal["report", "propose", "act"]
    max_rung: Rung
    reversible: bool
    undo_window_s: Annotated[int, Field(ge=0)]
    params: dict[str, ParamSpec]
    envelope: dict[str, EnvelopeSpec] = Field(default_factory=dict)
    description: ShortText = ""

    @model_validator(mode="after")
    def _check(self) -> ActionClass:
        minimum = {"report": 1, "propose": 2, "act": 3}[self.kind]
        if self.max_rung < minimum:
            raise ValueError(f"{self.name}: max_rung below the minimum for kind {self.kind}")
        if self.kind != "act" and self.max_rung > 2:
            raise ValueError(f"{self.name}: only act-kind classes may exceed rung 2")
        if not self.reversible and self.max_rung > 3:
            raise ValueError(f"{self.name}: irreversible classes cannot exceed rung 3 (ACT-2)")
        for k in self.envelope:
            if k not in self.params:
                raise ValueError(f"{self.name}: envelope names unknown parameter {k}")
        return self


class ArtifactEntry(Model):
    name: ShortText
    kind: Literal["model", "binary"]
    sha256: Hex64
    size: Annotated[int, Field(ge=0)]


class ModelEntry(Model):
    name: ShortText
    roles: list[Literal["reader", "planner"]]


class PromotionPolicy(Model):
    window_days: Annotated[int, Field(ge=1)]
    n_min: Annotated[int, Field(ge=1)]
    accept_permille_min: Permille
    brier_permille_max: Permille
    decay_days: Annotated[int, Field(ge=1)]


class PrivacyPolicy(Model):
    k_min: Annotated[int, Field(ge=2)]
    retention_days: Annotated[int, Field(ge=1)]


class HivePolicy(Model):
    max_frame_bytes: Annotated[int, Field(ge=1024, le=16 * 1024 * 1024)]
    clock_skew_s: Annotated[int, Field(ge=1, le=3600)]


class Genome(Model):
    genome_id: Ident
    version: Annotated[int, Field(ge=1)]
    issued_at: UnixTime
    not_before: UnixTime
    expires_at: UnixTime
    purpose: LongText
    principles: list[ShortText]
    sight_ceilings: dict[HostKind, Tier]
    never_patterns: list[ShortText]
    artifacts: list[ArtifactEntry]
    models: list[ModelEntry]
    action_classes: list[ActionClass]
    promotion: PromotionPolicy
    privacy: PrivacyPolicy
    noise_budget_per_week: Annotated[int, Field(ge=0, le=100)]
    max_cert_lifetime_s: Annotated[int, Field(ge=60)]
    max_grant_lifetime_s: Annotated[int, Field(ge=60)]
    hive: HivePolicy

    @model_validator(mode="after")
    def _check(self) -> Genome:
        if self.expires_at <= self.not_before:
            raise ValueError("expires_at must be after not_before")
        names = [c.name for c in self.action_classes]
        if len(set(names)) != len(names):
            raise ValueError("duplicate action class")
        return self

    def action_class(self, name: str) -> ActionClass | None:
        for c in self.action_classes:
            if c.name == name:
                return c
        return None


# --------------------------------------------------------------------------- identity


class Certificate(Model):
    serial: Annotated[str, Field(pattern=r"^[0-9a-f]{16,64}$")]
    ribosome_id: Ident
    host_id: Ident
    host_kind: HostKind
    role: ShortText
    principal_id: Ident
    sign_key: PublicKey
    kx_key: PublicKey
    clearance: Tier | None
    serves_inference: bool
    issued_at: UnixTime
    expires_at: UnixTime

    @model_validator(mode="after")
    def _check(self) -> Certificate:
        if self.sign_key.alg != "Ed25519" or self.kx_key.alg != "X25519":
            raise ValueError("certificate key algorithms are Ed25519 (sign) and X25519 (kx)")
        if self.ribosome_id != "r-" + self.sign_key.kid:
            raise ValueError("ribosome_id must be derived from the signing key")
        if self.serves_inference and (self.host_kind != "compute" or self.clearance is None):
            raise ValueError("only compute hosts with a clearance may serve inference")
        if self.expires_at <= self.issued_at:
            raise ValueError("certificate validity window is empty")
        return self


class What(Model):
    host_element: ShortText
    realizes: list[ShortText]


class Who(Model):
    principal_id: Ident
    principal_name: ShortText
    principal_kind: Literal["person", "service_owner"]
    role: ShortText
    principal_key: PublicKey


class WhyItem(Model):
    goal: ShortText
    outcome: ShortText
    indicator: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class Bounds(Model):
    sight_max: Tier
    managed_dirs: list[ShortText]
    memory_limit_mb: Annotated[int, Field(ge=64, le=65536)]
    cpu_backoff_percent: Annotated[int, Field(ge=10, le=100)]


class Mission(Model):
    work_package: ShortText
    description: ShortText


class Seed(Model):
    ribosome_id: Ident
    host_id: Ident
    host_kind: HostKind
    issued_at: UnixTime
    what: What
    who: Who
    why: list[WhyItem]
    bounds: Bounds
    missions: list[Mission]


class RevocationList(Model):
    seq: Annotated[int, Field(ge=0)]
    issued_at: UnixTime
    revoked_serials: list[Annotated[str, Field(pattern=r"^[0-9a-f]{16,64}$")]]


class RungGrant(Model):
    grant_id: Ident
    ribosome_id: Ident
    action_class: Annotated[str, Field(max_length=64)]
    rung: Rung
    issued_at: UnixTime
    expires_at: UnixTime
    ledger_seq: Annotated[int, Field(ge=0)]


class PrincipalApproval(Model):
    approval_id: Ident
    ribosome_id: Ident
    action_class: Annotated[str, Field(max_length=64)]
    rung: Rung
    issued_at: UnixTime


class ActionApproval(Model):
    approval_id: Ident
    ribosome_id: Ident
    action_id: Ident
    action_class: Annotated[str, Field(max_length=64)]
    params_digest: Hex64
    issued_at: UnixTime
    expires_at: UnixTime


class SightSource(Model):
    source_id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
    kind: Literal["system", "git", "logfile", "maildir"]
    location: ShortText
    tier: Tier
    profile: Literal["", "n8n", "ci", "text"] = ""


class SightGrant(Model):
    grant_id: Ident
    ribosome_id: Ident
    issued_at: UnixTime
    sources: Annotated[list[SightSource], Field(max_length=64)]

    @model_validator(mode="after")
    def _check(self) -> SightGrant:
        ids = [s.source_id for s in self.sources]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate source_id in sight grant")
        return self


class HaltScope(Model):
    all: bool = False
    ribosome_ids: list[Ident] = Field(default_factory=list)
    host_kinds: list[HostKind] = Field(default_factory=list)


class HaltOrder(Model):
    halt_id: Ident
    issued_at: UnixTime
    scope: HaltScope
    wipe: bool
    reason: ShortText

    def applies_to(self, ribosome_id: str, host_kind: str) -> bool:
        s = self.scope
        return s.all or ribosome_id in s.ribosome_ids or host_kind in s.host_kinds


class ResumeOrder(Model):
    resume_id: Ident
    halt_id: Ident
    issued_at: UnixTime


class GovRequest(Model):
    op: Literal[
        "renew", "publish_facts", "contribute_usage", "report_events", "promote",
        "fetch_grants", "anchor_audit", "catalog",
    ]
    request_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    sent_at: UnixTime
    args: dict[str, object]
