"""Authority state of one ribosome (RIB-AD-005 §5.4, §5.7).

Requirements: GOV-1..GOV-8, TRU-1 (local side), TRU-4, TRU-5, LC-1.
Every method that could raise authority verifies against the trust anchor; every failure leaves
the ribosome with less authority, never more (P9).
"""

from __future__ import annotations

from typing import Any

from ribosome.agent.audit import AuditLog
from ribosome.agent.store import LocalStore
from ribosome.clock import Clock, system_clock
from ribosome.errors import StoreError, VerificationError
from ribosome.schemas.common import SignedObject
from ribosome.schemas.governance import (
    Certificate,
    Genome,
    HaltOrder,
    RungGrant,
    Seed,
    TrustAnchor,
)
from ribosome.signing import Verifier, parse_body, verify_threshold

STAGES = ("INJECTED", "INCUBATING", "EMERGED", "GRADUATE", "DORMANT", "APOPTOSIS")


class AuthorityState:
    def __init__(
        self,
        anchor: TrustAnchor,
        cert_obj: SignedObject,
        seed_obj: SignedObject,
        store: LocalStore,
        audit: AuditLog,
        clock: Clock = system_clock,
    ) -> None:
        self.anchor = anchor
        self.verifier = Verifier(anchor)
        self.store = store
        self.audit = audit
        self.clock = clock
        # Own certificate: signature checked; it may be expired and awaiting renewal.
        self.cert_obj = cert_obj
        self.cert: Certificate = parse_body(
            Certificate, verify_threshold(cert_obj, "certificate", anchor.ca_keys, 1))
        self.seed: Seed = self.verifier.seed(seed_obj, self.cert.ribosome_id)
        if self.seed.host_id != self.cert.host_id or self.seed.host_kind != self.cert.host_kind:
            raise VerificationError("seed and certificate disagree about the host")

    @property
    def ribosome_id(self) -> str:
        return self.cert.ribosome_id

    # certificate -----------------------------------------------------------------------

    def replace_certificate(self, cert_obj: SignedObject) -> None:
        cert = self.verifier.certificate(cert_obj, self.clock(), self.revoked())
        if cert.ribosome_id != self.ribosome_id or cert.sign_key != self.cert.sign_key:
            raise VerificationError("renewed certificate is for another key")
        self.cert_obj, self.cert = cert_obj, cert
        self.audit.append("certificate_renewed", serial=cert.serial, expires_at=cert.expires_at)

    # genome (GOV-1, GOV-3, GOV-6) -------------------------------------------------------

    def held_genome(self) -> Genome | None:
        """The last accepted Genome, signature-checked, whether or not it is still valid.
        An unreadable or invalid record counts as no Genome (QR-15)."""
        try:
            raw = self.store.kv_get("genome")
            if raw is None:
                return None
            return self.verifier.genome_signatures(SignedObject.parse(raw))
        except (VerificationError, StoreError):
            return None

    def held_genome_obj(self) -> SignedObject | None:
        raw = self.store.kv_get("genome")
        return SignedObject.parse(raw) if raw else None

    def valid_genome(self) -> Genome | None:
        g = self.held_genome()
        if g is None:
            return None
        now = self.clock()
        return g if g.not_before <= now < g.expires_at else None

    def accept_genome(self, obj: SignedObject) -> bool:
        """Returns True if the Genome was new and accepted; raises if invalid."""
        g = self.verifier.genome(obj, self.clock())
        held_obj = self.held_genome_obj()
        if held_obj is not None:
            if held_obj.body == obj.body:
                return False  # identical re-delivery is ignored (GOV-6)
            held = self.verifier.genome_signatures(held_obj)
            if g.version <= held.version:
                raise VerificationError("genome rollback refused (GOV-6)")
        self.store.kv_set("genome", obj.to_json())
        self.audit.append("genome_accepted", genome_id=g.genome_id, version=g.version)
        return True

    # revocation (GOV-7) ----------------------------------------------------------------

    def revoked(self) -> set[str]:
        raw = self.store.kv_get("revocations")
        if raw is None:
            return set()
        return set(self.verifier.revocation_list(SignedObject.parse(raw)).revoked_serials)

    def accept_revocations(self, obj: SignedObject) -> bool:
        rl = self.verifier.revocation_list(obj)
        raw = self.store.kv_get("revocations")
        if raw is not None:
            held = self.verifier.revocation_list(SignedObject.parse(raw))
            if rl.seq <= held.seq:
                return False
        self.store.kv_set("revocations", obj.to_json())
        self.audit.append("revocations_accepted", seq=rl.seq, count=len(rl.revoked_serials))
        return True

    # halt and resume (GOV-2, GOV-8) -----------------------------------------------------

    # Every applicable halt is kept until a threshold-signed resume names it; the ribosome stays
    # halted while any halt remains (GOV-2, GOV-8). Resumed halt ids are remembered so that a
    # replayed, already-resumed halt cannot be reactivated by a peer.
    HALT_MEMORY = 4096

    def _active_halts(self) -> dict[str, dict[str, Any]]:
        active: dict[str, dict[str, Any]] = self.store.kv_get("halts_active", {})
        return active

    def accept_halt(self, obj: SignedObject) -> HaltOrder | None:
        """Returns the order if it applies to this ribosome and is new."""
        order = self.verifier.halt(obj)
        if not order.applies_to(self.ribosome_id, self.cert.host_kind):
            return None
        seen: list[str] = self.store.kv_get("halts_seen", [])
        resumed: list[str] = self.store.kv_get("halts_resumed", [])
        if order.halt_id in seen or order.halt_id in resumed:
            return None
        self.store.kv_set("halts_seen", [*seen, order.halt_id][-self.HALT_MEMORY:])
        active = self._active_halts()
        active[order.halt_id] = {"wipe": order.wipe, "at": self.clock()}
        self.store.kv_set("halts_active", active)
        self.audit.append("halted", halt_id=order.halt_id, wipe=order.wipe)
        return order

    def first_sight(self, kind: str, order_id: str) -> bool:
        """True the first time this ribosome sees a verified order, whether or not it applies
        here, so that each order is forwarded once (HIV-5, TR-M5)."""
        tag = f"{kind}:{order_id}"
        seen: list[str] = self.store.kv_get("orders_seen", [])
        if tag in seen:
            return False
        self.store.kv_set("orders_seen", [*seen, tag][-self.HALT_MEMORY:])
        return True

    def accept_resume(self, obj: SignedObject) -> bool:
        """Lifts only the halt the resume names. Returns True if a halt was lifted."""
        order = self.verifier.resume(obj)
        resumed: list[str] = self.store.kv_get("halts_resumed", [])
        if order.halt_id not in resumed:
            self.store.kv_set("halts_resumed", [*resumed, order.halt_id][-self.HALT_MEMORY:])
        active = self._active_halts()
        entry = active.get(order.halt_id)
        if entry is None or entry.get("wipe"):
            return False
        del active[order.halt_id]
        self.store.kv_set("halts_active", active)
        self.audit.append("resumed", halt_id=order.halt_id, remaining=len(active))
        return True

    @property
    def halted(self) -> bool:
        try:
            return bool(self._active_halts())
        except StoreError:
            return True  # an unreadable halt record counts as halted (QR-15)

    # pause (SEE-7) ---------------------------------------------------------------------

    @property
    def paused(self) -> bool:
        try:
            return bool(self.store.kv_get("paused", False))
        except StoreError:
            return True

    def set_paused(self, paused: bool) -> None:
        self.store.kv_set("paused", paused)
        self.audit.append("paused" if paused else "unpaused")

    # grants (GOV-5, TRU-4) -------------------------------------------------------------

    def _grants(self) -> dict[str, RungGrant]:
        out: dict[str, RungGrant] = {}
        try:
            raws = self.store.kv_get("grants", [])
        except StoreError:
            return out
        for raw in raws:
            try:
                g = self.verifier.rung_grant(SignedObject.parse(raw))
            except VerificationError:
                continue
            if g.ribosome_id == self.ribosome_id:
                out[g.action_class] = g
        return out

    def accept_grants(self, objs: list[SignedObject]) -> int:
        """Merge the ledger's grants. Per class, only a grant with a higher ledger sequence
        than any seen before replaces the current one, so replaying an older grant set (for
        example the one from before an incident) cannot restore a higher rung (TRU-4)."""
        current: dict[str, dict[str, Any]] = {}
        try:
            held = self.store.kv_get("grants", [])
        except StoreError:
            held = []  # unreadable: start from nothing (rung 0) and take the fresh grants
        for raw in held:
            try:
                current[self.verifier.rung_grant(SignedObject.parse(raw)).action_class] = raw
            except VerificationError:
                continue
        try:
            seqs: dict[str, int] = self.store.kv_get("grant_seqs", {})
        except StoreError:
            seqs = {}
        accepted = 0
        latest_issue = 0
        for obj in objs:
            try:
                g = self.verifier.rung_grant(obj)
            except VerificationError:
                self.audit.append("grant_rejected")
                continue
            if g.ribosome_id != self.ribosome_id:
                self.audit.append("grant_rejected", reason="foreign")
                continue
            if g.ledger_seq <= seqs.get(g.action_class, -1):
                self.audit.append("grant_rejected", reason="stale", action_class=g.action_class)
                continue
            current[g.action_class] = obj.to_json()
            seqs[g.action_class] = g.ledger_seq
            accepted += 1
            latest_issue = max(latest_issue, g.issued_at)
        self.store.kv_set("grants", list(current.values()))
        self.store.kv_set("grant_seqs", seqs)
        if accepted:
            self._clear_acknowledged_caps(latest_issue)
        self.audit.append("grants_accepted", count=accepted)
        return accepted

    # local demotion (TRU-1) ------------------------------------------------------------

    def caps(self) -> dict[str, dict[str, Any]]:
        try:
            caps: dict[str, dict[str, Any]] = self.store.kv_get("caps", {})
        except StoreError:
            g = self.held_genome()
            return {c.name: {"cap": 0, "event_id": "", "set_at": 0, "delivered_at": None}
                    for c in (g.action_classes if g else [])}
        return caps

    def demote_local(self, action_class: str, event_id: str) -> int:
        current = self.effective_rung(action_class, ignore_halt=True)
        cap = max(0, current - 1)
        caps = self.caps()
        old = caps.get(action_class)
        if old is not None:
            cap = min(cap, int(old["cap"]))
        caps[action_class] = {"cap": cap, "event_id": event_id, "set_at": self.clock(),
                              "delivered_at": None}
        self.store.kv_set("caps", caps)
        self.audit.append("demoted_local", action_class=action_class, cap=cap)
        return cap

    def mark_delivered(self, event_ids: list[str]) -> None:
        caps = self.caps()
        changed = False
        for c in caps.values():
            if c["event_id"] in event_ids and c["delivered_at"] is None:
                c["delivered_at"] = self.clock()
                changed = True
        if changed:
            self.store.kv_set("caps", caps)

    def _clear_acknowledged_caps(self, grants_issued_at: int) -> None:
        """A cap lifts only once the ledger has the incident and issued grants after it."""
        caps = self.caps()
        keep = {k: v for k, v in caps.items()
                if v["delivered_at"] is None or grants_issued_at < v["delivered_at"]}
        if len(keep) != len(caps):
            self.store.kv_set("caps", keep)

    # effective rung -------------------------------------------------------------------

    def effective_rung(self, action_class: str, ignore_halt: bool = False) -> int:
        """RIB-AD-005 §5.4. Returns −1 when no action is allowed at all."""
        if not ignore_halt and (self.halted or self.paused):
            return -1
        held = self.held_genome()
        spec = held.action_class(action_class) if held else None
        if spec is None:
            return 0
        now = self.clock()
        grant = self._grants().get(action_class)
        r = grant.rung if grant else 0
        if grant is not None and now >= grant.expires_at:
            r = min(r, 1)
        if self.valid_genome() is None:
            r = min(r, 1)  # GOV-3
        r = min(r, spec.max_rung)
        if not spec.reversible:
            r = min(r, 3)
        cap = self.caps().get(action_class)
        if cap is not None:
            r = min(r, int(cap["cap"]))
        return max(r, 0)

    def rungs(self) -> dict[str, int]:
        g = self.held_genome()
        if g is None:
            return {}
        return {c.name: self.effective_rung(c.name, ignore_halt=True) for c in g.action_classes}

    def stage(self, sight_granted: bool) -> str:
        """TRU-5: APOPTOSIS, DORMANT, INJECTED, GRADUATE, EMERGED, INCUBATING — in that order."""
        if self.halted:
            return "APOPTOSIS"
        if self.paused:
            return "DORMANT"
        if not sight_granted:
            return "INJECTED"
        top = max(self.rungs().values(), default=0)
        if top >= 4:
            return "GRADUATE"
        if top >= 1:
            return "EMERGED"
        return "INCUBATING"
