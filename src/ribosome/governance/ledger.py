"""Trust ledger: evidence, eligibility, promotion and signed rung grants.

Requirements: GOV-4, GOV-11, TRU-1 (ledger side), TRU-2, TRU-3, TRU-6.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ribosome.clock import DAY, Clock, system_clock
from ribosome.crypto import SigningKey, random_id
from ribosome.errors import PolicyError, VerificationError
from ribosome.governance.store import GovStore
from ribosome.schemas.common import PublicKey, SignedObject
from ribosome.schemas.facts import ACTION_EVENTS, POSITIVE_EVENTS, PROPOSAL_EVENTS, LedgerEvent
from ribosome.schemas.governance import Genome, PrincipalApproval, RungGrant
from ribosome.signing import Verifier, sign_object

APPROVAL_MAX_AGE_S = 7 * DAY


@dataclass
class Evidence:
    n: int = 0
    accept_permille: int = 0
    incidents: int = 0
    brier_permille: int = 0


@dataclass
class Eligibility:
    target_rung: int
    eligible: bool
    evidence: Evidence
    reasons: list[str] = field(default_factory=list)


def brier_permille(samples: list[tuple[int, int]]) -> int:
    """TRU-6: mean of (p − o)² with p in [0, 1] from per-mille, o ∈ {0, 1}; result in per-mille."""
    if not samples:
        return 0
    total = 0
    for p_permille, outcome in samples:
        diff = p_permille - 1000 * outcome
        total += diff * diff
    # mean in (per-mille)², converted back to per-mille of 1.0
    return round(total / len(samples) / 1000)


class TrustLedger:
    def __init__(
        self,
        store: GovStore,
        key: SigningKey,
        genome: Callable[[], Genome | None],
        clock: Clock = system_clock,
    ) -> None:
        self.store = store
        self.key = key
        self.genome = genome
        self.clock = clock

    # rungs ----------------------------------------------------------------------------

    def rung(self, ribosome_id: str, action_class: str) -> int:
        rows = self.store.query(
            "SELECT rung FROM rungs WHERE ribosome_id = ? AND action_class = ?",
            (ribosome_id, action_class))
        return int(rows[0][0]) if rows else 0

    def _set_rung(self, ribosome_id: str, action_class: str, rung: int) -> None:
        with self.store.tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO rungs (ribosome_id, action_class, rung, changed_at) "
                "VALUES (?, ?, ?, ?)", (ribosome_id, action_class, max(0, rung), self.clock()))

    def _changed_at(self, ribosome_id: str, action_class: str) -> int:
        rows = self.store.query(
            "SELECT changed_at FROM rungs WHERE ribosome_id = ? AND action_class = ?",
            (ribosome_id, action_class))
        return int(rows[0][0]) if rows else 0

    def demote(self, ribosome_id: str, action_class: str, by: int = 1) -> int:
        new = max(0, self.rung(ribosome_id, action_class) - by)
        self._set_rung(ribosome_id, action_class, new)
        return new

    # evidence -------------------------------------------------------------------------

    def record_events(self, ribosome_id: str, events: list[LedgerEvent]) -> int:
        """Store new events; an ``incident`` demotes its class at once (TRU-1)."""
        stored = 0
        for ev in events:
            with self.store.tx() as db:
                row = db.execute("SELECT 1 FROM events WHERE event_id = ?",
                                 (ev.event_id,)).fetchone()
                if row:
                    continue
                db.execute(
                    "INSERT INTO events (event_id, ribosome_id, action_class, type, "
                    "confidence_permille, at) VALUES (?, ?, ?, ?, ?, ?)",
                    (ev.event_id, ribosome_id, ev.action_class, ev.type,
                     ev.confidence_permille, ev.at))
            stored += 1
            if ev.type == "incident":
                self.demote(ribosome_id, ev.action_class, 1)
        return stored

    def evidence(self, ribosome_id: str, action_class: str, target_rung: int) -> Evidence:
        g = self.genome()
        if g is None:
            return Evidence()
        since = self.clock() - g.promotion.window_days * DAY
        rows = self.store.query(
            "SELECT type, confidence_permille FROM events WHERE ribosome_id = ? AND "
            "action_class = ? AND at >= ?", (ribosome_id, action_class, since))
        relevant = PROPOSAL_EVENTS if target_rung == 3 else ACTION_EVENTS
        samples = [(int(c), 1 if t in POSITIVE_EVENTS else 0) for t, c in rows if t in relevant]
        incidents = sum(1 for t, _ in rows if t == "incident")
        n = len(samples)
        positives = sum(o for _, o in samples)
        return Evidence(
            n=n,
            accept_permille=(1000 * positives // n) if n else 0,
            incidents=incidents,
            brier_permille=brier_permille(samples),
        )

    def eligibility(self, ribosome_id: str, action_class: str) -> Eligibility:
        """TRU-2 for the next rung up."""
        target = self.rung(ribosome_id, action_class) + 1
        g = self.genome()
        if g is None:
            return Eligibility(target, False, Evidence(), ["no valid genome"])
        cls = g.action_class(action_class)
        if cls is None:
            return Eligibility(target, False, Evidence(), ["unknown action class"])
        reasons: list[str] = []
        if target > cls.max_rung:
            reasons.append(f"class ceiling is rung {cls.max_rung}")
        if target == 4 and not cls.reversible:
            reasons.append("irreversible classes cannot reach rung 4")
        if target <= 2:
            return Eligibility(target, not reasons, Evidence(), reasons)
        ev = self.evidence(ribosome_id, action_class, target)
        p = g.promotion
        if ev.n < p.n_min:
            reasons.append(f"n={ev.n} below n_min={p.n_min}")
        if ev.accept_permille < p.accept_permille_min:
            reasons.append(f"acceptance {ev.accept_permille}‰ below {p.accept_permille_min}‰")
        if ev.incidents:
            reasons.append(f"{ev.incidents} incident(s) in window")
        if ev.brier_permille > p.brier_permille_max:
            reasons.append(f"Brier {ev.brier_permille}‰ above {p.brier_permille_max}‰")
        return Eligibility(target, not reasons, ev, reasons)

    # promotion ------------------------------------------------------------------------

    def principal_key(self, ribosome_id: str) -> PublicKey:
        rows = self.store.query("SELECT principal_key FROM ribosomes WHERE ribosome_id = ?",
                                (ribosome_id,))
        if not rows:
            raise PolicyError("unknown ribosome")
        return PublicKey.model_validate_json(rows[0][0])

    def promote(self, ribosome_id: str, approval_obj: SignedObject,
                verifier: Verifier) -> SignedObject:
        """GOV-4 and GOV-11. Returns the new signed grant or raises."""
        approval: PrincipalApproval = verifier.principal_approval(
            approval_obj, self.principal_key(ribosome_id))
        now = self.clock()
        if approval.ribosome_id != ribosome_id:
            raise VerificationError("approval names another ribosome")
        if not (now - APPROVAL_MAX_AGE_S <= approval.issued_at <= now + 300):
            raise VerificationError("approval is stale or from the future")
        current = self.rung(ribosome_id, approval.action_class)
        if approval.rung != current + 1:
            raise PolicyError(f"promotion must be exactly one rung (current {current})")
        elig = self.eligibility(ribosome_id, approval.action_class)
        if not elig.eligible:
            raise PolicyError("not eligible: " + "; ".join(elig.reasons))
        if not self.store.use_once("approval:" + approval.approval_id, now):
            raise VerificationError("approval already used")
        self._set_rung(ribosome_id, approval.action_class, approval.rung)
        return self._grant(ribosome_id, approval.action_class, approval.rung)

    # grants ---------------------------------------------------------------------------

    def _grant(self, ribosome_id: str, action_class: str, rung: int) -> SignedObject:
        g = self.genome()
        if g is None:
            raise PolicyError("no valid genome")
        now = self.clock()
        grant = RungGrant(
            grant_id="g-" + random_id(8), ribosome_id=ribosome_id, action_class=action_class,
            rung=rung, issued_at=now,
            expires_at=min(now + g.max_grant_lifetime_s, g.expires_at),
            ledger_seq=self.store.next_seq("ledger_seq"),
        )
        return sign_object("rung_grant", grant, [self.key])

    def _apply_decay(self, ribosome_id: str, action_class: str, decay_days: int) -> None:
        """TRU-3: no evidence for ``decay_days`` → one rung lower."""
        rows = self.store.query(
            "SELECT MAX(at) FROM events WHERE ribosome_id = ? AND action_class = ?",
            (ribosome_id, action_class))
        last_event = int(rows[0][0]) if rows and rows[0][0] is not None else 0
        last = max(last_event, self._changed_at(ribosome_id, action_class))
        if self.clock() - last > decay_days * DAY:
            self.demote(ribosome_id, action_class, 1)

    def grants(self, ribosome_id: str) -> list[SignedObject]:
        g = self.genome()
        if g is None:
            return []
        out: list[SignedObject] = []
        for cls in g.action_classes:
            if self.rung(ribosome_id, cls.name) > 0:
                self._apply_decay(ribosome_id, cls.name, g.promotion.decay_days)
            r = min(self.rung(ribosome_id, cls.name), cls.max_rung)
            # Rung-0 grants are issued too: every class gets a fresh sequence number, so a
            # replayed older, higher grant is always recognisably stale (TRU-4).
            out.append(self._grant(ribosome_id, cls.name, r))
        return out

    def report(self, ribosome_id: str) -> dict[str, object]:
        g = self.genome()
        classes = [c.name for c in g.action_classes] if g else []
        out: dict[str, object] = {}
        for name in classes:
            e = self.eligibility(ribosome_id, name)
            out[name] = {
                "rung": self.rung(ribosome_id, name),
                "target": e.target_rung,
                "eligible": e.eligible,
                "reasons": e.reasons,
                "evidence": e.evidence.__dict__,
            }
        return out
