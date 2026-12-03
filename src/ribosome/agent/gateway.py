"""The action gateway: the only component that executes actions (RIB-AD-005 §5.6).

Requirements: ACT-1..ACT-8, INJ-1, INJ-2, INJ-6, TRU-1, MEA-2, AUD-1.
The order of checks follows the decision table; any failure rejects or holds for approval.
"""

from __future__ import annotations

from typing import Any

from ribosome.agent.actions import (
    CompressOldLogsHandler,
    Handler,
    NoteHandler,
    ProposalOnlyHandler,
    _within,
)
from ribosome.agent.audit import AuditLog
from ribosome.agent.intents import ActionRequest, Decision
from ribosome.agent.state import AuthorityState
from ribosome.agent.store import LocalStore
from ribosome.clock import DAY, Clock, system_clock
from ribosome.crypto import random_id
from ribosome.errors import InjectionGuardError, PolicyError, RibosomeError
from ribosome.provenance import Provenance, assert_no_untrusted
from ribosome.schemas.common import SignedObject
from ribosome.schemas.facts import EventType, LedgerEvent
from ribosome.schemas.governance import ActionClass

MODE_MIN_RUNG = {"report": 1, "propose": 2, "execute": 3}
KIND_MODES = {"report": {"report"}, "propose": {"propose"}, "act": {"propose", "execute"}}
REJECTION_REASONS = frozenset({"wrong", "not_now", "not_my_job", "already_done"})
APPROVAL_SKEW_S = 300


def in_envelope(spec: ActionClass, values: dict[str, Any], managed_dirs: list[str]) -> bool:
    """ACT-4."""
    for name, env in spec.envelope.items():
        v = values.get(name)
        if env.min is not None and (not isinstance(v, int) or isinstance(v, bool) or v < env.min):
            return False
        if env.max is not None and (not isinstance(v, int) or isinstance(v, bool) or v > env.max):
            return False
        if env.within_managed_dirs and not (isinstance(v, str) and _within(v, managed_dirs)):
            return False
    return True


class ActionGateway:
    def __init__(
        self,
        state: AuthorityState,
        store: LocalStore,
        audit: AuditLog,
        clock: Clock = system_clock,
        extra_handlers: list[Handler] | None = None,
    ) -> None:
        self.state = state
        self.store = store
        self.audit = audit
        self.clock = clock
        dirs = list(state.seed.bounds.managed_dirs)
        handlers: list[Handler] = [
            NoteHandler(),
            ProposalOnlyHandler("propose.automation"),
            CompressOldLogsHandler(dirs, clock),
            *(extra_handlers or []),
        ]
        self._handlers: dict[str, Handler] = {h.action_class: h for h in handlers}

    # helpers ----------------------------------------------------------------------------

    def _reject(self, req: ActionRequest, reason: str) -> Decision:
        self.audit.append("action_rejected", action_class=req.action_class, mode=req.mode,
                          reason=reason)
        return Decision("rejected", reason=reason)

    def _retention(self, spec: ActionClass | None) -> int:
        g = self.state.held_genome()
        days = g.privacy.retention_days if g else 30
        window = spec.undo_window_s if spec else 0
        return self.clock() + max(days * DAY, window)

    def _queue_event(self, action_class: str, type_: EventType, confidence: int) -> str:
        ev = LedgerEvent(event_id=random_id(16), action_class=action_class, type=type_,
                         confidence_permille=max(0, min(1000, confidence)), at=self.clock())
        outbox: list[dict[str, Any]] = self.store.kv_get("outbox", [])
        outbox.append(ev.dump())
        self.store.kv_set("outbox", outbox[-10_000:])
        return ev.event_id

    def _notify(self, text: str, record_id: str) -> None:
        self.store.put("notification", {"text": text, "record_id": record_id, "read": False},
                       expires_at=self._retention(None))

    def _check(self, req: ActionRequest) -> tuple[ActionClass, Handler] | str:
        """Decision-table rows 1–4. Returns the class and handler, or a rejection reason."""
        if self.state.halted or self.state.paused:
            return "halted_or_paused"
        g = self.state.held_genome()
        spec = g.action_class(req.action_class) if g else None
        handler = self._handlers.get(req.action_class)
        if spec is None or handler is None:
            return "unknown_action_class"  # ACT-7
        if req.mode not in KIND_MODES[spec.kind]:
            return "mode_not_allowed_for_kind"
        if set(req.params) != set(spec.params):
            return "parameter_set_mismatch"
        for name, ps in spec.params.items():
            pv = req.params[name]
            v = pv.value
            if ps.type == "int" and (not isinstance(v, int) or isinstance(v, bool)):
                return f"parameter_type:{name}"
            if ps.type in ("str", "path") and (not isinstance(v, str) or "\x00" in v):
                return f"parameter_type:{name}"
            if ps.type == "path" and not v:
                return f"parameter_type:{name}"
            if pv.prov < Provenance[ps.min_provenance]:
                return f"parameter_provenance:{name}"  # INJ-6
        if self.state.effective_rung(req.action_class) < MODE_MIN_RUNG[req.mode]:
            return "rung_too_low"  # ACT-8
        return spec, handler

    # submission -------------------------------------------------------------------------

    def submit(self, req: ActionRequest) -> Decision:
        try:
            assert_no_untrusted(req.params, "gateway")  # INJ-1
            assert_no_untrusted(req.evidence, "gateway")
        except InjectionGuardError:
            return self._reject(req, "untrusted_content")
        checked = self._check(req)
        if isinstance(checked, str):
            return self._reject(req, checked)
        spec, _handler = checked
        values = req.param_values()

        if req.mode == "report":
            rid = self.store.put("note", {
                "title": values["title"], "body": values["body"], "evidence": req.evidence,
                "action_class": req.action_class}, expires_at=self._retention(spec))
            self.audit.append("note_written", record_id=rid, action_class=req.action_class)
            return Decision("reported", rid)

        if req.mode == "propose":
            rid = self.store.put("proposal", {
                "status": "open", "request": req.to_json(), "created_at": self.clock()},
                expires_at=self._retention(spec))
            self.audit.append("proposal_created", record_id=rid, action_class=req.action_class)
            return Decision("proposed", rid)

        reasons: list[str] = []
        rung = self.state.effective_rung(req.action_class)
        if rung < 4:
            reasons.append("rung_3")
        if any(pv.prov == Provenance.TAINTED for pv in req.params.values()):
            reasons.append("tainted_parameter")  # INJ-2
        if not in_envelope(spec, values, list(self.state.seed.bounds.managed_dirs)):
            reasons.append("outside_envelope")  # ACT-4
        if not spec.reversible:
            reasons.append("irreversible")  # ACT-2
        rid = self.store.put("action", {
            "status": "pending_approval" if reasons else "executing",
            "request": req.to_json(), "params_digest": req.params_digest(),
            "approval_reasons": reasons, "created_at": self.clock()},
            expires_at=self._retention(spec))
        if reasons:
            self.audit.append("approval_requested", record_id=rid,
                              action_class=req.action_class, reasons=reasons)
            self._notify("An action is waiting for your approval.", rid)
            return Decision("pending_approval", rid, ",".join(reasons))
        return self._execute(rid, spec, req, approved=False)

    def _execute(self, rid: str, spec: ActionClass, req: ActionRequest,
                 approved: bool) -> Decision:
        handler = self._handlers[spec.name]
        rec = self.store.get(rid).body
        try:
            undo = handler.execute(req.param_values())
        except Exception as exc:  # the handler restored its own partial changes
            rec.update({"status": "failed", "error": type(exc).__name__,
                        "executed_at": self.clock()})
            self.store.update(rid, rec)
            self._queue_event(spec.name, "action_failed", req.confidence_permille)
            self.audit.append("action_failed", record_id=rid, action_class=spec.name,
                              error=type(exc).__name__)
            return Decision("failed", rid, type(exc).__name__)
        if spec.kind == "act" and spec.reversible and undo is None:
            undo = {}
        rec.update({"status": "executed", "undo": undo, "executed_at": self.clock(),
                    "approved": approved})
        self.store.update(rid, rec)
        self._queue_event(spec.name, "action_succeeded", req.confidence_permille)
        self.audit.append("action_executed", record_id=rid, action_class=spec.name,
                          approved=approved)
        if not approved:
            self._notify("An action ran on its own inside its envelope. You can undo it.", rid)
        return Decision("executed", rid)

    # approval (ACT-3) -------------------------------------------------------------------

    def approve(self, rid: str, approval_obj: SignedObject) -> Decision:
        rec = self.store.get(rid)
        if rec.kind != "action" or rec.body.get("status") != "pending_approval":
            raise PolicyError("no pending action with that id")
        req = ActionRequest.from_json(rec.body["request"])
        approval = self.state.verifier.action_approval(
            approval_obj, self.state.seed.who.principal_key)
        now = self.clock()
        if approval.ribosome_id != self.state.ribosome_id or approval.action_id != rid or \
                approval.action_class != req.action_class or \
                approval.params_digest != rec.body["params_digest"] or \
                approval.params_digest != req.params_digest():
            raise PolicyError("approval does not match this action")
        if not (approval.issued_at <= now + APPROVAL_SKEW_S and now < approval.expires_at):
            raise PolicyError("approval expired or not yet valid")
        used: list[str] = self.store.kv_get("used_approvals", [])
        if approval.approval_id in used:
            raise PolicyError("approval already used")
        checked = self._check(req)  # rung may have dropped, halt may have arrived
        if isinstance(checked, str):
            self.audit.append("approval_refused", record_id=rid, reason=checked)
            return Decision("rejected", rid, checked)
        spec, _ = checked
        self.store.kv_set("used_approvals", [*used, approval.approval_id][-10_000:])
        rec.body["approval_id"] = approval.approval_id
        self.store.update(rid, rec.body)
        self.audit.append("action_approved", record_id=rid, approval_id=approval.approval_id)
        return self._execute(rid, spec, req, approved=True)

    # proposals (MEA-2) ------------------------------------------------------------------

    def decide_proposal(self, rid: str, accepted: bool, reason: str | None = None) -> Decision:
        rec = self.store.get(rid)
        if rec.kind != "proposal" or rec.body.get("status") != "open":
            raise PolicyError("no open proposal with that id")
        if not accepted and reason not in REJECTION_REASONS:
            raise PolicyError(f"rejection reason must be one of {sorted(REJECTION_REASONS)}")
        req = ActionRequest.from_json(rec.body["request"])
        rec.body.update({"status": "accepted" if accepted else "rejected",
                         "reason": reason, "decided_at": self.clock()})
        self.store.update(rid, rec.body)
        self._queue_event(req.action_class,
                          "proposal_accepted" if accepted else "proposal_rejected",
                          req.confidence_permille)
        self.audit.append("proposal_decided", record_id=rid, accepted=accepted, reason=reason)
        if accepted:
            g = self.state.held_genome()
            spec = g.action_class(req.action_class) if g else None
            if spec is not None and spec.kind == "act" and \
                    self.state.effective_rung(req.action_class) >= 3:
                req.mode = "execute"
                return self.submit(req)
        return Decision("proposed", rid, "accepted" if accepted else "rejected")

    # undo and incidents (ACT-6, TRU-1) --------------------------------------------------

    def undo(self, rid: str) -> Decision:
        rec = self.store.get(rid)
        if rec.kind != "action" or rec.body.get("status") != "executed":
            raise PolicyError("no executed action with that id")
        req = ActionRequest.from_json(rec.body["request"])
        g = self.state.held_genome()
        spec = g.action_class(req.action_class) if g else None
        if spec is None or not spec.reversible:
            raise PolicyError("action is not reversible")
        if self.clock() - int(rec.body["executed_at"]) > spec.undo_window_s:
            raise PolicyError("undo window has passed")
        self._handlers[req.action_class].undo(rec.body.get("undo") or {"dir": "", "files": []})
        rec.body.update({"status": "undone", "undone_at": self.clock()})
        self.store.update(rid, rec.body)
        self._queue_event(req.action_class, "action_undone", req.confidence_permille)
        self.audit.append("action_undone", record_id=rid, action_class=req.action_class)
        return Decision("executed", rid, "undone")

    def flag_incident(self, rid: str) -> int:
        rec = self.store.get(rid)
        if rec.kind != "action":
            raise PolicyError("incidents are flagged on actions")
        req = ActionRequest.from_json(rec.body["request"])
        event_id = self._queue_event(req.action_class, "incident", req.confidence_permille)
        cap = self.state.demote_local(req.action_class, event_id)
        rec.body["incident"] = True
        self.store.update(rid, rec.body)
        self.audit.append("incident_flagged", record_id=rid, action_class=req.action_class)
        return cap

    # ledger outbox ----------------------------------------------------------------------

    def outbox(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = self.store.kv_get("outbox", [])
        return out

    def ack_outbox(self, event_ids: list[str]) -> None:
        ids = set(event_ids)
        self.store.kv_set("outbox", [e for e in self.outbox() if e["event_id"] not in ids])
        self.state.mark_delivered(event_ids)


__all__ = ["ActionGateway", "RibosomeError", "in_envelope"]
