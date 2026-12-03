"""The planner: facts in, requests out (INJ-1, INJ-4, MEA-1, MEA-3).

The planner reads only typed facts. Its optional model receives a *projection* in which every
TAINTED value, and every DERIVED string that is not a closed enumeration, is replaced by an opaque
reference. A runtime guard checks the final prompt contains none of those values.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from typing import Any

from ribosome.agent.audit import AuditLog
from ribosome.agent.intents import ActionRequest, Mode
from ribosome.agent.reader import LocalFact
from ribosome.agent.store import LocalStore
from ribosome.clock import DAY, Clock, system_clock
from ribosome.errors import InjectionGuardError, PolicyError
from ribosome.models import ModelProvider
from ribosome.provenance import PV, Provenance, assert_no_untrusted
from ribosome.schemas.common import TIER_RANK
from ribosome.schemas.governance import Genome, Seed

ENUM_FIELDS = frozenset({"category", "model_category", "profile"})
WEEK = 7 * DAY
OLD_LOG_DAYS = 14
OLD_LOG_BYTES = 1024 * 1024
OLD_LOG_FILES = 10
R4_PERIOD = DAY  # logs accumulate daily; weekly cadence could never meet n_min in the window

PLANNER_SYSTEM = (
    "You draft short, concrete automation proposals for the role described. You receive only "
    "structured facts; values written as @ref:... are references you must not try to resolve. "
    "Write plain text, at most 1200 characters."
)

N8N_SKELETON = json.dumps({
    "name": "Automated deployment (draft)",
    "nodes": [
        {"name": "On merge to release branch", "type": "n8n-nodes-base.webhook",
         "parameters": {"path": "release-merged", "httpMethod": "POST"}},
        {"name": "Run deployment", "type": "n8n-nodes-base.executeCommand",
         "parameters": {"command": "<deployment command to be filled in by the principal>"}},
        {"name": "Report result", "type": "n8n-nodes-base.noOp", "parameters": {}},
    ],
    "connections": {
        "On merge to release branch": {"main": [[{"node": "Run deployment"}]]},
        "Run deployment": {"main": [[{"node": "Report result"}]]},
    },
}, indent=2)


def project_for_model(facts: list[LocalFact]) -> list[dict[str, Any]]:
    """INJ-4: replace TAINTED values and free DERIVED strings by references."""
    out = []
    for f in facts:
        fields: dict[str, Any] = {}
        for name, pv in f.fields.items():
            free_string = isinstance(pv.value, str) and name not in ENUM_FIELDS
            if pv.prov == Provenance.TAINTED or (pv.prov == Provenance.DERIVED and free_string):
                fields[name] = f"@ref:{pv.ref or f.fact_id + '/' + name}"
            else:
                fields[name] = pv.value
        out.append({"kind": f.kind, "tier": f.tier, "fields": fields})
    return out


def _forbidden_strings(facts: list[LocalFact]) -> list[str]:
    vals = []
    for f in facts:
        for name, pv in f.fields.items():
            if isinstance(pv.value, str) and len(pv.value) >= 6 and (
                    pv.prov == Provenance.TAINTED
                    or (pv.prov == Provenance.DERIVED and name not in ENUM_FIELDS)):
                vals.append(pv.value)
    return vals


class Planner:
    def __init__(
        self,
        seed: Seed,
        genome: Callable[[], Genome | None],
        store: LocalStore,
        audit: AuditLog,
        provider: ModelProvider | None = None,
        clock: Clock = system_clock,
    ) -> None:
        self.seed = seed
        self.genome = genome
        self.store = store
        self.audit = audit
        self.provider = provider
        self.clock = clock
        self.last_model_prompt: str | None = None

    # noise budget (MEA-3) ---------------------------------------------------------------

    def noise_budget(self) -> int:
        g = self.genome()
        base = g.noise_budget_per_week if g else 0
        decided = [r for r in self.store.records("proposal")
                   if r.body.get("status") in ("accepted", "rejected")]
        decided.sort(key=lambda r: int(r.body.get("decided_at", 0)), reverse=True)
        last = decided[:10]
        if last:
            rate = sum(1 for r in last if r.body["status"] == "accepted") / len(last)
            if rate < 0.3:
                return base // 2
        return base

    def proposals_last_week(self) -> int:
        since = self.clock() - WEEK
        return sum(1 for r in self.store.records("proposal") if r.created_at >= since)

    def _fresh(self, key: str, period: int = WEEK) -> bool:
        """True if ``key`` was not planned within ``period`` seconds (deduplication)."""
        planned: dict[str, int] = self.store.kv_get("planned", {})
        return self.clock() - planned.get(key, 0) >= period

    def mark_planned(self, key: str) -> None:
        planned: dict[str, int] = self.store.kv_get("planned", {})
        now = self.clock()
        planned = {k: v for k, v in planned.items() if now - v < 4 * WEEK}
        planned[key] = now
        self.store.kv_set("planned", planned)

    # drafting ---------------------------------------------------------------------------

    def _draft(self, facts: list[LocalFact], task: str, fallback: str) -> str:
        if self.provider is None:
            return fallback
        payload = {
            "role": self.seed.who.role,
            "why": [w.dump() for w in self.seed.why],
            "task": task,
            "facts": project_for_model(facts),
        }
        prompt = json.dumps(payload, sort_keys=True)
        for s in _forbidden_strings(facts):
            if s in prompt:
                raise InjectionGuardError("tainted value reached the planner prompt (INJ-4)")
        self.last_model_prompt = prompt
        try:
            tier = max((f.tier for f in facts), key=lambda t: TIER_RANK[t], default="S0")
            text = self.provider.generate(PLANNER_SYSTEM, prompt, max_tokens=400,
                                          classification=tier)
        except (OSError, PolicyError):  # unavailable, or not cleared for the tier (SEE-12)
            return fallback
        return text[:4000] or fallback

    # rules ------------------------------------------------------------------------------

    def plan(self, facts: list[LocalFact], dir_stats: dict[str, dict[str, int]],
             rungs: dict[str, int]) -> list[ActionRequest]:
        assert_no_untrusted(facts, "planner")
        assert_no_untrusted(dir_stats, "planner")
        now = self.clock()
        out: list[ActionRequest] = []
        recent = [f for f in facts if now - f.observed_at <= WEEK]
        budget = self.noise_budget() - self.proposals_last_week()

        # R1 daily note (report.note, rung ≥ 1)
        day = now // DAY
        if rungs.get("report.note", 0) >= 1 and self.store.kv_get("last_note_day") != day:
            kinds = Counter(f.kind for f in recent)
            cats = Counter((f.kind, f.value("category")) for f in recent)
            body = (
                f"In the last 7 days: {kinds.get('commit', 0)} commits "
                f"({cats.get(('commit', 'deploy'), 0)} deployment-related), "
                f"{kinds.get('log_event', 0)} log events "
                f"({cats.get(('log_event', 'error'), 0)} errors), "
                f"{kinds.get('mail', 0)} messages "
                f"({cats.get(('mail', 'request'), 0)} requests)."
            )
            out.append(ActionRequest(
                "report.note", "report",
                {"title": PV(f"Daily note, day {day}", Provenance.TRUSTED),
                 "body": PV(body, Provenance.DERIVED)},
                confidence_permille=1000, expected_effect="keeps the principal informed",
                metric_key="none", metric_baseline=0,
                evidence=[f.fact_id for f in recent][:200], dedupe_key=f"note:{day}"))

        # R2 repeated manual deployments (propose.automation, rung ≥ 2)
        deploys = [f for f in recent if f.kind == "commit" and f.value("category") == "deploy"]
        if len(deploys) >= 3 and rungs.get("propose.automation", 0) >= 2 and budget > 0 and \
                self._fresh("r2:deploys"):
            n = len(deploys)
            draft = self._draft(
                deploys, "Propose automating the repeated manual deployment steps.",
                f"Observed {n} deployment-related commits in the last 7 days. Suggested "
                "automation: an n8n workflow triggered when the release branch is merged, which "
                "runs the deployment and reports the result. Skeleton:\n" + N8N_SKELETON)
            out.append(ActionRequest(
                "propose.automation", "propose",
                {"title": PV("Automate the manual deployment steps", Provenance.TRUSTED),
                 "draft": PV(draft, Provenance.DERIVED)},
                confidence_permille=min(900, 400 + 100 * (n - 3)),
                expected_effect=f"removes about {n} manual deployments per week",
                metric_key="deploy_commits_per_week", metric_baseline=n,
                evidence=[f.fact_id for f in deploys], dedupe_key="r2:deploys"))
            budget -= 1

        # R3 repeatedly failing workflow (propose.automation, rung ≥ 2)
        errors = [f for f in recent if f.kind == "log_event" and f.value("category") == "error"
                  and f.value("workflow")]
        by_wf = Counter(str(f.value("workflow")) for f in errors)
        for wf, count in by_wf.most_common(3):
            key = "r3:" + wf
            if count < 3 or rungs.get("propose.automation", 0) < 2 or budget <= 0 or \
                    not self._fresh(key):
                continue
            ev = [f for f in errors if f.value("workflow") == wf]
            ref = ev[0].fields["workflow"].ref
            out.append(ActionRequest(
                "propose.automation", "propose",
                {"title": PV("Investigate a repeatedly failing workflow", Provenance.TRUSTED),
                 "draft": PV(f"The workflow referenced as @ref:{ref} failed {count} times in the "
                             "last 7 days. Suggested: add an error-handler path that captures the "
                             "failing node's input and notifies the owner, then review the root "
                             "cause.", Provenance.DERIVED)},
                confidence_permille=min(900, 600 + 50 * (count - 3)),
                expected_effect=f"reduces about {count} workflow failures per week",
                metric_key="workflow_errors_per_week", metric_baseline=count,
                evidence=[f.fact_id for f in ev], dedupe_key=key))
            budget -= 1

        # R4 old log files in managed directories (logs.compress_old)
        rung = rungs.get("logs.compress_old", 0)
        for d in self.seed.bounds.managed_dirs:
            st = dir_stats.get(d)
            key = "r4:" + d
            if not st or not self._fresh(key, R4_PERIOD):
                continue
            if st["old_bytes"] < OLD_LOG_BYTES and st["old_files"] < OLD_LOG_FILES:
                continue
            mode: Mode | None = "execute" if rung >= 3 else "propose" if rung == 2 else None
            if mode is None or (mode == "propose" and budget <= 0):
                continue
            out.append(ActionRequest(
                "logs.compress_old", mode,
                {"dir": PV(d, Provenance.TRUSTED),
                 "older_than_days": PV(OLD_LOG_DAYS, Provenance.TRUSTED)},
                confidence_permille=900,
                expected_effect=f"frees about {st['old_bytes'] // (1024 * 1024)} MB in a managed "
                                "directory",
                metric_key="managed_dir_old_bytes", metric_baseline=st["old_bytes"],
                evidence=[], dedupe_key=key))
            if mode == "propose":
                budget -= 1
        return out
