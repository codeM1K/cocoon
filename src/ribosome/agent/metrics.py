"""Metrics and outcome evaluation for accepted proposals (MEA-4)."""

from __future__ import annotations

from ribosome.agent.reader import LocalFact
from ribosome.agent.store import LocalStore
from ribosome.clock import DAY

WEEK = 7 * DAY
REVIEW_AFTER_S = 7 * DAY


def metric_value(key: str, facts: list[LocalFact], dir_stats: dict[str, dict[str, int]],
                 now: int) -> int | None:
    recent = [f for f in facts if now - f.observed_at <= WEEK]
    if key == "deploy_commits_per_week":
        return sum(1 for f in recent if f.kind == "commit" and f.value("category") == "deploy")
    if key == "workflow_errors_per_week":
        return sum(1 for f in recent if f.kind == "log_event" and f.value("category") == "error"
                   and f.value("workflow"))
    if key == "managed_dir_old_bytes":
        return sum(int(s.get("old_bytes", 0)) for s in dir_stats.values())
    return None


def evaluate_outcomes(store: LocalStore, facts: list[LocalFact],
                      dir_stats: dict[str, dict[str, int]], now: int,
                      review_after_s: int = REVIEW_AFTER_S) -> int:
    """Record an outcome for each accepted proposal past its review time. Returns the count."""
    made = 0
    for rec in store.records("proposal"):
        b = rec.body
        if b.get("status") != "accepted" or b.get("outcome_id"):
            continue
        if now - int(b.get("decided_at", now)) < review_after_s:
            continue
        req = b["request"]
        observed = metric_value(req["metric_key"], facts, dir_stats, now)
        if observed is None:
            b["outcome_id"] = "none"
            store.update(rec.id, b)
            continue
        baseline = int(req["metric_baseline"])
        oid = store.put("outcome", {
            "proposal_id": rec.id, "metric_key": req["metric_key"], "baseline": baseline,
            "observed": observed, "delta": observed - baseline, "evaluated_at": now,
            "expected_effect": req["expected_effect"]}, expires_at=rec.expires_at)
        b["outcome_id"] = oid
        store.update(rec.id, b)
        made += 1
    return made
