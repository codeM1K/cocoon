"""Types shared by the planner and the action gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from ribosome.crypto import digest
from ribosome.provenance import PV

Mode = Literal["report", "propose", "execute"]


@dataclass
class ActionRequest:
    action_class: str
    mode: Mode
    params: dict[str, PV]
    confidence_permille: int
    expected_effect: str
    metric_key: str
    metric_baseline: int
    evidence: list[str] = field(default_factory=list)
    dedupe_key: str = ""

    def param_values(self) -> dict[str, Any]:
        return {k: v.value for k, v in sorted(self.params.items())}

    def params_digest(self) -> str:
        return digest(self.param_values())

    def to_json(self) -> dict[str, Any]:
        return {
            "action_class": self.action_class, "mode": self.mode,
            "params": {k: v.to_json() for k, v in self.params.items()},
            "confidence_permille": self.confidence_permille,
            "expected_effect": self.expected_effect, "metric_key": self.metric_key,
            "metric_baseline": self.metric_baseline, "evidence": list(self.evidence),
            "dedupe_key": self.dedupe_key,
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> ActionRequest:
        return cls(
            action_class=d["action_class"], mode=d["mode"],
            params={k: PV.from_json(v) for k, v in d["params"].items()},
            confidence_permille=int(d["confidence_permille"]),
            expected_effect=d["expected_effect"], metric_key=d["metric_key"],
            metric_baseline=int(d["metric_baseline"]), evidence=list(d.get("evidence", [])),
            dedupe_key=d.get("dedupe_key", ""),
        )


@dataclass
class Decision:
    status: Literal["reported", "proposed", "pending_approval", "executed", "failed", "rejected"]
    record_id: str = ""
    reason: str = ""
