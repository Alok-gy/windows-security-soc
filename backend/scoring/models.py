"""Data models for risk scoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RiskScore:
    score: float
    level: str
    factors: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "level": self.level, "factors": self.factors}


@dataclass
class ScoredIncident:
    incident_id: int | None
    incident_title: str
    severity_hint: str
    risk: RiskScore

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "incident_title": self.incident_title,
            "severity_hint": self.severity_hint,
            "risk": self.risk.to_dict(),
        }
