"""Risk scoring engine.

This phase intentionally uses a simple deterministic scoring model suited
for a college prototype.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

from backend.correlation.models import Incident

from .models import RiskScore, ScoredIncident


_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SEVERITY_RISK_BANDS: dict[str, tuple[int, int]] = {
    "low": (10, 39),
    "medium": (40, 69),
    "high": (70, 84),
    "critical": (85, 100),
}


def _severity_value(severity: str | None) -> int:
    if not severity:
        return 2
    return _SEVERITY_ORDER.get(str(severity).strip().lower(), 2)


@dataclass(frozen=True)
class RiskScoringConfig:
    detection_weight: float = 25.0
    baseline_weight: float = 15.0
    ml_weight: float = 20.0
    evidence_weight_per_event: float = 3.0
    severity_weight_multiplier: float = 10.0

    medium_threshold: float = 40.0
    high_threshold: float = 70.0
    critical_threshold: float = 85.0


class RiskScoringEngine:
    def __init__(self, config: RiskScoringConfig | None = None) -> None:
        self.config = config or RiskScoringConfig()

    def score_incident(
        self,
        incident: Incident,
        incident_id: int | None = None,
        *,
        randomize_by_severity: bool = False,
    ) -> ScoredIncident:
        detection_signals = [s for s in incident.signals if s.signal_type == "detection"]
        baseline_signals = [s for s in incident.signals if s.signal_type == "baseline"]
        ml_signals = [s for s in incident.signals if s.signal_type == "ml_anomaly"]

        detection_factor = self.config.detection_weight * len(detection_signals)
        baseline_factor = self.config.baseline_weight * len(baseline_signals)
        ml_factor = self.config.ml_weight * len(ml_signals)

        evidence_events = incident.evidence_event_ids or []
        evidence_factor = self.config.evidence_weight_per_event * len(evidence_events)

        severity_factor = _severity_value(incident.severity) * self.config.severity_weight_multiplier

        factors: list[dict[str, Any]] = [
            {"type": "detection_signals", "value": len(detection_signals), "contribution": detection_factor},
            {"type": "baseline_signals", "value": len(baseline_signals), "contribution": baseline_factor},
            {"type": "evidence_events", "value": len(evidence_events), "contribution": evidence_factor},
            {"type": "incident_severity_hint", "value": incident.severity, "contribution": severity_factor},
        ]
        if ml_signals:
            factors.append({"type": "ml_anomaly_signals", "value": len(ml_signals), "contribution": ml_factor})

        if randomize_by_severity:
            sev_key = str(incident.severity or "medium").strip().lower()
            if sev_key not in SEVERITY_RISK_BANDS:
                sev_key = "medium"
            low_bound, high_bound = SEVERITY_RISK_BANDS[sev_key]
            score = float(random.randint(low_bound, high_bound))
            factors.append(
                {
                    "type": "severity_risk_band",
                    "value": f"{sev_key} ({low_bound}-{high_bound})",
                    "contribution": score,
                }
            )
        else:
            raw_score = detection_factor + baseline_factor + ml_factor + evidence_factor + severity_factor
            score = min(100.0, round(raw_score, 2))

        if score < self.config.medium_threshold:
            level = "low"
        elif score < self.config.high_threshold:
            level = "medium"
        elif score < max(self.config.critical_threshold, self.config.high_threshold):
            level = "high"
        else:
            level = "critical"

        risk = RiskScore(score=round(score, 2), level=level, factors=factors)
        return ScoredIncident(
            incident_id=incident_id,
            incident_title=incident.title,
            severity_hint=incident.severity,
            risk=risk,
        )
