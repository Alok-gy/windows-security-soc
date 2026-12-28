"""Data models for correlation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


VALID_STATUSES = ("open", "in_review", "closed")
VALID_CLASSIFICATIONS = ("pending", "true_positive", "false_positive")


def _normalize_status(value: str | None) -> str:
    if not value:
        return "open"
    v = str(value).strip().lower()
    if v not in VALID_STATUSES:
        return "open"
    return v


def _normalize_classification(value: str | None) -> str:
    if not value:
        return "pending"
    v = str(value).strip().lower()
    if v not in VALID_CLASSIFICATIONS:
        return "pending"
    return v


@dataclass(frozen=True)
class CorrelationSignal:
    """A single suspicious signal to correlate."""

    signal_type: str  # "detection" | "baseline" | "ml_anomaly" | "integrity" | "health"
    severity: str
    title: str
    evaluated_at: str  # ISO
    matched_event_ids: list[str]
    raw: dict[str, Any]


@dataclass
class Incident:
    """Correlated incident containing multiple evidence signals."""

    title: str
    severity: str
    created_at: str
    updated_at: str
    signals: list[CorrelationSignal]
    evidence_event_ids: list[str]
    timeline: list[dict[str, Any]]
    status: str = "open"  # open, in_review, closed
    analyst_comment: str = ""
    classification: str = "pending"
    classification_reason: str = ""
    classification_updated_at: str | None = None
    id: int | None = None
    correlation_reasons: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", _normalize_status(self.status))
        object.__setattr__(self, "classification", _normalize_classification(self.classification))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "status": self.status,
            "analyst_comment": self.analyst_comment,
            "classification": self.classification,
            "classification_reason": self.classification_reason,
            "classification_updated_at": self.classification_updated_at,
            "correlation_reasons": list(self.correlation_reasons),
            "signals": [
                {
                    "signal_type": s.signal_type,
                    "severity": s.severity,
                    "title": s.title,
                    "evaluated_at": s.evaluated_at,
                    "matched_event_ids": s.matched_event_ids,
                }
                for s in self.signals
            ],
            "evidence_event_ids": self.evidence_event_ids,
            "timeline": self.timeline,
        }
