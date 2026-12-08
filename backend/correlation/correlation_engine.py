"""Correlation engine for simple incident creation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Optional

from .models import CorrelationSignal, Incident


@dataclass(frozen=True)
class CorrelationConfig:
    correlation_window_minutes: int = 30


class CorrelationEngine:
    """Merge detection alerts and baseline deviations into incidents.

    Strategy (kept intentionally simple for a college prototype):
    - Each signal has `matched_event_ids` and an `evaluated_at` timestamp.
    - Signals are merged into the same incident when:
      * their timestamps are within `correlation_window_minutes`, AND
      * they overlap on evidence event IDs.
    - Incident timeline is built from the union of evidence event IDs.
    """

    def __init__(self, config: CorrelationConfig | None = None) -> None:
        self.config = config or CorrelationConfig()

    def correlate(
        self,
        signals: Iterable[CorrelationSignal],
        normalized_events: Iterable[dict[str, Any]],
        now: datetime | None = None,
    ) -> list[Incident]:
        event_by_id: Dict[str, dict[str, Any]] = {
            str(e.get("event_id")): e for e in normalized_events if e.get("event_id") is not None
        }

        signals_list = sorted(list(signals), key=lambda s: _parse_iso(s.evaluated_at) or datetime.min.replace(tzinfo=timezone.utc))
        incidents: list[Incident] = []

        for signal in signals_list:
            signal_time = _parse_iso(signal.evaluated_at) or (now or datetime.now(timezone.utc))
            matches = self._find_incidents_for_signal(incidents, signal, signal_time)
            if not matches:
                incident = self._new_incident(signal, event_by_id, created_at=now)
                incidents.append(incident)
            else:
                primary = matches[0]
                primary.signals.append(signal)
                merged_evidence = list(primary.evidence_event_ids) + list(signal.matched_event_ids)
                for other in matches[1:]:
                    primary.signals.extend(other.signals)
                    merged_evidence.extend(other.evidence_event_ids)
                    primary.severity = _max_severity(primary.severity, other.severity)
                    incidents.remove(other)
                primary.evidence_event_ids = _unique(merged_evidence)
                primary.updated_at = (now or datetime.now(timezone.utc)).isoformat()
                primary.timeline = _build_timeline(primary.evidence_event_ids, event_by_id)
                primary.severity = _max_severity(primary.severity, signal.severity)

        return incidents

    def _find_incidents_for_signal(
        self,
        incidents: list[Incident],
        signal: CorrelationSignal,
        signal_time: datetime,
    ) -> list[Incident]:
        matched: list[Incident] = []
        signal_events = set(signal.matched_event_ids)
        if not signal_events:
            return matched
        for incident in incidents:
            incident_time = _parse_iso(incident.updated_at) or _parse_iso(incident.created_at) or signal_time
            within_window = abs((signal_time - incident_time).total_seconds()) <= self.config.correlation_window_minutes * 60
            if not within_window:
                continue
            if set(incident.evidence_event_ids).intersection(signal_events):
                matched.append(incident)
        return matched

    def _new_incident(
        self,
        signal: CorrelationSignal,
        event_by_id: Dict[str, dict[str, Any]],
        created_at: datetime | None,
    ) -> Incident:
        ts = (created_at or datetime.now(timezone.utc)).isoformat()
        evidence = list(signal.matched_event_ids)
        timeline = _build_timeline(evidence, event_by_id)
        return Incident(
            title=signal.title,
            severity=signal.severity,
            created_at=ts,
            updated_at=ts,
            signals=[signal],
            evidence_event_ids=evidence,
            timeline=timeline,
        )


def _build_timeline(event_ids: list[str], event_by_id: Dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    timeline = []
    for event_id in _unique(event_ids):
        raw = event_by_id.get(event_id)
        if not raw:
            continue
        timeline.append(
            {
                "event_id": event_id,
                "timestamp": raw.get("timestamp"),
                "event_type": raw.get("event_type"),
                "action": raw.get("action"),
                "status": raw.get("status"),
                "username": raw.get("username"),
                "source_ip": raw.get("source_ip"),
                "hostname": raw.get("hostname"),
                "process_name": raw.get("process_name"),
                "file_name": raw.get("file_name"),
            }
        )
    timeline.sort(key=lambda x: _parse_iso(x.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc))
    return timeline


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _parse_iso(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(a: str, b: str) -> str:
    a_norm = str(a or "medium").lower()
    b_norm = str(b or "medium").lower()
    return a if _SEVERITY_ORDER.get(a_norm, 2) >= _SEVERITY_ORDER.get(b_norm, 2) else b
