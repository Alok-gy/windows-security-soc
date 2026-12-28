"""Correlation engine supporting event-ID overlap, entity linking, and persistent incidents."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable

from .models import CorrelationSignal, Incident

_IGNORED_USERNAMES = {"", "-", "system", "local service", "network service", "n/a", "unknown"}


@dataclass(frozen=True)
class CorrelationConfig:
    correlation_window_minutes: int = 30


class CorrelationEngine:
    """Merge related signals into incidents using evidence overlap and entity keys.

    A signal merges into an incident within ``correlation_window_minutes`` when:
      * ``matched_event_ids`` overlap, OR
      * they share a high-confidence entity key from the underlying events:
        - ``source_ip`` (non-empty, non-loopback, non-unspecified)
        - ``username`` (non-empty, non-system)
        - ``hostname`` + ``process_name`` (or ``pid``) when both are present.

    Every correlation decision records auditable reasons on ``incident.correlation_reasons``.
    """

    def __init__(self, config: CorrelationConfig | None = None) -> None:
        self.config = config or CorrelationConfig()

    def correlate(
        self,
        signals: Iterable[CorrelationSignal],
        normalized_events: Iterable[dict[str, Any]],
        now: datetime | None = None,
        existing_incidents: Iterable[Incident] | None = None,
    ) -> list[Incident]:
        event_by_id: Dict[str, dict[str, Any]] = {
            str(e.get("event_id")): e for e in normalized_events if e.get("event_id") is not None
        }

        signals_list = sorted(
            list(signals),
            key=lambda s: _parse_iso(s.evaluated_at) or datetime.min.replace(tzinfo=timezone.utc),
        )

        # Seed active/open persisted incidents if caller provided them; track only touched ones for return.
        incidents: list[Incident] = list(existing_incidents) if existing_incidents else []
        touched: set[int] = set()

        for signal in signals_list:
            signal_time = _parse_iso(signal.evaluated_at) or (now or datetime.now(timezone.utc))
            # Index timeline rows from existing incidents so entity lookups work across batches.
            for inc in incidents:
                for row in inc.timeline:
                    eid = row.get("event_id")
                    if eid is not None and str(eid) not in event_by_id:
                        event_by_id[str(eid)] = row

            match_pairs = self._find_incidents_for_signal(incidents, signal, signal_time, event_by_id)
            if not match_pairs:
                incident = self._new_incident(signal, event_by_id, created_at=now)
                incidents.append(incident)
                touched.add(id(incident))
            else:
                primary, primary_reasons = match_pairs[0]
                primary.signals.append(signal)
                merged_evidence = list(primary.evidence_event_ids) + list(signal.matched_event_ids)
                merged_reasons = list(primary.correlation_reasons) + list(primary_reasons)
                for other, other_reasons in match_pairs[1:]:
                    primary.signals.extend(other.signals)
                    merged_evidence.extend(other.evidence_event_ids)
                    merged_reasons.extend(other.correlation_reasons)
                    merged_reasons.extend(other_reasons)
                    primary.severity = _max_severity(primary.severity, other.severity)
                    if other in incidents:
                        incidents.remove(other)
                    touched.discard(id(other))
                primary.evidence_event_ids = _unique(merged_evidence)
                primary.correlation_reasons = _unique(merged_reasons)
                primary.updated_at = (now or datetime.now(timezone.utc)).isoformat()
                primary.timeline = _build_timeline(primary.evidence_event_ids, event_by_id)
                primary.severity = _max_severity(primary.severity, signal.severity)
                touched.add(id(primary))

        if existing_incidents is None:
            return incidents
        return [inc for inc in incidents if id(inc) in touched]

    def _find_incidents_for_signal(
        self,
        incidents: list[Incident],
        signal: CorrelationSignal,
        signal_time: datetime,
        event_by_id: Dict[str, dict[str, Any]] | None = None,
    ) -> list[tuple[Incident, list[str]]]:
        matched: list[tuple[Incident, list[str]]] = []
        signal_events = set(str(eid) for eid in (signal.matched_event_ids or []))
        sig_entities = _extract_entities_from_ids(signal_events, event_by_id or {})

        for incident in incidents:
            if incident.status == "closed":
                continue
            incident_time = _parse_iso(incident.updated_at) or _parse_iso(incident.created_at) or signal_time
            within_window = abs((signal_time - incident_time).total_seconds()) <= self.config.correlation_window_minutes * 60
            if not within_window:
                continue

            reasons: list[str] = []
            inc_events = set(str(eid) for eid in (incident.evidence_event_ids or []))
            if signal_events and inc_events.intersection(signal_events):
                reasons.append("matched_event_ids")

            inc_entities = _extract_entities_from_incident(incident, event_by_id or {})
            shared_ips = sorted(sig_entities["source_ips"] & inc_entities["source_ips"])
            shared_users = sorted(sig_entities["usernames"] & inc_entities["usernames"])
            shared_hp = sorted(sig_entities["host_processes"] & inc_entities["host_processes"])

            for ip in shared_ips:
                reasons.append(f"shared_source_ip:{ip}")
            for user in shared_users:
                reasons.append(f"shared_username:{user}")
            for hp in shared_hp:
                reasons.append(f"shared_host_process:{hp}")

            if reasons:
                matched.append((incident, reasons))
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
            correlation_reasons=[],
        )


def _is_valid_entity_ip(value: Any) -> str | None:
    text = str(value or "").strip()
    if not text or text == "-":
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if addr.is_loopback or addr.is_unspecified:
        return None
    return str(addr)


def _extract_entities_from_rows(rows: Iterable[dict[str, Any]]) -> dict[str, set[str]]:
    source_ips: set[str] = set()
    usernames: set[str] = set()
    host_processes: set[str] = set()
    for row in rows:
        ip = _is_valid_entity_ip(row.get("source_ip"))
        if ip:
            source_ips.add(ip)
        user = str(row.get("username") or "").strip().lower()
        if user and user not in _IGNORED_USERNAMES:
            usernames.add(user)
        host = str(row.get("hostname") or "").strip().lower()
        proc = str(row.get("process_name") or "").strip().lower()
        meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
        pid = meta.get("pid") or row.get("pid")
        if host and proc:
            host_processes.add(f"{host}:{proc}")
        elif host and pid:
            host_processes.add(f"{host}:pid={pid}")
    return {"source_ips": source_ips, "usernames": usernames, "host_processes": host_processes}


def _extract_entities_from_ids(event_ids: Iterable[str], event_by_id: Dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    rows = [event_by_id[eid] for eid in event_ids if eid in event_by_id]
    return _extract_entities_from_rows(rows)


def _extract_entities_from_incident(incident: Incident, event_by_id: Dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    rows = list(incident.timeline or [])
    for eid in incident.evidence_event_ids or []:
        ev = event_by_id.get(str(eid))
        if ev is not None:
            rows.append(ev)
    return _extract_entities_from_rows(rows)


def _build_timeline(event_ids: list[str], event_by_id: Dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    timeline = []
    for event_id in _unique([str(e) for e in event_ids]):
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
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(a: str, b: str) -> str:
    a_norm = str(a or "medium").lower()
    b_norm = str(b or "medium").lower()
    return a if _SEVERITY_ORDER.get(a_norm, 2) >= _SEVERITY_ORDER.get(b_norm, 2) else b
