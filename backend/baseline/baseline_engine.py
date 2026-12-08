"""Threshold-based behavioral baseline evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from typing import Any, Iterable

from .models import BaselineRule


@dataclass(frozen=True)
class BaselineDeviation:
    """A behavioral baseline that has been exceeded."""

    baseline_id: int | None
    baseline_name: str
    baseline_type: str
    severity: str
    actual_value: float
    expected_summary: str
    reason: str
    matched_event_ids: list[str]
    evaluated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "baseline_name": self.baseline_name,
            "baseline_type": self.baseline_type,
            "severity": self.severity,
            "actual_value": self.actual_value,
            "expected_summary": self.expected_summary,
            "reason": self.reason,
            "matched_event_ids": self.matched_event_ids,
            "evaluated_at": self.evaluated_at,
        }


class BaselineEngine:
    """Compare current event activity with configured numeric baselines."""

    def evaluate(
        self,
        rule: BaselineRule,
        events: Iterable[dict[str, Any]],
        now: datetime | None = None,
    ) -> BaselineDeviation | None:
        if not rule.enabled:
            return None
        rule.validate()
        event_list = list(events)
        evaluation_time = (_parse_timestamp(now) if now else None) or _latest_timestamp(event_list) or datetime.now(timezone.utc)
        window_start = evaluation_time - timedelta(minutes=rule.window_minutes)
        candidates = [
            event for event in event_list
            if _in_window(event, window_start, evaluation_time)
            and _matches_username(event, rule.username)
            and _matches_event_type(event, rule.event_type)
        ]
        actual_value, matching_events = self._metric(rule, candidates)
        if rule.baseline_type == "login_hours" and not matching_events:
            return None
        if not _is_deviation(actual_value, rule):
            return None
        expected_summary = _expected_summary(rule)
        return BaselineDeviation(
            baseline_id=rule.baseline_id,
            baseline_name=rule.name,
            baseline_type=rule.baseline_type,
            severity=rule.severity,
            actual_value=actual_value,
            expected_summary=expected_summary,
            reason=f"Behavioral deviation: actual={actual_value:g}; {expected_summary}",
            matched_event_ids=_event_ids(matching_events),
            evaluated_at=evaluation_time.isoformat(),
        )

    def evaluate_rules(
        self,
        rules: Iterable[BaselineRule],
        events: Iterable[dict[str, Any]],
        now: datetime | None = None,
    ) -> list[BaselineDeviation]:
        event_list = list(events)
        deviations = []
        for rule in rules:
            deviation = self.evaluate(rule, event_list, now=now)
            if deviation is not None:
                deviations.append(deviation)
        return deviations

    @staticmethod
    def _metric(rule: BaselineRule, candidates: list[dict[str, Any]]) -> tuple[float, list[dict[str, Any]]]:
        if rule.baseline_type == "failed_login_count":
            matches = [
                event for event in candidates
                if str(event.get("action") or "").lower() == "login_failed"
                or (str(event.get("status") or "").lower() == "failed" and not event.get("action"))
            ]
            return float(len(matches)), matches
        if rule.baseline_type == "process_count":
            matches = [
                event for event in candidates
                if str(event.get("action") or "").lower() == "process_created"
                or event.get("process_name")
            ]
            return float(len(matches)), matches
        if rule.baseline_type == "executable_activity":
            matches = [event for event in candidates if _is_executable_event(event)]
            return float(len(matches)), matches
        if rule.baseline_type == "login_hours":
            matches = [event for event in candidates if not _inside_login_hours(event, rule.start_time, rule.end_time)]
            return float(len(matches)), matches
        security_relevant = [
            event for event in candidates
            if str(event.get("status") or "").lower() != "info"
            or event.get("source_ip")
            or event.get("process_name")
            or event.get("file_name")
        ]
        return float(len(security_relevant)), security_relevant


def _is_deviation(actual: float, rule: BaselineRule) -> bool:
    if rule.alert_threshold is not None and actual > rule.alert_threshold:
        return True
    if rule.normal_min is not None and actual < rule.normal_min:
        return True
    if rule.normal_max is not None and actual > rule.normal_max:
        return True
    return False


def _expected_summary(rule: BaselineRule) -> str:
    parts = []
    if rule.normal_min is not None or rule.normal_max is not None:
        lower = f"{rule.normal_min:g}" if rule.normal_min is not None else "-inf"
        upper = f"{rule.normal_max:g}" if rule.normal_max is not None else "inf"
        parts.append(f"normal range {lower} to {upper}")
    if rule.alert_threshold is not None:
        parts.append(f"alert above {rule.alert_threshold:g}")
    if rule.baseline_type == "login_hours":
        parts.append(f"login hours {rule.start_time}-{rule.end_time}")
    return "; ".join(parts)


def _is_executable_event(event: dict[str, Any]) -> bool:
    action = str(event.get("action") or "").lower()
    if action in {"executable_activity", "executable_download", "file_created"}:
        return True
    file_name = str(event.get("file_name") or "").lower()
    return file_name.endswith((".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs"))


def _inside_login_hours(event: dict[str, Any], start_text: str | None, end_text: str | None) -> bool:
    timestamp = _parse_timestamp(event.get("timestamp"))
    if timestamp is None or start_text is None or end_text is None:
        return False
    start = time.fromisoformat(start_text)
    end = time.fromisoformat(end_text)
    current = timestamp.timetz().replace(tzinfo=None)
    if start <= end:
        return start <= current <= end
    return current >= start or current <= end


def _matches_username(event: dict[str, Any], username: str | None) -> bool:
    return username is None or str(event.get("username") or "").casefold() == username.casefold()


def _matches_event_type(event: dict[str, Any], expected: str) -> bool:
    expected_value = str(expected or "Any").strip().lower()
    if expected_value in {"", "any", "all", "*"}:
        return True
    action = str(event.get("action") or "").lower()
    event_type = str(event.get("event_type") or event.get("channel") or "").lower()
    if expected_value in {"authentication", "auth"}:
        return action in {"login_failed", "login_success"} or event_type in {"authentication", "auth"}
    if expected_value in {"process", "processes"}:
        return action == "process_created" or bool(event.get("process_name")) or event_type == "process"
    return event_type == expected_value


def _event_ids(events: Iterable[dict[str, Any]]) -> list[str]:
    return [
        str(event.get("event_id") or event.get("record_number"))
        for event in events
        if event.get("event_id") is not None or event.get("record_number") is not None
    ]


def _parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        timestamp = value
    else:
        try:
            timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _latest_timestamp(events: Iterable[dict[str, Any]]) -> datetime | None:
    timestamps = [_parse_timestamp(event.get("timestamp")) for event in events]
    valid = [timestamp for timestamp in timestamps if timestamp is not None]
    return max(valid) if valid else None


def _in_window(event: dict[str, Any], start: datetime, end: datetime) -> bool:
    timestamp = _parse_timestamp(event.get("timestamp"))
    return timestamp is not None and start <= timestamp <= end


