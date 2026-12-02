"""Evaluation engine for simple time-window detection rules."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .models import DetectionRule, RuleCondition, RuleValidationError, normalize_field


@dataclass(frozen=True)
class DetectionAlert:
    """A rule match suitable for storage or dashboard display."""

    rule_id: int | None
    rule_name: str
    severity: str
    reason: str
    matched_event_ids: list[str]
    evaluated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "reason": self.reason,
            "matched_event_ids": self.matched_event_ids,
            "evaluated_at": self.evaluated_at,
        }


class DetectionEngine:
    """Evaluate rules against normalized or simulator event dictionaries."""

    def evaluate(
        self,
        rule: DetectionRule,
        events: Iterable[dict[str, Any]],
        now: datetime | None = None,
    ) -> DetectionAlert | None:
        if not rule.enabled:
            return None
        rule.validate()
        event_list = list(events)
        evaluation_time = (_parse_timestamp(now) if now else None) or self._latest_timestamp(event_list) or datetime.now(timezone.utc)
        window_start = evaluation_time - timedelta(minutes=rule.time_window_minutes)
        candidates = [
            event
            for event in event_list
            if self._in_window(event, window_start, evaluation_time)
            and self._matches_event_type(event, rule.event_type)
        ]

        results = [self._evaluate_condition(condition, candidates) for condition in rule.conditions]
        triggered = all(item[0] for item in results) if rule.logic == "AND" else any(item[0] for item in results)
        if not triggered:
            return None
        matched_ids: list[str] = []
        reasons: list[str] = []
        for condition_triggered, reason, event_ids in results:
            reasons.append(reason)
            for event_id in event_ids:
                if event_id not in matched_ids:
                    matched_ids.append(event_id)
        return DetectionAlert(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            severity=rule.severity,
            reason=f" {rule.logic} ".join(reasons),
            matched_event_ids=matched_ids,
            evaluated_at=evaluation_time.isoformat(),
        )

    def evaluate_rules(
        self,
        rules: Iterable[DetectionRule],
        events: Iterable[dict[str, Any]],
        now: datetime | None = None,
    ) -> list[DetectionAlert]:
        event_list = list(events)
        alerts = []
        for rule in rules:
            alert = self.evaluate(rule, event_list, now=now)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _evaluate_condition(
        self,
        condition: RuleCondition,
        candidates: list[dict[str, Any]],
    ) -> tuple[bool, str, list[str]]:
        field = normalize_field(condition.field)
        if field == "failed_login_count":
            matching_events = [
                event for event in candidates
                if str(event.get("action", "")).lower() == "login_failed"
                or (str(event.get("status", "")).lower() == "failed" and not event.get("action"))
            ]
            actual_value: Any = len(matching_events)
            event_ids = self._event_ids(matching_events)
            triggered = _compare(actual_value, condition.operator, condition.value)
            return triggered, f"{field} {condition.operator} {condition.value!r} (actual={actual_value})", event_ids

        matching_events = []
        for event in candidates:
            actual_value = _field_value(event, field)
            if _compare(actual_value, condition.operator, condition.value):
                matching_events.append(event)
        values = [_field_value(event, field) for event in candidates if _field_value(event, field) is not None]
        triggered = bool(matching_events)
        if condition.operator == "exists":
            triggered = bool(values)
            matching_events = [event for event in candidates if _field_value(event, field) is not None]
        return (
            triggered,
            f"{field} {condition.operator} {condition.value!r} (matches={len(matching_events)})",
            self._event_ids(matching_events),
        )

    @staticmethod
    def _event_ids(events: Iterable[dict[str, Any]]) -> list[str]:
        return [
            str(event.get("event_id") or event.get("record_number"))
            for event in events
            if event.get("event_id") is not None or event.get("record_number") is not None
        ]

    @staticmethod
    def _latest_timestamp(events: Iterable[dict[str, Any]]) -> datetime | None:
        parsed = [_parse_timestamp(event.get("timestamp")) for event in events]
        parsed = [timestamp for timestamp in parsed if timestamp is not None]
        return max(parsed) if parsed else None

    @staticmethod
    def _in_window(event: dict[str, Any], start: datetime, end: datetime) -> bool:
        timestamp = _parse_timestamp(event.get("timestamp"))
        return timestamp is not None and start <= timestamp <= end

    @staticmethod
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
        if expected_value == "system":
            return event_type in {"system", "service"}
        if expected_value == "application":
            return event_type == "application"
        return event_type == expected_value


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


def _field_value(event: dict[str, Any], field: str) -> Any:
    if field.startswith("metadata."):
        current: Any = event.get("metadata", {})
        for part in field.split(".")[1:]:
            if not isinstance(current, dict):
                return None
            current = current.get(part)
        return current
    return event.get(field)


def _compare(actual: Any, operator: str, expected: Any) -> bool:
    if operator == "exists":
        return actual is not None and actual != ""
    if actual is None:
        return False
    if operator in {"greater_than", "less_than"}:
        try:
            actual_number = float(actual)
            expected_number = float(expected)
        except (TypeError, ValueError):
            raise RuleValidationError(f"{operator} requires numeric values")
        return actual_number > expected_number if operator == "greater_than" else actual_number < expected_number
    if operator == "equal_to":
        if isinstance(actual, bool) or isinstance(expected, bool):
            return str(actual).lower() == str(expected).lower()
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return str(actual).casefold() == str(expected).casefold()
    actual_text = str(actual).casefold()
    expected_text = str(expected).casefold()
    if operator == "contains":
        return expected_text in actual_text
    if operator == "starts_with":
        return actual_text.startswith(expected_text)
    if operator == "ends_with":
        return actual_text.endswith(expected_text)
    raise RuleValidationError(f"Unsupported operator: {operator}")

