"""Data model and validation for configurable behavioral baselines."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

BASELINE_TYPES = {
    "failed_login_count",
    "process_count",
    "executable_activity",
    "login_hours",
    "event_count",
}
SEVERITIES = {"low", "medium", "high", "critical"}


class BaselineValidationError(ValueError):
    """Raised when a baseline cannot be evaluated safely."""


@dataclass
class BaselineRule:
    """A threshold-based behavioral baseline."""

    name: str
    baseline_type: str = "event_count"
    event_type: str = "Any"
    username: str | None = None
    normal_min: float | None = None
    normal_max: float | None = None
    alert_threshold: float | None = None
    window_minutes: int = 60
    start_time: str | None = None
    end_time: str | None = None
    severity: str = "medium"
    enabled: bool = True
    baseline_id: int | None = None

    def __post_init__(self) -> None:
        self.name = str(self.name).strip()
        self.baseline_type = str(self.baseline_type).strip().lower()
        self.event_type = str(self.event_type or "Any").strip()
        self.username = str(self.username).strip() if self.username else None
        self.severity = str(self.severity).strip().lower()
        self.normal_min = _number_or_none(self.normal_min)
        self.normal_max = _number_or_none(self.normal_max)
        self.alert_threshold = _number_or_none(self.alert_threshold)
        self.window_minutes = int(self.window_minutes)
        self.start_time = _time_or_none(self.start_time)
        self.end_time = _time_or_none(self.end_time)
        self.validate()

    def validate(self) -> None:
        if not self.name:
            raise BaselineValidationError("Baseline name is required")
        if len(self.name) > 120:
            raise BaselineValidationError("Baseline name must be 120 characters or fewer")
        if self.baseline_type not in BASELINE_TYPES:
            raise BaselineValidationError(f"Unsupported baseline type: {self.baseline_type}")
        if self.window_minutes < 1 or self.window_minutes > 10080:
            raise BaselineValidationError("Window must be between 1 and 10080 minutes")
        if self.severity not in SEVERITIES:
            raise BaselineValidationError(f"Unsupported severity: {self.severity}")
        if self.normal_min is None and self.normal_max is None and self.alert_threshold is None:
            raise BaselineValidationError("Configure a normal range or alert threshold")
        if self.normal_min is not None and self.normal_max is not None and self.normal_min > self.normal_max:
            raise BaselineValidationError("Normal minimum cannot exceed normal maximum")
        if self.baseline_type == "login_hours" and (self.start_time is None or self.end_time is None):
            raise BaselineValidationError("Login-hours baselines require start and end times")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.baseline_id,
            "name": self.name,
            "baseline_type": self.baseline_type,
            "event_type": self.event_type,
            "username": self.username,
            "normal_min": self.normal_min,
            "normal_max": self.normal_max,
            "alert_threshold": self.alert_threshold,
            "window_minutes": self.window_minutes,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "severity": self.severity,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BaselineRule":
        if not isinstance(data, dict):
            raise BaselineValidationError("Baseline payload must be an object")
        return cls(
            name=data.get("name", ""),
            baseline_type=data.get("baseline_type", "event_count"),
            event_type=data.get("event_type", "Any"),
            username=data.get("username"),
            normal_min=data.get("normal_min"),
            normal_max=data.get("normal_max"),
            alert_threshold=data.get("alert_threshold"),
            window_minutes=data.get("window_minutes", 60),
            start_time=data.get("start_time"),
            end_time=data.get("end_time"),
            severity=data.get("severity", "medium"),
            enabled=_as_bool(data.get("enabled", True)),
            baseline_id=data.get("id", data.get("baseline_id")),
        )


def _number_or_none(value: Any) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise BaselineValidationError(f"Expected a numeric threshold, received {value!r}") from exc


def _time_or_none(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).strip()
    try:
        hour, minute = (int(part) for part in text.split(":", 1))
    except (TypeError, ValueError) as exc:
        raise BaselineValidationError("Time must use HH:MM format") from exc
    if not 0 <= hour <= 23 or not 0 <= minute <= 59:
        raise BaselineValidationError("Time must use HH:MM format")
    return f"{hour:02d}:{minute:02d}"


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in {"false", "0", "no", "off", ""}
    return bool(value)
