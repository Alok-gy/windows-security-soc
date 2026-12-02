"""Data models and validation for simple detection rules."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from typing import Any

OPERATORS = {
    "greater_than",
    "less_than",
    "equal_to",
    "contains",
    "starts_with",
    "ends_with",
    "exists",
}
SEVERITIES = {"low", "medium", "high", "critical"}
LOGIC_OPERATORS = {"AND", "OR"}

_OPERATOR_ALIASES = {
    ">": "greater_than",
    "greater than": "greater_than",
    "greater_than": "greater_than",
    "<": "less_than",
    "less than": "less_than",
    "less_than": "less_than",
    "=": "equal_to",
    "equal": "equal_to",
    "equal to": "equal_to",
    "equal_to": "equal_to",
    "contains": "contains",
    "starts with": "starts_with",
    "starts_with": "starts_with",
    "ends with": "ends_with",
    "ends_with": "ends_with",
    "exists": "exists",
}
_FIELD_ALIASES = {
    "failed login count": "failed_login_count",
    "failed_login_count": "failed_login_count",
    "process name": "process_name",
    "process_name": "process_name",
    "event type": "event_type",
    "username": "username",
    "source ip": "source_ip",
    "source_ip": "source_ip",
    "action": "action",
    "status": "status",
    "hostname": "hostname",
    "file name": "file_name",
    "file_name": "file_name",
    "domain": "domain",
    "url": "url",
}


class RuleValidationError(ValueError):
    """Raised when a rule cannot be safely evaluated or stored."""


def normalize_operator(value: str) -> str:
    normalized = str(value).strip().lower().replace("-", " ")
    result = _OPERATOR_ALIASES.get(normalized)
    if result is None:
        raise RuleValidationError(f"Unsupported operator: {value}")
    return result


def normalize_field(value: str) -> str:
    normalized = str(value).strip().lower().replace("-", " ")
    return _FIELD_ALIASES.get(normalized, normalized.replace(" ", "_"))


@dataclass(frozen=True)
class RuleCondition:
    """One field/operator/value condition within a detection rule."""

    field: str
    operator: str
    value: Any = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "field", normalize_field(self.field))
        object.__setattr__(self, "operator", normalize_operator(self.operator))

    def validate(self) -> None:
        if not self.field:
            raise RuleValidationError("Condition field is required")
        if self.operator != "exists" and self.value in (None, ""):
            raise RuleValidationError(f"A value is required for {self.operator}")

    def to_dict(self) -> dict[str, Any]:
        return {"field": self.field, "operator": self.operator, "value": self.value}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RuleCondition":
        if not isinstance(data, dict):
            raise RuleValidationError("Each condition must be an object")
        condition = cls(
            field=data.get("field", ""),
            operator=data.get("operator", ""),
            value=data.get("value"),
        )
        condition.validate()
        return condition


@dataclass
class DetectionRule:
    """A simple GUI-configurable rule evaluated over a time window."""

    name: str
    event_type: str = "Any"
    field: str = "action"
    operator: str = "equal_to"
    value: Any = None
    time_window_minutes: int = 10
    severity: str = "medium"
    enabled: bool = True
    logic: str = "AND"
    conditions: list[RuleCondition] = dataclass_field(default_factory=list)
    rule_id: int | None = None

    def __post_init__(self) -> None:
        self.name = str(self.name).strip()
        self.event_type = str(self.event_type or "Any").strip()
        self.severity = str(self.severity).strip().lower()
        self.logic = str(self.logic or "AND").strip().upper()
        self.field = normalize_field(self.field)
        self.operator = normalize_operator(self.operator)
        if not self.conditions:
            self.conditions = [RuleCondition(self.field, self.operator, self.value)]
        else:
            self.conditions = [
                condition if isinstance(condition, RuleCondition) else RuleCondition.from_dict(condition)
                for condition in self.conditions
            ]
        self.validate()

    def validate(self) -> None:
        if not self.name:
            raise RuleValidationError("Rule name is required")
        if len(self.name) > 120:
            raise RuleValidationError("Rule name must be 120 characters or fewer")
        if self.time_window_minutes < 1 or self.time_window_minutes > 1440:
            raise RuleValidationError("Time window must be between 1 and 1440 minutes")
        if self.severity not in SEVERITIES:
            raise RuleValidationError(f"Unsupported severity: {self.severity}")
        if self.logic not in LOGIC_OPERATORS:
            raise RuleValidationError("Logic must be AND or OR")
        if not self.conditions:
            raise RuleValidationError("At least one condition is required")
        for condition in self.conditions:
            condition.validate()

    def to_dict(self) -> dict[str, Any]:
        primary = self.conditions[0]
        return {
            "id": self.rule_id,
            "name": self.name,
            "event_type": self.event_type,
            "field": primary.field,
            "operator": primary.operator,
            "value": primary.value,
            "time_window_minutes": self.time_window_minutes,
            "severity": self.severity,
            "enabled": self.enabled,
            "logic": self.logic,
            "conditions": [condition.to_dict() for condition in self.conditions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DetectionRule":
        if not isinstance(data, dict):
            raise RuleValidationError("Rule payload must be an object")
        conditions_data = data.get("conditions")
        conditions = []
        if conditions_data is not None:
            if not isinstance(conditions_data, list):
                raise RuleValidationError("conditions must be a list")
            conditions = [RuleCondition.from_dict(item) for item in conditions_data]
        rule = cls(
            name=data.get("name", ""),
            event_type=data.get("event_type", "Any"),
            field=data.get("field", "action"),
            operator=data.get("operator", "equal_to"),
            value=data.get("value"),
            time_window_minutes=int(data.get("time_window_minutes", 10)),
            severity=data.get("severity", "medium"),
            enabled=bool(data.get("enabled", True)),
            logic=data.get("logic", "AND"),
            conditions=conditions,
            rule_id=data.get("id", data.get("rule_id")),
        )
        return rule
