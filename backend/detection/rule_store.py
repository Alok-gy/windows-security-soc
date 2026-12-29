"""SQLite persistence for detection rules."""

from __future__ import annotations

import json
import sqlite3

from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from typing import Any, Iterator

from .models import DetectionRule, RuleCondition


class DetectionRuleStore:
    """Store and retrieve GUI-created detection rules in SQLite."""

    def __init__(self, db_path: str = "events.db") -> None:
        self.db_path = db_path
        self._initialize_db()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = connect_sqlite(self.db_path)
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize_db(self) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS detection_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    field TEXT NOT NULL,
                    operator TEXT NOT NULL,
                    value TEXT,
                    time_window_minutes INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    logic TEXT NOT NULL DEFAULT 'AND',
                    conditions_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def create(self, rule: DetectionRule) -> DetectionRule:
        rule.validate()
        primary = rule.conditions[0]
        with self._connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO detection_rules
                (name, event_type, field, operator, value, time_window_minutes,
                 severity, enabled, logic, conditions_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule.name,
                    rule.event_type,
                    primary.field,
                    primary.operator,
                    json.dumps(primary.value),
                    rule.time_window_minutes,
                    rule.severity,
                    int(rule.enabled),
                    rule.logic,
                    json.dumps([condition.to_dict() for condition in rule.conditions]),
                ),
            )
            rule.rule_id = int(cursor.lastrowid)
        return rule

    def list(self, enabled_only: bool = False) -> list[DetectionRule]:
        query = "SELECT * FROM detection_rules"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY id DESC"
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(query).fetchall()
        return [self._row_to_rule(row) for row in rows]

    def get(self, rule_id: int) -> DetectionRule | None:
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                "SELECT * FROM detection_rules WHERE id = ?", (rule_id,)
            ).fetchone()
        return self._row_to_rule(row) if row else None

    def update(self, rule_id: int, rule: DetectionRule) -> DetectionRule | None:
        rule.validate()
        primary = rule.conditions[0]
        with self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE detection_rules SET name = ?, event_type = ?, field = ?, operator = ?,
                    value = ?, time_window_minutes = ?, severity = ?, enabled = ?, logic = ?,
                    conditions_json = ? WHERE id = ?
                """,
                (
                    rule.name,
                    rule.event_type,
                    primary.field,
                    primary.operator,
                    json.dumps(primary.value),
                    rule.time_window_minutes,
                    rule.severity,
                    int(rule.enabled),
                    rule.logic,
                    json.dumps([condition.to_dict() for condition in rule.conditions]),
                    rule_id,
                ),
            )
        if cursor.rowcount == 0:
            return None
        rule.rule_id = rule_id
        return rule

    def delete(self, rule_id: int) -> bool:
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM detection_rules WHERE id = ?", (rule_id,))
        return cursor.rowcount > 0

    @staticmethod
    def _row_to_rule(row: sqlite3.Row) -> DetectionRule:
        conditions_data = json.loads(row["conditions_json"])
        conditions = [RuleCondition.from_dict(item) for item in conditions_data]
        return DetectionRule(
            name=row["name"],
            event_type=row["event_type"],
            field=row["field"],
            operator=row["operator"],
            value=json.loads(row["value"]) if row["value"] is not None else None,
            time_window_minutes=row["time_window_minutes"],
            severity=row["severity"],
            enabled=bool(row["enabled"]),
            logic=row["logic"],
            conditions=conditions,
            rule_id=row["id"],
        )
