"""SQLite persistence for behavioral baseline rules."""

from __future__ import annotations

import sqlite3

from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from typing import Iterator

from .models import BaselineRule


class BaselineRuleStore:
    """Store and retrieve GUI-created baselines in SQLite."""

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
                CREATE TABLE IF NOT EXISTS baseline_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    baseline_type TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    username TEXT,
                    normal_min REAL,
                    normal_max REAL,
                    alert_threshold REAL,
                    window_minutes INTEGER NOT NULL,
                    start_time TEXT,
                    end_time TEXT,
                    severity TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def create(self, rule: BaselineRule) -> BaselineRule:
        rule.validate()
        with self._connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO baseline_rules
                (name, baseline_type, event_type, username, normal_min, normal_max,
                 alert_threshold, window_minutes, start_time, end_time, severity, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule.name,
                    rule.baseline_type,
                    rule.event_type,
                    rule.username,
                    rule.normal_min,
                    rule.normal_max,
                    rule.alert_threshold,
                    rule.window_minutes,
                    rule.start_time,
                    rule.end_time,
                    rule.severity,
                    int(rule.enabled),
                ),
            )
            rule.baseline_id = int(cursor.lastrowid)
        return rule

    def list(self, enabled_only: bool = False) -> list[BaselineRule]:
        query = "SELECT * FROM baseline_rules"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY id DESC"
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(query).fetchall()
        return [self._row_to_rule(row) for row in rows]

    def get(self, baseline_id: int) -> BaselineRule | None:
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                "SELECT * FROM baseline_rules WHERE id = ?", (baseline_id,)
            ).fetchone()
        return self._row_to_rule(row) if row else None

    def update(self, baseline_id: int, rule: BaselineRule) -> BaselineRule | None:
        rule.validate()
        with self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE baseline_rules SET name = ?, baseline_type = ?, event_type = ?, username = ?,
                    normal_min = ?, normal_max = ?, alert_threshold = ?, window_minutes = ?,
                    start_time = ?, end_time = ?, severity = ?, enabled = ? WHERE id = ?
                """,
                (
                    rule.name,
                    rule.baseline_type,
                    rule.event_type,
                    rule.username,
                    rule.normal_min,
                    rule.normal_max,
                    rule.alert_threshold,
                    rule.window_minutes,
                    rule.start_time,
                    rule.end_time,
                    rule.severity,
                    int(rule.enabled),
                    baseline_id,
                ),
            )
        if cursor.rowcount == 0:
            return None
        rule.baseline_id = baseline_id
        return rule

    def delete(self, baseline_id: int) -> bool:
        with self._connection() as connection:
            cursor = connection.execute(
                "DELETE FROM baseline_rules WHERE id = ?", (baseline_id,)
            )
        return cursor.rowcount > 0

    @staticmethod
    def _row_to_rule(row: sqlite3.Row) -> BaselineRule:
        return BaselineRule(
            name=row["name"],
            baseline_type=row["baseline_type"],
            event_type=row["event_type"],
            username=row["username"],
            normal_min=row["normal_min"],
            normal_max=row["normal_max"],
            alert_threshold=row["alert_threshold"],
            window_minutes=row["window_minutes"],
            start_time=row["start_time"],
            end_time=row["end_time"],
            severity=row["severity"],
            enabled=bool(row["enabled"]),
            baseline_id=row["id"],
        )
