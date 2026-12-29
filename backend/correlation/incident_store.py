"""SQLite persistence for correlated incidents."""

from __future__ import annotations

import json
import sqlite3

from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from .models import VALID_CLASSIFICATIONS, VALID_STATUSES, CorrelationSignal, Incident

_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(a: str | None, b: str | None) -> str:
    a_norm = str(a or "medium").lower()
    b_norm = str(b or "medium").lower()
    return a_norm if _SEVERITY_ORDER.get(a_norm, 2) >= _SEVERITY_ORDER.get(b_norm, 2) else b_norm


class IncidentStore:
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
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    analyst_comment TEXT NOT NULL DEFAULT '',
                    classification TEXT NOT NULL DEFAULT 'pending',
                    classification_reason TEXT NOT NULL DEFAULT '',
                    classification_updated_at TEXT,
                    signals_json TEXT NOT NULL,
                    evidence_event_ids_json TEXT NOT NULL,
                    fingerprint TEXT
                )
                """
            )
            columns = [row[1] for row in connection.execute("PRAGMA table_info(incidents)").fetchall()]
            if "status" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN status TEXT NOT NULL DEFAULT 'open'"
                )
            if "analyst_comment" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN analyst_comment TEXT NOT NULL DEFAULT ''"
                )
            if "classification" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN classification TEXT NOT NULL DEFAULT 'pending'"
                )
            if "classification_reason" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN classification_reason TEXT NOT NULL DEFAULT ''"
                )
            if "classification_updated_at" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN classification_updated_at TEXT"
                )
            if "fingerprint" not in columns:
                connection.execute("ALTER TABLE incidents ADD COLUMN fingerprint TEXT")
            if "correlation_reasons_json" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN correlation_reasons_json TEXT NOT NULL DEFAULT '[]'"
                )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_incidents_fingerprint ON incidents(fingerprint)")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    event_id TEXT NOT NULL,
                    timestamp TEXT,
                    event_type TEXT,
                    action TEXT,
                    status TEXT,
                    username TEXT,
                    source_ip TEXT,
                    hostname TEXT,
                    process_name TEXT,
                    file_name TEXT,
                    FOREIGN KEY(incident_id) REFERENCES incidents(id)
                )
                """
            )

    def _fingerprint(self, incident: Incident) -> str:
        evidence = sorted(str(item) for item in incident.evidence_event_ids)[:3]
        return f"{incident.title}|{' '.join(evidence)}"

    def _find_duplicate(self, connection: sqlite3.Connection, incident: Incident) -> int | None:
        if not incident.evidence_event_ids:
            return None
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
        incoming_ids = {str(item) for item in incident.evidence_event_ids}
        rows = connection.execute(
            "SELECT id, evidence_event_ids_json FROM incidents WHERE title = ? AND created_at >= ? AND status != 'closed' ORDER BY id DESC",
            (incident.title, cutoff),
        ).fetchall()
        for row in rows:
            try:
                existing_ids = {str(item) for item in json.loads(row[1] or "[]")}
            except (TypeError, ValueError, json.JSONDecodeError):
                existing_ids = set()
            if incoming_ids & existing_ids:
                return int(row[0])
        return None

    def save(self, incident: Incident) -> int:
        signals_payload = [
            {
                "signal_type": s.signal_type,
                "severity": s.severity,
                "title": s.title,
                "evaluated_at": s.evaluated_at,
                "matched_event_ids": s.matched_event_ids,
                "raw": s.raw,
            }
            for s in incident.signals
        ]
        fingerprint = self._fingerprint(incident)
        with self._connection() as connection:
            duplicate_id = incident.id if (incident.id is not None and connection.execute("SELECT 1 FROM incidents WHERE id = ?", (incident.id,)).fetchone()) else self._find_duplicate(connection, incident)
            if duplicate_id is not None:
                existing_row = connection.execute(
                    "SELECT severity, signals_json, evidence_event_ids_json, correlation_reasons_json FROM incidents WHERE id = ?",
                    (duplicate_id,),
                ).fetchone()
                merged_severity = (
                    _max_severity(existing_row[0], incident.severity) if existing_row else incident.severity
                )
                existing_signals = json.loads(existing_row[1]) if existing_row and existing_row[1] else []
                seen_signals = {
                    (s.get("signal_type"), s.get("title"), s.get("evaluated_at"))
                    for s in existing_signals
                }
                merged_signals = list(existing_signals)
                for sig in signals_payload:
                    key = (sig["signal_type"], sig["title"], sig["evaluated_at"])
                    if key not in seen_signals:
                        seen_signals.add(key)
                        merged_signals.append(sig)
                existing_evidence = json.loads(existing_row[2]) if existing_row and existing_row[2] else []
                merged_evidence = list(dict.fromkeys([*existing_evidence, *incident.evidence_event_ids]))
                existing_reasons = json.loads(existing_row[3]) if existing_row and existing_row[3] else []
                merged_reasons = list(dict.fromkeys([*existing_reasons, *(incident.correlation_reasons or [])]))
                merged_fingerprint = f"{incident.title}|{' '.join(sorted(str(item) for item in merged_evidence)[:3])}"
                connection.execute(
                    "UPDATE incidents SET severity = ?, updated_at = ?, signals_json = ?, evidence_event_ids_json = ?, fingerprint = ?, correlation_reasons_json = ? WHERE id = ?",
                    (
                        merged_severity,
                        datetime.now(timezone.utc).isoformat(),
                        json.dumps(merged_signals),
                        json.dumps(merged_evidence),
                        merged_fingerprint,
                        json.dumps(merged_reasons),
                        duplicate_id,
                    ),
                )
                existing_event_ids = {
                    str(row[0])
                    for row in connection.execute(
                        "SELECT event_id FROM incident_events WHERE incident_id = ?",
                        (duplicate_id,),
                    ).fetchall()
                }
                for item in incident.timeline:
                    event_id = str(item.get("event_id") or "")
                    if not event_id or event_id in existing_event_ids:
                        continue
                    connection.execute(
                        "INSERT INTO incident_events (incident_id, event_id, timestamp, event_type, action, status, username, source_ip, hostname, process_name, file_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            duplicate_id,
                            event_id,
                            item.get("timestamp"),
                            item.get("event_type"),
                            item.get("action"),
                            item.get("status"),
                            item.get("username"),
                            item.get("source_ip"),
                            item.get("hostname"),
                            item.get("process_name"),
                            item.get("file_name"),
                        ),
                    )
                return duplicate_id

            signals_json = json.dumps(signals_payload)
            evidence_json = json.dumps(incident.evidence_event_ids)
            reasons_json = json.dumps(list(incident.correlation_reasons or []))
            cursor = connection.execute(
                "INSERT INTO incidents (title, severity, created_at, updated_at, status, analyst_comment, classification, classification_reason, classification_updated_at, signals_json, evidence_event_ids_json, fingerprint, correlation_reasons_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    incident.title,
                    incident.severity,
                    incident.created_at,
                    incident.updated_at,
                    incident.status,
                    incident.analyst_comment,
                    incident.classification,
                    incident.classification_reason,
                    incident.classification_updated_at,
                    signals_json,
                    evidence_json,
                    fingerprint,
                    reasons_json,
                ),
            )
            incident_id = int(cursor.lastrowid)
            for item in incident.timeline:
                connection.execute(
                    "INSERT INTO incident_events (incident_id, event_id, timestamp, event_type, action, status, username, source_ip, hostname, process_name, file_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        incident_id,
                        item.get("event_id"),
                        item.get("timestamp"),
                        item.get("event_type"),
                        item.get("action"),
                        item.get("status"),
                        item.get("username"),
                        item.get("source_ip"),
                        item.get("hostname"),
                        item.get("process_name"),
                        item.get("file_name"),
                    ),
                )
        return incident_id

    def list(self, limit: int = 50, status_filter: str | tuple[str, ...] | list[str] | None = None) -> list[Incident]:
        query = "SELECT * FROM incidents"
        params: list[Any] = []
        if isinstance(status_filter, str):
            query += " WHERE status = ?"
            params.append(status_filter)
        elif status_filter:
            placeholders = ", ".join("?" for _ in status_filter)
            query += f" WHERE status IN ({placeholders})"
            params.extend(status_filter)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(query, params).fetchall()
            return [self._incident_from_row(connection, row) for row in rows]

    def update_status(self, incident_id: int, new_status: str) -> bool:
        if new_status not in VALID_STATUSES:
            raise ValueError(f"Invalid incident status: {new_status}")

        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
                (new_status, now, incident_id),
            )
            return cursor.rowcount > 0

    def update_title(self, incident_id: int, new_title: str) -> bool:
        clean_title = str(new_title or "").strip()
        if not clean_title:
            raise ValueError("Incident title cannot be empty")
        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET title = ?, updated_at = ? WHERE id = ?",
                (clean_title, now, incident_id),
            )
            return cursor.rowcount > 0

    def update_comment(self, incident_id: int, comment: str) -> bool:
        clean_comment = str(comment or "").strip()
        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET analyst_comment = ?, updated_at = ? WHERE id = ?",
                (clean_comment, now, incident_id),
            )
            return cursor.rowcount > 0

    def update_classification(self, incident_id: int, classification: str, reason: str) -> bool:
        clean_classification = str(classification or "").strip().lower()
        if clean_classification not in VALID_CLASSIFICATIONS:
            raise ValueError("classification must be pending, true_positive, or false_positive")
        clean_reason = str(reason or "").strip()
        if len(clean_reason) > 2000:
            raise ValueError("classification reason must be 2000 characters or fewer")
        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET classification = ?, classification_reason = ?, classification_updated_at = ?, updated_at = ? WHERE id = ?",
                (clean_classification, clean_reason, now, now, incident_id),
            )
            return cursor.rowcount > 0

    def get(self, incident_id: int) -> Incident | None:
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                "SELECT * FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()
            if not row:
                return None
            return self._incident_from_row(connection, row)

    def _incident_from_row(self, connection: sqlite3.Connection, row: sqlite3.Row) -> Incident:
        signals_data = json.loads(row["signals_json"])
        signals = [
            CorrelationSignal(
                signal_type=item["signal_type"],
                severity=item["severity"],
                title=item["title"],
                evaluated_at=item["evaluated_at"],
                matched_event_ids=item.get("matched_event_ids") or [],
                raw=item.get("raw") or {},
            )
            for item in signals_data
        ]
        timeline_rows = connection.execute(
            """
            SELECT event_id, timestamp, event_type, action, status, username, source_ip, hostname, process_name, file_name
            FROM incident_events WHERE incident_id = ? ORDER BY timestamp ASC
            """,
            (row["id"],),
        ).fetchall()
        status = row["status"] if "status" in row.keys() and row["status"] else "open"
        analyst_comment = row["analyst_comment"] if "analyst_comment" in row.keys() and row["analyst_comment"] else ""
        classification = row["classification"] if "classification" in row.keys() and row["classification"] else "pending"
        classification_reason = row["classification_reason"] if "classification_reason" in row.keys() and row["classification_reason"] else ""
        classification_updated_at = row["classification_updated_at"] if "classification_updated_at" in row.keys() else None
        correlation_reasons = (
            json.loads(row["correlation_reasons_json"] or "[]")
            if "correlation_reasons_json" in row.keys() and row["correlation_reasons_json"]
            else []
        )
        return Incident(
            id=int(row["id"]),
            title=row["title"],
            severity=row["severity"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            status=status,
            analyst_comment=analyst_comment,
            classification=classification,
            classification_reason=classification_reason,
            classification_updated_at=classification_updated_at,
            signals=signals,
            evidence_event_ids=json.loads(row["evidence_event_ids_json"]),
            timeline=[dict(item) for item in timeline_rows],
            correlation_reasons=correlation_reasons,
        )
