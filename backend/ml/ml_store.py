"""SQLite persistence for ML anomaly detection results."""

from __future__ import annotations

import json
import sqlite3

from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

from .anomaly_detector import MLAnomalyResult


class MLAnomalyStore:
    """Persist Isolation Forest event scores and model training metadata."""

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
                CREATE TABLE IF NOT EXISTS ml_anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    timestamp TEXT,
                    action TEXT,
                    username TEXT,
                    source_ip TEXT,
                    process_name TEXT,
                    is_anomaly INTEGER NOT NULL,
                    anomaly_score REAL NOT NULL,
                    raw_decision_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    scored_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_ml_anomalies_flag ON ml_anomalies(is_anomaly, id)"
            )

    def save_batch(self, results: Iterable[MLAnomalyResult]) -> int:
        now = datetime.now(timezone.utc).isoformat()
        items = list(results)
        if not items:
            return 0
        with self._connection() as connection:
            for item in items:
                connection.execute(
                    """
                    INSERT INTO ml_anomalies (
                        event_id, timestamp, action, username, source_ip, process_name,
                        is_anomaly, anomaly_score, raw_decision_score, severity,
                        reasons_json, features_json, scored_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.event_id,
                        item.timestamp,
                        item.action,
                        item.username,
                        item.source_ip,
                        item.process_name,
                        1 if item.is_anomaly else 0,
                        item.anomaly_score,
                        item.raw_decision_score,
                        item.severity,
                        json.dumps(item.reasons),
                        json.dumps(item.features),
                        now,
                    ),
                )
        return len(items)

    def get_recent(self, limit: int = 50, anomalies_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM ml_anomalies"
        if anomalies_only:
            query += " WHERE is_anomaly = 1"
        query += " ORDER BY id DESC LIMIT ?"
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(query, (limit,)).fetchall()
        return [
            {
                "id": row["id"],
                "event_id": row["event_id"],
                "timestamp": row["timestamp"],
                "action": row["action"],
                "username": row["username"],
                "source_ip": row["source_ip"],
                "process_name": row["process_name"],
                "is_anomaly": bool(row["is_anomaly"]),
                "anomaly_score": row["anomaly_score"],
                "raw_decision_score": row["raw_decision_score"],
                "severity": row["severity"],
                "reasons": json.loads(row["reasons_json"] or "[]"),
                "features": json.loads(row["features_json"] or "{}"),
                "scored_at": row["scored_at"],
            }
            for row in rows
        ]

    def get_summary_counts(self) -> dict[str, Any]:
        with self._connection() as connection:
            total = connection.execute("SELECT COUNT(*) FROM ml_anomalies").fetchone()[0]
            anomalies = connection.execute(
                "SELECT COUNT(*) FROM ml_anomalies WHERE is_anomaly = 1"
            ).fetchone()[0]
            bucket_row = connection.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN anomaly_score < 20 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN anomaly_score >= 20 AND anomaly_score < 40 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN anomaly_score >= 40 AND anomaly_score < 60 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN anomaly_score >= 60 AND anomaly_score < 80 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN anomaly_score >= 80 THEN 1 ELSE 0 END), 0)
                FROM ml_anomalies
                """
            ).fetchone()
        buckets = [int(x) for x in bucket_row] if bucket_row else [0, 0, 0, 0, 0]
        return {
            "total_evaluated": int(total),
            "anomalies_detected": int(anomalies),
            "normal_events": int(total - anomalies),
            "score_buckets": buckets,
        }
