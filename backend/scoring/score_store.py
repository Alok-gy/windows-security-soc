"""SQLite persistence for risk-scored incidents."""

from __future__ import annotations

import json
import sqlite3

from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from typing import Any, Iterator

from backend.correlation.models import Incident

from .models import ScoredIncident
from .scoring_engine import RiskScoringEngine


class ScoreStore:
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
                CREATE TABLE IF NOT EXISTS incident_risk_scores (
                    incident_id INTEGER PRIMARY KEY,
                    risk_score REAL NOT NULL,
                    risk_level TEXT NOT NULL,
                    factors_json TEXT NOT NULL
                )
                """
            )

    def save(self, incident_id: int, scored: ScoredIncident) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO incident_risk_scores (incident_id, risk_score, risk_level, factors_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    risk_score = excluded.risk_score,
                    risk_level = excluded.risk_level,
                    factors_json = excluded.factors_json
                """,
                (
                    incident_id,
                    scored.risk.score,
                    scored.risk.level,
                    json.dumps(scored.risk.factors),
                ),
            )

    def get(self, incident_id: int) -> dict[str, Any] | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT incident_id, risk_score, risk_level, factors_json
                FROM incident_risk_scores WHERE incident_id = ?
                """,
                (incident_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "incident_id": row[0],
                "risk_score": row[1],
                "risk_level": row[2],
                "factors": json.loads(row[3]),
            }


def score_and_store(
    incident: Incident,
    incident_id: int,
    engine: RiskScoringEngine,
    store: ScoreStore,
) -> ScoredIncident:
    scored = engine.score_incident(incident, incident_id=incident_id)
    store.save(incident_id, scored)
    return scored
