"""Local SQLite offline event queue for resilient agent-to-SIEM delivery."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


class LocalEventQueue:
    """Thread-safe bounded SQLite queue storing events while the SIEM is unreachable."""

    def __init__(self, db_path: str, max_items: int = 5000) -> None:
        self.db_path = db_path
        self.max_items = max(10, int(max_items))
        self._lock = threading.Lock()
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    enqueued_at TEXT NOT NULL
                )
                """
            )

    def enqueue(self, payload: dict[str, Any], *, event_type: str = "file_security", error: str | None = None) -> int:
        event_id = str(payload.get("event_id") or "")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM agent_event_queue").fetchone()[0])
            if count >= self.max_items:
                # Drop oldest rows to keep queue bounded
                overflow = count - self.max_items + 1
                conn.execute(
                    "DELETE FROM agent_event_queue WHERE id IN (SELECT id FROM agent_event_queue ORDER BY id ASC LIMIT ?)",
                    (overflow,),
                )
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO agent_event_queue (event_id, event_type, payload_json, attempts, last_error, enqueued_at)
                VALUES (?, ?, ?, 0, ?, ?)
                """,
                (event_id or None, event_type, json.dumps(payload, sort_keys=True), error, now),
            )
            return int(cur.lastrowid or 0)

    def peek_batch(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, event_id, event_type, payload_json, attempts, enqueued_at FROM agent_event_queue ORDER BY id ASC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    payload = json.loads(r["payload_json"])
                except json.JSONDecodeError:
                    payload = {}
                out.append(
                    {
                        "id": int(r["id"]),
                        "event_id": r["event_id"],
                        "event_type": r["event_type"],
                        "payload": payload,
                        "attempts": int(r["attempts"]),
                        "enqueued_at": r["enqueued_at"],
                    }
                )
            return out

    def mark_delivered(self, queue_ids: list[int]) -> None:
        if not queue_ids:
            return
        with self._lock, self._connect() as conn:
            placeholders = ", ".join("?" for _ in queue_ids)
            conn.execute(f"DELETE FROM agent_event_queue WHERE id IN ({placeholders})", queue_ids)

    def mark_failed(self, queue_ids: list[int], error: str) -> None:
        if not queue_ids:
            return
        with self._lock, self._connect() as conn:
            placeholders = ", ".join("?" for _ in queue_ids)
            conn.execute(
                f"UPDATE agent_event_queue SET attempts = attempts + 1, last_error = ? WHERE id IN ({placeholders})",
                [error[:500], *queue_ids],
            )

    def count(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM agent_event_queue").fetchone()
            return int(row[0]) if row else 0
