"""SQLite storage for normalized events."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator


class SQLiteEventStore:
    """Simple SQLite store for normalized events."""

    def __init__(self, db_path: str = "events.db") -> None:
        self.db_path = db_path
        self._initialize_db()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path)
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize_db(self) -> None:
        """Create the events table if it does not exist."""
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT,
                    timestamp TEXT,
                    event_type TEXT,
                    username TEXT,
                    source_ip TEXT,
                    action TEXT,
                    status TEXT,
                    hostname TEXT,
                    process_name TEXT,
                    file_name TEXT,
                    file_hash TEXT,
                    url TEXT,
                    domain TEXT,
                    metadata TEXT
                )
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_action ON events(action)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip)")

    def store_event(self, event: dict[str, Any]) -> int:
        """Store a normalized event and return the row ID."""
        with self._connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO events (
                    event_id, timestamp, event_type, username, source_ip, action, status,
                    hostname, process_name, file_name, file_hash, url, domain, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.get("event_id"),
                    event.get("timestamp"),
                    event.get("event_type"),
                    event.get("username"),
                    event.get("source_ip"),
                    event.get("action"),
                    event.get("status"),
                    event.get("hostname"),
                    event.get("process_name"),
                    event.get("file_name"),
                    event.get("file_hash"),
                    event.get("url"),
                    event.get("domain"),
                    json.dumps(event.get("metadata", {}), sort_keys=True),
                ),
            )
            return int(cursor.lastrowid)

    def get_recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Retrieve the most recent events."""
        if limit < 1:
            raise ValueError("limit must be greater than zero")
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._decode_row(row) for row in rows]

    def count_events(self) -> int:
        """Return total number of stored events."""
        with self._connection() as connection:
            row = connection.execute("SELECT COUNT(*) FROM events").fetchone()
            return int(row[0]) if row else 0

    def get_events_since(self, since: datetime | str) -> list[dict[str, Any]]:
        """Return stored events in chronological order from an ISO timestamp."""
        if isinstance(since, datetime):
            if since.tzinfo is None:
                since = since.replace(tzinfo=timezone.utc)
            since_value = since.astimezone(timezone.utc).isoformat()
        else:
            since_value = str(since)
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT * FROM events WHERE timestamp >= ? ORDER BY timestamp ASC, id ASC",
                (since_value,),
            ).fetchall()
            return [self._decode_row(row) for row in rows]

    @staticmethod
    def _decode_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        metadata = item.get("metadata")
        if isinstance(metadata, str):
            try:
                item["metadata"] = json.loads(metadata)
            except json.JSONDecodeError:
                item["metadata"] = metadata
        return item
