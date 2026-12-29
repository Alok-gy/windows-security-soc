"""SQLite storage for normalized events with deduplication and gzip archival."""

from __future__ import annotations

import gzip
import hashlib
import json
import sqlite3
from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator


class SQLiteEventStore:
    """SQLite store for normalized events with unique event_id dedupe and retention."""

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
        """Create the events table and safe dedupe/query indexes."""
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
            # Safely remove pre-existing duplicate non-null event_id rows before creating the unique index.
            connection.execute(
                """
                DELETE FROM events
                WHERE event_id IS NOT NULL
                  AND id NOT IN (
                      SELECT MIN(id) FROM events WHERE event_id IS NOT NULL GROUP BY event_id
                  )
                """
            )
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_events_unique_event_id
                ON events(event_id) WHERE event_id IS NOT NULL
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_action ON events(action)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip)")

    def store_event(self, event: dict[str, Any]) -> int:
        """Store a normalized event (deduplicating non-null event_id) and return the row ID."""
        row_id, _ = self.store_event_with_status(event)
        return row_id

    def store_event_with_status(self, event: dict[str, Any]) -> tuple[int, bool]:
        """Store a normalized event and return ``(row_id, inserted_new)``."""
        event_id = event.get("event_id")
        with self._connection() as connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO events (
                    event_id, timestamp, event_type, username, source_ip, action, status,
                    hostname, process_name, file_name, file_hash, url, domain, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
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
            if cursor.rowcount == 0 and event_id is not None:
                existing = connection.execute(
                    "SELECT id FROM events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                return (int(existing[0]) if existing else 0), False
            return int(cursor.lastrowid), True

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

    def rotate_and_archive(
        self,
        retention_days: int = 30,
        max_rows: int = 250000,
        archive_dir: str = "archive",
        vacuum: bool = False,
    ) -> dict[str, Any]:
        """Archive expired or overflow rows to gzipped JSONL + SHA-256 sidecar, then delete only those IDs.

        Never modifies incidents or their embedded timelines.
        """
        if retention_days < 0:
            raise ValueError("retention_days must be non-negative")
        if max_rows < 0:
            raise ValueError("max_rows must be non-negative")

        cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            aged_rows = connection.execute(
                "SELECT * FROM events WHERE timestamp IS NOT NULL AND timestamp < ? ORDER BY id ASC",
                (cutoff_iso,),
            ).fetchall()
            selected_by_id: dict[int, dict[str, Any]] = {
                int(r["id"]): self._decode_row(r) for r in aged_rows
            }

            total_rows = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            remaining_after_aged = total_rows - len(selected_by_id)
            if remaining_after_aged > max_rows:
                overflow_needed = remaining_after_aged - max_rows
                if selected_by_id:
                    placeholders = ", ".join("?" for _ in selected_by_id)
                    overflow_rows = connection.execute(
                        f"SELECT * FROM events WHERE id NOT IN ({placeholders}) ORDER BY id ASC LIMIT ?",
                        [*selected_by_id.keys(), overflow_needed],
                    ).fetchall()
                else:
                    overflow_rows = connection.execute(
                        "SELECT * FROM events ORDER BY id ASC LIMIT ?",
                        (overflow_needed,),
                    ).fetchall()
                for r in overflow_rows:
                    selected_by_id[int(r["id"])] = self._decode_row(r)

        if not selected_by_id:
            return {
                "archived_count": 0,
                "archive_path": None,
                "checksum_path": None,
                "sha256": None,
                "vacuumed": False,
            }

        ordered_ids = sorted(selected_by_id.keys())
        out_dir = Path(archive_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
        archive_path = out_dir / f"events_{stamp}.jsonl.gz"
        counter = 1
        while archive_path.exists():
            archive_path = out_dir / f"events_{stamp}_{counter}.jsonl.gz"
            counter += 1

        # Write gzipped JSONL and compute SHA-256 of the archive file.
        with gzip.open(archive_path, "wt", encoding="utf-8") as handle:
            for row_id in ordered_ids:
                handle.write(json.dumps(selected_by_id[row_id], sort_keys=True) + "\n")

        digest = hashlib.sha256()
        with archive_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        sha256_hex = digest.hexdigest()

        checksum_path = archive_path.with_name(archive_path.name + ".sha256")
        checksum_path.write_text(f"{sha256_hex}  {archive_path.name}\n", encoding="utf-8")

        # Delete strictly the archived IDs inside one transaction.
        with self._connection() as connection:
            chunk_size = 500
            for i in range(0, len(ordered_ids), chunk_size):
                chunk = ordered_ids[i : i + chunk_size]
                placeholders = ", ".join("?" for _ in chunk)
                connection.execute(f"DELETE FROM events WHERE id IN ({placeholders})", chunk)

        if vacuum:
            conn = connect_sqlite(self.db_path)
            try:
                conn.execute("VACUUM")
            finally:
                conn.close()

        return {
            "archived_count": len(ordered_ids),
            "archive_path": str(archive_path),
            "checksum_path": str(checksum_path),
            "sha256": sha256_hex,
            "vacuumed": bool(vacuum),
        }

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
