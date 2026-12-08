"""Continuous Windows event collection into the detection pipeline."""

from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

from backend.collector.windows_event_collector import CollectorConfig, WindowsEventCollector
from backend.storage.demo_rules import seed_default_rules
from backend.storage.pipeline import PipelineOrchestrator


class CollectorCursorStore:
    """Remember the newest Windows record number already processed."""

    def __init__(self, db_path: str = "events.db") -> None:
        self.db_path = db_path
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS collector_cursors (
                    channel TEXT PRIMARY KEY,
                    last_record_number INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path)
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def load(self) -> dict[str, int]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT channel, last_record_number FROM collector_cursors"
            ).fetchall()
        return {channel: int(record_number) for channel, record_number in rows}

    def save(self, cursors: dict[str, int]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            for channel, record_number in cursors.items():
                connection.execute(
                    """
                    INSERT INTO collector_cursors (channel, last_record_number, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(channel) DO UPDATE SET
                        last_record_number = excluded.last_record_number,
                        updated_at = excluded.updated_at
                    """,
                    (channel, int(record_number), now),
                )


def run_continuous_collector(
    *,
    db_path: str = "events.db",
    channels: tuple[str, ...] = ("Security", "System", "Application"),
    records_per_channel: int = 50,
    interval_seconds: int = 30,
    once: bool = False,
) -> None:
    """Collect, detect, and store events until interrupted."""
    orchestrator = PipelineOrchestrator(db_path=db_path)
    seed_default_rules(orchestrator)
    cursors = CollectorCursorStore(db_path)
    collector = WindowsEventCollector(
        CollectorConfig(channels=channels, records_per_channel=records_per_channel)
    )
    print("Continuous collector started. Press Ctrl+C to stop.")
    print(f"Channels: {', '.join(channels)} | interval: {interval_seconds}s | database: {db_path}")
    try:
        while True:
            last_seen = cursors.load()
            events, updated = collector.collect_since(last_seen)
            if events:
                result = orchestrator.process_raw_events(events, include_history=False)
                cursors.save(updated)
                print(
                    f"Processed {result['processed_events_count']} new events | "
                    f"alerts={result['alerts_count']} deviations={result['deviations_count']} "
                    f"incidents={result['incidents_count']}"
                )
            else:
                print("No new events.")
            if once:
                return
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("Collector stopped.")
