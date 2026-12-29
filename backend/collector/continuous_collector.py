"""Continuous Windows event collection into the detection pipeline."""

from __future__ import annotations

import sqlite3
from backend.utils.db import connect_sqlite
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
        connection = connect_sqlite(self.db_path)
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
    max_catchup_records: int = 1000,
    interval_seconds: int = 30,
    archive_dir: str | None = None,
    retention_days: int = 30,
    max_rows: int = 250000,
    archive_interval_cycles: int = 60,
    once: bool = False,
) -> None:
    """Collect, detect, and store events until interrupted."""
    orchestrator = PipelineOrchestrator(db_path=db_path)
    seed_default_rules(orchestrator)
    cursors = CollectorCursorStore(db_path)
    collector = WindowsEventCollector(
        CollectorConfig(
            channels=channels,
            records_per_channel=records_per_channel,
            max_catchup_records=max_catchup_records,
        )
    )
    print("Continuous collector started. Press Ctrl+C to stop.")
    print(
        f"Channels: {', '.join(channels)} | interval: {interval_seconds}s | "
        f"max_catchup: {max_catchup_records} | database: {db_path}"
    )
    cycle = 0
    try:
        while True:
            cycle += 1
            last_seen = cursors.load()
            events, updated = collector.collect_since(last_seen)
            last_event_time = None
            if events:
                # Commit cursors ONLY after pipeline processing succeeds without raising.
                result = orchestrator.process_raw_events(events, include_history=True)
                cursors.save(updated)
                last_event_time = datetime.now(timezone.utc).isoformat()
                print(
                    f"Processed {result['processed_events_count']} new events | "
                    f"alerts={result['alerts_count']} deviations={result['deviations_count']} "
                    f"incidents={result['incidents_count']}"
                )
            else:
                print("No new events.")
            if orchestrator.evidence_forwarder is not None:
                try:
                    flush_res = orchestrator.evidence_forwarder.flush()
                    if flush_res.get("sent"):
                        print(f"Forwarded {flush_res['sent']} event(s) to remote evidence server.")
                    orchestrator.evidence_forwarder.send_heartbeat(
                        source_status={ch: "ok" for ch in channels},
                        last_event_time=last_event_time,
                    )
                except Exception as exc:
                    print(f"Evidence forwarding warning: {exc}")
            if archive_dir and archive_interval_cycles > 0 and cycle % archive_interval_cycles == 0:
                arch = orchestrator.event_store.rotate_and_archive(
                    retention_days=retention_days,
                    max_rows=max_rows,
                    archive_dir=archive_dir,
                )
                if arch["archived_count"] > 0:
                    print(f"Archived {arch['archived_count']} events -> {arch['archive_path']}")
            if once:
                return
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("Collector stopped.")
