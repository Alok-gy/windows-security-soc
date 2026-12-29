"""Bounded thread-safe SQLite retry queue and HTTP forwarder for remote evidence."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from backend.utils.db import connect_sqlite
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)


class EvidenceForwarder:
    """Buffers normalized events locally with monotonic sequence numbers and retries delivery."""

    def __init__(
        self,
        *,
        db_path: str,
        server_url: str,
        device_id: str,
        agent_token: str,
        max_queue_size: int = 5000,
        timeout_seconds: float = 5.0,
        max_retries: int = 3,
        backoff_base_seconds: float = 0.5,
    ) -> None:
        self.db_path = db_path
        self.server_url = server_url.rstrip("/")
        self.device_id = device_id
        self.agent_token = agent_token
        self.max_queue_size = max(1, int(max_queue_size))
        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max(1, int(max_retries))
        self.backoff_base_seconds = float(backoff_base_seconds)
        self.dropped_count = 0
        self.total_sent = 0
        self.last_flush_at: str | None = None
        self.last_error: str | None = None
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._init_db()

    @classmethod
    def from_env(cls, db_path: str = "events.db") -> "EvidenceForwarder | None":
        """Create a forwarder when EVIDENCE_SERVER_URL, EVIDENCE_DEVICE_ID, and EVIDENCE_AGENT_TOKEN are set."""
        server_url = os.environ.get("EVIDENCE_SERVER_URL", "").strip()
        device_id = os.environ.get("EVIDENCE_DEVICE_ID", "").strip()
        agent_token = os.environ.get("EVIDENCE_AGENT_TOKEN", "").strip()
        if not (server_url and device_id and agent_token):
            return None
        try:
            max_q = int(os.environ.get("EVIDENCE_MAX_QUEUE", "5000"))
        except ValueError:
            max_q = 5000
        parsed = urlparse(server_url)
        host = (parsed.hostname or '').lower()
        if parsed.scheme == 'http' and host not in {'127.0.0.1', 'localhost', '::1'}:
            logger.warning('EVIDENCE_SERVER_URL uses plaintext HTTP for non-loopback host %r; use HTTPS.', host)
        return cls(
            db_path=db_path,
            server_url=server_url,
            device_id=device_id,
            agent_token=agent_token,
            max_queue_size=max_q,
        )

    def get_status(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "server_url": self.server_url,
            "device_id": self.device_id,
            "queue_backlog": self.queue_backlog(),
            "max_queue_size": self.max_queue_size,
            "total_sent": self.total_sent,
            "dropped_count": self.dropped_count,
            "last_flush_at": self.last_flush_at,
            "last_error": self.last_error,
        }

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = connect_sqlite(self.db_path)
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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_queue (
                    sequence_number INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_time TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    enqueued_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )

    def _next_sequence_locked(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT value FROM evidence_meta WHERE key = 'next_seq'").fetchone()
        seq = int(row[0]) if row else 1
        conn.execute(
            """
            INSERT INTO evidence_meta (key, value) VALUES ('next_seq', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (str(seq + 1),),
        )
        return seq

    def enqueue(
        self,
        *,
        event_id: str,
        source: str,
        event_time: str | None,
        payload: dict[str, Any],
    ) -> int:
        """Assign monotonic sequence number and persist to bounded local retry queue."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            seq = self._next_sequence_locked(conn)
            conn.execute(
                """
                INSERT INTO evidence_queue (sequence_number, event_id, source, event_time, payload_json, enqueued_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (seq, str(event_id), str(source), str(event_time or now), json.dumps(payload, sort_keys=True), now),
            )
            count = int(conn.execute("SELECT COUNT(*) FROM evidence_queue").fetchone()[0])
            if count > self.max_queue_size:
                overflow = count - self.max_queue_size
                oldest = conn.execute(
                    "SELECT sequence_number FROM evidence_queue ORDER BY sequence_number ASC LIMIT ?",
                    (overflow,),
                ).fetchall()
                seqs = [int(r[0]) for r in oldest]
                placeholders = ", ".join("?" for _ in seqs)
                conn.execute(f"DELETE FROM evidence_queue WHERE sequence_number IN ({placeholders})", seqs)
                self.dropped_count += len(seqs)
                logger.warning(
                    "Evidence forwarder queue full (%d); dropped %d oldest event(s) (total dropped=%d).",
                    self.max_queue_size,
                    len(seqs),
                    self.dropped_count,
                )
            return seq

    def queue_backlog(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM evidence_queue").fetchone()[0])

    def _headers(self) -> dict[str, str]:
        return {
            "X-Agent-Id": self.device_id,
            "X-Agent-Token": self.agent_token,
            "Content-Type": "application/json",
        }

    def flush(self, batch_size: int = 100) -> dict[str, Any]:
        """Deliver queued events in sequence order with exponential backoff."""
        with self._flush_lock:
            with self._lock, self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM evidence_queue ORDER BY sequence_number ASC LIMIT ?",
                    (max(1, min(batch_size, 500)),),
                ).fetchall()

            if not rows:
                return {"sent": 0, "remaining": 0, "dropped": self.dropped_count}

            events = [
                {
                    "device_id": self.device_id,
                    "event_id": r["event_id"],
                    "source": r["source"],
                    "event_time": r["event_time"],
                    "sequence_number": int(r["sequence_number"]),
                    "payload": json.loads(r["payload_json"]),
                }
                for r in rows
            ]

            last_err: Exception | None = None
            for attempt in range(self.max_retries):
                try:
                    resp = requests.post(
                        f"{self.server_url}/v1/events",
                        json={"events": events},
                        headers=self._headers(),
                        timeout=self.timeout_seconds,
                    )
                    if resp.status_code in (200, 201):
                        seqs = [int(r["sequence_number"]) for r in rows]
                        with self._lock, self._connect() as conn:
                            ph = ", ".join("?" for _ in seqs)
                            conn.execute(f"DELETE FROM evidence_queue WHERE sequence_number IN ({ph})", seqs)
                        self.total_sent += len(seqs)
                        self.last_flush_at = datetime.now(timezone.utc).isoformat()
                        self.last_error = None
                        return {
                            "sent": len(seqs),
                            "status_code": resp.status_code,
                            "remaining": self.queue_backlog(),
                            "dropped": self.dropped_count,
                        }
                    if resp.status_code == 409:
                        accepted_count = 0
                        detail = resp.text[:200]
                        try:
                            body = resp.json()
                            accepted_count = max(0, min(int(body.get("accepted_count") or 0), len(rows)))
                            if body.get("detail"):
                                detail = str(body["detail"])
                        except Exception:
                            pass
                        accepted_seqs = [int(r["sequence_number"]) for r in rows[:accepted_count]]
                        if accepted_seqs:
                            with self._lock, self._connect() as conn:
                                ph = ", ".join("?" for _ in accepted_seqs)
                                conn.execute(f"DELETE FROM evidence_queue WHERE sequence_number IN ({ph})", accepted_seqs)
                            self.total_sent += len(accepted_seqs)
                            self.last_flush_at = datetime.now(timezone.utc).isoformat()
                        self.last_error = f"Server reported replay/409 (accepted {accepted_count}/{len(rows)}): {detail}"
                        return {
                            "sent": len(accepted_seqs),
                            "status_code": 409,
                            "error": self.last_error,
                            "remaining": self.queue_backlog(),
                            "dropped": self.dropped_count,
                        }
                    last_err = RuntimeError(f"Evidence server returned HTTP {resp.status_code}: {resp.text[:200]}")
                except Exception as exc:
                    last_err = exc
                if attempt + 1 < self.max_retries:
                    time.sleep(self.backoff_base_seconds * (2 ** attempt))

            self.last_error = str(last_err) if last_err else "unknown error"
            return {
                "sent": 0,
                "error": self.last_error,
                "remaining": self.queue_backlog(),
                "dropped": self.dropped_count,
            }

    def send_heartbeat(
        self,
        *,
        source_status: dict[str, Any] | None = None,
        last_event_time: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "device_id": self.device_id,
            "source_status": source_status or {},
            "last_event_time": last_event_time,
            "queue_backlog": self.queue_backlog(),
        }
        resp = requests.post(
            f"{self.server_url}/v1/heartbeat",
            json=payload,
            headers=self._headers(),
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        return resp.json()
