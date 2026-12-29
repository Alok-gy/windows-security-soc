"""SQLite persistence for user-managed suspicious IP watchlist."""

from __future__ import annotations

import ipaddress
import sqlite3

from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

DEFAULT_SUSPICIOUS_IPS: tuple[tuple[str, str], ...] = (
    ("185.220.101.34", "Known Tor Exit / Scanner Node"),
    ("185.220.101.35", "Known Tor Exit / Scanner Node"),
    ("185.220.101.36", "Known Tor Exit / Scanner Node"),
    ("45.155.205.93", "Suspicious Automated Scanner IP"),
    ("89.248.165.146", "Suspicious Recon / Scanning Host"),
    ("193.142.146.35", "Suspicious Brute-Force Source IP"),
)


class SuspiciousIPStore:
    """Persist and validate suspicious public IP addresses for TI & detection."""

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
                CREATE TABLE IF NOT EXISTS suspicious_ips (
                    ip TEXT PRIMARY KEY,
                    label TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pipeline_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            seeded = connection.execute(
                "SELECT value FROM pipeline_meta WHERE key = 'suspicious_ips_seeded'"
            ).fetchone()
            if not seeded:
                now = datetime.now(timezone.utc).isoformat()
                for ip, label in DEFAULT_SUSPICIOUS_IPS:
                    connection.execute(
                        """
                        INSERT OR IGNORE INTO suspicious_ips (ip, label, source, created_at)
                        VALUES (?, ?, 'default', ?)
                        """,
                        (ip, label, now),
                    )
                connection.execute(
                    """
                    INSERT INTO pipeline_meta (key, value) VALUES ('suspicious_ips_seeded', '1')
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """
                )

    @staticmethod
    def validate_ip(ip_value: str) -> str:
        text = str(ip_value or "").strip()
        try:
            addr = ipaddress.ip_address(text)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {ip_value!r}") from exc
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            raise ValueError("Loopback or link-local addresses cannot be added as suspicious external IPs")
        return str(addr)

    def add(self, ip: str, label: str = "", source: str = "user") -> dict[str, Any]:
        clean_ip = self.validate_ip(ip)
        clean_label = str(label or "User-flagged suspicious IP").strip()[:200]
        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO suspicious_ips (ip, label, source, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    label = excluded.label,
                    source = excluded.source
                """,
                (clean_ip, clean_label, source, now),
            )
        return {
            "ip": clean_ip,
            "label": clean_label,
            "source": source,
            "created_at": now,
        }

    def list(self) -> list[dict[str, Any]]:
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT ip, label, source, created_at FROM suspicious_ips ORDER BY created_at DESC, ip ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def ip_set(self) -> set[str]:
        with self._connection() as connection:
            rows = connection.execute("SELECT ip FROM suspicious_ips").fetchall()
        return {str(row[0]) for row in rows}

    def delete(self, ip: str) -> bool:
        clean_ip = str(ip or "").strip()
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM suspicious_ips WHERE ip = ?", (clean_ip,))
        return cursor.rowcount > 0
