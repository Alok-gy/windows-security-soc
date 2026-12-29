"""Shared SQLite connection helper with WAL mode and busy_timeout."""

from __future__ import annotations

import os
import sqlite3
import threading

_WAL_INITIALIZED: set[str] = set()
_WAL_LOCK = threading.Lock()


def connect_sqlite(db_path: str, *, timeout: float = 5.0, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
    """Open a SQLite connection configured with busy_timeout and persistent WAL mode."""
    conn = sqlite3.connect(db_path, timeout=timeout)
    conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
    key = os.path.abspath(db_path) if db_path != ":memory:" else ":memory:"
    if key != ":memory:":
        should_enable = False
        with _WAL_LOCK:
            if key not in _WAL_INITIALIZED or not os.path.exists(db_path):
                should_enable = True
        if should_enable:
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                with _WAL_LOCK:
                    _WAL_INITIALIZED.add(key)
            except sqlite3.OperationalError:
                pass
    return conn
