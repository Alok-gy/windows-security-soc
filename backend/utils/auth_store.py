"""SQLite user store for SOC Analyst Sign Up & Login using PBKDF2-HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from backend.utils.db import connect_sqlite

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,39}$")
_PBKDF2_ITERATIONS = 200_000


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt_bytes.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iters_str, salt_hex, hash_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iters_str),
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


class AnalystUserStore:
    """Persists SOC analyst accounts in SQLite with salted PBKDF2 password hashes."""

    def __init__(self, db_path: str = "events.db") -> None:
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = connect_sqlite(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS soc_users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'analyst',
                    created_at TEXT NOT NULL
                )
                """
            )

    def count_users(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM soc_users").fetchone()
            return int(row[0]) if row else 0

    def user_exists(self, username: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM soc_users WHERE username = ? COLLATE NOCASE", (username.strip(),)).fetchone()
            return row is not None

    def create_user(self, username: str, password: str) -> dict[str, Any]:
        clean_user = (username or "").strip()
        if not _USERNAME_RE.match(clean_user):
            raise ValueError("Username must be 3-40 characters (letters, numbers, ., _, -)")
        if not password or len(password) < 6:
            raise ValueError("Password must be at least 6 characters long")
        if len(password) > 128:
            raise ValueError("Password is too long (max 128 characters)")
        with self._connect() as conn:
            existing = conn.execute("SELECT 1 FROM soc_users WHERE username = ? COLLATE NOCASE", (clean_user,)).fetchone()
            if existing:
                raise ValueError(f"Username '{clean_user}' is already registered")
            count = int(conn.execute("SELECT COUNT(*) FROM soc_users").fetchone()[0])
            role = "admin" if count == 0 else "analyst"
            pw_hash = hash_password(password)
            now = _utc_now()
            cur = conn.execute(
                "INSERT INTO soc_users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (clean_user, pw_hash, role, now),
            )
            return {"id": int(cur.lastrowid), "username": clean_user, "role": role, "created_at": now}

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        clean_user = (username or "").strip()
        if not clean_user or not password:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash, role, created_at FROM soc_users WHERE username = ? COLLATE NOCASE",
                (clean_user,),
            ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            return None
        return {"id": int(row["id"]), "username": row["username"], "role": row["role"], "created_at": row["created_at"]}
