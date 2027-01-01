"""Shared API key & HMAC-SHA256 authentication utilities for agent <-> SIEM traffic."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Mapping

HEADER_AGENT_ID = "X-Agent-Id"
HEADER_TIMESTAMP = "X-Agent-Timestamp"
HEADER_SIGNATURE = "X-Agent-Signature"
HEADER_API_KEY = "X-Agent-Key"

DEFAULT_DEV_KEY = "sentinel-agent-dev-key"
REPLAY_WINDOW_SECONDS = 300


def resolve_shared_key(explicit_key: str | None = None) -> str:
    if explicit_key and explicit_key.strip():
        return explicit_key.strip()
    env_key = os.environ.get("AGENT_SHARED_KEY", "").strip()
    return env_key or DEFAULT_DEV_KEY


def compute_signature(shared_key: str, method: str, path: str, timestamp: str, body: bytes) -> str:
    """Compute HMAC-SHA256 over method, path, timestamp, and raw body."""
    body_hash = hashlib.sha256(body or b"").hexdigest()
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{body_hash}".encode("utf-8")
    return hmac.new(shared_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def build_auth_headers(
    *,
    agent_id: str,
    shared_key: str,
    method: str,
    path: str,
    body: bytes = b"",
    use_hmac: bool = True,
    timestamp: str | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {HEADER_AGENT_ID: agent_id}
    if use_hmac:
        ts = timestamp or str(int(time.time()))
        headers[HEADER_TIMESTAMP] = ts
        headers[HEADER_SIGNATURE] = compute_signature(shared_key, method, path, ts, body)
    else:
        headers[HEADER_API_KEY] = shared_key
    return headers


def verify_agent_request(
    *,
    headers: Mapping[str, str],
    method: str,
    path: str,
    body: bytes,
    shared_key: str,
    replay_window_seconds: int = REPLAY_WINDOW_SECONDS,
) -> tuple[bool, str | None, str | None]:
    """Verify either HMAC-SHA256 signed request or shared API key header.

    Returns ``(ok, agent_id, error_reason)``.
    """
    lowered = {k.lower(): v for k, v in headers.items()}
    agent_id = (lowered.get(HEADER_AGENT_ID.lower()) or "").strip()
    sig = (lowered.get(HEADER_SIGNATURE.lower()) or "").strip()
    ts_str = (lowered.get(HEADER_TIMESTAMP.lower()) or "").strip()
    api_key = (lowered.get(HEADER_API_KEY.lower()) or "").strip()

    if not shared_key:
        return False, None, "Server AGENT_SHARED_KEY is not configured"

    if sig and ts_str:
        try:
            ts = int(ts_str)
        except ValueError:
            return False, None, "Invalid X-Agent-Timestamp header"
        if abs(int(time.time()) - ts) > replay_window_seconds:
            return False, None, "Agent request timestamp outside replay window"
        expected = compute_signature(shared_key, method, path, ts_str, body)
        if not hmac.compare_digest(sig, expected):
            return False, None, "Invalid HMAC agent signature"
        return True, (agent_id or None), None

    if api_key:
        if not hmac.compare_digest(api_key, shared_key):
            return False, None, "Invalid X-Agent-Key"
        return True, (agent_id or None), None

    return False, None, "Missing agent authentication headers (X-Agent-Signature or X-Agent-Key)"
