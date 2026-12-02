"""FastAPI wrapper endpoints for correlation.

This module is optional for the classroom prototype. Unit tests do not
require FastAPI to be installed.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

try:
    from fastapi import APIRouter, HTTPException
except ImportError:  # pragma: no cover
    APIRouter = None
    HTTPException = None

from .correlation_engine import CorrelationEngine, CorrelationConfig
from .incident_store import IncidentStore
from .models import CorrelationSignal


def create_correlation_router(incident_store: IncidentStore):
    if APIRouter is None:
        raise RuntimeError("FastAPI is required for the correlation API")

    router = APIRouter(prefix="/api/correlation", tags=["correlation"])

    engine = CorrelationEngine(CorrelationConfig())

    @router.post("/incidents")
    def correlate(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            raw_signals = payload.get("signals") or []
            signals = [
                s if isinstance(s, CorrelationSignal) else CorrelationSignal(
                    signal_type=str(s.get("signal_type", "detection")),
                    severity=str(s.get("severity", "medium")),
                    title=str(s.get("title", "Signal")),
                    evaluated_at=str(s.get("evaluated_at", "")),
                    matched_event_ids=list(s.get("matched_event_ids") or []),
                    raw=dict(s.get("raw") or {}),
                )
                for s in raw_signals
            ]
            normalized_events = payload.get("events") or []
            now_raw = payload.get("now")
            now_dt = datetime.fromisoformat(str(now_raw).replace("Z", "+00:00")) if now_raw else None
            incidents = engine.correlate(signals, normalized_events, now=now_dt)
            ids = [incident_store.save(inc) for inc in incidents]
            return {"incident_ids": ids, "incidents": [inc.to_dict() for inc in incidents]}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/incidents")
    def list_incidents(limit: int = 50) -> dict[str, Any]:
        incidents = incident_store.list(limit=limit)
        return {"incidents": [inc.to_dict() for inc in incidents]}

    return router
