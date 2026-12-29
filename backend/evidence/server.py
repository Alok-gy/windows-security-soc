"""Authenticated remote evidence receiver service (FastAPI)."""

from __future__ import annotations

import hmac
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from .ledger import ReplayError, SegmentedEvidenceLedger


def _parse_agent_tokens() -> dict[str, str]:
    raw_map = os.environ.get("EVIDENCE_AGENT_TOKENS", "").strip()
    if raw_map:
        parsed = json.loads(raw_map)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items() if str(k) and str(v)}
    single_id = os.environ.get("EVIDENCE_AGENT_ID", "").strip()
    single_tok = os.environ.get("EVIDENCE_AGENT_TOKEN", "").strip()
    if single_id and single_tok:
        return {single_id: single_tok}
    return {}


def create_evidence_app(
    ledger_dir: str | Path | None = None,
    *,
    agent_tokens: dict[str, str] | None = None,
    signing_key: str | None = None,
    heartbeat_delayed_seconds: int = 90,
    heartbeat_offline_seconds: int = 300,
    max_records_per_segment: int = 1000,
    max_bytes_per_segment: int = 5 * 1024 * 1024,
    dev_mode: bool | None = None,
) -> FastAPI:
    """Create the standalone SentinelX tamper-evident evidence receiver API."""
    is_dev = (
        bool(dev_mode)
        if dev_mode is not None
        else os.environ.get("EVIDENCE_DEV_MODE", "").strip().lower() in {"1", "true", "yes"}
    )
    tokens = dict(agent_tokens) if agent_tokens is not None else _parse_agent_tokens()
    if not tokens and not is_dev:
        raise RuntimeError(
            "Refusing to start evidence receiver without configured agent tokens. "
            "Set EVIDENCE_AGENT_TOKENS (JSON map) or pass agent_tokens, or set EVIDENCE_DEV_MODE=1 for local dev."
        )

    sig_key = signing_key if signing_key is not None else os.environ.get("EVIDENCE_SIGNING_KEY")
    if not sig_key:
        if is_dev:
            sig_key = "dev-only-insecure-ephemeral-key"
        else:
            raise RuntimeError("EVIDENCE_SIGNING_KEY is required unless EVIDENCE_DEV_MODE=1")

    target_dir = Path(ledger_dir or os.environ.get("EVIDENCE_LEDGER_DIR", "evidence_ledger"))
    ledger = SegmentedEvidenceLedger(
        target_dir,
        signing_key=sig_key,
        max_records_per_segment=max_records_per_segment,
        max_bytes_per_segment=max_bytes_per_segment,
    )

    heartbeats: dict[str, dict[str, Any]] = {}
    hb_lock = threading.Lock()

    app = FastAPI(
        title="SentinelX Remote Evidence Receiver",
        version="1.0.0",
        description="Authenticated segmented hash-chained evidence ledger & agent heartbeat monitor",
    )

    def _authenticate(request: Request) -> str:
        agent_id = (request.headers.get("x-agent-id") or "").strip()
        agent_token = (request.headers.get("x-agent-token") or "").strip()
        if not agent_id:
            raise HTTPException(status_code=401, detail="Missing X-Agent-Id header")
        if is_dev and not tokens:
            return agent_id
        expected = tokens.get(agent_id)
        if not expected or not hmac.compare_digest(agent_token, expected):
            raise HTTPException(status_code=401, detail="Invalid agent credentials")
        return agent_id

    @app.post("/v1/events")
    def ingest_events(request: Request, payload: dict[str, Any]) -> JSONResponse:
        agent_id = _authenticate(request)
        events = payload.get("events")
        if not isinstance(events, list):
            raise HTTPException(status_code=400, detail="events must be a list")
        if len(events) > 500:
            raise HTTPException(status_code=400, detail="events batch cannot exceed 500 records")

        accepted: list[dict[str, Any]] = []
        checkpoints_created: list[dict[str, Any]] = []
        for idx, ev in enumerate(events):
            if not isinstance(ev, dict):
                raise HTTPException(status_code=400, detail=f"events[{idx}] must be an object")
            device_id = str(ev.get("device_id") or agent_id)
            if device_id != agent_id:
                raise HTTPException(
                    status_code=403,
                    detail=f"events[{idx}].device_id '{device_id}' does not match authenticated X-Agent-Id '{agent_id}'",
                )
            try:
                res = ledger.append(
                    device_id=device_id,
                    event_id=str(ev.get("event_id") or ""),
                    source=str(ev.get("source") or "unknown"),
                    event_time=str(ev.get("event_time") or datetime.now(timezone.utc).isoformat()),
                    sequence_number=int(ev["sequence_number"]),
                    payload=ev.get("payload") if isinstance(ev.get("payload"), dict) else {},
                    schema_version=str(ev.get("schema_version") or "1.0"),
                )
            except ReplayError as exc:
                return JSONResponse(
                    status_code=409,
                    content={"detail": str(exc), "accepted_count": len(accepted)},
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=f"Invalid event at index {idx}: {exc}") from exc

            accepted.append(
                {
                    "sequence_number": res["record"]["sequence_number"],
                    "record_hash": res["record"]["record_hash"],
                    "segment_id": res["segment_id"],
                }
            )
            if res["checkpoint"] is not None:
                checkpoints_created.append(res["checkpoint"])

        return JSONResponse(
            status_code=201,
            content={
                "accepted_count": len(accepted),
                "records": accepted,
                "checkpoints_created": checkpoints_created,
            },
        )

    @app.post("/v1/heartbeat")
    def receive_heartbeat(request: Request, payload: dict[str, Any]) -> dict[str, Any]:
        agent_id = _authenticate(request)
        device_id = str(payload.get("device_id") or agent_id).strip()
        if device_id != agent_id:
            raise HTTPException(status_code=403, detail="device_id does not match authenticated X-Agent-Id")
        try:
            backlog = max(0, int(payload.get("queue_backlog") or 0))
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="queue_backlog must be an integer") from exc
        src_status = payload.get("source_status")
        if src_status is None:
            src_status = {}
        elif not isinstance(src_status, dict) or len(src_status) > 50:
            raise HTTPException(status_code=400, detail="source_status must be an object with at most 50 entries")
        now_iso = datetime.now(timezone.utc).isoformat()
        record = {
            "device_id": device_id,
            "source_status": src_status,
            "last_event_time": payload.get("last_event_time"),
            "queue_backlog": backlog,
            "received_at": now_iso,
        }
        with hb_lock:
            heartbeats[device_id] = record
        return {"status": "ok", "heartbeat": record}

    @app.get("/v1/health/agents")
    def list_agent_health(request: Request) -> dict[str, Any]:
        _authenticate(request)
        now = datetime.now(timezone.utc)
        agents: list[dict[str, Any]] = []
        with hb_lock:
            snapshot = dict(heartbeats)
        for device_id, hb in sorted(snapshot.items()):
            rx = datetime.fromisoformat(str(hb["received_at"]).replace("Z", "+00:00"))
            if rx.tzinfo is None:
                rx = rx.replace(tzinfo=timezone.utc)
            age_seconds = max(0.0, (now - rx).total_seconds())
            if age_seconds >= heartbeat_offline_seconds:
                status = "offline"
                note = "heartbeat timeout: outage, shutdown, or possible interference"
            elif age_seconds >= heartbeat_delayed_seconds:
                status = "delayed"
                note = "heartbeat delayed: possible network latency, high load, or service stall"
            else:
                status = "active"
                note = "receiving heartbeats within expected interval"
            agents.append(
                {
                    **hb,
                    "status": status,
                    "age_seconds": round(age_seconds, 1),
                    "note": note,
                }
            )
        return {"agents": agents, "count": len(agents)}

    @app.get("/v1/checkpoints")
    def get_checkpoints(request: Request) -> dict[str, Any]:
        _authenticate(request)
        ckpts = ledger.list_checkpoints()
        return {"checkpoints": ckpts, "count": len(ckpts)}

    return app


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("EVIDENCE_PORT", "8001"))
    uvicorn.run(create_evidence_app(), host="127.0.0.1", port=port)
