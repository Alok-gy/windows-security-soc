"""FastAPI router for Network Intrusion Detection System (NIDS) endpoints."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from .engine import NIDSEngine
from .pcap_parser import parse_pcap_bytes
from .sensor import NetworkSensor, SUPPORTED_SCENARIOS, generate_network_scenario
from .signatures import NIDSSignature

logger = logging.getLogger(__name__)
MAX_PCAP_BYTES = 10 * 1024 * 1024  # 10 MB safety limit
MAX_INGEST_FLOWS = 500


def create_nids_router(engine: NIDSEngine, sensor: NetworkSensor) -> APIRouter:
    """Create the /api/nids router attached to the main FastAPI app."""
    router = APIRouter(prefix="/api/nids", tags=["nids"])

    @router.get("/status")
    def get_nids_status() -> dict[str, Any]:
        return {
            "sensor": sensor.get_status(),
            "analytics": engine.store.get_analytics(),
            "scenarios": SUPPORTED_SCENARIOS,
        }

    @router.post("/sensor/start")
    def start_sensor(interval_seconds: int = Query(default=5, ge=2, le=120)) -> dict[str, Any]:
        if not sensor.state.get("psutil_available"):
            raise HTTPException(status_code=503, detail="psutil is not installed; live sensor unavailable")
        return sensor.start(interval_seconds=interval_seconds)

    @router.post("/sensor/stop")
    def stop_sensor() -> dict[str, Any]:
        return sensor.stop()

    @router.post("/sensor/scan")
    def scan_live_once(escalate: bool = Query(default=False)) -> dict[str, Any]:
        try:
            flows = sensor.snapshot_connections(only_new=False)
            result = engine.process_flows(flows, escalate_to_siem=escalate, source_override="live_psutil")
            return {"status": "scanned", "sensor": sensor.get_status(), **result}
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            logger.exception("Live NIDS scan failed")
            raise HTTPException(status_code=500, detail="Live network scan failed") from exc

    @router.get("/alerts")
    def list_alerts(
        limit: int = Query(default=150, ge=1, le=500),
        status: str | None = Query(default=None),
        severity: str | None = Query(default=None),
    ) -> list[dict[str, Any]]:
        return engine.store.list_alerts(limit=limit, status=status, severity=severity)

    @router.post("/alerts/{alert_id}/status")
    def update_alert_status(alert_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            updated = engine.store.update_alert_status(alert_id, str(payload.get("status") or ""))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail="NIDS alert not found")
        return updated

    @router.get("/flows")
    def list_flows(
        limit: int = Query(default=150, ge=1, le=500),
        protocol: str | None = Query(default=None),
        search: str | None = Query(default=None),
    ) -> list[dict[str, Any]]:
        return engine.store.list_flows(limit=limit, protocol=protocol, search=search)

    @router.post("/simulate")
    def simulate_nids(
        scenario: str = Query(default="port_scan"),
        source_ip: str | None = Query(default=None),
        escalate: bool = Query(default=True),
    ) -> dict[str, Any]:
        try:
            flows = generate_network_scenario(scenario, source_ip=source_ip)
            result = engine.process_flows(flows, escalate_to_siem=escalate, source_override="simulator")
            return {"scenario": scenario, **result}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            logger.exception("NIDS simulation failed")
            raise HTTPException(status_code=500, detail="NIDS simulation failed") from exc

    @router.post("/ingest")
    def ingest_flows(payload: dict[str, Any]) -> dict[str, Any]:
        flows = payload.get("flows")
        if not isinstance(flows, list):
            raise HTTPException(status_code=400, detail="flows must be a list")
        if len(flows) > MAX_INGEST_FLOWS:
            raise HTTPException(status_code=400, detail=f"flows batch cannot exceed {MAX_INGEST_FLOWS} items")
        escalate = bool(payload.get("escalate", False))
        try:
            return engine.process_flows(flows, escalate_to_siem=escalate, source_override="ingest")
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/pcap")
    async def analyze_pcap(request: Request, escalate: bool = Query(default=True)) -> dict[str, Any]:
        raw_bytes = await request.body()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Empty PCAP payload")
        if len(raw_bytes) > MAX_PCAP_BYTES:
            raise HTTPException(status_code=413, detail="PCAP file exceeds 10 MB limit")
        try:
            flows = parse_pcap_bytes(raw_bytes, max_packets=500)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        result = engine.process_flows(flows, escalate_to_siem=escalate, source_override="pcap")
        return {"packets_parsed": len(flows), **result}

    @router.get("/signatures")
    def list_signatures() -> list[dict[str, Any]]:
        return [s.to_dict() for s in engine.store.list_signatures()]

    @router.post("/signatures", status_code=201)
    def create_signature(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            sig = NIDSSignature.from_dict(payload)
            return engine.store.create_signature(sig).to_dict()
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise HTTPException(status_code=409, detail=f"Signature SID {payload.get('sid')} already exists") from exc
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.put("/signatures/{sid}")
    def update_signature(sid: int, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            sig = NIDSSignature.from_dict({**payload, "sid": sid})
            updated = engine.store.update_signature(sid, sig)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail="Signature not found")
        return updated.to_dict()

    @router.delete("/signatures/{sid}")
    def delete_signature(sid: int) -> dict[str, bool]:
        if not engine.store.delete_signature(sid):
            raise HTTPException(status_code=404, detail="Signature not found")
        return {"deleted": True}

    return router
