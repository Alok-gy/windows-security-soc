"""Central FastAPI application and REST endpoints for the SOC Dashboard."""

from __future__ import annotations

import html
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from fastapi import FastAPI, HTTPException, Query
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import HTMLResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles
except ImportError:  # pragma: no cover
    FastAPI = None
    HTTPException = None
    CORSMiddleware = None
    HTMLResponse = None
    JSONResponse = None
    StaticFiles = None

from backend.baseline.api import create_baseline_router
from backend.baseline.baseline_store import BaselineRuleStore
from backend.collector.continuous_collector import CollectorCursorStore
from backend.collector.ip_pool import FLAGGED_IPS, MIXED_IP_POOL, NOT_FLAGGED_IPS
from backend.collector.simulator import generate_scenario
from backend.collector.windows_event_collector import CollectorConfig, WindowsEventCollector
from backend.detection.api import create_detection_router
from backend.detection.rule_store import DetectionRuleStore
from backend.storage.pipeline import PipelineOrchestrator
from backend.correlation.models import VALID_CLASSIFICATIONS, VALID_STATUSES
from backend.threat_intel import AVAILABLE_PROVIDERS, SuspiciousIPStore
from backend.threat_intel.analyzer import analyze_threat_intel
from backend.utils.config import apply_env
from backend.utils.ioc_extractor import is_public_routable_ip


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = PROJECT_ROOT / "frontend"


def create_app(db_path: str = "events.db"):
    """Create and configure the central FastAPI application."""
    if FastAPI is None:
        raise RuntimeError("FastAPI is required to run the SOC Dashboard server")

    application = FastAPI(
        title="Windows Security Monitoring & AI Threat Analysis SOC",
        description="3rd-Year College Cybersecurity Demonstration System",
        version="1.0.0",
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    orchestrator = PipelineOrchestrator(db_path=db_path)
    detection_store = DetectionRuleStore(db_path=db_path)
    baseline_store = BaselineRuleStore(db_path=db_path)

    # Sub-routers for Rule & Baseline Management
    application.include_router(create_detection_router(detection_store))
    application.include_router(create_baseline_router(baseline_store))

    # --- HTML UI Routes ---

    @application.get("/", response_class=HTMLResponse)
    def index_page() -> str:
        index_file = FRONTEND_DIR / "index.html"
        if not index_file.exists():
            return HTMLResponse("<h1>SOC Dashboard Frontend Not Found</h1>", headers={"Cache-Control": "no-store"})
        return HTMLResponse(index_file.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    @application.get("/detection-rules", response_class=HTMLResponse)
    def detection_rules_page() -> str:
        page = FRONTEND_DIR / "detection_rules.html"
        return page.read_text(encoding="utf-8")

    @application.get("/baselines", response_class=HTMLResponse)
    def baselines_page() -> str:
        page = FRONTEND_DIR / "baselines.html"
        return page.read_text(encoding="utf-8")

    # --- API Endpoints ---

    @application.get("/api/overview")
    def get_overview() -> dict[str, Any]:
        """Return SOC summary stats, active incidents, and recent events."""
        return orchestrator.get_dashboard_summary()

    @application.get("/api/events")
    def get_events(limit: int = Query(50, ge=1, le=500)) -> list[dict[str, Any]]:
        """Return recently collected and normalized events."""
        return orchestrator.event_store.get_recent_events(limit=limit)

    @application.get("/api/incidents")
    def get_incidents(
        limit: int = Query(200, ge=1, le=500),
        status: str | None = Query(default=None),
    ) -> list[dict[str, Any]]:
        """Return incidents for the alerts view and API clients."""
        incidents = orchestrator.incident_store.list(limit=limit, status_filter=status)
        result: list[dict[str, Any]] = []
        for incident in incidents:
            item = incident.to_dict()
            item["risk"] = orchestrator.score_store.get(incident.id) if incident.id else None
            item["report"] = orchestrator.report_store.get_report(incident.id) if incident.id else None
            result.append(item)
        return result


    @application.post("/api/events/collect")
    def collect_windows_events(channels: list[str] = Query(default=["System", "Application"])) -> dict[str, Any]:
        """Trigger one live batch collection from Windows Event Logs using stored cursors."""
        try:
            config = CollectorConfig(channels=tuple(channels), records_per_channel=20)
            collector = WindowsEventCollector(config)
            cursors = CollectorCursorStore(orchestrator.db_path)
            raw_events, updated_cursors = collector.collect_since(cursors.load())
            pipeline_result = orchestrator.process_raw_events(raw_events) if raw_events else {
                "processed_events_count": 0,
                "alerts_count": 0,
                "deviations_count": 0,
                "incidents_count": 0,
                "incidents": [],
            }
            if raw_events:
                cursors.save(updated_cursors)
            return {"status": "success", "collected": len(raw_events), "pipeline": pipeline_result}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Windows event collection failed: {exc}")

    @application.post("/api/pipeline/simulate")
    def run_simulation(
        scenario: str = Query(default="suspicious_process"),
        source_ip: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Generate safe synthetic events and execute the end-to-end detection, scoring & AI analysis pipeline."""
        try:
            scenario = scenario.strip().lower()
            clean_ip = SuspiciousIPStore.validate_ip(source_ip) if source_ip and source_ip.strip() else None
            return orchestrator.run_simulation(scenario_name=scenario, source_ip=clean_ip)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Simulation failed: {exc}") from exc

    @application.post("/api/pipeline/simulate-mixed")
    def run_mixed_simulation(count: int = Query(default=6, ge=2, le=20)) -> dict[str, Any]:
        """Run a mixed simulation batch sampling both flagged and not-flagged IPs from the 150-IP pool."""
        try:
            return orchestrator.run_mixed_simulation(count=count)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Mixed simulation failed: {exc}") from exc

    @application.get("/api/simulator/ips")
    def get_simulator_ip_pool() -> dict[str, Any]:
        """Return the 150 mixed simulation IPs (75 flagged + 75 not-flagged)."""
        return {
            "total": len(MIXED_IP_POOL),
            "flagged_count": len(FLAGGED_IPS),
            "not_flagged_count": len(NOT_FLAGGED_IPS),
            "ips": MIXED_IP_POOL,
        }

    @application.post("/api/incidents/{incident_id}/investigation")
    def rerun_investigation(incident_id: int) -> dict[str, Any]:
        """Re-run the complete five-step AI/evidence investigation for an incident."""
        try:
            result = orchestrator.reinvestigate_incident(incident_id)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Investigation failed: {exc}") from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return result

    @application.post("/api/actions/decide")
    def decide_action(payload: dict[str, Any]) -> dict[str, Any]:
        """Human approval / rejection of an AI-recommended mitigation action."""
        try:
            incident_id = int(payload["incident_id"])
            action_index = int(payload["action_index"])
            status = str(payload["status"])
            notes = payload.get("notes")
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid decision payload: {exc}") from exc
        if orchestrator.incident_store.get(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        try:
            decision = orchestrator.report_store.record_decision(
                incident_id=incident_id,
                action_index=action_index,
                status=status,
                notes=notes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if status.strip().lower() == "approved":
            incident_obj = orchestrator.incident_store.get(incident_id)
            report_obj = orchestrator.report_store.get_report(incident_id) or {}
            actions = report_obj.get("recommended_actions") or []
            action_text = actions[action_index] if 0 <= action_index < len(actions) else f"Action {action_index + 1}"
            incident_payload = {
                "timeline": incident_obj.timeline if incident_obj else [],
                "report": report_obj,
            }
            decision["soar_execution"] = orchestrator.soar_engine.execute_for_approval(
                incident_id=incident_id,
                action_index=action_index,
                action_text=str(action_text),
                incident_data=incident_payload,
                watchlist_store=orchestrator.suspicious_ip_store,
            )
        return decision

    @application.get("/api/soar/status")
    def get_soar_status() -> dict[str, Any]:
        """Return active IP blocklist, quarantined assets, and SOAR execution log."""
        return orchestrator.soar_engine.store.get_status()

    @application.post("/api/soar/block-ip")
    def soar_block_ip(payload: dict[str, Any]) -> dict[str, Any]:
        """Manually block an IP address on the active blocklist."""
        ip = str(payload.get("ip") or "").strip()
        reason = str(payload.get("reason") or "Manual analyst block").strip()
        try:
            rec = orchestrator.soar_engine.store.block_ip(ip=ip, reason=reason, source="manual")
            orchestrator.soar_engine.store.log_execution(
                incident_id=None,
                action_index=None,
                playbook_name="manual_block_ip",
                target=ip,
                status="executed",
                details=f"Manually blocked IP {ip}: {reason}",
            )
            return rec
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/soar/unblock-ip")
    def soar_unblock_ip(payload: dict[str, Any]) -> dict[str, Any]:
        """Unblock an IP address from the active blocklist."""
        ip = str(payload.get("ip") or "").strip()
        res = orchestrator.soar_engine.store.unblock_ip(ip)
        if res is None:
            raise HTTPException(status_code=404, detail="Blocked IP not found")
        return res

    @application.post("/api/soar/restore-asset")
    def soar_restore_asset(payload: dict[str, Any]) -> dict[str, Any]:
        """Restore a quarantined account or host."""
        asset_key = str(payload.get("asset_key") or "").strip()
        res = orchestrator.soar_engine.store.restore_asset(asset_key)
        if res is None:
            raise HTTPException(status_code=404, detail="Quarantined asset not found")
        return res

    @application.get("/api/incidents/{incident_id}/export")
    def export_incident_report(
        incident_id: int,
        format: str = Query(default="html", pattern="^(html|json)$"),
    ):
        """Export a forensic incident report in HTML or JSON format."""
        inc = orchestrator.incident_store.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        report = orchestrator.report_store.get_report(incident_id) or {}
        risk = orchestrator.score_store.get(incident_id)
        soar_all = orchestrator.soar_engine.store.get_status(limit=200)
        soar_logs = [l for l in soar_all.get("execution_log", []) if l.get("incident_id") == incident_id]

        risk_score = risk.get("risk_score") if isinstance(risk, dict) else getattr(risk, "risk_score", None)
        risk_level = risk.get("risk_level") if isinstance(risk, dict) else getattr(risk, "risk_level", None)

        payload = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "incident": {
                "id": inc.id,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "classification": inc.classification,
                "classification_reason": inc.classification_reason,
                "analyst_comment": inc.analyst_comment,
                "created_at": inc.created_at,
                "updated_at": inc.updated_at,
                "timeline": inc.timeline,
                "signals": [
                    {"signal_type": s.signal_type, "severity": s.severity, "title": s.title, "evaluated_at": s.evaluated_at}
                    for s in inc.signals
                ],
            },
            "risk": {"risk_score": risk_score, "risk_level": risk_level} if risk else None,
            "report": report,
            "soar_executions": soar_logs,
        }
        if format == "json":
            return JSONResponse(
                content=payload,
                headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}-report.json"'},
            )

        esc = html.escape
        steps_html = "".join(
            f"<li><strong>Step {esc(str(s.get('step', '')))}: {esc(str(s.get('title', '')))}</strong> — {esc(str(s.get('simple_explanation', s.get('simple', ''))))}</li>"
            for s in (report.get("investigation_steps") or [])
        ) or "<li>No AI investigation steps recorded.</li>"
        signals_html = "".join(
            f"<li>[{esc(s.signal_type)}] {esc(s.title)} ({esc(s.severity)})</li>"
            for s in inc.signals
        ) or "<li>No signals</li>"
        timeline_html = "".join(
            f"<li>{esc(str(t.get('timestamp', '')))} — <strong>{esc(str(t.get('action', t.get('event_type', 'Event'))))}</strong> (User: {esc(str(t.get('username', '-')))}, IP: {esc(str(t.get('source_ip', '-')))})</li>"
            for t in inc.timeline
        ) or "<li>No timeline entries</li>"
        soar_html = "".join(
            f"<li><code>{esc(str(l.get('playbook_name', '')))}</code> on <code>{esc(str(l.get('target', '')))}</code> — {esc(str(l.get('status', '')))} ({esc(str(l.get('details', '')))})</li>"
            for l in soar_logs
        ) or "<li>No SOAR playbooks executed for this incident.</li>"

        html_doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Incident #{incident_id} Forensic Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;max-width:900px;margin:32px auto;padding:0 20px;color:#0f172a;line-height:1.5}}h1{{margin-bottom:4px}}.meta{{color:#64748b;font-size:0.9rem;margin-bottom:20px}}.card{{border:1px solid #e2e8f0;border-radius:10px;padding:16px 20px;margin-bottom:16px;background:#f8fafc}}h2{{margin-top:0;font-size:1rem;color:#1e293b}}code{{background:#e2e8f0;padding:2px 5px;border-radius:4px}}</style>
</head><body>
<h1>Incident #{incident_id}: {esc(inc.title)}</h1>
<div class="meta">Severity: <strong>{esc(inc.severity.upper())}</strong> | Status: <strong>{esc(inc.status)}</strong> | Risk: <strong>{esc(str(risk_score if risk_score is not None else 'N/A'))}</strong> | Classification: <strong>{esc(inc.classification)}</strong> | Created: {esc(inc.created_at)}</div>
<div class="card"><h2>AI Summary &amp; Risk</h2><p>{esc(str(report.get('summary_simple') or report.get('summary') or 'N/A'))}</p><p><strong>Risk Assessment:</strong> {esc(str(report.get('risk_assessment_simple') or report.get('risk_assessment') or 'N/A'))}</p></div>
<div class="card"><h2>5-Step Investigation</h2><ul>{steps_html}</ul></div>
<div class="card"><h2>Triggered Signals ({len(inc.signals)})</h2><ul>{signals_html}</ul></div>
<div class="card"><h2>Event Timeline ({len(inc.timeline)})</h2><ul>{timeline_html}</ul></div>
<div class="card"><h2>SOAR Playbook Executions ({len(soar_logs)})</h2><ul>{soar_html}</ul></div>
<div class="card"><h2>Analyst Notes</h2><p>{esc(inc.analyst_comment or 'No analyst notes recorded.')}</p></div>
</body></html>"""
        return HTMLResponse(
            content=html_doc,
            headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}-report.html"'},
        )

    collector_state: dict[str, Any] = {
        "running": False,
        "interval_seconds": 10,
        "cycles": 0,
        "last_run_at": None,
        "last_events_count": 0,
        "last_error": None,
    }
    collector_stop = threading.Event()
    collector_thread: dict[str, threading.Thread | None] = {"thread": None}

    def _collector_loop() -> None:
        while not collector_stop.is_set():
            try:
                cursor_store = CollectorCursorStore(db_path)
                cursors = cursor_store.load()
                collector = WindowsEventCollector(CollectorConfig(channels=["System", "Application"]))
                raw_events, new_cursors = collector.collect_since(last_record_numbers=cursors)
                if new_cursors:
                    cursor_store.save(new_cursors)
                if raw_events:
                    orchestrator.process_raw_events(raw_events)
                collector_state["cycles"] += 1
                collector_state["last_events_count"] = len(raw_events)
                collector_state["last_run_at"] = datetime.now(timezone.utc).isoformat()
                collector_state["last_error"] = None
            except Exception as exc:
                collector_state["last_error"] = str(exc)
            collector_stop.wait(collector_state["interval_seconds"])
        collector_state["running"] = False

    @application.get("/api/collector/status")
    def get_collector_status() -> dict[str, Any]:
        return dict(collector_state)

    @application.post("/api/collector/start")
    def start_live_collector(interval_seconds: int = Query(default=10, ge=3, le=300)) -> dict[str, Any]:
        if not collector_state["running"]:
            collector_state["interval_seconds"] = interval_seconds
            collector_stop.clear()
            collector_state["running"] = True
            t = threading.Thread(target=_collector_loop, daemon=True)
            collector_thread["thread"] = t
            t.start()
        return dict(collector_state)

    @application.post("/api/collector/stop")
    def stop_live_collector() -> dict[str, Any]:
        collector_stop.set()
        collector_state["running"] = False
        return dict(collector_state)


    @application.post("/api/incidents/{incident_id}/status")
    def update_incident_status(incident_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        """Set an alarm to open, in_review, or closed."""
        status = str(payload.get("status") or "").strip().lower()
        if status not in VALID_STATUSES:
            raise HTTPException(status_code=400, detail="status must be open, in_review, or closed")
        try:
            updated = orchestrator.incident_store.update_status(incident_id, status)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not updated:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident_id": incident_id, "status": status}


    @application.post("/api/incidents/{incident_id}/comment")
    def update_incident_comment(incident_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        """Save an analyst comment on an alarm."""
        comment = str(payload.get("comment") or "")
        if len(comment) > 2000:
            raise HTTPException(status_code=400, detail="Comment must be 2000 characters or fewer")
        updated = orchestrator.incident_store.update_comment(incident_id, comment)
        if not updated:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident_id": incident_id, "analyst_comment": comment.strip()}

    @application.post("/api/incidents/{incident_id}/classification")
    def update_incident_classification(incident_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        """Save the analyst's true-positive/false-positive decision and reason."""
        classification = str(payload.get("classification") or "").strip().lower()
        reason = str(payload.get("reason") or "")
        if classification not in VALID_CLASSIFICATIONS:
            raise HTTPException(
                status_code=400,
                detail="classification must be pending, true_positive, or false_positive",
            )
        try:
            updated = orchestrator.incident_store.update_classification(
                incident_id, classification, reason
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not updated:
            raise HTTPException(status_code=404, detail="Incident not found")
        orchestrator.report_store.update_classification_context(incident_id, classification, reason.strip())
        incident = orchestrator.incident_store.get(incident_id)
        return incident.to_dict() if incident else {"incident_id": incident_id, "classification": classification}

    @application.get("/api/ml/status")
    def get_ml_status() -> dict[str, Any]:
        """Return Isolation Forest model metadata, AI engine status, and recent ML detections."""
        ai_configured = orchestrator.llm_investigator.is_configured()
        return {
            **orchestrator.ml_detector.get_status(),
            **orchestrator.ml_store.get_summary_counts(),
            "ai_engine": {
                "configured": ai_configured,
                "mode": "DeepSeek LLM" if ai_configured else "Evidence-Based Offline AI",
                "status": "Connected (DeepSeek LLM)" if ai_configured else "Connected (Offline Evidence Mode)",
            },
            "recent_results": orchestrator.ml_store.get_recent(limit=30, anomalies_only=False),
        }

    @application.post("/api/ml/train")
    def retrain_ml_model(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Retrain the Isolation Forest model on stored events combined with baseline samples."""
        body = payload or {}
        limit = int(body.get("limit", 2000))
        stored_events = orchestrator.event_store.get_recent_events(limit=max(1, min(limit, 10000)))
        status = orchestrator.ml_detector.fit_from_events(stored_events, include_default_baseline=True)
        return {
            **status,
            **orchestrator.ml_store.get_summary_counts(),
        }

    @application.post("/api/ml/retrain-from-feedback")
    def retrain_ml_from_feedback() -> dict[str, Any]:
        """Closed-loop ML retraining using analyst-marked False Positive incidents."""
        all_incidents = orchestrator.incident_store.list(limit=500)
        fp_incidents = [inc for inc in all_incidents if (inc.classification or "").lower() == "false_positive"]
        fp_event_ids: set[str] = set()
        for inc in fp_incidents:
            for eid in inc.evidence_event_ids or []:
                fp_event_ids.add(str(eid))
        recent_events = orchestrator.event_store.get_recent_events(limit=1000)
        fp_events = [ev for ev in recent_events if str(ev.get("event_id") or "") in fp_event_ids]
        if not fp_events:
            raise HTTPException(
                status_code=400,
                detail="No False Positive incidents with stored events found yet. Mark an incident as False Positive first.",
            )
        status = orchestrator.ml_detector.fit_from_events(fp_events, include_default_baseline=True)
        rescored = orchestrator.ml_detector.score_batch(recent_events[:50])
        orchestrator.ml_store.save_batch(rescored)
        return {
            "status": "retrained_from_feedback",
            "feedback_incidents": len(fp_incidents),
            "feedback_events": len(fp_events),
            **status,
            **orchestrator.ml_store.get_summary_counts(),
        }

    @application.post("/api/ml/analyze")
    def analyze_ml_events(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Score supplied events (or recent stored events) with the Isolation Forest detector."""
        body = payload or {}
        events = body.get("events")
        if events is None:
            events = orchestrator.event_store.get_recent_events(limit=50)
        if not isinstance(events, list):
            raise HTTPException(status_code=400, detail="events must be a list")
        results = orchestrator.ml_detector.score_batch(events)
        if body.get("save"):
            orchestrator.ml_store.save_batch(results)
        return {
            "evaluated": len(results),
            "anomalies_count": sum(1 for item in results if item.is_anomaly),
            "results": [item.to_dict() for item in results],
        }

    @application.get("/api/threat-intel/status")
    def get_ti_status() -> list[dict[str, Any]]:
        """Return configured status of Threat Intelligence providers without revealing API keys."""
        status_list = []
        for prov_cls in AVAILABLE_PROVIDERS:
            instance = prov_cls()
            status_list.append(
                {
                    "provider": instance.name,
                    "configured": instance.is_configured(),
                    "status": "Configured" if instance.is_configured() else "Not Configured / Missing API Key",
                }
            )
        return status_list

    @application.get("/api/threat-intel/watchlist")
    def list_suspicious_ips() -> list[dict[str, Any]]:
        """Return all suspicious IPs configured in the watchlist."""
        return orchestrator.suspicious_ip_store.list()

    @application.post("/api/threat-intel/watchlist", status_code=201)
    def add_suspicious_ip(payload: dict[str, Any]) -> dict[str, Any]:
        """Add a suspicious IP address to the watchlist."""
        try:
            ip = str(payload.get("ip") or "")
            label = str(payload.get("label") or "")
            return orchestrator.suspicious_ip_store.add(ip=ip, label=label, source="user")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.delete("/api/threat-intel/watchlist/{ip}")
    def remove_suspicious_ip(ip: str) -> dict[str, bool]:
        """Delete a suspicious IP address from the watchlist."""
        if not orchestrator.suspicious_ip_store.delete(ip):
            raise HTTPException(status_code=404, detail="Suspicious IP not found")
        return {"deleted": True}

    @application.post("/api/threat-intel/lookup")
    def lookup_threat_intel(payload: dict[str, Any]) -> dict[str, Any]:
        """Query all configured TI providers (VirusTotal, AbuseIPDB, OTX) for an IP address."""
        raw_ip = str(payload.get("ip") or payload.get("indicator") or "").strip()
        try:
            clean_ip = SuspiciousIPStore.validate_ip(raw_ip)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        is_public = is_public_routable_ip(clean_ip)
        provider_reports: list[dict[str, Any]] = []
        ti_dicts: list[dict[str, Any]] = []

        for prov_cls in AVAILABLE_PROVIDERS:
            provider = prov_cls()
            configured = provider.is_configured()
            if not configured:
                provider_reports.append({
                    "provider": provider.name,
                    "configured": False,
                    "status": "not_configured",
                    "result": None,
                })
                continue
            if not is_public:
                provider_reports.append({
                    "provider": provider.name,
                    "configured": True,
                    "status": "skipped_non_public_ip",
                    "result": None,
                })
                continue
            res = provider.lookup_ip(clean_ip)
            if res is None:
                provider_reports.append({
                    "provider": provider.name,
                    "configured": True,
                    "status": "no_response_or_rate_limited",
                    "result": None,
                })
            else:
                res_dict = {
                    "provider": res.provider,
                    "indicator": res.indicator,
                    "indicator_type": res.indicator_type,
                    "malicious": res.malicious,
                    "confidence": res.confidence,
                    "tags": res.tags or [],
                    "raw": res.raw or {},
                }
                ti_dicts.append(res_dict)
                provider_reports.append({
                    "provider": provider.name,
                    "configured": True,
                    "status": "ok",
                    "result": res_dict,
                })

        return {
            "ip": clean_ip,
            "is_public": is_public,
            "providers": provider_reports,
            "analysis": analyze_threat_intel(ti_dicts),
        }

    return application


if "PYTEST_CURRENT_TEST" not in os.environ:
    apply_env(PROJECT_ROOT / ".env")
    app = create_app(str(PROJECT_ROOT / "events.db")) if FastAPI is not None else None
else:
    app = None


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000, reload=False)

