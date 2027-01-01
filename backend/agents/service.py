"""Service layer coordinating endpoint agent telemetry, TI enrichment, ML/risk scoring, and evidence ledger."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from backend.correlation.models import CorrelationSignal, Incident
from backend.threat_intel import AVAILABLE_PROVIDERS
from backend.utils.ioc_extractor import extract_iocs

from .ai_copilot import EndpointAICopilot
from .ml_file_detector import FileMalwareMLClassifier
from .store import EndpointAgentStore

logger = logging.getLogger(__name__)


class EndpointAgentService:
    """Bridges the EndpointAgentStore with the existing SIEM pipeline, TI, ML, LLM, and ledger."""

    def __init__(self, db_path: str, orchestrator: Any, *, local_ledger: Any = None) -> None:
        self.db_path = db_path
        self.orchestrator = orchestrator
        self.store = EndpointAgentStore(db_path)
        self.local_ledger = local_ledger or self._init_optional_ledger()
        self.file_ml = FileMalwareMLClassifier()
        self.ai_copilot = EndpointAICopilot(getattr(orchestrator, 'llm_investigator', None))

    @staticmethod
    def _init_optional_ledger() -> Any:
        signing_key = os.environ.get("EVIDENCE_SIGNING_KEY", "").strip()
        ledger_dir = os.environ.get("EVIDENCE_LEDGER_DIR", "").strip()
        if not signing_key or not ledger_dir:
            return None
        try:
            from backend.evidence.ledger import SegmentedEvidenceLedger
            return SegmentedEvidenceLedger(Path(ledger_dir), signing_key=signing_key)
        except Exception as exc:
            logger.warning("Could not initialize optional local evidence ledger: %s", exc)
            return None

    # ------------------------------------------------------------------
    # Stage 2: Threat Intelligence Hash Enrichment (graceful fallback)
    # ------------------------------------------------------------------
    def enrich_hash(self, sha256: str, md5: str = "", file_name: str = "", agent_id: str | None = None) -> dict[str, Any]:
        clean_sha = (sha256 or "").strip().lower()
        clean_md5 = (md5 or "").strip().lower()
        local_hit = self.store.lookup_blocklist(sha256=clean_sha, md5=clean_md5, agent_id=agent_id)
        provider_reports: list[dict[str, Any]] = []
        malicious = False
        label = ""
        score = 0.0

        if local_hit:
            malicious = True
            label = str(local_hit.get("label") or "Local malicious hash blocklist match")
            score = 95.0
            provider_reports.append(
                {
                    "provider": "local_blocklist",
                    "configured": True,
                    "status": "match",
                    "malicious": True,
                    "label": label,
                    "severity": local_hit.get("severity", "critical"),
                }
            )

        # Query configured VirusTotal / OTX providers (lookup_hash) with safe offline fallback
        for prov_cls in AVAILABLE_PROVIDERS:
            provider = prov_cls()
            name = getattr(provider, "name", prov_cls.__name__)
            if name.lower() == "abuseipdb":
                continue  # AbuseIPDB is IP-only
            if not provider.is_configured():
                provider_reports.append({"provider": name, "configured": False, "status": "not_configured", "malicious": None})
                continue
            try:
                res = provider.lookup_hash(clean_sha) if clean_sha else None
                if res is None:
                    provider_reports.append({"provider": name, "configured": True, "status": "no_match_or_offline", "malicious": None})
                    continue
                is_mal = bool(res.malicious)
                provider_reports.append(
                    {
                        "provider": res.provider,
                        "configured": True,
                        "status": "ok",
                        "malicious": is_mal,
                        "confidence": res.confidence,
                        "tags": res.tags or [],
                    }
                )
                if is_mal:
                    malicious = True
                    label = label or f"{res.provider} flagged hash {clean_sha[:12]}..."
                    score = max(score, 90.0)
            except Exception as exc:
                logger.warning("Hash TI lookup failed for %s: %s", name, exc)
                provider_reports.append({"provider": name, "configured": True, "status": "error_fallback", "malicious": None})

        return {
            "sha256": clean_sha,
            "md5": clean_md5,
            "file_name": file_name,
            "malicious": malicious,
            "label": label,
            "score": score,
            "providers": provider_reports,
        }

    # ------------------------------------------------------------------
    # Stage 3: Event Ingestion -> ML -> Risk Score -> Incident -> AI -> Ledger
    # ------------------------------------------------------------------
    def ingest_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        agent_id = str(payload.get("agent_id") or "unknown-agent").strip()
        hostname = str(payload.get("hostname") or agent_id).strip()
        ip_address = str(payload.get("ip_address") or "127.0.0.1").strip()
        event_id = str(payload.get("event_id") or f"agt-{agent_id}-{uuid4().hex[:10]}")
        timestamp = str(payload.get("timestamp") or datetime.now(timezone.utc).isoformat())
        file_name = str(payload.get("file_name") or "").strip()
        file_path = str(payload.get("file_path") or file_name).strip()
        sha256 = str(payload.get("sha256") or "").strip().lower()
        md5 = str(payload.get("md5") or "").strip().lower()
        matched_rules = payload.get("matched_rules") if isinstance(payload.get("matched_rules"), list) else []
        ti_summary = payload.get("ti_summary") if isinstance(payload.get("ti_summary"), list) else []
        is_malicious = bool(payload.get("is_malicious"))
        verdict = str(payload.get("verdict") or ("malicious" if is_malicious else "clean")).lower()
        severity = str(payload.get("severity") or ("high" if is_malicious else "low")).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "high" if is_malicious else "low"
        action_taken = str(payload.get("action_taken") or "logged").lower()
        local_score = float(payload.get("score") or 0.0)
        killed_pids = payload.get("killed_pids") if isinstance(payload.get("killed_pids"), list) else []
        detection_source = str(payload.get("detection_source") or "endpoint_agent")

        # Re-check shared blocklist server-side in case agent didn't reach /enrich-hash
        block_hit = self.store.lookup_blocklist(sha256=sha256, md5=md5, agent_id=agent_id) if (sha256 or md5) else None
        if block_hit and not is_malicious:
            is_malicious = True
            verdict = "malicious"
            severity = str(block_hit.get("severity") or "critical").lower()
            local_score = max(local_score, 95.0)
            matched_rules.append(f"server_blocklist:{block_hit.get('label')}")

        siem_action = "malicious_file_detected" if is_malicious else ("suspicious_file_detected" if verdict == "suspicious" else "file_scanned")
        if action_taken == "quarantined":
            siem_action = "malicious_file_quarantined"
        elif action_taken == "deleted":
            siem_action = "malicious_file_removed"

        norm_event = {
            "event_id": event_id,
            "timestamp": timestamp,
            "event_type": "EndpointFile",
            "username": hostname,
            "source_ip": ip_address,
            "action": siem_action,
            "status": "quarantined" if action_taken == "quarantined" else ("blocked" if is_malicious else "ok"),
            "hostname": hostname,
            "process_name": "sentinel_endpoint_agent",
            "file_name": file_path or file_name,
            "file_hash": sha256 or md5,
            "url": None,
            "domain": None,
            "metadata": {
                "agent_id": agent_id,
                "original_file_name": file_name,
                "original_path": file_path,
                "quarantine_path": payload.get("quarantine_path"),
                "sha256": sha256,
                "md5": md5,
                "file_size": int(payload.get("file_size") or 0),
                "entropy": float(payload.get("entropy") or 0.0),
                "verdict": verdict,
                "severity": severity,
                "score": local_score,
                "matched_rules": matched_rules,
                "detection_source": detection_source,
                "action_taken": action_taken,
                "killed_pids": killed_pids,
                "event_kind": payload.get("event_kind") or "created",
                "ti_summary": ti_summary,
            },
        }

        # Persist event into SQLite events store
        _, inserted_new = self.orchestrator.event_store.store_event_with_status(norm_event)

        # Score file with dedicated RandomForest File ML classifier
        file_ml_res = self.file_ml.predict({
            "file_name": file_name, "original_path": file_path,
            "file_size": int(payload.get("file_size") or 0),
            "entropy": float(payload.get("entropy") or 0.0),
            "matched_rules": matched_rules, "ti_summary": ti_summary,
        })
        norm_event["metadata"]["file_ml"] = file_ml_res
        if file_ml_res["ml_score"] >= 80 and not is_malicious:
            is_malicious = True
            verdict = "malicious"
            severity = "high"
            local_score = max(local_score, float(file_ml_res["ml_score"]))
            matched_rules.append(f"file_ml:RandomForest ({file_ml_res['ml_score']:.0f}/100)")

        # Run ML anomaly scoring via existing IsolationForest detector
        ml_score: float | None = None
        try:
            ml_results = self.orchestrator.ml_detector.score_batch([norm_event], context_events=[norm_event])
            if ml_results:
                self.orchestrator.ml_store.save_batch(ml_results)
                ml_score = float(ml_results[0].anomaly_score)
        except Exception as exc:
            logger.warning("ML scoring failed for agent event %s: %s", event_id, exc)

        # Forward to tamper-evident evidence forwarder if configured
        if inserted_new and getattr(self.orchestrator, "evidence_forwarder", None) is not None:
            try:
                self.orchestrator.evidence_forwarder.enqueue(
                    event_id=event_id,
                    source="EndpointAgent",
                    event_time=timestamp,
                    payload=norm_event,
                )
            except Exception as exc:
                logger.warning("Evidence forwarder enqueue failed: %s", exc)

        # Optionally append directly to local SegmentedEvidenceLedger
        ledger_record_hash: str | None = None
        if inserted_new and self.local_ledger is not None:
            try:
                rec = self.local_ledger.append_record(
                    device_id=agent_id,
                    event_id=event_id,
                    source="EndpointAgent",
                    event_time=timestamp,
                    payload=norm_event,
                    sequence_number=None,
                )
                ledger_record_hash = rec.get("record_hash") if isinstance(rec, dict) else None
            except Exception as exc:
                logger.warning("Local evidence ledger append failed: %s", exc)

        incident_id: int | None = None
        risk_score: float | None = None
        quarantine_item: dict[str, Any] | None = None

        if is_malicious or verdict == "suspicious":
            signal_title = (
                f"Malicious File Download Detected: {file_name}"
                if is_malicious
                else f"Suspicious File Download Flagged: {file_name}"
            )
            signals = [
                CorrelationSignal(
                    signal_type="detection",
                    severity=severity,
                    title=signal_title,
                    evaluated_at=timestamp,
                    matched_event_ids=[event_id],
                    raw={
                        "agent_id": agent_id,
                        "file_name": file_name,
                        "file_path": file_path,
                        "sha256": sha256,
                        "md5": md5,
                        "matched_rules": matched_rules,
                        "action_taken": action_taken,
                        "ledger_record_hash": ledger_record_hash,
                    },
                )
            ]
            incident = Incident(
                title=signal_title,
                severity=severity,
                status="open",
                created_at=timestamp,
                updated_at=timestamp,
                signals=signals,
                evidence_event_ids=[event_id],
                timeline=[norm_event],
            )
            incident_id = self.orchestrator.incident_store.save(incident)
            scored = self.orchestrator.scoring_engine.score_incident(incident, incident_id=incident_id)
            self.orchestrator.score_store.save(incident_id, scored)
            risk_score = float(scored.risk.score)

            iocs = extract_iocs(incident.timeline)
            if sha256 and sha256 not in iocs.get("file_hashes", []):
                iocs.setdefault("file_hashes", []).append(sha256)
            if md5 and md5 not in iocs.get("file_hashes", []):
                iocs.setdefault("file_hashes", []).append(md5)

            ai_context = {
                "incident_id": incident_id,
                "title": incident.title,
                "severity": incident.severity,
                "risk_score": scored.risk.to_dict(),
                "signals": [s.title for s in incident.signals],
                "iocs": iocs,
                "threat_intel": ti_summary,
                "threat_intel_analysis": {"malicious_response_count": 1 if is_malicious else 0, "summary": f"Verdict: {verdict}; Rules: {', '.join(matched_rules) or 'none'}"},
                "classification": incident.classification,
                "classification_reason": incident.classification_reason,
                "timeline": incident.timeline,
            }
            try:
                report = self.orchestrator.llm_investigator.analyze_incident(ai_context)
                self.orchestrator.report_store.save_report(
                    incident_id,
                    report,
                    ti_summary,
                    iocs,
                    ai_context["threat_intel_analysis"],
                )
            except Exception as exc:
                logger.warning("AI investigation summary failed for incident %s: %s", incident_id, exc)

            quarantine_item = self.store.record_quarantine_item(
                {
                    "agent_id": agent_id,
                    "incident_id": incident_id,
                    "event_id": event_id,
                    "file_name": file_name,
                    "original_path": file_path,
                    "quarantine_path": payload.get("quarantine_path"),
                    "sha256": sha256,
                    "md5": md5,
                    "file_size": int(payload.get("file_size") or 0),
                    "entropy": float(payload.get("entropy") or 0.0),
                    "threat_verdict": verdict,
                    "detection_source": detection_source,
                    "matched_rules": matched_rules,
                    "severity": severity,
                    "score": local_score,
                    "risk_score": risk_score,
                    "ml_anomaly_score": ml_score,
                    "ti_summary": ti_summary,
                    "action_taken": action_taken,
                    "killed_pids": killed_pids,
                    "detected_at": timestamp,
                }
            )
            self.store.log_activity(
                agent_id,
                f"threat_{action_taken}",
                file_name,
                severity,
                f"SHA256={sha256[:16]}... | Verdict={verdict.upper()} | Incident=#{incident_id} | Action={action_taken}",
            )
        else:
            self.store.log_activity(agent_id, "file_scanned", file_name, "ok", f"Clean scan (SHA256={sha256[:16]}...)")

        return {
            "status": "ingested",
            "event_id": event_id,
            "incident_id": incident_id,
            "verdict": verdict,
            "severity": severity,
            "risk_score": risk_score,
            "ml_anomaly_score": ml_score,
            "quarantine_id": quarantine_item["id"] if quarantine_item else None,
            "action_taken": action_taken,
            "ledger_record_hash": ledger_record_hash,
        }

    def get_summary(self) -> dict[str, Any]:
        agents = self.store.list_agents()
        q_items = self.store.list_quarantine_items(limit=200)
        return {
            "total_agents": len(agents),
            "online_agents": sum(1 for a in agents if a["status"] == "ONLINE"),
            "degraded_agents": sum(1 for a in agents if a["status"] == "DEGRADED"),
            "offline_agents": sum(1 for a in agents if a["status"] == "OFFLINE"),
            "quarantined_count": sum(1 for q in q_items if q["status"] == "quarantined"),
            "removed_count": sum(1 for q in q_items if q["status"] in {"deleted", "purged"}),
            "pending_approval_count": sum(1 for q in q_items if q["status"] == "pending_approval"),
            "total_detections": len(q_items),
            "agents": agents,
        }
