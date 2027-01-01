"""End-to-end Security Monitoring Pipeline Orchestrator with Human Approval Tracking.

Coordinates:
Raw Events -> Normalization -> Storage -> Detection + Baseline -> Correlation ->
Risk Scoring -> Threat Intelligence -> LLM Investigation -> Human Approval.
"""

from __future__ import annotations

import json
import random
import sqlite3
from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from backend.baseline import BaselineEngine, BaselineRuleStore
from backend.collector.ip_pool import FLAGGED_IPS
from backend.collector.simulator import generate_mixed_ip_batch, generate_scenario
from backend.collector.windows_event_collector import CollectorConfig, WindowsEventCollector
from backend.correlation import CorrelationEngine, CorrelationSignal, IncidentStore
from backend.correlation.models import Incident
from backend.detection import DetectionEngine, DetectionRuleStore
from backend.llm import LLMInvestigator
from backend.ml import IsolationForestAnomalyDetector, MLAnomalyStore
from backend.normalization import normalize_event
from backend.scoring import RiskScoringEngine, ScoreStore
from backend.storage.sqlite_store import SQLiteEventStore
from backend.storage.demo_rules import seed_default_rules
from backend.threat_intel import ThreatIntelDispatcher, SuspiciousIPStore
from backend.threat_intel.analyzer import analyze_threat_intel
from backend.threat_intel.base import ThreatIntelResult
from backend.utils.ioc_extractor import extract_iocs


class PipelineStore:
    """Stores AI investigation reports and human approval decisions for incidents."""

    def __init__(
        self,
        db_path: str = "events.db",
        threat_intel_dispatcher: ThreatIntelDispatcher | None = None,
    ) -> None:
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
                CREATE TABLE IF NOT EXISTS investigation_reports (
                    incident_id INTEGER PRIMARY KEY,
                    summary TEXT NOT NULL,
                    risk_assessment TEXT,
                    recommended_actions_json TEXT,
                    mitigation_plan TEXT,
                    is_mock INTEGER DEFAULT 0,
                    threat_intel_json TEXT,
                    threat_intel_analysis_json TEXT NOT NULL DEFAULT '{}',
                    investigation_steps_json TEXT NOT NULL DEFAULT '[]',
                    iocs_json TEXT,
                    full_analysis_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(incident_id) REFERENCES incidents(id)
                )
                """
            )
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(investigation_reports)").fetchall()
            }
            if "threat_intel_analysis_json" not in columns:
                connection.execute(
                    "ALTER TABLE investigation_reports ADD COLUMN threat_intel_analysis_json TEXT NOT NULL DEFAULT '{}'"
                )
            if "investigation_steps_json" not in columns:
                connection.execute(
                    "ALTER TABLE investigation_reports ADD COLUMN investigation_steps_json TEXT NOT NULL DEFAULT '[]'"
                )
            if "full_analysis_json" not in columns:
                connection.execute(
                    "ALTER TABLE investigation_reports ADD COLUMN full_analysis_json TEXT NOT NULL DEFAULT '{}'"
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS human_approvals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    action_index INTEGER NOT NULL,
                    action_text TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    decided_at TEXT,
                    notes TEXT,
                    UNIQUE(incident_id, action_index),
                    FOREIGN KEY(incident_id) REFERENCES incidents(id)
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

    def get_meta(self, key: str) -> str | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT value FROM pipeline_meta WHERE key = ?",
                (key,),
            ).fetchone()
            return str(row[0]) if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO pipeline_meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )

    def save_report(
        self,
        incident_id: int,
        report: dict[str, Any],
        threat_intel: list[dict[str, Any]],
        iocs: dict[str, Any],
        threat_intel_analysis: dict[str, Any] | None = None,
    ) -> None:
        actions = report.get("recommended_actions", [])
        ti_analysis = threat_intel_analysis or report.get("threat_intel_analysis") or {}
        investigation_steps = report.get("investigation_steps") or []
        raw_full = report.get("full_analysis") or report
        full_analysis = (
            {k: v for k, v in raw_full.items() if k != "analysis"}
            if isinstance(raw_full, dict)
            else {}
        )
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO investigation_reports
                (incident_id, summary, risk_assessment, recommended_actions_json,
                 mitigation_plan, is_mock, threat_intel_json, threat_intel_analysis_json,
                  investigation_steps_json, iocs_json, full_analysis_json)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    summary = excluded.summary,
                    risk_assessment = excluded.risk_assessment,
                    recommended_actions_json = excluded.recommended_actions_json,
                    mitigation_plan = excluded.mitigation_plan,
                    is_mock = excluded.is_mock,
                    threat_intel_json = excluded.threat_intel_json,
                    threat_intel_analysis_json = excluded.threat_intel_analysis_json,
                    investigation_steps_json = excluded.investigation_steps_json,
                    iocs_json = excluded.iocs_json,
                    full_analysis_json = excluded.full_analysis_json
                """,
                (
                    incident_id,
                    report.get("summary", ""),
                    report.get("risk_assessment", ""),
                    json.dumps(actions),
                    report.get("mitigation_plan", ""),
                    1 if report.get("is_mock") else 0,
                    json.dumps(threat_intel),
                    json.dumps(ti_analysis),
                    json.dumps(investigation_steps),
                    json.dumps(iocs),
                    json.dumps(full_analysis),
                ),
            )
            # Create default pending approval entries for each recommended action
            for idx, action_text in enumerate(actions):
                connection.execute(
                    """
                    INSERT INTO human_approvals (incident_id, action_index, action_text, status)
                    VALUES (?, ?, ?, 'pending')
                    ON CONFLICT(incident_id, action_index) DO UPDATE SET
                        action_text = excluded.action_text
                    """,
                    (incident_id, idx, str(action_text)),
                )

    def update_classification_context(self, incident_id: int, classification: str, reason: str) -> bool:
        """Keep the persisted investigation step aligned with the analyst label."""
        labels = {
            "pending": "Pending analyst review",
            "true_positive": "True positive",
            "false_positive": "False positive",
        }
        label = labels.get(classification, labels["pending"])
        clean_reason = reason.strip() or "No analyst reason has been recorded yet."
        with self._connection() as connection:
            row = connection.execute(
                "SELECT investigation_steps_json FROM investigation_reports WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if not row:
                return False
            steps = self._load_json(row[0], [])
            if not isinstance(steps, list):
                steps = []
            self._update_step_four(steps, label, clean_reason)
            full_analysis = self._load_json(
                connection.execute(
                    "SELECT full_analysis_json FROM investigation_reports WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()[0],
                {},
            )
            if isinstance(full_analysis, dict):
                full_analysis_steps = full_analysis.get("investigation_steps")
                if isinstance(full_analysis_steps, list):
                    self._update_step_four(full_analysis_steps, label, clean_reason)
                analysis_document = full_analysis.get("analysis")
                if isinstance(analysis_document, dict) and isinstance(analysis_document.get("steps"), list):
                    self._update_step_four(analysis_document["steps"], label, clean_reason)
            connection.execute(
                "UPDATE investigation_reports SET investigation_steps_json = ?, full_analysis_json = ? WHERE incident_id = ?",
                (json.dumps(steps), json.dumps(full_analysis), incident_id),
            )
            return True

    @staticmethod
    def _update_step_four(steps: list[Any], label: str, clean_reason: str) -> None:
        for step in steps:
            if isinstance(step, dict) and str(step.get("step")) == "4":
                step["simple_explanation"] = (
                    f"Current label: {label}. This label is controlled by the analyst and can be changed after reviewing the evidence."
                )
                step["detailed_explanation"] = f"Reason: {clean_reason}"
                step["details"] = f"Reason: {clean_reason}"
                step["findings"] = [f"Current analyst label: {label}"]
                step["reasoning"] = ["The final classification is a manual analyst decision."]
                step["source_evidence"] = ["Classification is not changed automatically by the system."]
                step["evidence"] = list(step["source_evidence"])
                step["limitations"] = (
                    ["The label remains pending until an analyst records a decision."]
                    if label == "Pending analyst review"
                    else []
                )

    def record_decision(
        self,
        incident_id: int,
        action_index: int,
        status: str,
        notes: str | None = None,
    ) -> dict[str, Any]:
        """Record analyst approval or rejection for a recommended mitigation."""
        clean_status = str(status).strip().lower()
        if clean_status not in {"approved", "rejected", "pending"}:
            raise ValueError("Status must be 'approved', 'rejected', or 'pending'")
        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE human_approvals
                SET status = ?, decided_at = ?, notes = ?
                WHERE incident_id = ? AND action_index = ?
                """,
                (clean_status, now, notes or "", incident_id, action_index),
            )
            if cursor.rowcount == 0:
                # If the approval row was not seeded, preserve the actual action text.
                row = connection.execute(
                    "SELECT recommended_actions_json FROM investigation_reports WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                action_text = "Recommended action"
                if row and row[0]:
                    try:
                        actions = json.loads(row[0])
                        if isinstance(actions, list) and 0 <= action_index < len(actions):
                            action_text = str(actions[action_index])
                    except (TypeError, ValueError, json.JSONDecodeError):
                        pass
                connection.execute(
                    """
                    INSERT INTO human_approvals (incident_id, action_index, action_text, status, decided_at, notes)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (incident_id, action_index, action_text, clean_status, now, notes or ""),
                )
        return {
            "incident_id": incident_id,
            "action_index": action_index,
            "status": clean_status,
            "decided_at": now,
            "notes": notes,
        }

    def get_approvals(self, incident_id: int) -> list[dict[str, Any]]:
        """Return all human approval records for an incident."""
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """
                SELECT id, incident_id, action_index, action_text, status, decided_at, notes
                FROM human_approvals WHERE incident_id = ? ORDER BY action_index ASC
                """,
                (incident_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_report(self, incident_id: int) -> dict[str, Any] | None:
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                "SELECT * FROM investigation_reports WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if not row:
                return None
            approvals = self.get_approvals(incident_id)
            full_analysis = self._load_json(row["full_analysis_json"], {})
            steps = self._load_json(row["investigation_steps_json"], [])
            iocs = self._load_json(row["iocs_json"], {})
            threat_intel = self._load_json(row["threat_intel_json"], [])
            ti_analysis = self._load_json(row["threat_intel_analysis_json"], {})
            analysis_document = (
                full_analysis.get("analysis") if isinstance(full_analysis, dict) else None
            )
            if not isinstance(analysis_document, dict) or not analysis_document:
                limitations: list[str] = []
                for step in steps if isinstance(steps, list) else []:
                    if isinstance(step, dict):
                        for lim in step.get("limitations") or []:
                            if lim not in limitations:
                                limitations.append(lim)
                analysis_document = {
                    "schema_version": "1.0",
                    "source": full_analysis.get("analysis_source") if isinstance(full_analysis, dict) else None,
                    "summary": {
                        "simple": full_analysis.get("summary_simple", row["summary"]) if isinstance(full_analysis, dict) else row["summary"],
                        "detailed": full_analysis.get("summary_detailed", row["summary"]) if isinstance(full_analysis, dict) else row["summary"],
                    },
                    "risk_assessment": {
                        "simple": full_analysis.get("risk_assessment_simple", row["risk_assessment"]) if isinstance(full_analysis, dict) else row["risk_assessment"],
                        "detailed": full_analysis.get("risk_assessment_detailed", row["risk_assessment"]) if isinstance(full_analysis, dict) else row["risk_assessment"],
                    },
                    "recommended_actions": self._load_json(row["recommended_actions_json"], []),
                    "mitigation_plan": row["mitigation_plan"],
                    "steps": steps if isinstance(steps, list) else [],
                    "limitations": limitations,
                    "iocs": iocs,
                    "threat_intel": threat_intel,
                    "threat_intel_analysis": ti_analysis,
                }
            return {
                "incident_id": row["incident_id"],
                "summary": row["summary"],
                "risk_assessment": row["risk_assessment"],
                "summary_simple": full_analysis.get("summary_simple", row["summary"])
                if isinstance(full_analysis, dict)
                else row["summary"],
                "summary_detailed": full_analysis.get("summary_detailed", row["summary"])
                if isinstance(full_analysis, dict)
                else row["summary"],
                "risk_assessment_simple": full_analysis.get("risk_assessment_simple", row["risk_assessment"])
                if isinstance(full_analysis, dict)
                else row["risk_assessment"],
                "risk_assessment_detailed": full_analysis.get("risk_assessment_detailed", row["risk_assessment"])
                if isinstance(full_analysis, dict)
                else row["risk_assessment"],
                "recommended_actions": self._load_json(row["recommended_actions_json"], []),
                "mitigation_plan": row["mitigation_plan"],
                "is_mock": bool(row["is_mock"]),
                "analysis_source": full_analysis.get("analysis_source")
                if isinstance(full_analysis, dict)
                else None,
                "threat_intel": threat_intel,
                "threat_intel_analysis": ti_analysis,
                "investigation_steps": steps,
                "iocs": iocs,
                "analysis": analysis_document,
                "full_analysis": full_analysis,
                "created_at": row["created_at"],
                "approvals": approvals,
            }

    @staticmethod
    def _load_json(value: Any, default: Any) -> Any:
        if value in (None, ""):
            return default
        try:
            return json.loads(value)
        except (TypeError, ValueError, json.JSONDecodeError):
            return default



VALID_ATTACK_SEVERITIES = ("low", "medium", "high", "critical")

# Scenario to incident title mapping
SCENARIO_TITLES = {
    "failed_logins": "Failed Login Attempts",
    "network_scan": "Network Scan Detected",
    "suspicious_process": "PowerShell Execution Rule",
    "file_access": "Suspicious File Access",
    "login_then_success": "Brute Force Detection",
    "privilege_escalation": "Privilege Escalation Attempt",
    "malicious_ip": "Malicious IP Attack",
    "data_exfiltration": "Data Exfiltration Pattern",
    "ransomware": "Ransomware Activity"
}


class PipelineOrchestrator:
    """Glues together ingestion, detection, baseline, correlation, scoring, TI, AI and Approvals."""

    def __init__(
        self,
        db_path: str = "events.db",
        threat_intel_dispatcher: ThreatIntelDispatcher | None = None,
        evidence_forwarder: Any = None,
    ) -> None:
        self.db_path = db_path
        self.event_store = SQLiteEventStore(db_path)
        self.detection_store = DetectionRuleStore(db_path)
        self.baseline_store = BaselineRuleStore(db_path)
        self.incident_store = IncidentStore(db_path)
        self.score_store = ScoreStore(db_path)
        self.report_store = PipelineStore(db_path)
        self.ml_store = MLAnomalyStore(db_path)
        self.suspicious_ip_store = SuspiciousIPStore(db_path)
        from backend.evidence.forwarder import EvidenceForwarder
        from backend.soar.playbook_engine import SOARPlaybookEngine

        self.soar_engine = SOARPlaybookEngine(db_path)
        self.evidence_forwarder = (
            evidence_forwarder
            if evidence_forwarder is not None
            else EvidenceForwarder.from_env(db_path=db_path)
        )

        self.detection_engine = DetectionEngine()
        self.baseline_engine = BaselineEngine()
        self.ml_detector = IsolationForestAnomalyDetector()
        self.correlation_engine = CorrelationEngine()
        self.scoring_engine = RiskScoringEngine()
        self.ti_dispatcher = (
            threat_intel_dispatcher
            if threat_intel_dispatcher is not None
            else ThreatIntelDispatcher()
        )
        self.llm_investigator = LLMInvestigator()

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

    def process_raw_events(
        self,
        raw_events: list[dict[str, Any]],
        include_history: bool = True,
        *,
        severity_override: str | None = None,
        randomize_risk_by_severity: bool = False,
        explicit_not_flagged_ip: str | None = None,
    ) -> dict[str, Any]:
        """Normalize, evaluate, correlate, score, enrich, and investigate events."""
        if self.report_store.get_meta("default_rules_seeded") != "1":
            seed_default_rules(self)
            self.report_store.set_meta("default_rules_seeded", "1")
        normalized_list = []
        evidence_enqueued = 0
        for raw in raw_events:
            norm = normalize_event(raw)
            _, inserted_new = self.event_store.store_event_with_status(norm)
            normalized_list.append(norm)
            if inserted_new and self.evidence_forwarder is not None:
                try:
                    self.evidence_forwarder.enqueue(
                        event_id=str(norm.get("event_id") or f"ev-{norm.get('timestamp')}"),
                        source=str(norm.get("event_type") or "Windows"),
                        event_time=norm.get("timestamp"),
                        payload=norm,
                    )
                    evidence_enqueued += 1
                except Exception as exc:
                    import logging
                    logging.getLogger(__name__).warning("Failed to enqueue event for evidence forwarding: %s", exc)

        detection_rules = self.detection_store.list(enabled_only=True)
        baseline_rules = self.baseline_store.list(enabled_only=True)
        lookback_minutes = max(
            [rule.time_window_minutes for rule in detection_rules]
            + [rule.window_minutes for rule in baseline_rules]
            + [1]
        )
        latest_timestamp = _latest_event_timestamp(normalized_list) or datetime.now(timezone.utc)
        evaluation_events = (
            self.event_store.get_events_since(
                latest_timestamp - timedelta(minutes=lookback_minutes)
            )
            if include_history
            else normalized_list
        )

        # 1. Detection Rule Evaluation over the persisted rolling window.
        alerts = self.detection_engine.evaluate_rules(detection_rules, evaluation_events)

        # 2. Baseline Engine Evaluation over the persisted rolling window.
        deviations = self.baseline_engine.evaluate_rules(baseline_rules, evaluation_events)

        # 2b. ML Anomaly Detection (Isolation Forest) over the incoming batch,
        # using the rolling evaluation window for burst-count context.
        ml_results = self.ml_detector.score_batch(
            normalized_list,
            context_events=evaluation_events,
        )
        self.ml_store.save_batch(ml_results)
        ml_anomalies = [item for item in ml_results if item.is_anomaly]

        # 2c. Watchlist Suspicious IP Match across evaluation events.
        watchlist_ips = self.suspicious_ip_store.ip_set()
        watchlist_matches = [
            ev for ev in evaluation_events if str(ev.get("source_ip") or "").strip() in watchlist_ips
        ]

        # 3. Form Correlation Signals
        signals: list[CorrelationSignal] = []
        for alert in alerts:
            signals.append(
                CorrelationSignal(
                    signal_type="detection",
                    severity=alert.severity,
                    title=alert.rule_name,
                    evaluated_at=alert.evaluated_at,
                    matched_event_ids=alert.matched_event_ids,
                    raw=alert.to_dict(),
                )
            )
        for dev in deviations:
            signals.append(
                CorrelationSignal(
                    signal_type="baseline",
                    severity=dev.severity,
                    title=f"Baseline Deviation: {dev.baseline_name}",
                    evaluated_at=dev.evaluated_at,
                    matched_event_ids=dev.matched_event_ids,
                    raw=dev.to_dict(),
                )
            )
        if watchlist_matches:
            matched_ids = [
                str(ev.get("event_id") or ev.get("record_number"))
                for ev in watchlist_matches
                if ev.get("event_id") is not None or ev.get("record_number") is not None
            ]
            matched_ips = sorted({str(ev.get("source_ip")) for ev in watchlist_matches if ev.get("source_ip")})
            signals.append(
                CorrelationSignal(
                    signal_type="detection",
                    severity="critical",
                    title="Suspicious IP Watchlist Match",
                    evaluated_at=latest_timestamp.isoformat(),
                    matched_event_ids=matched_ids,
                    raw={"matched_ips": matched_ips, "count": len(watchlist_matches)},
                )
            )
        if ml_anomalies:
            sev_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            by_actor: dict[str, list[Any]] = {}
            for item in ml_anomalies:
                actor = item.source_ip or "local"
                by_actor.setdefault(actor, []).append(item)
            for actor, group in by_actor.items():
                top_anomaly = max(group, key=lambda item: (sev_order.get(item.severity, 1), item.anomaly_score))
                max_score = max(item.anomaly_score for item in group)
                signals.append(
                    CorrelationSignal(
                        signal_type="ml_anomaly",
                        severity=top_anomaly.severity,
                        title=f"ML Anomaly: Isolation Forest ({actor}, score {max_score:.1f}/100)",
                        evaluated_at=latest_timestamp.isoformat(),
                        matched_event_ids=[item.event_id for item in group],
                        raw={
                            "algorithm": "IsolationForest",
                            "actor": actor,
                            "anomalies_count": len(group),
                            "max_anomaly_score": max_score,
                            "top_reasons": top_anomaly.reasons,
                            "anomaly_event_scores": [
                                {"event_id": item.event_id, "score": item.anomaly_score, "reasons": item.reasons}
                                for item in group
                            ],
                        },
                    )
                )

        # 4. Correlation into Incidents (merging into open persisted incidents when include_history=True)
        existing_open = (
            self.incident_store.list(limit=100, status_filter=("open", "in_review"))
            if include_history
            else None
        )
        incidents = self.correlation_engine.correlate(
            signals,
            evaluation_events,
            existing_incidents=existing_open,
        )
        processed_incidents: list[dict[str, Any]] = []

        for incident in incidents:
            # Extract IOCs and query Threat Intelligence before finalizing severity/scoring
            iocs = extract_iocs(incident.timeline)
            ti_results = self.ti_dispatcher.enrich_iocs(iocs)
            ti_data = [
                {
                    "provider": r.provider,
                    "indicator": r.indicator,
                    "indicator_type": r.indicator_type,
                    "malicious": r.malicious,
                    "confidence": r.confidence,
                    "tags": r.tags or [],
                    "raw": r.raw or {},
                }
                for r in ti_results
            ]
            ti_analysis = analyze_threat_intel(ti_data)

            confirmed_malicious = set(ti_analysis.get("confirmed_malicious_ip_addresses") or [])
            is_unflagged_explicit_ip = bool(
                explicit_not_flagged_ip
                and ti_analysis.get("malicious_response_count", 0) == 0
                and explicit_not_flagged_ip not in confirmed_malicious
            )

            if is_unflagged_explicit_ip:
                incident.severity = "low"
            elif severity_override == "random":
                incident.severity = random.choice(VALID_ATTACK_SEVERITIES)
            elif isinstance(severity_override, str) and severity_override.strip().lower() in VALID_ATTACK_SEVERITIES:
                incident.severity = severity_override.strip().lower()

            incident_id = self.incident_store.save(incident)

            # 5. Risk Scoring
            scored = self.scoring_engine.score_incident(
                incident,
                incident_id=incident_id,
                randomize_by_severity=randomize_risk_by_severity,
            )
            if is_unflagged_explicit_ip and scored.risk.level != "low":
                scored = self.scoring_engine.score_incident(
                    incident,
                    incident_id=incident_id,
                    randomize_by_severity=True,
                )
            self.score_store.save(incident_id, scored)

            # 7. LLM AI Investigation
            context = {
                "incident_id": incident_id,
                "title": incident.title,
                "severity": incident.severity,
                "risk_score": scored.risk.to_dict(),
                "signals": [s.title for s in incident.signals],
                "iocs": iocs,
                "threat_intel": ti_data,
                "threat_intel_analysis": ti_analysis,
                "classification": incident.classification,
                "classification_reason": incident.classification_reason,
                "timeline": incident.timeline,
            }
            report = self.llm_investigator.analyze_incident(context)
            report["threat_intel_analysis"] = ti_analysis
            self.report_store.save_report(incident_id, report, ti_data, iocs, ti_analysis)
            approvals = self.report_store.get_approvals(incident_id)

            processed_incidents.append(
                {
                    "incident_id": incident_id,
                    "id": incident_id,
                    "title": incident.title,
                    "severity": incident.severity,
                    "incident": incident.to_dict(),
                    "risk": scored.risk.to_dict(),
                    "iocs": iocs,
                    "threat_intel": ti_data,
                    "threat_intel_analysis": ti_analysis,
                    "confirmed_malicious_ip_addresses": ti_analysis.get("confirmed_malicious_ip_addresses", []),
                    "ai_report": report,
                    "approvals": approvals,
                }
            )

        return {
            "processed_events_count": len(normalized_list),
            "alerts_count": len(alerts),
            "deviations_count": len(deviations),
            "ml_evaluated_count": len(ml_results),
            "ml_anomalies_count": len(ml_anomalies),
            "ml_normal_count": len(ml_results) - len(ml_anomalies),
            "ml_anomalies": [item.to_dict() for item in ml_anomalies],
            "evidence_enqueued": evidence_enqueued,
            "incidents_count": len(processed_incidents),
            "incidents": processed_incidents,
        }

    def reset_demo_data(self) -> dict[str, Any]:
        """Clear runtime events, incidents, ML scores, SOAR state, and collector cursors while keeping rules & watchlist."""
        tables_to_clear = (
            "human_approvals",
            "investigation_reports",
            "incident_risk_scores",
            "incident_events",
            "incidents",
            "events",
            "ml_anomalies",
            "blocked_ips",
            "quarantined_assets",
            "soar_execution_log",
            "collector_cursors",
            "nids_flows",
            "nids_alerts",
            "quarantined_files",
            "agent_commands",
            "agent_activity_log",
            "blocked_domains",
        )
        with self._connection() as connection:
            existing = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            for table in tables_to_clear:
                if table in existing:
                    connection.execute(f"DELETE FROM {table}")
        return {
            "status": "reset",
            "preserved": {
                "detection_rules": len(self.detection_store.list()),
                "baseline_rules": len(self.baseline_store.list()),
                "watchlist_ips": len(self.suspicious_ip_store.list()),
            },
        }

    def reinvestigate_incident(self, incident_id: int) -> dict[str, Any] | None:
        """Re-run the five-step analysis using the stored incident evidence."""
        incident = self.incident_store.get(incident_id)
        if incident is None:
            return None

        risk_data = self.score_store.get(incident_id) or {}
        stored_report = self.report_store.get_report(incident_id) or {}
        iocs = stored_report.get("iocs") or extract_iocs(incident.timeline)
        ti_data = stored_report.get("threat_intel") or []
        ti_analysis = stored_report.get("threat_intel_analysis") or analyze_threat_intel(ti_data)
        context = {
            "incident_id": incident_id,
            "title": incident.title,
            "severity": incident.severity,
            "risk_score": risk_data,
            "signals": [signal.title for signal in incident.signals],
            "iocs": iocs,
            "threat_intel": ti_data,
            "threat_intel_analysis": ti_analysis,
            "classification": incident.classification,
            "classification_reason": incident.classification_reason,
            "timeline": incident.timeline,
        }
        report = self.llm_investigator.analyze_incident(context)
        report["threat_intel_analysis"] = ti_analysis
        self.report_store.save_report(incident_id, report, ti_data, iocs, ti_analysis)
        return {
            "incident_id": incident_id,
            "id": incident_id,
            "incident": incident.to_dict(),
            "risk": risk_data,
            "iocs": iocs,
            "threat_intel": ti_data,
            "threat_intel_analysis": ti_analysis,
            "confirmed_malicious_ip_addresses": ti_analysis.get("confirmed_malicious_ip_addresses", []),
            "ai_report": report,
            "report": self.report_store.get_report(incident_id),
            "approvals": self.report_store.get_approvals(incident_id),
        }


    def run_simulation(
        self,
        scenario_name: str = "suspicious_process",
        source_ip: str | None = None,
        *,
        randomize_severity: bool = False,
        severity: str | None = None,
    ) -> dict[str, Any]:
        """Generate safe synthetic events and execute the complete pipeline."""
        clean_ip = source_ip.strip() if isinstance(source_ip, str) and source_ip.strip() else None
        raw_events = generate_scenario(scenario_name, source_ip=clean_ip)
        clean_sev = severity.strip().lower() if isinstance(severity, str) and severity.strip() else None
        if clean_sev is not None and clean_sev not in VALID_ATTACK_SEVERITIES:
            raise ValueError(f"severity must be one of {', '.join(VALID_ATTACK_SEVERITIES)}")
        severity_override = clean_sev if clean_sev is not None else ("random" if randomize_severity else None)
        is_flagged_source = bool(
            clean_ip and (clean_ip in FLAGGED_IPS or clean_ip in self.suspicious_ip_store.ip_set())
        )
        explicit_not_flagged_ip = clean_ip if (clean_ip and not is_flagged_source and clean_sev is None) else None
        result = self.process_raw_events(
            raw_events,
            include_history=False,
            severity_override=severity_override,
            randomize_risk_by_severity=bool(severity_override is not None),
            explicit_not_flagged_ip=explicit_not_flagged_ip,
        )
        result["scenario"] = scenario_name

        # Override incident titles with scenario-specific names and persist to SQLite
        if scenario_name in SCENARIO_TITLES:
            expected_title = SCENARIO_TITLES[scenario_name]
            for incident in result.get("incidents", []):
                title_for_incident = (
                    "Unflagged IP Activity Check"
                    if (
                        scenario_name == "malicious_ip"
                        and explicit_not_flagged_ip
                        and incident.get("severity") == "low"
                        and explicit_not_flagged_ip not in (incident.get("confirmed_malicious_ip_addresses") or [])
                    )
                    else expected_title
                )
                if incident.get("title") and incident["title"] != title_for_incident:
                    incident["title"] = title_for_incident
                    incident["incident"]["title"] = title_for_incident
                    inc_id = incident.get("incident_id") or incident.get("id")
                    if inc_id is not None:
                        self.incident_store.update_title(int(inc_id), title_for_incident)

        return result

    def run_mixed_simulation(
        self,
        count: int = 6,
        *,
        randomize_severity: bool = False,
        severity: str | None = None,
    ) -> dict[str, Any]:
        """Generate a mixed batch of flagged and not-flagged IPs from the 150-IP pool."""
        raw_events = generate_mixed_ip_batch(count=count)
        clean_sev = severity.strip().lower() if isinstance(severity, str) and severity.strip() else None
        if clean_sev is not None and clean_sev not in VALID_ATTACK_SEVERITIES:
            raise ValueError(f"severity must be one of {', '.join(VALID_ATTACK_SEVERITIES)}")
        severity_override = clean_sev if clean_sev is not None else ("random" if randomize_severity else None)
        result = self.process_raw_events(
            raw_events,
            include_history=False,
            severity_override=severity_override,
            randomize_risk_by_severity=bool(severity_override is not None),
        )
        result["scenario"] = "mixed_ip_batch"
        return result

    def get_dashboard_summary(
        self,
        incident_limit: int = 20,
        active_page: int = 1,
        closed_page: int = 1,
    ) -> dict[str, Any]:
        """Aggregate stats and paginated incidents for SOC dashboard display."""
        limit = max(1, min(int(incident_limit), 200))
        active_pg = max(1, int(active_page))
        closed_pg = max(1, int(closed_page))

        events = self.event_store.get_recent_events(limit=50)
        incidents = self.incident_store.list(limit=500)

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        status_counts = {"open": 0, "in_review": 0, "closed": 0}
        active_raw: list[Incident] = []
        closed_raw: list[Incident] = []

        one_week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        weekly_open = 0
        weekly_in_review = 0
        weekly_closed = 0
        weekly_high = 0
        weekly_medium = 0
        weekly_low = 0
        weekly_total = 0

        for inc in incidents:
            status = inc.status if inc.status in status_counts else "open"
            status_counts[status] += 1
            sev = inc.severity.lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

            if status == "closed":
                closed_raw.append(inc)
            else:
                active_raw.append(inc)

            if inc.created_at >= one_week_ago:
                weekly_total += 1
                if status == "open":
                    weekly_open += 1
                elif status == "in_review":
                    weekly_in_review += 1
                elif status == "closed":
                    weekly_closed += 1
                if sev in ("high", "critical"):
                    weekly_high += 1
                elif sev == "medium":
                    weekly_medium += 1
                elif sev == "low":
                    weekly_low += 1

        active_total = len(active_raw)
        closed_total = len(closed_raw)
        active_pages = max(1, (active_total + limit - 1) // limit)
        closed_pages = max(1, (closed_total + limit - 1) // limit)
        active_pg = min(active_pg, active_pages)
        closed_pg = min(closed_pg, closed_pages)

        active_slice = active_raw[(active_pg - 1) * limit : active_pg * limit]
        closed_slice = closed_raw[(closed_pg - 1) * limit : closed_pg * limit]

        def _enrich(inc: Incident) -> dict[str, Any]:
            inc_dict = inc.to_dict()
            status = inc.status if inc.status in status_counts else "open"
            inc_id = inc.id
            return {
                "id": inc_id,
                "title": inc.title,
                "severity": inc.severity,
                "status": status,
                "analyst_comment": inc.analyst_comment,
                "classification": inc.classification,
                "classification_reason": inc.classification_reason,
                "classification_updated_at": inc.classification_updated_at,
                "created_at": inc.created_at,
                "updated_at": inc.updated_at,
                "signals": inc_dict["signals"],
                "evidence_event_ids": inc.evidence_event_ids,
                "timeline": inc.timeline,
                "risk": self.score_store.get(inc_id) if inc_id else None,
                "report": self.report_store.get_report(inc_id) if inc_id else None,
            }

        active_incidents = [_enrich(inc) for inc in active_slice]
        closed_incidents = [_enrich(inc) for inc in closed_slice]

        ml_counts = self.ml_store.get_summary_counts()
        ml_recent = self.ml_store.get_recent(limit=25, anomalies_only=False)

        return {
            "total_events": self.event_store.count_events(),
            "total_incidents": active_total,
            "closed_incidents_count": closed_total,
            "severity_counts": sev_counts,
            "status_counts": status_counts,
            "recent_events": events[:20],
            "incidents": active_incidents,
            "closed_incidents": closed_incidents,
            "pagination": {
                "limit": limit,
                "active_page": active_pg,
                "active_total": active_total,
                "active_pages": active_pages,
                "closed_page": closed_pg,
                "closed_total": closed_total,
                "closed_pages": closed_pages,
            },
            "ml_summary": {
                **self.ml_detector.get_status(),
                **ml_counts,
                "recent_results": ml_recent,
            },
            "weekly_stats": {
                "total": weekly_total,
                "open": weekly_open,
                "in_review": weekly_in_review,
                "closed": weekly_closed,
                "high_critical": weekly_high,
                "medium": weekly_medium,
                "low": weekly_low,
            },
            "soar_summary": self.soar_engine.store.get_status(),
        }

def _latest_event_timestamp(events: list[dict[str, Any]]) -> datetime | None:
    timestamps: list[datetime] = []
    for event in events:
        value = event.get("timestamp")
        if not value:
            continue
        try:
            timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            continue
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        timestamps.append(timestamp.astimezone(timezone.utc))
    return max(timestamps) if timestamps else None





