"""NIDS Engine orchestrator: signature evaluation, storage, and SIEM escalation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .signatures import SignatureEngine
from .store import NIDSStore


class NIDSEngine:
    """Runs network flows through NIDS signatures, watchlist checks, and SIEM escalation."""

    def __init__(self, db_path: str = "events.db", orchestrator: Any = None) -> None:
        self.db_path = db_path
        self.store = NIDSStore(db_path)
        self.signature_engine = SignatureEngine()
        self.orchestrator = orchestrator

    def process_flows(
        self,
        flows: list[dict[str, Any]],
        *,
        escalate_to_siem: bool = False,
        source_override: str | None = None,
    ) -> dict[str, Any]:
        if not flows:
            return {
                "flows_processed": 0,
                "alerts_count": 0,
                "alerts": [],
                "siem_escalations": 0,
                "incidents_created": 0,
            }

        normalized_flows: list[dict[str, Any]] = []
        for f in flows:
            if not isinstance(f, dict):
                continue
            normalized_flows.append(
                {
                    "flow_id": str(f.get("flow_id") or f"fl-{uuid4().hex[:10]}"),
                    "timestamp": str(f.get("timestamp") or datetime.now(timezone.utc).isoformat()),
                    "src_ip": str(f.get("src_ip") or "0.0.0.0").strip(),
                    "src_port": int(f.get("src_port") or 0),
                    "dst_ip": str(f.get("dst_ip") or "0.0.0.0").strip(),
                    "dst_port": int(f.get("dst_port") or 0),
                    "protocol": str(f.get("protocol") or "TCP").upper(),
                    "bytes_sent": int(f.get("bytes_sent") or 0),
                    "packets": max(1, int(f.get("packets") or 1)),
                    "flags": str(f.get("flags") or ""),
                    "payload_preview": str(f.get("payload_preview") or "")[:500],
                    "dns_query": str(f.get("dns_query") or "")[:255],
                    "process_name": str(f.get("process_name") or ""),
                    "source": source_override or str(f.get("source") or "ingest"),
                }
            )

        watchlist_ips: set[str] = set()
        if self.orchestrator is not None and hasattr(self.orchestrator, "suspicious_ip_store"):
            watchlist_ips = self.orchestrator.suspicious_ip_store.ip_set()

        signatures = self.store.list_signatures(enabled_only=True)
        matched_alerts = self.signature_engine.evaluate_batch(
            signatures,
            normalized_flows,
            watchlist_ips=watchlist_ips,
        )

        # Annotate flows with highest-severity matching alert SID
        sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        by_src_alert: dict[str, dict[str, Any]] = {}
        for alert in matched_alerts:
            src = str(alert.get("src_ip") or "")
            existing = by_src_alert.get(src)
            if existing is None or sev_rank.get(alert["severity"], 0) > sev_rank.get(existing["severity"], 0):
                by_src_alert[src] = alert
        for f in normalized_flows:
            hit = by_src_alert.get(f["src_ip"])
            if hit:
                f["alert_sid"] = hit["sid"]
                f["severity"] = hit["severity"]
            else:
                f["alert_sid"] = None
                f["severity"] = "info"

        self.store.save_flows(normalized_flows)

        # Optionally escalate high/critical alerts into the main SIEM/SOAR pipeline
        incidents_created = 0
        siem_escalations = 0
        if escalate_to_siem and self.orchestrator is not None:
            escalatable = [a for a in matched_alerts if a.get("severity") in {"high", "critical", "medium"}]
            if escalatable:
                raw_siem_events = []
                for a in escalatable:
                    action_name = f"nids_{a['category']}"
                    raw_siem_events.append(
                        {
                            "event_id": f"nids-{a['sid']}-{uuid4().hex[:8]}",
                            "timestamp": a.get("detected_at"),
                            "event_type": "Network",
                            "action": action_name,
                            "status": "failed",
                            "username": "network",
                            "source_ip": a.get("src_ip"),
                            "hostname": a.get("dst_ip") or "SENSOR-NET",
                            "process_name": f"nids:sid-{a['sid']}",
                            "domain": a.get("payload_excerpt") if a.get("category") == "c2" and "." in str(a.get("payload_excerpt")) else None,
                            "metadata": {
                                "source_name": "SentinelNIDS",
                                "sid": a["sid"],
                                "signature_name": a["signature_name"],
                                "mitre_id": a["mitre_id"],
                                "protocol": a["protocol"],
                                "dst_port": a["dst_port"],
                                "match_reason": a["match_reason"],
                                "payload_excerpt": a.get("payload_excerpt", ""),
                            },
                        }
                    )
                siem_result = self.orchestrator.process_raw_events(raw_siem_events, include_history=False)
                siem_escalations = len(raw_siem_events)
                incidents_created = int(siem_result.get("incidents_count") or 0)
                first_inc_id = None
                if siem_result.get("incidents"):
                    first_inc_id = siem_result["incidents"][0].get("incident_id")
                if first_inc_id is not None:
                    for a in escalatable:
                        a["incident_id"] = first_inc_id

        saved_alerts = self.store.save_alerts(matched_alerts)
        return {
            "flows_processed": len(normalized_flows),
            "alerts_count": len(saved_alerts),
            "alerts": saved_alerts,
            "siem_escalations": siem_escalations,
            "incidents_created": incidents_created,
        }
