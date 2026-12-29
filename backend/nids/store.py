"""SQLite persistence for NIDS signatures, captured flows, and alerts."""

from __future__ import annotations

import json
import sqlite3

from backend.utils.db import connect_sqlite
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from .signatures import DEFAULT_SIGNATURES, NIDSSignature

VALID_ALERT_STATUSES = {"open", "acknowledged", "resolved"}


class NIDSStore:
    """Persists NIDS rules, flow logs, and generated intrusion alerts in SQLite."""

    def __init__(self, db_path: str = "events.db") -> None:
        self.db_path = db_path
        self._init_db()
        self.seed_default_signatures()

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
                CREATE TABLE IF NOT EXISTS nids_signatures (
                    sid INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    dest_ports_json TEXT NOT NULL DEFAULT '[]',
                    payload_regex TEXT NOT NULL DEFAULT '',
                    rate_threshold INTEGER NOT NULL DEFAULT 1,
                    window_seconds INTEGER NOT NULL DEFAULT 60,
                    distinct_ports_threshold INTEGER NOT NULL DEFAULT 0,
                    dns_min_length INTEGER NOT NULL DEFAULT 0,
                    dns_min_entropy REAL NOT NULL DEFAULT 0.0,
                    severity TEXT NOT NULL,
                    mitre_id TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS nids_flows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flow_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    src_port INTEGER NOT NULL DEFAULT 0,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER NOT NULL DEFAULT 0,
                    protocol TEXT NOT NULL,
                    bytes_sent INTEGER NOT NULL DEFAULT 0,
                    packets INTEGER NOT NULL DEFAULT 1,
                    flags TEXT NOT NULL DEFAULT '',
                    payload_preview TEXT NOT NULL DEFAULT '',
                    dns_query TEXT NOT NULL DEFAULT '',
                    process_name TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'live',
                    alert_sid INTEGER,
                    severity TEXT NOT NULL DEFAULT 'info'
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS nids_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sid INTEGER NOT NULL,
                    signature_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    mitre_id TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL DEFAULT '',
                    dst_port INTEGER NOT NULL DEFAULT 0,
                    protocol TEXT NOT NULL,
                    match_reason TEXT NOT NULL,
                    payload_excerpt TEXT NOT NULL DEFAULT '',
                    packets_count INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'open',
                    incident_id INTEGER,
                    detected_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pipeline_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_nids_flows_ts ON nids_flows(id DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_nids_alerts_status ON nids_alerts(status, id DESC)")

    def seed_default_signatures(self) -> None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM pipeline_meta WHERE key = 'default_nids_signatures_seeded'"
            ).fetchone()
            if row and row[0] == "1":
                return
            for sig in DEFAULT_SIGNATURES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO nids_signatures (
                        sid, name, category, protocol, dest_ports_json, payload_regex,
                        rate_threshold, window_seconds, distinct_ports_threshold,
                        dns_min_length, dns_min_entropy, severity, mitre_id, description, enabled
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sig.sid,
                        sig.name,
                        sig.category,
                        sig.protocol,
                        json.dumps(sig.dest_ports or []),
                        sig.payload_regex or "",
                        sig.rate_threshold,
                        sig.window_seconds,
                        sig.distinct_ports_threshold,
                        sig.dns_min_length,
                        sig.dns_min_entropy,
                        sig.severity,
                        sig.mitre_id,
                        sig.description,
                        1 if sig.enabled else 0,
                    ),
                )
            conn.execute(
                """
                INSERT INTO pipeline_meta (key, value) VALUES ('default_nids_signatures_seeded', '1')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """
            )

    # --- Signatures CRUD ---
    @staticmethod
    def _row_to_sig(row: sqlite3.Row) -> NIDSSignature:
        return NIDSSignature(
            sid=int(row["sid"]),
            name=row["name"],
            category=row["category"],
            protocol=row["protocol"],
            dest_ports=json.loads(row["dest_ports_json"] or "[]"),
            payload_regex=row["payload_regex"] or None,
            rate_threshold=int(row["rate_threshold"]),
            window_seconds=int(row["window_seconds"]),
            distinct_ports_threshold=int(row["distinct_ports_threshold"]),
            dns_min_length=int(row["dns_min_length"]),
            dns_min_entropy=float(row["dns_min_entropy"]),
            severity=row["severity"],
            mitre_id=row["mitre_id"],
            description=row["description"],
            enabled=bool(row["enabled"]),
        )

    def list_signatures(self, enabled_only: bool = False) -> list[NIDSSignature]:
        sql = "SELECT * FROM nids_signatures"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY sid ASC"
        with self._connect() as conn:
            rows = conn.execute(sql).fetchall()
        return [self._row_to_sig(r) for r in rows]

    def create_signature(self, sig: NIDSSignature) -> NIDSSignature:
        sig.validate()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO nids_signatures (
                    sid, name, category, protocol, dest_ports_json, payload_regex,
                    rate_threshold, window_seconds, distinct_ports_threshold,
                    dns_min_length, dns_min_entropy, severity, mitre_id, description, enabled
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sig.sid,
                    sig.name,
                    sig.category,
                    sig.protocol,
                    json.dumps(sig.dest_ports or []),
                    sig.payload_regex or "",
                    sig.rate_threshold,
                    sig.window_seconds,
                    sig.distinct_ports_threshold,
                    sig.dns_min_length,
                    sig.dns_min_entropy,
                    sig.severity,
                    sig.mitre_id,
                    sig.description,
                    1 if sig.enabled else 0,
                ),
            )
        return sig

    def update_signature(self, sid: int, sig: NIDSSignature) -> NIDSSignature | None:
        sig.sid = int(sid)
        sig.validate()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE nids_signatures SET
                    name = ?, category = ?, protocol = ?, dest_ports_json = ?,
                    payload_regex = ?, rate_threshold = ?, window_seconds = ?,
                    distinct_ports_threshold = ?, dns_min_length = ?, dns_min_entropy = ?,
                    severity = ?, mitre_id = ?, description = ?, enabled = ?
                WHERE sid = ?
                """,
                (
                    sig.name,
                    sig.category,
                    sig.protocol,
                    json.dumps(sig.dest_ports or []),
                    sig.payload_regex or "",
                    sig.rate_threshold,
                    sig.window_seconds,
                    sig.distinct_ports_threshold,
                    sig.dns_min_length,
                    sig.dns_min_entropy,
                    sig.severity,
                    sig.mitre_id,
                    sig.description,
                    1 if sig.enabled else 0,
                    int(sid),
                ),
            )
            if cur.rowcount == 0:
                return None
        return sig

    def delete_signature(self, sid: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM nids_signatures WHERE sid = ?", (int(sid),))
            return cur.rowcount > 0

    # --- Flows & Alerts ---
    def save_flows(self, flows: list[dict[str, Any]]) -> int:
        if not flows:
            return 0
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO nids_flows (
                    flow_id, timestamp, src_ip, src_port, dst_ip, dst_port, protocol,
                    bytes_sent, packets, flags, payload_preview, dns_query, process_name,
                    source, alert_sid, severity
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(f.get("flow_id") or ""),
                        str(f.get("timestamp") or datetime.now(timezone.utc).isoformat()),
                        str(f.get("src_ip") or "0.0.0.0"),
                        int(f.get("src_port") or 0),
                        str(f.get("dst_ip") or "0.0.0.0"),
                        int(f.get("dst_port") or 0),
                        str(f.get("protocol") or "TCP").upper(),
                        int(f.get("bytes_sent") or 0),
                        int(f.get("packets") or 1),
                        str(f.get("flags") or ""),
                        str(f.get("payload_preview") or "")[:500],
                        str(f.get("dns_query") or "")[:255],
                        str(f.get("process_name") or ""),
                        str(f.get("source") or "live"),
                        int(f["alert_sid"]) if f.get("alert_sid") is not None else None,
                        str(f.get("severity") or "info").lower(),
                    )
                    for f in flows
                ],
            )
        return len(flows)

    def save_alerts(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not alerts:
            return []
        saved: list[dict[str, Any]] = []
        with self._connect() as conn:
            for a in alerts:
                cur = conn.execute(
                    """
                    INSERT INTO nids_alerts (
                        sid, signature_name, category, severity, mitre_id, src_ip, dst_ip,
                        dst_port, protocol, match_reason, payload_excerpt, packets_count,
                        status, incident_id, detected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(a["sid"]),
                        str(a["signature_name"]),
                        str(a.get("category") or "custom"),
                        str(a.get("severity") or "medium").lower(),
                        str(a.get("mitre_id") or "T1071"),
                        str(a.get("src_ip") or ""),
                        str(a.get("dst_ip") or ""),
                        int(a.get("dst_port") or 0),
                        str(a.get("protocol") or "TCP").upper(),
                        str(a.get("match_reason") or ""),
                        str(a.get("payload_excerpt") or "")[:240],
                        int(a.get("packets_count") or 1),
                        str(a.get("status") or "open"),
                        int(a["incident_id"]) if a.get("incident_id") is not None else None,
                        str(a.get("detected_at") or datetime.now(timezone.utc).isoformat()),
                    ),
                )
                item = dict(a)
                item["id"] = cur.lastrowid
                item["status"] = str(a.get("status") or "open")
                saved.append(item)
        return saved

    def list_flows(
        self,
        limit: int = 150,
        protocol: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if protocol and protocol.upper() != "ALL":
            clauses.append("UPPER(protocol) = ?")
            params.append(protocol.upper())
        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR payload_preview LIKE ? OR dns_query LIKE ? OR process_name LIKE ?)")
            params.extend([like, like, like, like, like])
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM nids_flows{where} ORDER BY id DESC LIMIT ?", params).fetchall()
        return [dict(r) for r in rows]

    def list_alerts(
        self,
        limit: int = 150,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status and status.lower() != "all":
            clauses.append("LOWER(status) = ?")
            params.append(status.lower())
        if severity and severity.lower() != "all":
            clauses.append("LOWER(severity) = ?")
            params.append(severity.lower())
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM nids_alerts{where} ORDER BY id DESC LIMIT ?", params).fetchall()
        return [dict(r) for r in rows]

    def update_alert_status(self, alert_id: int, status: str) -> dict[str, Any] | None:
        clean = str(status or "").strip().lower()
        if clean not in VALID_ALERT_STATUSES:
            raise ValueError(f"status must be one of {', '.join(sorted(VALID_ALERT_STATUSES))}")
        with self._connect() as conn:
            cur = conn.execute("UPDATE nids_alerts SET status = ? WHERE id = ?", (clean, int(alert_id)))
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM nids_alerts WHERE id = ?", (int(alert_id),)).fetchone()
        return dict(row) if row else None

    def get_analytics(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_flows = int(conn.execute("SELECT COUNT(*) FROM nids_flows").fetchone()[0])
            total_alerts = int(conn.execute("SELECT COUNT(*) FROM nids_alerts").fetchone()[0])
            open_alerts = int(conn.execute("SELECT COUNT(*) FROM nids_alerts WHERE status = 'open'").fetchone()[0])
            unique_src = int(conn.execute("SELECT COUNT(DISTINCT src_ip) FROM nids_flows").fetchone()[0])
            total_sigs = int(conn.execute("SELECT COUNT(*) FROM nids_signatures").fetchone()[0])
            enabled_sigs = int(conn.execute("SELECT COUNT(*) FROM nids_signatures WHERE enabled = 1").fetchone()[0])

            proto_rows = conn.execute(
                "SELECT protocol, COUNT(*) AS cnt FROM nids_flows GROUP BY protocol ORDER BY cnt DESC LIMIT 8"
            ).fetchall()
            talker_rows = conn.execute(
                "SELECT src_ip, COUNT(*) AS cnt, SUM(packets) AS pkts FROM nids_flows GROUP BY src_ip ORDER BY cnt DESC LIMIT 8"
            ).fetchall()
            port_rows = conn.execute(
                "SELECT dst_port, COUNT(*) AS cnt FROM nids_flows WHERE dst_port > 0 GROUP BY dst_port ORDER BY cnt DESC LIMIT 8"
            ).fetchall()
            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM nids_alerts GROUP BY severity"
            ).fetchall()

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in sev_rows:
            s = str(r["severity"]).lower()
            if s in sev_counts:
                sev_counts[s] = int(r["cnt"])

        return {
            "total_flows": total_flows,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "unique_sources": unique_src,
            "total_signatures": total_sigs,
            "enabled_signatures": enabled_sigs,
            "severity_counts": sev_counts,
            "protocols": [{"protocol": r["protocol"], "count": int(r["cnt"])} for r in proto_rows],
            "top_talkers": [{"ip": r["src_ip"], "flows": int(r["cnt"]), "packets": int(r["pkts"] or 0)} for r in talker_rows],
            "top_ports": [{"port": int(r["dst_port"]), "count": int(r["cnt"])} for r in port_rows],
        }
