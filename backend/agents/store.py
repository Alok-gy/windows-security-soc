"""SQLite persistence for endpoint agents, commands, quarantined files, activity log, and hash blocklist."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from backend.utils.db import connect_sqlite

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
VALID_MODES = ("auto_quarantine", "auto_delete", "ask_approval")
VALID_COMMANDS = (
    "QUARANTINE_FILE",
    "DELETE_FILE",
    "SCAN_PATH",
    "PAUSE_WATCHER",
    "RESUME_WATCHER",
    "SET_MODE",
    "RESTORE_FILE",
    "PURGE_FILE",
    "BLOCK_WEBSITE",
    "UNBLOCK_WEBSITE",
    "SYNC_BLOCKLIST",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def compute_agent_status(
    last_heartbeat_at: str | None,
    *,
    watcher_paused: bool = False,
    degraded_after_seconds: int = 15,
    offline_after_seconds: int = 30,
) -> str:
    dt = _parse_iso(last_heartbeat_at)
    if dt is None:
        return "OFFLINE"
    age = (datetime.now(timezone.utc) - dt).total_seconds()
    if age > offline_after_seconds:
        return "OFFLINE"
    if age > degraded_after_seconds or watcher_paused:
        return "DEGRADED"
    return "ONLINE"


class EndpointAgentStore:
    """Thread-safe SQLite store following existing backend store conventions."""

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
                CREATE TABLE IF NOT EXISTS endpoint_agents (
                    agent_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    os_version TEXT,
                    ip_address TEXT,
                    agent_version TEXT,
                    status TEXT NOT NULL DEFAULT 'ONLINE',
                    auto_mode TEXT NOT NULL DEFAULT 'ask_approval',
                    watcher_paused INTEGER NOT NULL DEFAULT 0,
                    watcher_backend TEXT,
                    watched_dirs_json TEXT NOT NULL DEFAULT '[]',
                    cpu_percent REAL NOT NULL DEFAULT 0.0,
                    memory_percent REAL NOT NULL DEFAULT 0.0,
                    uptime_seconds REAL NOT NULL DEFAULT 0.0,
                    active_watchers INTEGER NOT NULL DEFAULT 0,
                    queue_backlog INTEGER NOT NULL DEFAULT 0,
                    events_sent INTEGER NOT NULL DEFAULT 0,
                    last_heartbeat_at TEXT,
                    registered_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    command_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    result_json TEXT,
                    requested_by TEXT NOT NULL DEFAULT 'analyst',
                    created_at TEXT NOT NULL,
                    dispatched_at TEXT,
                    acked_at TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_commands_agent_status ON agent_commands(agent_id, status)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantined_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    incident_id INTEGER,
                    event_id TEXT,
                    file_name TEXT NOT NULL,
                    original_path TEXT NOT NULL,
                    quarantine_path TEXT,
                    sha256 TEXT,
                    md5 TEXT,
                    file_size INTEGER NOT NULL DEFAULT 0,
                    entropy REAL NOT NULL DEFAULT 0.0,
                    threat_verdict TEXT NOT NULL,
                    detection_source TEXT,
                    matched_rules_json TEXT NOT NULL DEFAULT '[]',
                    severity TEXT NOT NULL DEFAULT 'high',
                    score REAL NOT NULL DEFAULT 0.0,
                    risk_score REAL,
                    ml_anomaly_score REAL,
                    ti_summary_json TEXT NOT NULL DEFAULT '[]',
                    action_taken TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'quarantined',
                    killed_pids_json TEXT NOT NULL DEFAULT '[]',
                    detected_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_quarantined_files_detected ON quarantined_files(detected_at DESC)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_activity_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT,
                    action TEXT NOT NULL,
                    target TEXT,
                    status TEXT NOT NULL DEFAULT 'ok',
                    details TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS malicious_hash_blocklist (
                    sha256 TEXT PRIMARY KEY,
                    md5 TEXT,
                    label TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'critical',
                    source TEXT NOT NULL DEFAULT 'builtin',
                    added_at TEXT NOT NULL
                )
                """
            )
            blk_cols = {row[1] for row in conn.execute("PRAGMA table_info(malicious_hash_blocklist)").fetchall()}
            if "target_agent_id" not in blk_cols:
                conn.execute("ALTER TABLE malicious_hash_blocklist ADD COLUMN target_agent_id TEXT NOT NULL DEFAULT 'ALL_AGENTS'")
            conn.execute(
                """
                INSERT OR IGNORE INTO malicious_hash_blocklist (sha256, md5, label, severity, source, target_agent_id, added_at)
                VALUES (?, ?, ?, ?, 'builtin', 'ALL_AGENTS', ?)
                """,
                (EICAR_SHA256, EICAR_MD5, "EICAR-Test-File (Harmless AV Verification)", "critical", _utc_now()),
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_domains (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    include_subdomains INTEGER NOT NULL DEFAULT 1,
                    target_agent_id TEXT NOT NULL,
                    reason TEXT,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    error_message TEXT,
                    created_by TEXT NOT NULL DEFAULT 'analyst',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(domain, target_agent_id)
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_blocked_domains_target ON blocked_domains(target_agent_id, status)")

    @staticmethod
    def _load_json(val: Any, default: Any) -> Any:
        if val in (None, ""):
            return default
        if not isinstance(val, str):
            return val
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return default

    def register_agent(self, data: dict[str, Any]) -> dict[str, Any]:
        agent_id = str(data["agent_id"]).strip()
        if not agent_id:
            raise ValueError("agent_id is required")
        now = _utc_now()
        hostname = str(data.get("hostname") or "unknown-host").strip()
        os_version = str(data.get("os_version") or "").strip()
        ip_address = str(data.get("ip_address") or "").strip()
        agent_version = str(data.get("agent_version") or "1.0.0").strip()
        watched_dirs = data.get("watched_dirs") if isinstance(data.get("watched_dirs"), list) else []
        req_mode = str(data.get("auto_mode") or "ask_approval").strip().lower()
        if req_mode not in VALID_MODES:
            req_mode = "ask_approval"

        with self._connect() as conn:
            existing = conn.execute("SELECT auto_mode FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
            final_mode = str(existing["auto_mode"]) if existing and existing["auto_mode"] in VALID_MODES else req_mode
            conn.execute(
                """
                INSERT INTO endpoint_agents (
                    agent_id, hostname, os_version, ip_address, agent_version,
                    status, auto_mode, watched_dirs_json, active_watchers,
                    last_heartbeat_at, registered_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'ONLINE', ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    os_version = excluded.os_version,
                    ip_address = excluded.ip_address,
                    agent_version = excluded.agent_version,
                    status = 'ONLINE',
                    watched_dirs_json = excluded.watched_dirs_json,
                    active_watchers = excluded.active_watchers,
                    last_heartbeat_at = excluded.last_heartbeat_at,
                    updated_at = excluded.updated_at
                """,
                (agent_id, hostname, os_version, ip_address, agent_version, final_mode, json.dumps(watched_dirs), len(watched_dirs), now, now, now),
            )
        self.log_activity(agent_id, "register", hostname, "ok", f"Agent registered ({os_version}, {ip_address}, v{agent_version})")
        return self.get_agent(agent_id) or {"agent_id": agent_id, "auto_mode": final_mode}

    def record_heartbeat(self, agent_id: str, telemetry: dict[str, Any] | None = None, reported_status: str = "ONLINE") -> dict[str, Any] | None:
        tel = telemetry or {}
        now = _utc_now()
        paused = 1 if tel.get("watcher_paused") else 0
        status = "DEGRADED" if (paused or str(reported_status).upper() == "DEGRADED") else "ONLINE"
        watched_dirs = tel.get("watched_dirs")
        with self._connect() as conn:
            row = conn.execute("SELECT agent_id FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
            if not row:
                return None
            if isinstance(watched_dirs, list):
                conn.execute(
                    """
                    UPDATE endpoint_agents SET
                        status = ?, watcher_paused = ?,
                        watcher_backend = COALESCE(?, watcher_backend),
                        watched_dirs_json = ?, cpu_percent = ?, memory_percent = ?,
                        uptime_seconds = ?, active_watchers = ?, queue_backlog = ?,
                        events_sent = ?, last_heartbeat_at = ?, updated_at = ?
                    WHERE agent_id = ?
                    """,
                    (
                        status, paused, tel.get("watcher_backend"), json.dumps(watched_dirs),
                        float(tel.get("cpu_percent") or 0.0), float(tel.get("memory_percent") or 0.0),
                        float(tel.get("uptime_seconds") or 0.0), int(tel.get("active_watchers") or 0),
                        int(tel.get("queue_backlog") or 0), int(tel.get("events_sent") or 0),
                        now, now, agent_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE endpoint_agents SET
                        status = ?, watcher_paused = ?, cpu_percent = ?, memory_percent = ?,
                        uptime_seconds = ?, active_watchers = ?, queue_backlog = ?,
                        events_sent = ?, last_heartbeat_at = ?, updated_at = ?
                    WHERE agent_id = ?
                    """,
                    (
                        status, paused, float(tel.get("cpu_percent") or 0.0),
                        float(tel.get("memory_percent") or 0.0), float(tel.get("uptime_seconds") or 0.0),
                        int(tel.get("active_watchers") or 0), int(tel.get("queue_backlog") or 0),
                        int(tel.get("events_sent") or 0), now, now, agent_id,
                    ),
                )
        return self.get_agent(agent_id)

    def _decode_agent(self, row: sqlite3.Row) -> dict[str, Any]:
        paused = bool(row["watcher_paused"])
        return {
            "agent_id": row["agent_id"],
            "hostname": row["hostname"],
            "os_version": row["os_version"],
            "ip_address": row["ip_address"],
            "agent_version": row["agent_version"],
            "status": compute_agent_status(row["last_heartbeat_at"], watcher_paused=paused),
            "auto_mode": row["auto_mode"],
            "watcher_paused": paused,
            "watcher_backend": row["watcher_backend"],
            "watched_dirs": self._load_json(row["watched_dirs_json"], []),
            "cpu_percent": float(row["cpu_percent"] or 0.0),
            "memory_percent": float(row["memory_percent"] or 0.0),
            "uptime_seconds": float(row["uptime_seconds"] or 0.0),
            "active_watchers": int(row["active_watchers"] or 0),
            "queue_backlog": int(row["queue_backlog"] or 0),
            "events_sent": int(row["events_sent"] or 0),
            "last_heartbeat_at": row["last_heartbeat_at"],
            "registered_at": row["registered_at"],
            "updated_at": row["updated_at"],
        }

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
            return self._decode_agent(row) if row else None

    def list_agents(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM endpoint_agents ORDER BY last_heartbeat_at DESC").fetchall()
            return [self._decode_agent(r) for r in rows]

    def delete_agent(self, agent_id: str) -> dict[str, Any] | None:
        clean_id = agent_id.strip()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM endpoint_agents WHERE agent_id = ?", (clean_id,)).fetchone()
            if not row:
                return None
            hostname = row["hostname"]
            conn.execute("DELETE FROM agent_commands WHERE agent_id = ? AND status = 'pending'", (clean_id,))
            conn.execute("DELETE FROM endpoint_agents WHERE agent_id = ?", (clean_id,))
        self.log_activity(clean_id, "agent_removed", hostname, "ok", f"Removed endpoint agent {clean_id} ({hostname}) from SIEM")
        return {"deleted": True, "agent_id": clean_id, "hostname": hostname}

    def set_agent_mode(self, agent_id: str, mode: str) -> dict[str, Any] | None:
        clean = mode.strip().lower()
        if clean not in VALID_MODES:
            raise ValueError(f"mode must be one of {', '.join(VALID_MODES)}")
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute("UPDATE endpoint_agents SET auto_mode = ?, updated_at = ? WHERE agent_id = ?", (clean, now, agent_id))
            if cur.rowcount == 0:
                return None
        self.queue_command(agent_id, "SET_MODE", {"mode": clean}, requested_by="analyst")
        self.log_activity(agent_id, "set_mode", agent_id, "ok", f"Remediation policy changed to {clean}")
        return self.get_agent(agent_id)

    def queue_command(
        self,
        agent_id: str,
        command_type: str,
        payload: dict[str, Any] | None = None,
        *,
        requested_by: str = "analyst",
    ) -> dict[str, Any]:
        ctype = command_type.strip().upper()
        if ctype not in VALID_COMMANDS:
            raise ValueError(f"Unsupported command_type: {ctype}")
        now = _utc_now()
        body = payload or {}
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO agent_commands (agent_id, command_type, payload_json, status, requested_by, created_at)
                VALUES (?, ?, ?, 'pending', ?, ?)
                """,
                (agent_id, ctype, json.dumps(body), requested_by, now),
            )
            cmd_id = int(cur.lastrowid)
        self.log_activity(agent_id, f"command_queued:{ctype}", str(body.get("path") or body.get("file_path") or agent_id), "pending", f"Command #{cmd_id} queued by {requested_by}")
        return {
            "id": cmd_id,
            "agent_id": agent_id,
            "command_type": ctype,
            "payload": body,
            "status": "pending",
            "requested_by": requested_by,
            "created_at": now,
        }

    def fetch_pending_commands(self, agent_id: str, limit: int = 20) -> list[dict[str, Any]]:
        now = _utc_now()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agent_commands WHERE agent_id = ? AND status = 'pending' ORDER BY CASE WHEN command_type = 'SCAN_PATH' THEN 1 ELSE 0 END ASC, id ASC LIMIT ?",
                (agent_id, max(1, int(limit))),
            ).fetchall()
            ids = [int(r["id"]) for r in rows]
            if ids:
                placeholders = ", ".join("?" for _ in ids)
                conn.execute(
                    f"UPDATE agent_commands SET status = 'dispatched', dispatched_at = ? WHERE id IN ({placeholders})",
                    [now, *ids],
                )
            return [
                {
                    "id": int(r["id"]),
                    "agent_id": r["agent_id"],
                    "command_type": r["command_type"],
                    "payload": self._load_json(r["payload_json"], {}),
                    "status": "dispatched",
                    "created_at": r["created_at"],
                    "dispatched_at": now,
                }
                for r in rows
            ]

    def ack_command(self, agent_id: str, cmd_id: int, *, status: str, result: dict[str, Any] | None = None) -> dict[str, Any] | None:
        now = _utc_now()
        clean_status = "executed" if str(status).lower() in {"ok", "executed", "success", "completed"} else "failed"
        res_body = result or {}
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM agent_commands WHERE id = ? AND agent_id = ?", (cmd_id, agent_id)).fetchone()
            if not row:
                return None
            conn.execute("UPDATE agent_commands SET status = ?, result_json = ?, acked_at = ? WHERE id = ?", (clean_status, json.dumps(res_body), now, cmd_id))
            cmd_type = row["command_type"]
            payload = self._load_json(row["payload_json"], {})
            if cmd_type == "PAUSE_WATCHER" and clean_status == "executed":
                conn.execute("UPDATE endpoint_agents SET watcher_paused = 1, status = 'DEGRADED', updated_at = ? WHERE agent_id = ?", (now, agent_id))
            elif cmd_type == "RESUME_WATCHER" and clean_status == "executed":
                conn.execute("UPDATE endpoint_agents SET watcher_paused = 0, status = 'ONLINE', updated_at = ? WHERE agent_id = ?", (now, agent_id))

        q_id = res_body.get("quarantine_id") or payload.get("quarantine_id")
        if q_id is not None and clean_status == "executed":
            if cmd_type == "RESTORE_FILE":
                self.update_quarantine_item(int(q_id), status="restored", action_taken="Restored")
            elif cmd_type == "PURGE_FILE":
                self.update_quarantine_item(int(q_id), status="purged", action_taken="Purged")
            elif cmd_type == "QUARANTINE_FILE":
                self.update_quarantine_item(int(q_id), status="quarantined", action_taken="Quarantined", quarantine_path=res_body.get("quarantine_path"), killed_pids=res_body.get("killed_pids"))
            elif cmd_type == "DELETE_FILE":
                self.update_quarantine_item(int(q_id), status="deleted", action_taken="Removed", killed_pids=res_body.get("killed_pids"))

        # Update blocked_domains enforcement status on web-filter acks
        rule_id = res_body.get("rule_id") or payload.get("rule_id")
        err_msg = res_body.get("error")
        if cmd_type == "BLOCK_WEBSITE" and rule_id is not None:
            new_dom_status = "APPLIED" if clean_status == "executed" and str(res_body.get("status", "APPLIED")).upper() != "FAILED" else "FAILED"
            self.update_blocked_domain_status(int(rule_id), new_dom_status, error_message=None if new_dom_status == "APPLIED" else (err_msg or "Enforcement failed"))
        elif cmd_type == "UNBLOCK_WEBSITE" and rule_id is not None:
            if clean_status == "executed" and str(res_body.get("status", "APPLIED")).upper() != "FAILED":
                self.update_blocked_domain_status(int(rule_id), "UNBLOCKED", error_message=None)
            else:
                self.update_blocked_domain_status(int(rule_id), "FAILED", error_message=err_msg or "Unblock failed")

        summary = res_body.get("error") or f"Completed {cmd_type}"
        if cmd_type == "SCAN_PATH" and clean_status == "executed":
            summary = f"Scanned {res_body.get('scanned', 0)} file(s), {res_body.get('detections', 0)} detection(s)"
        self.log_activity(agent_id, f"command_ack:{cmd_type}", str(payload.get("path") or payload.get("file_path") or agent_id), clean_status, str(summary))
        return {"id": cmd_id, "agent_id": agent_id, "command_type": cmd_type, "status": clean_status, "result": res_body, "acked_at": now}

    def list_commands(self, agent_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if agent_id:
                rows = conn.execute("SELECT * FROM agent_commands WHERE agent_id = ? ORDER BY id DESC LIMIT ?", (agent_id, max(1, int(limit)))).fetchall()
            else:
                rows = conn.execute("SELECT * FROM agent_commands ORDER BY id DESC LIMIT ?", (max(1, int(limit)),)).fetchall()
            return [
                {
                    "id": int(r["id"]), "agent_id": r["agent_id"], "command_type": r["command_type"],
                    "payload": self._load_json(r["payload_json"], {}), "status": r["status"],
                    "result": self._load_json(r["result_json"], None), "requested_by": r["requested_by"],
                    "created_at": r["created_at"], "dispatched_at": r["dispatched_at"], "acked_at": r["acked_at"],
                }
                for r in rows
            ]

    def record_quarantine_item(self, item: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        action_raw = str(item.get("action_taken") or "logged").lower()
        status_map = {
            "quarantined": ("quarantined", "Quarantined"),
            "deleted": ("deleted", "Removed"),
            "removed": ("deleted", "Removed"),
            "pending_approval": ("pending_approval", "Pending Approval"),
            "restored": ("restored", "Restored"),
            "purged": ("purged", "Purged"),
        }
        status, label = status_map.get(action_raw, (action_raw, action_raw.replace("_", " ").title()))
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO quarantined_files (
                    agent_id, incident_id, event_id, file_name, original_path, quarantine_path,
                    sha256, md5, file_size, entropy, threat_verdict, detection_source,
                    matched_rules_json, severity, score, risk_score, ml_anomaly_score,
                    ti_summary_json, action_taken, status, killed_pids_json, detected_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(item.get("agent_id") or ""), item.get("incident_id"), item.get("event_id"),
                    str(item.get("file_name") or ""), str(item.get("original_path") or ""), item.get("quarantine_path"),
                    str(item.get("sha256") or ""), str(item.get("md5") or ""), int(item.get("file_size") or 0),
                    float(item.get("entropy") or 0.0), str(item.get("threat_verdict") or "suspicious"),
                    str(item.get("detection_source") or ""), json.dumps(item.get("matched_rules") or []),
                    str(item.get("severity") or "high"), float(item.get("score") or 0.0),
                    item.get("risk_score"), item.get("ml_anomaly_score"),
                    json.dumps(item.get("ti_summary") or []), label, status,
                    json.dumps(item.get("killed_pids") or []), str(item.get("detected_at") or now), now,
                ),
            )
            row_id = int(cur.lastrowid)
        return self.get_quarantine_item(row_id) or {"id": row_id}

    def _decode_quarantine(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(r["id"]), "agent_id": r["agent_id"], "incident_id": r["incident_id"], "event_id": r["event_id"],
            "file_name": r["file_name"], "original_path": r["original_path"], "quarantine_path": r["quarantine_path"],
            "sha256": r["sha256"], "md5": r["md5"], "file_size": int(r["file_size"] or 0), "entropy": float(r["entropy"] or 0.0),
            "threat_verdict": r["threat_verdict"], "detection_source": r["detection_source"],
            "matched_rules": self._load_json(r["matched_rules_json"], []), "severity": r["severity"],
            "score": float(r["score"] or 0.0),
            "risk_score": float(r["risk_score"]) if r["risk_score"] is not None else None,
            "ml_anomaly_score": float(r["ml_anomaly_score"]) if r["ml_anomaly_score"] is not None else None,
            "ti_summary": self._load_json(r["ti_summary_json"], []),
            "action_taken": r["action_taken"], "status": r["status"],
            "killed_pids": self._load_json(r["killed_pids_json"], []),
            "detected_at": r["detected_at"], "updated_at": r["updated_at"],
        }

    def get_quarantine_item(self, item_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM quarantined_files WHERE id = ?", (item_id,)).fetchone()
            return self._decode_quarantine(row) if row else None

    def list_quarantine_items(self, limit: int = 100, status: str | None = None, agent_id: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM quarantined_files {where} ORDER BY id DESC LIMIT ?", params).fetchall()
            return [self._decode_quarantine(r) for r in rows]

    def update_quarantine_item(self, item_id: int, *, status: str, action_taken: str, quarantine_path: str | None = None, killed_pids: list[int] | None = None) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute("SELECT id, quarantine_path, killed_pids_json FROM quarantined_files WHERE id = ?", (item_id,)).fetchone()
            if not existing:
                return None
            new_qpath = quarantine_path if quarantine_path is not None else existing["quarantine_path"]
            new_pids = json.dumps(killed_pids) if killed_pids is not None else existing["killed_pids_json"]
            conn.execute(
                "UPDATE quarantined_files SET status = ?, action_taken = ?, quarantine_path = ?, killed_pids_json = ?, updated_at = ? WHERE id = ?",
                (status, action_taken, new_qpath, new_pids, now, item_id),
            )
        return self.get_quarantine_item(item_id)

    def log_activity(self, agent_id: str | None, action: str, target: str | None, status: str, details: str | None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO agent_activity_log (agent_id, action, target, status, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (agent_id, action, target, status, (details or "")[:1000], _utc_now()),
            )

    def list_activity(self, limit: int = 100, agent_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if agent_id:
                rows = conn.execute("SELECT * FROM agent_activity_log WHERE agent_id = ? ORDER BY id DESC LIMIT ?", (agent_id, max(1, min(int(limit), 500)))).fetchall()
            else:
                rows = conn.execute("SELECT * FROM agent_activity_log ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 500)),)).fetchall()
            return [dict(r) for r in rows]

    def list_blocklist(self, agent_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            agents_map = {r["agent_id"]: dict(r) for r in conn.execute("SELECT agent_id, hostname, ip_address FROM endpoint_agents").fetchall()}
            if agent_id:
                rows = conn.execute(
                    "SELECT * FROM malicious_hash_blocklist WHERE target_agent_id = 'ALL_AGENTS' OR target_agent_id = ? ORDER BY added_at DESC",
                    (agent_id.strip(),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM malicious_hash_blocklist ORDER BY added_at DESC").fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                t = str(d.get("target_agent_id") or "ALL_AGENTS")
                d["target_agent_id"] = t
                if t == "ALL_AGENTS":
                    d["target_label"] = "All Connected Systems"
                elif t in agents_map:
                    d["target_label"] = f"{agents_map[t]['hostname']} ({agents_map[t]['ip_address'] or t})"
                else:
                    d["target_label"] = t
                out.append(d)
            return out

    def lookup_blocklist(self, sha256: str = "", md5: str = "", agent_id: str | None = None) -> dict[str, Any] | None:
        sha = (sha256 or "").strip().lower()
        md = (md5 or "").strip().lower()
        aid = (agent_id or "").strip()
        with self._connect() as conn:
            scope_sql = " AND (target_agent_id = 'ALL_AGENTS' OR target_agent_id = ?)" if aid else ""
            if sha:
                params: tuple[Any, ...] = (sha, aid) if aid else (sha,)
                row = conn.execute(f"SELECT * FROM malicious_hash_blocklist WHERE LOWER(sha256) = ?{scope_sql}", params).fetchone()
                if row:
                    return dict(row)
            if md:
                params = (md, aid) if aid else (md,)
                row = conn.execute(f"SELECT * FROM malicious_hash_blocklist WHERE LOWER(md5) = ?{scope_sql}", params).fetchone()
                if row:
                    return dict(row)
        return None

    def add_blocklist_hash(
        self,
        sha256: str,
        label: str,
        *,
        md5: str = "",
        severity: str = "critical",
        source: str = "analyst",
        target_agent_id: str = "ALL_AGENTS",
    ) -> dict[str, Any]:
        clean_sha = sha256.strip().lower()
        if len(clean_sha) != 64 or any(c not in "0123456789abcdef" for c in clean_sha):
            raise ValueError("sha256 must be a valid 64-character hex digest")
        clean_sev = severity.strip().lower()
        if clean_sev not in {"low", "medium", "high", "critical"}:
            clean_sev = "high"
        clean_target = (target_agent_id or "ALL_AGENTS").strip() or "ALL_AGENTS"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO malicious_hash_blocklist (sha256, md5, label, severity, source, target_agent_id, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    md5 = CASE WHEN excluded.md5 != '' THEN excluded.md5 ELSE malicious_hash_blocklist.md5 END,
                    label = excluded.label, severity = excluded.severity, source = excluded.source,
                    target_agent_id = excluded.target_agent_id
                """,
                (clean_sha, md5.strip().lower(), label.strip() or "Malicious Hash", clean_sev, source, clean_target, now),
            )
        return self.lookup_blocklist(sha256=clean_sha) or {"sha256": clean_sha, "label": label, "severity": clean_sev, "target_agent_id": clean_target}

    def delete_blocklist_hash(self, sha256: str, target_agent_id: str | None = None) -> bool:
        clean_sha = sha256.strip().lower()
        with self._connect() as conn:
            if target_agent_id:
                cur = conn.execute("DELETE FROM malicious_hash_blocklist WHERE LOWER(sha256) = ? AND target_agent_id = ?", (clean_sha, target_agent_id.strip()))
            else:
                cur = conn.execute("DELETE FROM malicious_hash_blocklist WHERE LOWER(sha256) = ?", (clean_sha,))
            return cur.rowcount > 0


    def upsert_blocked_domain(
        self,
        domain: str,
        target_agent_id: str,
        *,
        include_subdomains: bool = True,
        reason: str = "Manual admin block",
        created_by: str = "analyst",
        status: str = "PENDING",
    ) -> dict[str, Any]:
        now = _utc_now()
        clean_dom = domain.strip().lower()
        clean_target = target_agent_id.strip()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocked_domains (domain, include_subdomains, target_agent_id, reason, status, error_message, created_by, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?)
                ON CONFLICT(domain, target_agent_id) DO UPDATE SET
                    include_subdomains = excluded.include_subdomains,
                    reason = excluded.reason,
                    status = excluded.status,
                    error_message = NULL,
                    created_by = excluded.created_by,
                    updated_at = excluded.updated_at
                """,
                (clean_dom, 1 if include_subdomains else 0, clean_target, reason.strip() or "Manual admin block", status.upper(), created_by, now, now),
            )
            row = conn.execute(
                "SELECT * FROM blocked_domains WHERE domain = ? AND target_agent_id = ?",
                (clean_dom, clean_target),
            ).fetchone()
        return self._decode_blocked_domain(row)

    def _decode_blocked_domain(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(r["id"]),
            "domain": r["domain"],
            "include_subdomains": bool(r["include_subdomains"]),
            "target_agent_id": r["target_agent_id"],
            "reason": r["reason"],
            "status": r["status"],
            "error_message": r["error_message"],
            "created_by": r["created_by"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def get_blocked_domain(self, rule_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM blocked_domains WHERE id = ?", (int(rule_id),)).fetchone()
            return self._decode_blocked_domain(row) if row else None

    def delete_blocked_domain(self, rule_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM blocked_domains WHERE id = ?", (int(rule_id),)).fetchone()
            if not row:
                return None
            item = self._decode_blocked_domain(row)
            conn.execute("DELETE FROM blocked_domains WHERE id = ?", (int(rule_id),))
        return item

    def update_blocked_domain_status(self, rule_id: int, status: str, *, error_message: str | None = None) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE blocked_domains SET status = ?, error_message = ?, updated_at = ? WHERE id = ?",
                (status.upper(), error_message, now, int(rule_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_blocked_domain(rule_id)

    def list_blocked_domains(self, include_unblocked: bool = True, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            agents_map = {r["agent_id"]: dict(r) for r in conn.execute("SELECT agent_id, hostname, ip_address, os_version, last_heartbeat_at, watcher_paused FROM endpoint_agents").fetchall()}
            sql = "SELECT * FROM blocked_domains"
            if not include_unblocked:
                sql += " WHERE status != 'UNBLOCKED'"
            sql += " ORDER BY updated_at DESC, id DESC LIMIT ?"
            rows = conn.execute(sql, (max(1, min(int(limit), 500)),)).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                item = self._decode_blocked_domain(r)
                t = item["target_agent_id"]
                if t == "ALL_AGENTS":
                    item["target_hostname"] = "All Connected Systems"
                    item["target_ip"] = "*"
                elif t in agents_map:
                    item["target_hostname"] = agents_map[t]["hostname"]
                    item["target_ip"] = agents_map[t]["ip_address"]
                else:
                    item["target_hostname"] = t
                    item["target_ip"] = ""
                out.append(item)
            return out

    def get_active_domains_for_agent(self, agent_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT domain, include_subdomains, reason
                FROM blocked_domains
                WHERE status IN ('PENDING', 'APPLIED')
                  AND (target_agent_id = ? OR target_agent_id = 'ALL_AGENTS')
                ORDER BY id ASC
                """,
                (agent_id,),
            ).fetchall()
            seen: set[str] = set()
            result: list[dict[str, Any]] = []
            for r in rows:
                dom = str(r["domain"]).lower()
                if dom in seen:
                    continue
                seen.add(dom)
                result.append({"domain": dom, "include_subdomains": bool(r["include_subdomains"]), "reason": r["reason"]})
            return result
