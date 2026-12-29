import ipaddress
import re
import sqlite3
from backend.utils.db import connect_sqlite

_BLOCK_IP_RE = re.compile(r'\b(?:block|firewall|ips?|blacklist|drop)\b')
_DISABLE_ACCOUNT_RE = re.compile(r'\b(?:disable|lockout|lock\s+account|accounts?|users?|credentials?|passwords?|reset)\b')
_ISOLATE_HOST_RE = re.compile(r'\b(?:isolate|quarantine|hosts?|endpoints?|contain|ransomware)\b')
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


class SOARStore:
    """SQLite persistence for active IP blocklist, quarantined assets, and SOAR audit log."""

    def __init__(self, db_path: str = "events.db") -> None:
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _connect(self):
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
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    incident_id INTEGER,
                    source TEXT NOT NULL DEFAULT 'soar_playbook',
                    status TEXT NOT NULL DEFAULT 'blocked',
                    blocked_at TEXT NOT NULL,
                    unblocked_at TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantined_assets (
                    asset_key TEXT PRIMARY KEY,
                    asset_type TEXT NOT NULL,
                    asset_name TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    incident_id INTEGER,
                    status TEXT NOT NULL DEFAULT 'quarantined',
                    quarantined_at TEXT NOT NULL,
                    restored_at TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS soar_execution_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER,
                    action_index INTEGER,
                    playbook_name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details TEXT NOT NULL,
                    executed_at TEXT NOT NULL
                )
                """
            )

    def block_ip(
        self,
        ip: str,
        reason: str,
        incident_id: int | None = None,
        source: str = "soar_playbook",
    ) -> dict[str, Any]:
        ip = ip.strip()
        if not _is_valid_ip(ip):
            raise ValueError(f"Invalid IP address: {ip}")
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocked_ips (ip, reason, incident_id, source, status, blocked_at, unblocked_at)
                VALUES (?, ?, ?, ?, 'blocked', ?, NULL)
                ON CONFLICT(ip) DO UPDATE SET
                    reason = excluded.reason,
                    incident_id = COALESCE(excluded.incident_id, blocked_ips.incident_id),
                    source = excluded.source,
                    status = 'blocked',
                    blocked_at = excluded.blocked_at,
                    unblocked_at = NULL
                """,
                (ip, reason, incident_id, source, now),
            )
        return {
            "ip": ip,
            "reason": reason,
            "incident_id": incident_id,
            "source": source,
            "status": "blocked",
            "blocked_at": now,
        }

    def unblock_ip(self, ip: str) -> dict[str, Any] | None:
        ip = ip.strip()
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE blocked_ips
                SET status = 'unblocked', unblocked_at = ?
                WHERE ip = ? AND status = 'blocked'
                """,
                (now, ip),
            )
            if cur.rowcount == 0:
                return None
        self.log_execution(
            incident_id=None,
            action_index=None,
            playbook_name="unblock_ip",
            target=ip,
            status="rolled_back",
            details=f"Removed {ip} from active firewall blocklist",
        )
        return {"ip": ip, "status": "unblocked", "unblocked_at": now}

    def quarantine_asset(
        self,
        asset_type: str,
        asset_name: str,
        reason: str,
        incident_id: int | None = None,
    ) -> dict[str, Any]:
        asset_name = asset_name.strip()
        asset_key = f"{asset_type}:{asset_name.lower()}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO quarantined_assets (asset_key, asset_type, asset_name, reason, incident_id, status, quarantined_at, restored_at)
                VALUES (?, ?, ?, ?, ?, 'quarantined', ?, NULL)
                ON CONFLICT(asset_key) DO UPDATE SET
                    reason = excluded.reason,
                    incident_id = COALESCE(excluded.incident_id, quarantined_assets.incident_id),
                    status = 'quarantined',
                    quarantined_at = excluded.quarantined_at,
                    restored_at = NULL
                """,
                (asset_key, asset_type, asset_name, reason, incident_id, now),
            )
        return {
            "asset_key": asset_key,
            "asset_type": asset_type,
            "asset_name": asset_name,
            "reason": reason,
            "incident_id": incident_id,
            "status": "quarantined",
            "quarantined_at": now,
        }

    def restore_asset(self, asset_key: str) -> dict[str, Any] | None:
        asset_key = asset_key.strip()
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE quarantined_assets
                SET status = 'restored', restored_at = ?
                WHERE asset_key = ? AND status = 'quarantined'
                """,
                (now, asset_key),
            )
            if cur.rowcount == 0:
                return None
        self.log_execution(
            incident_id=None,
            action_index=None,
            playbook_name="restore_asset",
            target=asset_key,
            status="rolled_back",
            details=f"Restored quarantined asset {asset_key}",
        )
        return {"asset_key": asset_key, "status": "restored", "restored_at": now}

    def log_execution(
        self,
        incident_id: int | None,
        action_index: int | None,
        playbook_name: str,
        target: str,
        status: str,
        details: str,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO soar_execution_log (incident_id, action_index, playbook_name, target, status, details, executed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (incident_id, action_index, playbook_name, target, status, details, now),
            )
            row_id = cur.lastrowid
        return {
            "id": row_id,
            "incident_id": incident_id,
            "action_index": action_index,
            "playbook_name": playbook_name,
            "target": target,
            "status": status,
            "details": details,
            "executed_at": now,
        }

    def get_status(self, limit: int = 50) -> dict[str, Any]:
        with self._connect() as conn:
            blocked_ips = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM blocked_ips ORDER BY blocked_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]
            quarantined_assets = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM quarantined_assets ORDER BY quarantined_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]
            execution_log = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM soar_execution_log ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]
        active_blocked = sum(1 for item in blocked_ips if item.get("status") == "blocked")
        active_quarantined = sum(1 for item in quarantined_assets if item.get("status") == "quarantined")
        return {
            "blocked_ips_count": active_blocked,
            "quarantined_assets_count": active_quarantined,
            "executions_count": len(execution_log),
            "blocked_ips": blocked_ips,
            "quarantined_assets": quarantined_assets,
            "execution_log": execution_log,
        }


class SOARPlaybookEngine:
    """Executes safe containment playbooks (audited SQLite simulation or opt-in Windows Firewall)."""

    def __init__(self, db_path: str = "events.db", firewall: Any = None) -> None:
        from backend.soar.firewall import WindowsFirewallEnforcer

        self.store = SOARStore(db_path)
        self.firewall = firewall if firewall is not None else WindowsFirewallEnforcer()

    def execute_for_approval(
        self,
        incident_id: int,
        action_index: int,
        action_text: str,
        incident_data: dict[str, Any],
        watchlist_store: Any = None,
    ) -> dict[str, Any]:
        text_lower = (action_text or "").lower()
        timeline = incident_data.get("timeline") or []
        report = incident_data.get("report") or {}
        iocs = report.get("iocs") or {}

        candidate_ips: list[str] = []
        for ip in [*(iocs.get("ip_addresses") or []), *(iocs.get("ips") or [])]:
            if ip and _is_valid_ip(str(ip)) and str(ip) not in candidate_ips:
                candidate_ips.append(str(ip))
        for entry in timeline:
            ip = entry.get("source_ip")
            if ip and _is_valid_ip(str(ip)) and str(ip) not in candidate_ips:
                candidate_ips.append(str(ip))

        candidate_users: list[str] = []
        for entry in timeline:
            user = str(entry.get("username") or "").strip()
            if user and user not in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") and user not in candidate_users:
                candidate_users.append(user)

        executed: list[dict[str, Any]] = []
        blocked: list[dict[str, Any]] = []
        quarantined: list[dict[str, Any]] = []

        if _BLOCK_IP_RE.search(text_lower):
            for ip in candidate_ips[:5]:
                fw_res = self.firewall.block_ip(ip)
                if fw_res.get("blocked_by_guardrail") or fw_res.get("error"):
                    log_status = "skipped" if fw_res.get("blocked_by_guardrail") else "failed"
                    detail = (
                        f"Skipped blocking IP {ip} (guardrail: {fw_res.get('reason')})"
                        if fw_res.get("blocked_by_guardrail")
                        else f"Failed to block IP {ip} in Windows Firewall ({fw_res.get('error')})"
                    )
                else:
                    rec = self.store.block_ip(
                        ip=ip,
                        reason=f"Approved mitigation on Incident #{incident_id}: {action_text}",
                        incident_id=incident_id,
                        source="soar_playbook",
                    )
                    rec["firewall"] = fw_res
                    blocked.append(rec)
                    if watchlist_store is not None:
                        try:
                            if hasattr(watchlist_store, "add"):
                                watchlist_store.add(ip, label=f"SOAR Blocked (Incident #{incident_id})", source="soar")
                            elif hasattr(watchlist_store, "add_ip"):
                                watchlist_store.add_ip(ip, f"SOAR Blocked (Incident #{incident_id})", source="soar")
                        except Exception:
                            pass
                    fw_note = (
                        f"Windows Firewall rule added ({', '.join(fw_res.get('rules', []))})"
                        if fw_res.get("enforced")
                        else "audited simulation mode"
                    )
                    log_status = "executed"
                    detail = f"Blocked IP {ip} ({fw_note})"
                executed.append(
                    self.store.log_execution(
                        incident_id=incident_id,
                        action_index=action_index,
                        playbook_name="block_malicious_ip",
                        target=ip,
                        status=log_status,
                        details=detail,
                    )
                )

        if _DISABLE_ACCOUNT_RE.search(text_lower):
            targets = candidate_users[:3]
            for user in targets:
                rec = self.store.quarantine_asset(
                    asset_type="account",
                    asset_name=user,
                    reason=f"Approved mitigation on Incident #{incident_id}: {action_text}",
                    incident_id=incident_id,
                )
                quarantined.append(rec)
                executed.append(
                    self.store.log_execution(
                        incident_id=incident_id,
                        action_index=action_index,
                        playbook_name="disable_account",
                        target=user,
                        status="executed",
                        details=f"Disabled/quarantined account {user}",
                    )
                )

        if _ISOLATE_HOST_RE.search(text_lower):
            host = "workstation-local"
            for entry in timeline:
                host_val = entry.get("hostname") or entry.get("host") or entry.get("computer_name")
                if host_val:
                    host = str(host_val)
                    break
            rec = self.store.quarantine_asset(
                asset_type="host",
                asset_name=host,
                reason=f"Approved mitigation on Incident #{incident_id}: {action_text}",
                incident_id=incident_id,
            )
            quarantined.append(rec)
            executed.append(
                self.store.log_execution(
                    incident_id=incident_id,
                    action_index=action_index,
                    playbook_name="isolate_host",
                    target=host,
                    status="executed",
                    details=f"Isolated host {host} from network",
                )
            )

        if not executed:
            executed.append(
                self.store.log_execution(
                    incident_id=incident_id,
                    action_index=action_index,
                    playbook_name="containment_advisory",
                    target=f"incident-{incident_id}",
                    status="executed",
                    details=f"Recorded approved mitigation: {action_text}",
                )
            )

        return {
            "executed_actions": executed,
            "blocked_ips": blocked,
            "quarantined_assets": quarantined,
        }
