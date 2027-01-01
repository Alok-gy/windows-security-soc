"""Endpoint Agent daemon connecting host filesystem monitoring to the AI SIEM."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import requests

from .auth import build_auth_headers
from .config import AgentConfig, VALID_MODES
from .discovery import discover_siem_server
from .quarantine import QuarantineManager
from .queue import LocalEventQueue
from .scanner import LocalFileScanner, ScanResult, should_exclude_path, wait_for_file_ready
from .watcher import FileSystemWatcher
from .web_blocker import WebsiteBlocker

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

logger = logging.getLogger(__name__)


class EndpointAgent:
    """Persistent authenticated endpoint agent with real-time file detection & SOAR command execution."""

    def __init__(self, config: AgentConfig | None = None, *, session: Any = None) -> None:
        self.config = config or AgentConfig.from_env()
        self.started_at = time.monotonic()
        self.started_iso = datetime.now(timezone.utc).isoformat()
        self.auto_mode = self.config.auto_mode
        self.session = session or requests.Session()
        self.registered = False
        self.events_sent = 0
        self.last_heartbeat_at: str | None = None
        self.last_error: str | None = None
        self.recent_scan_cache: dict[str, tuple[str, float]] = {}  # path -> (sha256, ts)
        self._restored_allowlist: set[tuple[str, str]] = set()  # (lower_path, lower_sha256)
        self._scan_in_progress = False
        self._scan_cancel = threading.Event()
        self._conn_failures = 0
        self.auto_discover = os.environ.get("AGENT_AUTO_DISCOVER", "true").strip().lower() not in {"0", "false", "no"}

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []

        self.queue = LocalEventQueue(self.config.queue_db_path)
        self.quarantine = QuarantineManager(self.config.quarantine_dir, self.config.shared_key)
        web_state = Path(self.config.queue_db_path).parent / "blocked_domains.json"
        self.web_blocker = WebsiteBlocker(web_state)
        self.scanner = LocalFileScanner(
            exclude_dirs=self.config.exclude_dirs,
            max_scan_bytes=self.config.max_scan_bytes,
        )
        self.watcher = FileSystemWatcher(
            self.config.watch_dirs,
            self._on_fs_event,
            exclude_dirs=self.config.exclude_dirs,
        )

    # ------------------------------------------------------------------
    # Authenticated HTTP helpers
    # ------------------------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[bool, int, Any]:
        url = f"{self.config.server_url}{path}"
        parsed_path = urlparse(url).path
        body_bytes = b""
        headers: dict[str, str] = {}
        if payload is not None:
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        headers.update(
            build_auth_headers(
                agent_id=self.config.agent_id,
                shared_key=self.config.shared_key,
                method=method,
                path=parsed_path,
                body=body_bytes,
                use_hmac=self.config.use_hmac,
            )
        )
        try:
            resp = self.session.request(
                method=method.upper(),
                url=url,
                data=body_bytes if payload is not None else None,
                headers=headers,
                timeout=self.config.http_timeout,
            )
            data: Any
            try:
                data = resp.json()
            except Exception:
                data = resp.text
            ok = 200 <= resp.status_code < 300
            if not ok:
                self.last_error = f"HTTP {resp.status_code}: {data}"
            else:
                self.last_error = None
            return ok, resp.status_code, data
        except Exception as exc:
            self.last_error = str(exc)
            return False, 0, None

    # ------------------------------------------------------------------
    # Registration, Heartbeat, and Telemetry
    # ------------------------------------------------------------------
    def collect_telemetry(self) -> dict[str, Any]:
        cpu_pct = 0.0
        mem_pct = 0.0
        if psutil is not None:
            try:
                cpu_pct = float(psutil.cpu_percent(interval=None))
                mem_pct = float(psutil.virtual_memory().percent)
            except Exception:
                pass
        return {
            "cpu_percent": round(cpu_pct, 1),
            "memory_percent": round(mem_pct, 1),
            "uptime_seconds": round(max(0.0, time.monotonic() - self.started_at), 1),
            "active_watchers": self.watcher.active_watcher_count(),
            "watcher_backend": self.watcher.backend,
            "watcher_paused": self.watcher.paused,
            "auto_mode": self.auto_mode,
            "watched_dirs": list(self.watcher.watch_dirs),
            "queue_backlog": self.queue.count(),
            "events_sent": self.events_sent,
        }

    def register(self) -> bool:
        payload = {
            "agent_id": self.config.agent_id,
            "hostname": self.config.hostname,
            "os_version": self.config.os_version,
            "ip_address": self.config.ip_address,
            "agent_version": self.config.agent_version,
            "watched_dirs": list(self.watcher.watch_dirs),
            "auto_mode": self.auto_mode,
        }
        ok, _, data = self._request("POST", "/api/agents/register", payload)
        if ok:
            self.registered = True
            self._conn_failures = 0
            if isinstance(data, dict):
                server_mode = str(data.get("auto_mode") or "").lower()
                if server_mode in VALID_MODES:
                    self.auto_mode = server_mode
                doms = data.get("blocked_domains")
                if isinstance(doms, list) and doms:
                    self.web_blocker.apply_rules(doms)
                blocklist = data.get("blocklist")
                if isinstance(blocklist, list):
                    self.scanner.update_blocklist(
                        {
                            str(item["sha256"]): {
                                "md5": str(item.get("md5") or ""),
                                "label": str(item.get("label") or "Blocklisted hash"),
                                "severity": str(item.get("severity") or "critical"),
                            }
                            for item in blocklist
                            if isinstance(item, dict) and item.get("sha256")
                        }
                    )
            logger.info("Registered with SIEM %s as %s (mode=%s)", self.config.server_url, self.config.agent_id, self.auto_mode)
            return True
        logger.warning("Agent registration failed (server=%s): %s", self.config.server_url, self.last_error)
        self._maybe_rediscover_server()
        return False

    def send_heartbeat(self) -> bool:
        if not self.registered:
            if not self.register():
                return False
        payload = {
            "agent_id": self.config.agent_id,
            "status": "DEGRADED" if self.watcher.paused else "ONLINE",
            "telemetry": self.collect_telemetry(),
        }
        ok, _, data = self._request("POST", "/api/agents/heartbeat", payload)
        if ok:
            self.last_heartbeat_at = datetime.now(timezone.utc).isoformat()
            if isinstance(data, dict):
                server_mode = str(data.get("auto_mode") or "").lower()
                if server_mode in VALID_MODES:
                    self.auto_mode = server_mode
            self.flush_queue()
            return True
        logger.warning("Heartbeat failed (server=%s): %s", self.config.server_url, self.last_error)
        self._maybe_rediscover_server()
        return False


    def _maybe_rediscover_server(self) -> None:
        if not self.auto_discover:
            return
        # Don't spam broadcast on HTTP 401 auth errors; only rediscover on connection errors
        if self.last_error and self.last_error.startswith("HTTP "):
            return
        self._conn_failures += 1
        if self._conn_failures < 2:
            return
        self._conn_failures = 0
        found = discover_siem_server(timeout=2.0)
        if found and found.rstrip("/") != self.config.server_url.rstrip("/"):
            logger.info("Auto-discovered SIEM server at %s (was %s) — switching automatically!", found, self.config.server_url)
            self.config.server_url = found.rstrip("/")
            self.registered = False
        elif found:
            self.registered = False

    def flush_queue(self, batch_size: int = 25) -> int:
        delivered = 0
        while True:
            items = self.queue.peek_batch(limit=batch_size)
            if not items:
                break
            delivered_ids: list[int] = []
            failed_ids: list[int] = []
            for item in items:
                ok, _, _ = self._request("POST", "/api/agents/events", item["payload"])
                if ok:
                    delivered_ids.append(item["id"])
                    delivered += 1
                    self.events_sent += 1
                else:
                    failed_ids.append(item["id"])
                    break
            if delivered_ids:
                self.queue.mark_delivered(delivered_ids)
            if failed_ids:
                self.queue.mark_failed(failed_ids, self.last_error or "unreachable")
                break
        return delivered

    def _emit_event(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        ok, _, data = self._request("POST", "/api/agents/events", payload)
        if ok:
            self.events_sent += 1
            return data if isinstance(data, dict) else {"status": "ok"}
        self.queue.enqueue(payload, event_type=str(payload.get("event_type") or "file_security"), error=self.last_error)
        return None

    def enrich_hash_remote(self, sha256: str, md5: str = "", file_name: str = "") -> dict[str, Any] | None:
        if not sha256:
            return None
        ok, _, data = self._request(
            "POST",
            "/api/agents/enrich-hash",
            {"sha256": sha256, "md5": md5, "file_name": file_name, "agent_id": self.config.agent_id},
        )
        return data if (ok and isinstance(data, dict)) else None

    # ------------------------------------------------------------------
    # Multi-stage file scanning & automated containment
    # ------------------------------------------------------------------
    def _on_fs_event(self, file_path: str, kind: str) -> None:
        threading.Thread(
            target=self.process_file,
            args=(file_path, kind),
            daemon=True,
        ).start()

    def process_file(self, file_path: str, event_kind: str = "created", *, force: bool = False) -> dict[str, Any] | None:
        target = Path(file_path)
        if should_exclude_path(target, self.config.exclude_dirs):
            return None
        if not wait_for_file_ready(
            target,
            timeout=self.config.stabilization_timeout,
            interval=self.config.stabilization_interval,
        ):
            return None

        # Stage 1: Local hash + heuristics + signature rules
        scan: ScanResult = self.scanner.scan_file(target)
        if scan.error or not scan.sha256:
            return None

        # Avoid rescanning identical file bytes repeatedly within 3 seconds
        now = time.monotonic()
        cache_key = str(target).lower()
        with self._lock:
            prev = self.recent_scan_cache.get(cache_key)
            if not force and prev and prev[0] == scan.sha256 and (now - prev[1]) < 3.0:
                return None
            self.recent_scan_cache[cache_key] = (scan.sha256, now)

        # Skip files the analyst explicitly restored
        norm_path_key = str(target).lower()
        if not force and (norm_path_key, scan.sha256.lower()) in self._restored_allowlist:
            return {"status": "allowed_restored", "scan": scan.to_dict()}

        # Stage 2: Server-side Threat Intel enrichment (skip remote API on bulky static media during bulk scans)
        _STATIC_MEDIA_EXTS = {".wav", ".mp3", ".ogg", ".flac", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".mp4", ".avi", ".mkv", ".ttf", ".woff", ".woff2"}
        skip_remote_ti = event_kind == "on_demand_scan" and target.suffix.lower() in _STATIC_MEDIA_EXTS and scan.verdict == "clean"
        ti_info = None if skip_remote_ti else self.enrich_hash_remote(scan.sha256, scan.md5, scan.file_name)
        ti_malicious = bool(ti_info and ti_info.get("malicious"))
        ti_summary = (ti_info or {}).get("providers") or []
        matched_rules = list(scan.matched_rules)
        detection_source = scan.detection_source
        verdict = scan.verdict
        severity = scan.severity
        score = scan.score
        is_malicious = scan.is_malicious

        if ti_malicious:
            is_malicious = True
            verdict = "malicious"
            score = max(score, float(ti_info.get("score") or 90.0))
            severity = "critical" if score >= 85 else "high"
            ti_label = str(ti_info.get("label") or "Threat Intel malicious hash match")
            matched_rules.append(f"threat_intel:{ti_label}")
            detection_source = f"{detection_source}+threat_intel" if detection_source != "local_heuristics" else "threat_intel"

        # Clean files: skip noisy telemetry unless explicitly scanned
        if not is_malicious and verdict == "clean" and not force:
            return {"status": "clean", "scan": scan.to_dict()}

        # Stage 3: Containment decision based on active policy
        action_taken = "logged"
        quarantine_path: str | None = None
        killed_pids: list[int] = []
        action_error: str | None = None

        if is_malicious:
            reason = f"{verdict.upper()} ({', '.join(matched_rules[:3]) or 'heuristic score'})"
            if self.auto_mode == "auto_quarantine":
                try:
                    qres = self.quarantine.quarantine_file(
                        target,
                        sha256=scan.sha256,
                        reason=reason,
                        kill_processes=self.config.terminate_processes,
                    )
                    action_taken = "quarantined"
                    quarantine_path = qres.get("quarantine_path")
                    killed_pids = qres.get("killed_pids") or []
                except Exception as exc:
                    action_taken = "quarantine_failed"
                    action_error = str(exc)
            elif self.auto_mode == "auto_delete":
                try:
                    dres = self.quarantine.delete_file(
                        target,
                        kill_processes=self.config.terminate_processes,
                    )
                    action_taken = "deleted"
                    killed_pids = dres.get("killed_pids") or []
                except Exception as exc:
                    action_taken = "delete_failed"
                    action_error = str(exc)
            else:
                action_taken = "pending_approval"

        event_id = f"agt-{self.config.agent_id}-{uuid4().hex[:10]}"
        event_payload = {
            "event_id": event_id,
            "agent_id": self.config.agent_id,
            "hostname": self.config.hostname,
            "ip_address": self.config.ip_address,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_kind": event_kind,
            "event_type": "EndpointFile",
            "file_name": scan.file_name,
            "file_path": str(target.resolve()) if target.exists() else scan.file_path,
            "quarantine_path": quarantine_path,
            "file_size": scan.file_size,
            "sha256": scan.sha256,
            "md5": scan.md5,
            "entropy": round(scan.entropy, 3),
            "verdict": verdict,
            "is_malicious": is_malicious,
            "severity": severity,
            "score": round(score, 2),
            "matched_rules": matched_rules,
            "detection_source": detection_source,
            "action_taken": action_taken,
            "killed_pids": killed_pids,
            "ti_summary": ti_summary,
            "action_error": action_error,
        }
        server_resp = self._emit_event(event_payload)
        return {
            "event": event_payload,
            "server_response": server_resp,
        }

    def scan_path(self, target_path: str) -> dict[str, Any]:
        p = Path(target_path)
        if not p.exists():
            return {"status": "error", "error": f"Path not found: {target_path}", "scanned": 0, "detections": 0}
        scanned = 0
        detections = 0
        files = [p] if p.is_file() else [Path(r) / f for r, _, fs in os.walk(p) for f in fs]
        for fpath in files[:500]:
            if self._scan_cancel.is_set() or self._stop_event.is_set():
                break
            if should_exclude_path(fpath, self.config.exclude_dirs):
                continue
            scanned += 1
            res = self.process_file(str(fpath), event_kind="on_demand_scan", force=True)
            if res and isinstance(res.get("event"), dict) and res["event"].get("is_malicious"):
                detections += 1
        return {"status": "completed", "target": str(p), "scanned": scanned, "detections": detections}

    # ------------------------------------------------------------------
    # Remote command polling & execution
    # ------------------------------------------------------------------
    def poll_and_execute_commands(self) -> list[dict[str, Any]]:
        ok, _, data = self._request("GET", f"/api/agents/{self.config.agent_id}/commands")
        if not ok or not isinstance(data, list):
            return []
        executed: list[dict[str, Any]] = []
        for cmd in data:
            cmd_id = cmd.get("id")
            cmd_type = str(cmd.get("command_type") or "").upper()
            payload = cmd.get("payload") if isinstance(cmd.get("payload"), dict) else {}
            status = "executed"
            result: dict[str, Any] = {}
            try:
                if cmd_type == "PAUSE_WATCHER":
                    self.watcher.pause()
                    self._scan_cancel.set()
                    result = {"watcher_paused": True}
                elif cmd_type == "RESUME_WATCHER":
                    self.watcher.resume()
                    result = {"watcher_paused": False}
                elif cmd_type == "SET_MODE":
                    new_mode = str(payload.get("mode") or "").lower()
                    if new_mode not in VALID_MODES:
                        raise ValueError(f"Invalid mode: {new_mode}")
                    self.auto_mode = new_mode
                    result = {"auto_mode": self.auto_mode}
                elif cmd_type == "SCAN_PATH":
                    if self._scan_in_progress:
                        result = {"status": "skipped", "message": "A scan is already running on this agent"}
                    else:
                        path_arg = str(payload.get("path") or "").strip()
                        self._scan_in_progress = True
                        self._scan_cancel.clear()

                        def _bg_scan(cid=cmd_id, p_arg=path_arg):
                            try:
                                if not p_arg:
                                    totals = [self.scan_path(d) for d in list(self.watcher.watch_dirs)]
                                    res = {
                                        "status": "completed",
                                        "scanned": sum(t["scanned"] for t in totals),
                                        "detections": sum(t["detections"] for t in totals),
                                    }
                                else:
                                    res = self.scan_path(p_arg)
                                self._request("POST", f"/api/agents/{self.config.agent_id}/commands/{cid}/ack", {"status": "executed", "result": res})
                            except Exception as exc:
                                self._request("POST", f"/api/agents/{self.config.agent_id}/commands/{cid}/ack", {"status": "failed", "result": {"error": str(exc)}})
                            finally:
                                self._scan_in_progress = False

                        threading.Thread(target=_bg_scan, name=f"agent-scan-{cmd_id}", daemon=True).start()
                        executed.append({"id": cmd_id, "command_type": cmd_type, "status": "started", "result": {"async": True}})
                        continue
                elif cmd_type == "QUARANTINE_FILE":
                    file_path = str(payload.get("file_path") or "")
                    result = self.quarantine.quarantine_file(
                        file_path,
                        sha256=str(payload.get("sha256") or ""),
                        reason=str(payload.get("reason") or "Remote SOAR quarantine"),
                        kill_processes=self.config.terminate_processes,
                    )
                    if payload.get("quarantine_id") is not None:
                        result["quarantine_id"] = payload["quarantine_id"]
                elif cmd_type == "DELETE_FILE":
                    file_path = str(payload.get("file_path") or "")
                    result = self.quarantine.delete_file(
                        file_path,
                        kill_processes=self.config.terminate_processes,
                    )
                    if payload.get("quarantine_id") is not None:
                        result["quarantine_id"] = payload["quarantine_id"]
                elif cmd_type == "RESTORE_FILE":
                    q_path = str(payload.get("quarantine_path") or "")
                    target = payload.get("target_path")
                    result = self.quarantine.restore_file(q_path, target_path=target)
                    restored_dest = str(result.get("restored_path") or target or "").lower()
                    restored_sha = str(result.get("sha256") or "").lower()
                    if restored_dest and restored_sha:
                        with self._lock:
                            self._restored_allowlist.add((restored_dest, restored_sha))
                    if payload.get("quarantine_id") is not None:
                        result["quarantine_id"] = payload["quarantine_id"]
                elif cmd_type == "PURGE_FILE":
                    q_path = str(payload.get("quarantine_path") or "")
                    result = self.quarantine.purge_file(q_path)
                    if payload.get("quarantine_id") is not None:
                        result["quarantine_id"] = payload["quarantine_id"]
                elif cmd_type == "BLOCK_WEBSITE":
                    dom = str(payload.get("domain") or "").strip()
                    inc_sub = bool(payload.get("include_subdomains", True))
                    result = self.web_blocker.block_domain(dom, include_subdomains=inc_sub)
                    if payload.get("rule_id") is not None:
                        result["rule_id"] = payload["rule_id"]
                    if result.get("status") == "FAILED":
                        status = "failed"
                elif cmd_type == "UNBLOCK_WEBSITE":
                    dom = str(payload.get("domain") or "").strip()
                    result = self.web_blocker.unblock_domain(dom)
                    if payload.get("rule_id") is not None:
                        result["rule_id"] = payload["rule_id"]
                    if result.get("status") == "FAILED":
                        status = "failed"
                elif cmd_type == "SYNC_BLOCKLIST":
                    rules_list = payload.get("rules") if isinstance(payload.get("rules"), list) else []
                    result = self.web_blocker.apply_rules(rules_list)
                    if result.get("status") == "FAILED":
                        status = "failed"
                else:
                    status = "failed"
                    result = {"error": f"Unknown command type: {cmd_type}"}
            except Exception as exc:
                status = "failed"
                result = {"error": str(exc)}

            ack_body = {"status": status, "result": result}
            self._request("POST", f"/api/agents/{self.config.agent_id}/commands/{cmd_id}/ack", ack_body)
            executed.append({"id": cmd_id, "command_type": cmd_type, "status": status, "result": result})
        return executed

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def _heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.send_heartbeat()
            except Exception as exc:
                logger.warning("Heartbeat error: %s", exc)
            self._stop_event.wait(self.config.heartbeat_interval)

    def _command_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if self.registered:
                    self.poll_and_execute_commands()
            except Exception as exc:
                logger.warning("Command poll error: %s", exc)
            self._stop_event.wait(self.config.command_poll_interval)

    def start(self) -> None:
        self._stop_event.clear()
        self.register()
        self.send_heartbeat()
        try:
            self.web_blocker.reapply_persisted()
        except Exception as exc:
            logger.warning("Failed re-applying persisted web blocks: %s", exc)
        self.watcher.start()
        hb_t = threading.Thread(target=self._heartbeat_loop, name="agent-heartbeat", daemon=True)
        cmd_t = threading.Thread(target=self._command_loop, name="agent-commands", daemon=True)
        hb_t.start()
        cmd_t.start()
        self._threads = [hb_t, cmd_t]

    def stop(self) -> None:
        self._stop_event.set()
        self.watcher.stop()
        for t in self._threads:
            if t.is_alive():
                t.join(timeout=2.0)
        self._threads = []

    def run_forever(self) -> None:
        self.start()
        logger.info(
            "EndpointAgent %s running (server=%s, backend=%s, mode=%s, watching=%s)",
            self.config.agent_id,
            self.config.server_url,
            self.watcher.backend,
            self.auto_mode,
            self.watcher.watch_dirs,
        )
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(1.0)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
