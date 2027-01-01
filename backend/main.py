"""Central FastAPI application and REST endpoints for the SOC Dashboard."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import shutil
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from fastapi import FastAPI, HTTPException, Query, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import HTMLResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles
except ImportError:  # pragma: no cover
    FastAPI = None
    HTTPException = None
    Query = None
    Request = None
    CORSMiddleware = None
    HTMLResponse = None
    JSONResponse = None
    StaticFiles = None

from backend.baseline.api import create_baseline_router
from backend.baseline.baseline_store import BaselineRuleStore
from backend.collector.continuous_collector import CollectorCursorStore
from backend.collector.ip_pool import FLAGGED_IPS, MIXED_IP_POOL, NOT_FLAGGED_IPS
from backend.collector.simulator import generate_scenario
from backend.collector.sysmon_collector import SysmonCollector
from backend.collector.windows_event_collector import CollectorConfig, WindowsEventCollector
from backend.detection.api import create_detection_router
from backend.detection.rule_store import DetectionRuleStore
from backend.nids import NIDSEngine, NetworkSensor
from backend.agents import EndpointAgentService, create_agents_router, create_web_filter_router
from backend.nids.api import create_nids_router
from backend.storage.demo_rules import seed_default_rules
from backend.storage.pipeline import PipelineOrchestrator
from backend.correlation.models import VALID_CLASSIFICATIONS, VALID_STATUSES
from backend.threat_intel import AVAILABLE_PROVIDERS, SuspiciousIPStore
from backend.threat_intel.analyzer import analyze_threat_intel
from backend.utils.auth_store import AnalystUserStore
from backend.utils.config import apply_env
from backend.utils.ioc_extractor import is_public_routable_ip


PROJECT_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[1]
FRONTEND_DIR = PROJECT_ROOT / "frontend"


def _load_runtime_env() -> None:
    data_dir_env = os.environ.get("DATA_DIR", "").strip()
    candidates = []
    if data_dir_env:
        candidates.append(Path(data_dir_env) / ".env")
    candidates.extend((APP_DIR / ".env", PROJECT_ROOT / ".env"))
    for candidate in candidates:
        if candidate.exists():
            apply_env(candidate)
            break


ALLOWED_COLLECTOR_CHANNELS = ("Security", "System", "Application", "Sysmon")
SESSION_TTL_SECONDS = 86400 * 7
DEFAULT_ALLOWED_ORIGINS = ("http://127.0.0.1:8000", "http://localhost:8000")
logger = logging.getLogger(__name__)


class _SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, bucket: str, client_key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_key or "unknown")
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True


def _parse_allowed_origins() -> list[str]:
    raw = os.environ.get("SOC_ALLOWED_ORIGINS", "").strip()
    if not raw:
        return list(DEFAULT_ALLOWED_ORIGINS)
    origins = [origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()]
    return [origin for origin in origins if origin != "*"] or list(DEFAULT_ALLOWED_ORIGINS)


def _sign_session_token(username: str, secret: str, ttl_seconds: int = SESSION_TTL_SECONDS) -> str:
    exp = int(time.time()) + max(60, ttl_seconds)
    nonce = secrets.token_hex(12)
    payload = f"{username}:{exp}:{nonce}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _token_signature(token: str | None) -> str | None:
    if not token or token.count(":") != 3:
        return None
    return token.rsplit(":", 1)[-1]


def _verify_session_token(
    token: str | None,
    expected_user: str,
    secret: str,
    revoked_tokens: dict[str, int] | None = None,
) -> str | None:
    if not token or token.count(":") != 3:
        return None
    user, exp_str, nonce, sig = token.split(":", 3)
    if not nonce or not hmac.compare_digest(user, expected_user):
        return None
    try:
        exp = int(exp_str)
    except ValueError:
        return None
    if exp <= int(time.time()):
        return None
    payload = f"{user}:{exp_str}:{nonce}"
    expected_sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    if revoked_tokens is not None and sig in revoked_tokens:
        return None
    return user


def create_app(db_path: str = "events.db", require_auth: bool | None = None):
    if FastAPI is None:
        raise RuntimeError("FastAPI is required to run the SOC Dashboard server")

    application = FastAPI(
        title="Windows Security Monitoring & AI Threat Analysis SOC",
        description="3rd-Year College Cybersecurity Demonstration System",
        version="1.0.0",
    )

    allowed_origins = _parse_allowed_origins()
    orchestrator = PipelineOrchestrator(db_path=db_path)
    if orchestrator.report_store.get_meta("default_rules_seeded") != "1":
        seed_default_rules(orchestrator)
        orchestrator.report_store.set_meta("default_rules_seeded", "1")
    detection_store = DetectionRuleStore(db_path=db_path)
    baseline_store = BaselineRuleStore(db_path=db_path)
    nids_engine = NIDSEngine(db_path=db_path, orchestrator=orchestrator)
    nids_sensor = NetworkSensor(
        on_flows=lambda flows: nids_engine.process_flows(
            flows, escalate_to_siem=True, source_override="live_psutil"
        )
    )
    agent_service = EndpointAgentService(db_path=db_path, orchestrator=orchestrator)
    user_store = AnalystUserStore(db_path=db_path)
    if "PYTEST_CURRENT_TEST" not in os.environ:
        try:
            from backend.agents.discovery import SIEMDiscoveryResponder
            _http_port = int(os.environ.get("PORT", "8000") or "8000")
            _discovery = SIEMDiscoveryResponder(http_port=_http_port)
            _discovery.start()
            application.state.discovery_responder = _discovery
        except Exception:
            pass

    if require_auth is not None:
        auth_enabled = bool(require_auth)
    else:
        env_flag = os.environ.get("SOC_AUTH_ENABLED")
        if env_flag is not None:
            auth_enabled = env_flag.strip().lower() not in {"0", "false", "no", "off"}
        else:
            auth_enabled = "PORT" in os.environ

    auth_username = os.environ.get("SOC_ANALYST_USERNAME", "analyst").strip() or "analyst"
    auth_password = os.environ.get("SOC_ANALYST_PASSWORD", "socadmin123")
    if auth_enabled and (not auth_password or auth_password == "socadmin123"):
        logger.warning(
            "SOC authentication is enabled with the default password; set a strong SOC_ANALYST_PASSWORD in .env before deployment."
        )
    auth_secret = os.environ.get("SOC_SESSION_SECRET", "").strip()
    if not auth_secret:
        auth_secret = orchestrator.report_store.get_meta("auth_secret") or ""
        if not auth_secret:
            auth_secret = secrets.token_hex(32)
            orchestrator.report_store.set_meta("auth_secret", auth_secret)

    revoked_tokens: dict[str, int] = {}
    revoked_lock = threading.Lock()
    rate_limiter = _SlidingWindowRateLimiter()

    def _prune_revoked_locked(now_ts: int) -> None:
        expired = [sig for sig, exp_ts in revoked_tokens.items() if exp_ts <= now_ts]
        for sig in expired:
            revoked_tokens.pop(sig, None)

    def _raw_token_from_request(request: Request) -> str | None:
        cookie_token = request.cookies.get("soc_session")
        if cookie_token:
            return cookie_token
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return None

    def _verify_any_user(tok: str | None, snapshot: dict[str, int]) -> str | None:
        if not tok or tok.count(":") != 3:
            return None
        candidate_user = tok.split(":", 1)[0]
        verified = _verify_session_token(tok, candidate_user, auth_secret, snapshot)
        if not verified:
            return None
        if hmac.compare_digest(verified, auth_username) or user_store.user_exists(verified):
            return verified
        return None

    def _current_user(request: Request) -> str | None:
        with revoked_lock:
            _prune_revoked_locked(int(time.time()))
            snapshot = dict(revoked_tokens)
        cookie_token = request.cookies.get("soc_session")
        user = _verify_any_user(cookie_token, snapshot)
        if user:
            return user
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            return _verify_any_user(auth_header[7:].strip(), snapshot)
        return None

    def _is_same_origin_or_allowed(origin_or_referer: str, request: Request) -> bool:
        parsed = urlparse(origin_or_referer)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return False
        candidate = f"{parsed.scheme}://{parsed.netloc}".lower()
        host_header = (request.headers.get("host") or "").strip().lower()
        request_origin = f"{request.url.scheme}://{host_header}".lower() if host_header else ""
        allowed_set = {o.lower() for o in allowed_origins}
        if request_origin:
            allowed_set.add(request_origin)
        return candidate in allowed_set

    def _client_ip(request: Request) -> str:
        return request.client.host if request.client and request.client.host else "unknown"

    @application.middleware("http")
    async def security_and_auth_middleware(request: Request, call_next):
        path = request.url.path
        method = request.method.upper()
        is_mutating = method in {"POST", "PUT", "DELETE", "PATCH"}

        is_agent_machine_route = (
            path in {"/api/agents/register", "/api/agents/heartbeat", "/api/agents/events", "/api/agents/enrich-hash"}
            or (method == "GET" and path.startswith("/api/agents/") and path.endswith("/commands"))
            or (method == "POST" and path.startswith("/api/agents/") and path.endswith("/ack"))
        )
        if is_mutating and path.startswith("/api/") and not is_agent_machine_route:
            sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
            if sec_fetch_site == "cross-site":
                return JSONResponse(status_code=403, content={"detail": "Cross-site request blocked"})
            origin = (request.headers.get("origin") or "").strip()
            if origin and not _is_same_origin_or_allowed(origin, request):
                return JSONResponse(status_code=403, content={"detail": "Origin not allowed"})
            referer = (request.headers.get("referer") or "").strip()
            if not origin and referer and not _is_same_origin_or_allowed(referer, request):
                return JSONResponse(status_code=403, content={"detail": "Referer not allowed"})

            csrf_cookie = request.cookies.get("soc_csrf")
            csrf_header = request.headers.get("x-csrf-token")
            uses_bearer = (request.headers.get("authorization") or "").lower().startswith("bearer ")
            if csrf_cookie and not uses_bearer and path not in {"/api/auth/login", "/api/auth/signup"}:
                if not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
                    return JSONResponse(status_code=403, content={"detail": "Invalid CSRF token"})

        if auth_enabled and method != "OPTIONS" and path.startswith("/api/") and not is_agent_machine_route:
            open_paths = {"/api/auth/status", "/api/auth/login", "/api/auth/signup", "/api/auth/logout"}
            if path not in open_paths and _current_user(request) is None:
                return JSONResponse(status_code=401, content={"detail": "Authentication required"})

        client_ip = _client_ip(request)
        if path in {"/api/auth/login", "/api/auth/signup"} and method == "POST":
            if not rate_limiter.allow("login", client_ip, limit=10, window_seconds=60):
                return JSONResponse(status_code=429, content={"detail": "Too many login attempts. Please wait and try again."})
        elif method == "POST" and (
            path in {
                "/api/threat-intel/lookup",
                "/api/pipeline/simulate",
                "/api/pipeline/simulate-mixed",
                "/api/events/collect",
                "/api/nids/simulate",
                "/api/nids/pcap",
                "/api/nids/sensor/scan",
                "/api/nids/ingest",
            }
            or (path.startswith("/api/incidents/") and path.endswith("/investigation"))
        ):
            if not rate_limiter.allow("compute_api", client_ip, limit=30, window_seconds=60):
                return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Please wait before retrying."})

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        content_type = (response.headers.get("content-type") or "").lower()
        if "text/html" in content_type:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
            )
        return response

    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-CSRF-Token", "X-Agent-Id", "X-Agent-Timestamp", "X-Agent-Signature", "X-Agent-Key"],
    )

    def _issue_auth_response(request: Request, username: str, role: str = "analyst") -> JSONResponse:
        token = _sign_session_token(username, auth_secret)
        csrf_token = secrets.token_urlsafe(24)
        is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"
        response = JSONResponse({"authenticated": True, "username": username, "role": role, "token": token})
        response.set_cookie(key="soc_session", value=token, httponly=True, samesite="lax", secure=is_https, max_age=SESSION_TTL_SECONDS)
        response.set_cookie(key="soc_csrf", value=csrf_token, httponly=False, samesite="lax", secure=is_https, max_age=SESSION_TTL_SECONDS)
        return response

    @application.get("/api/auth/status")
    def auth_status(request: Request) -> dict[str, Any]:
        has_users = user_store.count_users() > 0
        user = _current_user(request) if auth_enabled else (auth_username if not has_users else None)
        return {
            "auth_enabled": auth_enabled,
            "authenticated": bool(user) if auth_enabled else True,
            "username": user,
            "has_users": has_users,
            "needs_signup": bool(auth_enabled and not has_users),
        }

    @application.post("/api/auth/signup", status_code=201)
    def auth_signup(request: Request, payload: dict[str, Any]) -> JSONResponse:
        allow_signup = os.environ.get("SOC_ALLOW_SIGNUP", "true").strip().lower() not in {"0", "false", "no", "off"}
        if not allow_signup and user_store.count_users() > 0:
            raise HTTPException(status_code=403, detail="Signup is disabled. Ask an admin to sign in.")
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        confirm = payload.get("confirm_password")
        if confirm is not None and password != str(confirm):
            raise HTTPException(status_code=400, detail="Passwords do not match")
        try:
            acct = user_store.create_user(username, password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        resp = _issue_auth_response(request, acct["username"], acct["role"])
        resp.status_code = 201
        return resp

    @application.post("/api/auth/login")
    def auth_login(request: Request, payload: dict[str, Any]) -> JSONResponse:
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        acct = user_store.authenticate(username, password)
        if acct is not None:
            return _issue_auth_response(request, acct["username"], acct["role"])
        # Legacy env fallback when no DB users have been created yet (keeps existing tests/deploys compatible)
        if user_store.count_users() == 0 and auth_password and (
            hmac.compare_digest(username, auth_username) and hmac.compare_digest(password, auth_password)
        ):
            return _issue_auth_response(request, auth_username, "admin")
        raise HTTPException(status_code=401, detail="Invalid username or password")

    @application.post("/api/auth/logout")
    def auth_logout(request: Request) -> JSONResponse:
        raw_token = _raw_token_from_request(request)
        sig = _token_signature(raw_token)
        if sig:
            with revoked_lock:
                _prune_revoked_locked(int(time.time()))
                revoked_tokens[sig] = int(time.time()) + SESSION_TTL_SECONDS
        response = JSONResponse({"authenticated": False, "username": None})
        response.delete_cookie("soc_session")
        response.delete_cookie("soc_csrf")
        return response

    application.include_router(create_detection_router(detection_store))
    application.include_router(create_baseline_router(baseline_store))
    application.include_router(create_nids_router(nids_engine, nids_sensor))
    application.include_router(create_agents_router(agent_service))
    application.include_router(create_web_filter_router(agent_service))


    @application.get("/", response_class=HTMLResponse)
    def index_page() -> HTMLResponse:
        index_file = FRONTEND_DIR / "index.html"
        if not index_file.exists():
            return HTMLResponse("<h1>SOC Dashboard Frontend Not Found</h1>", status_code=404, headers={"Cache-Control": "no-store"})
        return HTMLResponse(index_file.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    @application.get("/detection-rules", response_class=HTMLResponse)
    def detection_rules_page():
        page = FRONTEND_DIR / "detection_rules.html"
        if not page.exists():
            return HTMLResponse("<h1>Detection Rules page not found</h1>", status_code=404, headers={"Cache-Control": "no-store"})
        return HTMLResponse(page.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    @application.get("/baselines", response_class=HTMLResponse)
    def baselines_page():
        page = FRONTEND_DIR / "baselines.html"
        if not page.exists():
            return HTMLResponse("<h1>Baselines page not found</h1>", status_code=404, headers={"Cache-Control": "no-store"})
        return HTMLResponse(page.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})


    @application.get("/api/overview")
    def get_overview(
        limit: int = Query(20, ge=1, le=200),
        active_page: int = Query(1, ge=1),
        closed_page: int = Query(1, ge=1),
    ) -> dict[str, Any]:
        """Return SOC summary stats, paginated incidents, and recent events."""
        return orchestrator.get_dashboard_summary(
            incident_limit=limit,
            active_page=active_page,
            closed_page=closed_page,
        )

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
        """Trigger one live batch collection from Windows Event Logs / Sysmon using stored cursors."""
        try:
            valid_channels = _sanitize_channels(channels)
            win_channels = tuple(ch for ch in valid_channels if ch != "Sysmon")
            cursors = CollectorCursorStore(orchestrator.db_path)
            saved_cursors = cursors.load()
            raw_events: list[dict[str, Any]] = []
            updated_cursors = dict(saved_cursors)

            if win_channels:
                config = CollectorConfig(channels=win_channels, records_per_channel=20)
                collector = WindowsEventCollector(config)
                win_events, win_updated = collector.collect_since(saved_cursors)
                raw_events.extend(win_events)
                updated_cursors.update(win_updated)
            if "Sysmon" in valid_channels:
                sysmon_events, new_sysmon_cursor = SysmonCollector(max_records=50).collect_since(
                    int(saved_cursors.get("Sysmon", 0))
                )
                raw_events.extend(sysmon_events)
                if new_sysmon_cursor > int(saved_cursors.get("Sysmon", 0)):
                    updated_cursors["Sysmon"] = new_sysmon_cursor

            pipeline_result = orchestrator.process_raw_events(raw_events, include_history=True) if raw_events else {
                "processed_events_count": 0,
                "alerts_count": 0,
                "deviations_count": 0,
                "incidents_count": 0,
                "incidents": [],
            }
            if raw_events:
                cursors.save(updated_cursors)
            return {"status": "success", "collected": len(raw_events), "pipeline": pipeline_result}
        except HTTPException:
            raise
        except Exception:
            logger.exception("Windows event collection failed")
            raise HTTPException(status_code=500, detail="Windows event collection failed due to an internal error")

    @application.post("/api/pipeline/simulate")
    def run_simulation(
        scenario: str = Query(default="suspicious_process"),
        source_ip: str | None = Query(default=None),
        randomize_severity: bool = Query(default=False),
        severity: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Generate safe synthetic events and execute the end-to-end detection, scoring & AI analysis pipeline."""
        try:
            scenario = scenario.strip().lower()
            clean_ip = SuspiciousIPStore.validate_ip(source_ip) if source_ip and source_ip.strip() else None
            return orchestrator.run_simulation(
                scenario_name=scenario,
                source_ip=clean_ip,
                randomize_severity=randomize_severity,
                severity=severity,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            logger.exception("Simulation failed")
            raise HTTPException(status_code=500, detail="Simulation failed due to an internal error") from exc

    @application.post("/api/pipeline/simulate-mixed")
    def run_mixed_simulation(
        count: int = Query(default=6, ge=2, le=20),
        randomize_severity: bool = Query(default=False),
        severity: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Run a mixed simulation batch sampling both flagged and not-flagged IPs from the 150-IP pool."""
        try:
            return orchestrator.run_mixed_simulation(
                count=count,
                randomize_severity=randomize_severity,
                severity=severity,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            logger.exception("Mixed simulation failed")
            raise HTTPException(status_code=500, detail="Mixed simulation failed due to an internal error") from exc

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
            logger.exception("Investigation failed for incident %s", incident_id)
            raise HTTPException(status_code=500, detail="Investigation failed due to an internal error") from exc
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
        """Return active IP blocklist, quarantined assets, SOAR execution log, and enforcement mode."""
        return {
            **orchestrator.soar_engine.store.get_status(),
            "enforcement_mode": orchestrator.soar_engine.firewall.mode,
            "live_firewall_enabled": orchestrator.soar_engine.firewall.enabled,
        }

    @application.get("/api/evidence/status")
    def get_evidence_forwarder_status() -> dict[str, Any]:
        """Return remote evidence forwarder configuration & queue status (no secrets exposed)."""
        fwd = orchestrator.evidence_forwarder
        if fwd is None:
            return {
                "enabled": False,
                "reason": "Set EVIDENCE_SERVER_URL, EVIDENCE_DEVICE_ID, and EVIDENCE_AGENT_TOKEN to enable automatic off-host forwarding.",
            }
        return fwd.get_status()

    @application.post("/api/evidence/flush")
    def flush_evidence_forwarder() -> dict[str, Any]:
        fwd = orchestrator.evidence_forwarder
        if fwd is None:
            raise HTTPException(status_code=400, detail="Remote evidence forwarder is not configured")
        return fwd.flush()

    @application.post("/api/soar/block-ip")
    def soar_block_ip(payload: dict[str, Any]) -> dict[str, Any]:
        ip = str(payload.get("ip") or "").strip()
        reason = str(payload.get("reason") or "Manual analyst block").strip()
        try:
            fw_res = orchestrator.soar_engine.firewall.block_ip(ip)
            if fw_res.get("blocked_by_guardrail") or fw_res.get("error"):
                log_status = "skipped" if fw_res.get("blocked_by_guardrail") else "failed"
                fw_note = (
                    f" [guardrail: {fw_res.get('reason')}]"
                    if fw_res.get("blocked_by_guardrail")
                    else f" [firewall error: {fw_res.get('error')}]"
                )
                orchestrator.soar_engine.store.log_execution(
                    incident_id=None,
                    action_index=None,
                    playbook_name="manual_block_ip",
                    target=ip,
                    status=log_status,
                    details=f"Did not block IP {ip}: {reason}{fw_note}",
                )
                return {"ip": ip, "status": log_status, "reason": reason, "firewall": fw_res}
            rec = orchestrator.soar_engine.store.block_ip(ip=ip, reason=reason, source="manual")
            rec["firewall"] = fw_res
            fw_note = " [Windows Firewall enforced]" if fw_res.get("enforced") else " [audited simulation]"
            orchestrator.soar_engine.store.log_execution(
                incident_id=None,
                action_index=None,
                playbook_name="manual_block_ip",
                target=ip,
                status="executed",
                details=f"Manually blocked IP {ip}: {reason}{fw_note}",
            )
            return rec
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/soar/unblock-ip")
    def soar_unblock_ip(payload: dict[str, Any]) -> dict[str, Any]:
        """Unblock an IP address from the active blocklist (and Windows Firewall when enabled)."""
        ip = str(payload.get("ip") or "").strip()
        res = orchestrator.soar_engine.store.unblock_ip(ip)
        if res is None:
            raise HTTPException(status_code=404, detail="Blocked IP not found")
        res["firewall"] = orchestrator.soar_engine.firewall.unblock_ip(ip)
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

    def _sanitize_channels(channels: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
        selected = [ch for ch in (channels or []) if ch in ALLOWED_COLLECTOR_CHANNELS]
        if not selected:
            raise HTTPException(
                status_code=400,
                detail=f"Select at least one valid channel ({', '.join(ALLOWED_COLLECTOR_CHANNELS)})",
            )
        return tuple(dict.fromkeys(selected))

    collector_state: dict[str, Any] = {
        "running": False,
        "interval_seconds": 10,
        "channels": ["System", "Application"],
        "channel_access": {},
        "admin_warning": None,
        "cycles": 0,
        "last_run_at": None,
        "last_events_count": 0,
        "last_error": None,
    }
    collector_lock = threading.Lock()
    collector_thread: dict[str, Any] = {"thread": None, "stop": None}

    def _collector_loop(stop_event: threading.Event, channels: tuple[str, ...]) -> None:
        win_channels = tuple(ch for ch in channels if ch != "Sysmon")
        include_sysmon = "Sysmon" in channels
        while not stop_event.is_set():
            try:
                cursor_store = CollectorCursorStore(db_path)
                cursors = cursor_store.load()
                raw_events: list[dict[str, Any]] = []
                new_cursors = dict(cursors)
                if win_channels:
                    records_limit = 25 if cursors else 10
                    collector = WindowsEventCollector(
                        CollectorConfig(channels=win_channels, records_per_channel=records_limit)
                    )
                    win_events, win_cursors = collector.collect_since(last_record_numbers=cursors)
                    raw_events.extend(win_events)
                    new_cursors.update(win_cursors)
                if include_sysmon:
                    sysmon_events, new_sysmon_cursor = SysmonCollector(max_records=50).collect_since(
                        int(cursors.get("Sysmon", 0))
                    )
                    raw_events.extend(sysmon_events)
                    if new_sysmon_cursor > int(cursors.get("Sysmon", 0)):
                        new_cursors["Sysmon"] = new_sysmon_cursor
                if stop_event.is_set():
                    break
                if raw_events:
                    orchestrator.process_raw_events(raw_events, include_history=True)
                if stop_event.is_set():
                    break
                if new_cursors:
                    cursor_store.save(new_cursors)
                if orchestrator.evidence_forwarder is not None:
                    try:
                        orchestrator.evidence_forwarder.flush()
                        orchestrator.evidence_forwarder.send_heartbeat(
                            source_status={ch: "ok" for ch in channels},
                            last_event_time=datetime.now(timezone.utc).isoformat() if raw_events else None,
                        )
                    except Exception as fwd_exc:
                        logger.warning("Evidence forwarding cycle warning: %s", fwd_exc)
                with collector_lock:
                    collector_state["cycles"] += 1
                    collector_state["last_events_count"] = len(raw_events)
                    collector_state["last_run_at"] = datetime.now(timezone.utc).isoformat()
                    collector_state["last_error"] = None
            except Exception as exc:
                with collector_lock:
                    collector_state["last_error"] = str(exc)
            with collector_lock:
                wait_seconds = collector_state["interval_seconds"]
            stop_event.wait(wait_seconds)
        with collector_lock:
            if collector_thread.get("stop") is stop_event:
                collector_state["running"] = False

    @application.get("/api/collector/status")
    def get_collector_status() -> dict[str, Any]:
        with collector_lock:
            return dict(collector_state)

    @application.post("/api/collector/start")
    def start_live_collector(
        interval_seconds: int = Query(default=10, ge=3, le=300),
        channels: list[str] = Query(default=["System", "Application"]),
    ) -> dict[str, Any]:
        valid_channels = _sanitize_channels(channels)
        win_only = [ch for ch in valid_channels if ch != "Sysmon"]
        access = (
            WindowsEventCollector(CollectorConfig(channels=tuple(win_only))).check_channel_access(win_only)
            if win_only
            else {}
        )
        if "Sysmon" in valid_channels:
            access["Sysmon"] = SysmonCollector.is_available()
        admin_blocked = [ch for ch, info in access.items() if info.get("requires_admin")]
        admin_warning = (
            f"{', '.join(admin_blocked)} channel requires running the server as Administrator."
            if admin_blocked
            else None
        )
        with collector_lock:
            collector_state["channels"] = list(valid_channels)
            collector_state["channel_access"] = access
            collector_state["admin_warning"] = admin_warning
            if not collector_state["running"]:
                collector_state["interval_seconds"] = interval_seconds
                stop_event = threading.Event()
                collector_thread["stop"] = stop_event
                collector_state["running"] = True
                collector_state["last_error"] = admin_warning
                t = threading.Thread(target=_collector_loop, args=(stop_event, valid_channels), daemon=True)
                collector_thread["thread"] = t
                t.start()
            return dict(collector_state)

    @application.post("/api/collector/stop")
    def stop_live_collector() -> dict[str, Any]:
        with collector_lock:
            stop_event = collector_thread.get("stop")
            thread = collector_thread.get("thread")
            if isinstance(stop_event, threading.Event):
                stop_event.set()
            collector_thread["stop"] = None
            collector_thread["thread"] = None
            collector_state["running"] = False
            result = dict(collector_state)
        if isinstance(thread, threading.Thread) and thread.is_alive():
            thread.join(timeout=2.0)
        return result

    @application.post("/api/demo/reset")
    def reset_demo_data() -> dict[str, Any]:
        stop_live_collector()
        nids_sensor.stop()
        collector_state["cycles"] = 0
        collector_state["last_run_at"] = None
        collector_state["last_events_count"] = 0
        collector_state["last_error"] = None
        return orchestrator.reset_demo_data()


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
        comment = str(payload.get("comment") or "")
        if len(comment) > 2000:
            raise HTTPException(status_code=400, detail="Comment must be 2000 characters or fewer")
        updated = orchestrator.incident_store.update_comment(incident_id, comment)
        if not updated:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident_id": incident_id, "analyst_comment": comment.strip()}

    @application.post("/api/incidents/{incident_id}/classification")
    def update_incident_classification(incident_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        classification = str(payload.get("classification") or "").strip().lower()
        reason = str(payload.get("reason") or "")
        if len(reason) > 2000:
            raise HTTPException(status_code=400, detail="Classification reason must be 2000 characters or fewer")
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
        source_label = "Gemini LLM"
        return {
            **orchestrator.ml_detector.get_status(),
            **orchestrator.ml_store.get_summary_counts(),
            "ai_engine": {
                "configured": ai_configured,
                "mode": source_label if ai_configured else "Evidence-Based Offline AI",
                "status": f"Connected ({source_label})" if ai_configured else "Connected (Offline Evidence Mode)",
            },
            "recent_results": orchestrator.ml_store.get_recent(limit=30, anomalies_only=False),
        }

    @application.post("/api/ml/train")
    def retrain_ml_model(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Retrain the Isolation Forest model on stored events combined with baseline samples."""
        body = payload or {}
        try:
            limit = int(body.get("limit", 2000))
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="limit must be an integer") from exc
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
        if len(events) > 1000:
            raise HTTPException(status_code=400, detail="events batch cannot exceed 1000 items")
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


def _resolve_db_path() -> str:
    data_dir_env = os.environ.get("DATA_DIR", "").strip()
    if data_dir_env:
        data_dir = Path(data_dir_env)
        data_dir.mkdir(parents=True, exist_ok=True)
        db_file = data_dir / "events.db"
        for seed_file in (PROJECT_ROOT / "seed.sqlite", APP_DIR / "seed.sqlite"):
            if not db_file.exists() and seed_file.exists():
                shutil.copy2(seed_file, db_file)
                break
        return str(db_file)
    return str(APP_DIR / "events.db")


if "PYTEST_CURRENT_TEST" not in os.environ and os.environ.get("SOC_SKIP_AUTO_APP", "").strip() != "1":
    _load_runtime_env()
    app = create_app(_resolve_db_path()) if FastAPI is not None else None
else:
    app = None


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8000"))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    uvicorn.run(app, host=host, port=port, reload=False)

