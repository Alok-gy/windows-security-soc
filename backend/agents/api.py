"""FastAPI router for /api/agents (authenticated agent endpoints + analyst dashboard endpoints)."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool

from agent.auth import resolve_shared_key, verify_agent_request

from .service import EndpointAgentService
from .store import VALID_COMMANDS, VALID_MODES
from .ml_domain_detector import analyze_domain_ml
from .web_filter import validate_blockable_domain

logger = logging.getLogger(__name__)


async def _verify_agent_auth(request: Request, shared_key: str | None = None) -> tuple[bytes, str | None]:
    body = await request.body()
    key = resolve_shared_key(shared_key)
    ok, agent_id, err = verify_agent_request(
        headers=request.headers,
        method=request.method,
        path=request.url.path,
        body=body,
        shared_key=key,
    )
    if not ok:
        raise HTTPException(status_code=401, detail=err or "Agent authentication failed")
    return body, agent_id


def create_agents_router(service: EndpointAgentService, *, shared_key: str | None = None) -> APIRouter:
    router = APIRouter(prefix="/api/agents", tags=["agents"])

    # ------------------------------------------------------------------
    # Agent-authenticated endpoints (HMAC-SHA256 or X-Agent-Key)
    # ------------------------------------------------------------------
    @router.post("/register")
    async def register_agent(request: Request) -> dict[str, Any]:
        body, hdr_agent_id = await _verify_agent_auth(request, shared_key)
        try:
            payload = await request.json() if body else {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        if hdr_agent_id and not payload.get("agent_id"):
            payload["agent_id"] = hdr_agent_id
        try:
            agent = await run_in_threadpool(service.store.register_agent, payload)
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {**agent, "blocklist": service.store.list_blocklist(agent_id=agent["agent_id"]), "blocked_domains": service.store.get_active_domains_for_agent(agent["agent_id"])}

    @router.post("/heartbeat")
    async def agent_heartbeat(request: Request) -> dict[str, Any]:
        body, hdr_agent_id = await _verify_agent_auth(request, shared_key)
        try:
            payload = await request.json() if body else {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        agent_id = str(payload.get("agent_id") or hdr_agent_id or "").strip()
        if not agent_id:
            raise HTTPException(status_code=400, detail="agent_id is required")
        updated = service.store.record_heartbeat(
            agent_id,
            telemetry=payload.get("telemetry") if isinstance(payload.get("telemetry"), dict) else {},
            reported_status=str(payload.get("status") or "ONLINE"),
        )
        if updated is None:
            raise HTTPException(status_code=404, detail="Agent not registered; call /api/agents/register first")
        return {"status": "ok", "agent": updated, "auto_mode": updated["auto_mode"], "blocked_domains": service.store.get_active_domains_for_agent(agent_id)}

    @router.post("/enrich-hash")
    async def enrich_hash(request: Request) -> dict[str, Any]:
        body, _ = await _verify_agent_auth(request, shared_key)
        try:
            payload = await request.json() if body else {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        sha256 = str(payload.get("sha256") or "").strip()
        if not sha256:
            raise HTTPException(status_code=400, detail="sha256 is required")
        return await run_in_threadpool(service.enrich_hash, sha256, md5=str(payload.get("md5") or ""), file_name=str(payload.get("file_name") or ""), agent_id=str(payload.get("agent_id") or "") or None)

    @router.post("/events")
    async def ingest_agent_event(request: Request) -> dict[str, Any]:
        body, hdr_agent_id = await _verify_agent_auth(request, shared_key)
        try:
            payload = await request.json() if body else {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        if hdr_agent_id and not payload.get("agent_id"):
            payload["agent_id"] = hdr_agent_id
        try:
            return await run_in_threadpool(service.ingest_event, payload)
        except Exception as exc:
            logger.exception("Failed ingesting agent event")
            raise HTTPException(status_code=500, detail="Agent event ingestion failed") from exc

    @router.get("/{agent_id}/commands")
    async def fetch_agent_commands(agent_id: str, request: Request) -> list[dict[str, Any]]:
        await _verify_agent_auth(request, shared_key)
        return await run_in_threadpool(service.store.fetch_pending_commands, agent_id)

    @router.post("/{agent_id}/commands/{cmd_id}/ack")
    async def ack_agent_command(agent_id: str, cmd_id: int, request: Request) -> dict[str, Any]:
        body, _ = await _verify_agent_auth(request, shared_key)
        try:
            payload = await request.json() if body else {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        acked = service.store.ack_command(
            agent_id,
            cmd_id,
            status=str(payload.get("status") or "executed"),
            result=payload.get("result") if isinstance(payload.get("result"), dict) else {},
        )
        if acked is None:
            raise HTTPException(status_code=404, detail="Command not found")
        return acked

    # ------------------------------------------------------------------
    # Analyst / Dashboard endpoints (protected by existing SOC auth/CSRF)
    # ------------------------------------------------------------------
    @router.get("")
    def list_agents_summary() -> dict[str, Any]:
        return service.get_summary()

    @router.get("/ml/status")
    def get_file_ml_status() -> dict[str, Any]:
        return {
            **service.file_ml.get_status(),
            "ai_configured": service.ai_copilot._is_live(),
            "ai_mode": "Gemini LLM" if service.ai_copilot._is_live() else "Offline Evidence AI",
        }

    @router.post("/ml/retrain")
    def retrain_file_ml() -> dict[str, Any]:
        items = service.store.list_quarantine_items(limit=500)
        status = service.file_ml.fit(feedback_items=items)
        service.store.log_activity(None, "file_ml_retrain", "RandomForest", "ok", f"Retrained on {status['training_samples']} samples ({status['feedback_samples']} analyst feedback)")
        return {"status": "retrained", **status}

    @router.post("/ai-posture")
    async def get_ai_posture() -> dict[str, Any]:
        agents = service.store.list_agents()
        q_items = service.store.list_quarantine_items(limit=100)
        blocked = service.store.list_blocked_domains(include_unblocked=False, limit=100)
        ml_st = service.file_ml.get_status()
        return await run_in_threadpool(service.ai_copilot.summarize_posture, agents, q_items, blocked, ml_st)

    @router.post("/quarantine/{item_id}/ai-analyze")
    async def ai_analyze_quarantine_item(item_id: int) -> dict[str, Any]:
        item = service.store.get_quarantine_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Quarantined item not found")
        ml_res = service.file_ml.predict(item)
        explanation = await run_in_threadpool(service.ai_copilot.explain_file, item, ml_res)
        return {"item_id": item_id, "file_ml": ml_res, "ai_explanation": explanation}

    @router.get("/activity")
    def get_activity(limit: int = Query(default=100, ge=1, le=500), agent_id: str | None = Query(default=None)) -> list[dict[str, Any]]:
        return service.store.list_activity(limit=limit, agent_id=agent_id)

    @router.get("/quarantine")
    def list_quarantine(
        limit: int = Query(default=100, ge=1, le=500),
        status: str | None = Query(default=None),
        agent_id: str | None = Query(default=None),
    ) -> list[dict[str, Any]]:
        return service.store.list_quarantine_items(limit=limit, status=status, agent_id=agent_id)

    @router.post("/quarantine/{item_id}/restore")
    def restore_quarantined_file(item_id: int) -> dict[str, Any]:
        item = service.store.get_quarantine_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Quarantined item not found")
        if not item.get("quarantine_path"):
            raise HTTPException(status_code=400, detail="File has no quarantine vault path to restore")
        existing = [
            c for c in service.store.list_commands(agent_id=item["agent_id"], limit=50)
            if c["command_type"] == "RESTORE_FILE" and c["status"] == "pending" and c["payload"].get("quarantine_id") == item_id
        ]
        if existing:
            return {"status": "restore_already_queued", "item_id": item_id, "command": existing[0]}
        cmd = service.store.queue_command(
            item["agent_id"],
            "RESTORE_FILE",
            {"quarantine_id": item_id, "quarantine_path": item["quarantine_path"], "target_path": item["original_path"]},
            requested_by="analyst",
        )
        return {"status": "restore_queued", "item_id": item_id, "command": cmd}

    @router.post("/quarantine/{item_id}/purge")
    def purge_quarantined_file(item_id: int) -> dict[str, Any]:
        item = service.store.get_quarantine_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Quarantined item not found")
        if not item.get("quarantine_path"):
            updated = service.store.update_quarantine_item(item_id, status="purged", action_taken="Purged")
            return {"status": "purged", "item": updated}
        cmd = service.store.queue_command(
            item["agent_id"],
            "PURGE_FILE",
            {"quarantine_id": item_id, "quarantine_path": item["quarantine_path"]},
            requested_by="analyst",
        )
        return {"status": "purge_queued", "item_id": item_id, "command": cmd}

    @router.post("/quarantine/{item_id}/approve")
    def approve_pending_file_action(item_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        item = service.store.get_quarantine_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Detection item not found")
        decision = str(payload.get("action") or "quarantine").strip().lower()
        if decision not in {"quarantine", "delete", "dismiss"}:
            raise HTTPException(status_code=400, detail="action must be quarantine, delete, or dismiss")
        if decision == "dismiss":
            updated = service.store.update_quarantine_item(item_id, status="dismissed", action_taken="Allowed")
            service.store.log_activity(item["agent_id"], "dismiss_detection", item["file_name"], "ok", f"Analyst allowed {item['file_name']}")
            return {"status": "dismissed", "item": updated}
        cmd_type = "QUARANTINE_FILE" if decision == "quarantine" else "DELETE_FILE"
        cmd = service.store.queue_command(
            item["agent_id"],
            cmd_type,
            {"quarantine_id": item_id, "file_path": item["original_path"], "sha256": item.get("sha256"), "reason": f"Analyst approved {decision}"},
            requested_by="analyst",
        )
        return {"status": f"{decision}_queued", "item_id": item_id, "command": cmd}

    @router.get("/blocklist")
    def list_blocklist(agent_id: str | None = Query(default=None)) -> list[dict[str, Any]]:
        return service.store.list_blocklist(agent_id=agent_id)

    @router.post("/blocklist", status_code=201)
    def add_blocklist(payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target_agent_id") or "ALL_AGENTS").strip() or "ALL_AGENTS"
        if target != "ALL_AGENTS" and service.store.get_agent(target) is None:
            raise HTTPException(status_code=404, detail=f"Target agent not found: {target}")
        try:
            rec = service.store.add_blocklist_hash(
                sha256=str(payload.get("sha256") or ""),
                label=str(payload.get("label") or "Analyst blocked hash"),
                md5=str(payload.get("md5") or ""),
                severity=str(payload.get("severity") or "critical"),
                source="analyst",
                target_agent_id=target,
            )
            service.store.log_activity(target, "hash_blocklist_add", rec.get("sha256", "")[:16], "ok", f"Blocked hash ({rec.get('label')}) for {target}")
            return rec
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.delete("/blocklist/{sha256}")
    def remove_blocklist(sha256: str, target_agent_id: str | None = Query(default=None)) -> dict[str, bool]:
        if not service.store.delete_blocklist_hash(sha256, target_agent_id=target_agent_id):
            raise HTTPException(status_code=404, detail="Hash not found in blocklist")
        return {"deleted": True}

    @router.delete("/{agent_id}")
    def delete_agent(agent_id: str) -> dict[str, Any]:
        res = service.store.delete_agent(agent_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        return res

    @router.get("/{agent_id}")
    def get_agent_detail(agent_id: str) -> dict[str, Any]:
        agent = service.store.get_agent(agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        return {
            **agent,
            "commands": service.store.list_commands(agent_id=agent_id, limit=30),
            "quarantine_items": service.store.list_quarantine_items(agent_id=agent_id, limit=30),
            "activity": service.store.list_activity(agent_id=agent_id, limit=30),
        }

    @router.post("/{agent_id}/commands", status_code=201)
    def queue_agent_command(agent_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if service.store.get_agent(agent_id) is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        ctype = str(payload.get("command_type") or "").strip().upper()
        if ctype not in VALID_COMMANDS:
            raise HTTPException(status_code=400, detail=f"command_type must be one of {', '.join(VALID_COMMANDS)}")
        cmd_payload = payload.get("payload") if isinstance(payload.get("payload"), dict) else {}
        return service.store.queue_command(agent_id, ctype, cmd_payload, requested_by="analyst")

    @router.post("/{agent_id}/mode")
    def set_agent_mode(agent_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        mode = str(payload.get("mode") or "").strip().lower()
        if mode not in VALID_MODES:
            raise HTTPException(status_code=400, detail=f"mode must be one of {', '.join(VALID_MODES)}")
        updated = service.store.set_agent_mode(agent_id, mode)
        if updated is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        return updated

    return router


def create_web_filter_router(service: EndpointAgentService) -> APIRouter:
    router = APIRouter(prefix="/api/web-filter", tags=["web-filter"])

    def _protected_extras() -> list[str]:
        extras: list[str] = []
        for a in service.store.list_agents():
            if a.get("hostname"):
                extras.append(str(a["hostname"]))
        return extras

    @router.post("/analyze")
    async def analyze_website(payload: dict[str, Any]) -> dict[str, Any]:
        raw = str(payload.get("domain") or payload.get("url") or "").strip()
        try:
            ml_res = analyze_domain_ml(raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        explanation = await run_in_threadpool(service.ai_copilot.explain_domain, ml_res)
        return {**ml_res, "ai_explanation": explanation}

    @router.get("/rules")
    def list_web_filter_rules(include_unblocked: bool = Query(default=True)) -> list[dict[str, Any]]:
        return service.store.list_blocked_domains(include_unblocked=include_unblocked)

    @router.post("/block", status_code=201)
    def block_website(payload: dict[str, Any]) -> dict[str, Any]:
        raw_domain = str(payload.get("domain") or payload.get("url") or "").strip()
        target_agent_id = str(payload.get("target_agent_id") or payload.get("agent_id") or "ALL_AGENTS").strip()
        include_subdomains = bool(payload.get("include_subdomains", True))
        reason = str(payload.get("reason") or "Manual admin block").strip()[:500]
        created_by = str(payload.get("created_by") or "analyst").strip()[:80]

        try:
            domain = validate_blockable_domain(raw_domain, extra_protected=_protected_extras())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if target_agent_id != "ALL_AGENTS":
            agent = service.store.get_agent(target_agent_id)
            if agent is None:
                raise HTTPException(status_code=404, detail=f"Target agent not found: {target_agent_id}")
            targets = [target_agent_id]
            rule = service.store.upsert_blocked_domain(
                domain, target_agent_id, include_subdomains=include_subdomains, reason=reason, created_by=created_by, status="PENDING"
            )
            created_rules = [rule]
        else:
            all_agents = service.store.list_agents()
            targets = [a["agent_id"] for a in all_agents]
            created_rules = []
            for aid in targets:
                created_rules.append(
                    service.store.upsert_blocked_domain(
                        domain, aid, include_subdomains=include_subdomains, reason=reason, created_by=created_by, status="PENDING"
                    )
                )
            if not targets:
                created_rules.append(
                    service.store.upsert_blocked_domain(
                        domain, "ALL_AGENTS", include_subdomains=include_subdomains, reason=reason, created_by=created_by, status="PENDING"
                    )
                )

        commands = []
        for rule in created_rules:
            aid = rule["target_agent_id"]
            if aid == "ALL_AGENTS":
                continue
            cmd = service.store.queue_command(
                aid,
                "BLOCK_WEBSITE",
                {"rule_id": rule["id"], "domain": domain, "include_subdomains": include_subdomains, "reason": reason},
                requested_by=created_by,
            )
            commands.append(cmd)
        service.store.log_activity(target_agent_id, "web_filter_block", domain, "pending", f"Queued block ({reason})")
        try:
            ml_risk = analyze_domain_ml(domain)
        except ValueError:
            ml_risk = None
        return {"domain": domain, "rules": created_rules, "commands": commands, "ml_risk": ml_risk}

    @router.post("/unblock")
    def unblock_website(payload: dict[str, Any]) -> dict[str, Any]:
        rule_id = payload.get("rule_id") or payload.get("id")
        rule = service.store.get_blocked_domain(int(rule_id)) if rule_id is not None else None
        if rule is None:
            raw_dom = str(payload.get("domain") or "").strip().lower()
            target = str(payload.get("target_agent_id") or "").strip()
            matches = [
                r for r in service.store.list_blocked_domains(include_unblocked=True)
                if r["domain"] == raw_dom and (not target or r["target_agent_id"] == target)
            ]
            if not matches:
                raise HTTPException(status_code=404, detail="Blocked domain rule not found")
            rule = matches[0]

        aid = rule["target_agent_id"]
        service.store.update_blocked_domain_status(rule["id"], "PENDING", error_message=None)
        commands = []
        if aid == "ALL_AGENTS":
            for a in service.store.list_agents():
                commands.append(
                    service.store.queue_command(
                        a["agent_id"],
                        "UNBLOCK_WEBSITE",
                        {"rule_id": rule["id"], "domain": rule["domain"]},
                        requested_by="analyst",
                    )
                )
            if not commands:
                service.store.update_blocked_domain_status(rule["id"], "UNBLOCKED", error_message=None)
        else:
            commands.append(
                service.store.queue_command(
                    aid,
                    "UNBLOCK_WEBSITE",
                    {"rule_id": rule["id"], "domain": rule["domain"]},
                    requested_by="analyst",
                )
            )
        service.store.log_activity(aid, "web_filter_unblock", rule["domain"], "pending", "Queued unblock")
        return {"status": "unblock_queued", "rule": service.store.get_blocked_domain(rule["id"]), "commands": commands}

    @router.delete("/rules/{rule_id}")
    def delete_web_filter_rule(rule_id: int) -> dict[str, Any]:
        rule = service.store.get_blocked_domain(rule_id)
        if rule is None:
            raise HTTPException(status_code=404, detail="Blocked domain rule not found")
        aid = rule["target_agent_id"]
        commands = []
        # If the rule might still be active on an endpoint, enqueue UNBLOCK_WEBSITE so hosts stays clean
        if rule["status"] in {"APPLIED", "PENDING"}:
            if aid == "ALL_AGENTS":
                for a in service.store.list_agents():
                    commands.append(
                        service.store.queue_command(a["agent_id"], "UNBLOCK_WEBSITE", {"domain": rule["domain"]}, requested_by="analyst")
                    )
            elif service.store.get_agent(aid) is not None:
                commands.append(
                    service.store.queue_command(aid, "UNBLOCK_WEBSITE", {"domain": rule["domain"]}, requested_by="analyst")
                )
        deleted = service.store.delete_blocked_domain(rule_id)
        service.store.log_activity(aid, "web_filter_delete", rule["domain"], "ok", f"Deleted rule #{rule_id} ({rule['domain']})")
        return {"deleted": True, "rule": deleted, "unblock_commands": commands}

    return router
