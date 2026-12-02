"""FastAPI endpoints for rule configuration and evaluation."""

from __future__ import annotations

from datetime import datetime
from typing import Any

try:
    from fastapi import APIRouter, HTTPException
except ImportError:  # pragma: no cover - dependency is installed from requirements.txt
    APIRouter = None
    HTTPException = None

from .models import DetectionRule, RuleValidationError
from .rule_engine import DetectionEngine
from .rule_store import DetectionRuleStore


def create_detection_router(store: DetectionRuleStore):
    """Create the router used by the dashboard and the rule-builder page."""
    if APIRouter is None:
        raise RuntimeError("FastAPI is required for the detection rule API")
    router = APIRouter(prefix="/api/detection-rules", tags=["detection-rules"])

    @router.get("")
    def list_rules() -> list[dict[str, Any]]:
        return [rule.to_dict() for rule in store.list()]

    @router.post("", status_code=201)
    def create_rule(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return store.create(DetectionRule.from_dict(payload)).to_dict()
        except (RuleValidationError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/evaluate")
    def evaluate_rules(payload: dict[str, Any]) -> dict[str, Any]:
        events = payload.get("events", [])
        if not isinstance(events, list):
            raise HTTPException(status_code=400, detail="events must be a list")
        try:
            alerts = DetectionEngine().evaluate_rules(store.list(enabled_only=True), events)
            return {"alerts": [alert.to_dict() for alert in alerts]}
        except (RuleValidationError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.put("/{rule_id}")
    def update_rule(rule_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            rule = store.update(rule_id, DetectionRule.from_dict(payload))
        except (RuleValidationError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if rule is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        return rule.to_dict()

    @router.delete("/{rule_id}")
    def delete_rule(rule_id: int) -> dict[str, bool]:
        if not store.delete(rule_id):
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"deleted": True}

    return router
