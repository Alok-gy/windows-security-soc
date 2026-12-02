"""FastAPI endpoints for behavioral baseline configuration."""

from __future__ import annotations

from typing import Any

try:
    from fastapi import APIRouter, HTTPException
except ImportError:  # pragma: no cover - dependency is installed from requirements.txt
    APIRouter = None
    HTTPException = None

from .baseline_engine import BaselineEngine
from .baseline_store import BaselineRuleStore
from .models import BaselineRule, BaselineValidationError


def create_baseline_router(store: BaselineRuleStore):
    """Create the baseline API used by the separate baseline page."""
    if APIRouter is None:
        raise RuntimeError("FastAPI is required for the baseline API")
    router = APIRouter(prefix="/api/baselines", tags=["baselines"])

    @router.get("")
    def list_baselines() -> list[dict[str, Any]]:
        return [rule.to_dict() for rule in store.list()]

    @router.post("", status_code=201)
    def create_baseline(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return store.create(BaselineRule.from_dict(payload)).to_dict()
        except (BaselineValidationError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/evaluate")
    def evaluate_baselines(payload: dict[str, Any]) -> dict[str, Any]:
        events = payload.get("events", [])
        if not isinstance(events, list):
            raise HTTPException(status_code=400, detail="events must be a list")
        try:
            deviations = BaselineEngine().evaluate_rules(store.list(enabled_only=True), events)
            return {"deviations": [deviation.to_dict() for deviation in deviations]}
        except (BaselineValidationError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.put("/{baseline_id}")
    def update_baseline(baseline_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            rule = store.update(baseline_id, BaselineRule.from_dict(payload))
        except (BaselineValidationError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if rule is None:
            raise HTTPException(status_code=404, detail="Baseline not found")
        return rule.to_dict()

    @router.delete("/{baseline_id}")
    def delete_baseline(baseline_id: int) -> dict[str, bool]:
        if not store.delete(baseline_id):
            raise HTTPException(status_code=404, detail="Baseline not found")
        return {"deleted": True}

    return router
