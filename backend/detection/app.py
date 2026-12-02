"""Small development app that exposes the Phase 4 rule builder."""

from __future__ import annotations

from pathlib import Path

try:
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse
except ImportError:  # pragma: no cover - dependency is installed from requirements.txt
    FastAPI = None
    HTMLResponse = None

from .api import create_detection_router
from .rule_store import DetectionRuleStore


PROJECT_ROOT = Path(__file__).resolve().parents[2]
RULE_BUILDER_PATH = PROJECT_ROOT / "frontend" / "detection_rules.html"


def create_app(db_path: str = "events.db"):
    """Create a FastAPI app for the rule builder and rule API."""
    if FastAPI is None or HTMLResponse is None:
        raise RuntimeError("FastAPI is required to run the rule-builder app")
    application = FastAPI(title="Security Monitoring Detection Rules")
    application.include_router(create_detection_router(DetectionRuleStore(db_path)))

    @application.get("/", response_class=HTMLResponse)
    def rule_builder() -> str:
        return RULE_BUILDER_PATH.read_text(encoding="utf-8")

    return application


app = create_app() if FastAPI is not None else None
