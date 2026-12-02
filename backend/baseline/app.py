"""Small development app that exposes the Phase 5 baseline page."""

from __future__ import annotations

from pathlib import Path

try:
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse
except ImportError:  # pragma: no cover - dependency is installed from requirements.txt
    FastAPI = None
    HTMLResponse = None

from .api import create_baseline_router
from .baseline_store import BaselineRuleStore

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASELINE_PAGE = PROJECT_ROOT / "frontend" / "baselines.html"


def create_app(db_path: str = "events.db"):
    """Create a FastAPI app for the baseline page and API."""
    if FastAPI is None or HTMLResponse is None:
        raise RuntimeError("FastAPI is required to run the baseline app")
    application = FastAPI(title="Security Monitoring Behavioral Baselines")
    application.include_router(create_baseline_router(BaselineRuleStore(db_path)))

    @application.get("/", response_class=HTMLResponse)
    def baseline_page() -> str:
        return BASELINE_PAGE.read_text(encoding="utf-8")

    return application


app = create_app() if FastAPI is not None else None
