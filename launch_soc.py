import os
import shutil
import sys
import threading
import webbrowser
from pathlib import Path

import uvicorn

from backend.utils.config import apply_env


def _open_browser() -> None:
    webbrowser.open("http://127.0.0.1:8000")


def _prepare_database(app_dir: Path, bundle_dir: Path) -> str:
    """Resolve persistent SQLite path, seeding from the embedded DB on first launch."""
    data_dir_env = os.environ.get("DATA_DIR", "").strip()
    if data_dir_env:
        target_dir = Path(data_dir_env)
        target_dir.mkdir(parents=True, exist_ok=True)
        db_file = target_dir / "events.db"
    else:
        db_file = app_dir / "events.db"

    if not db_file.exists():
        for candidate in (bundle_dir / "seed.sqlite", app_dir / "seed.sqlite"):
            if candidate.exists():
                shutil.copy2(candidate, db_file)
                print(f"Initialized database from embedded seed: {db_file}")
                break
    return str(db_file)


def main() -> None:
    frozen = getattr(sys, "frozen", False)
    app_dir = Path(sys.executable).resolve().parent if frozen else Path(__file__).resolve().parent
    bundle_dir = Path(getattr(sys, "_MEIPASS", app_dir))

    # Extract embedded seed.sqlite and load .env BEFORE importing backend.main
    # (backend.main creates a module-level app on import).
    data_dir_env = os.environ.get("DATA_DIR", "").strip()
    if data_dir_env:
        apply_env(Path(data_dir_env) / ".env")
    apply_env(app_dir / ".env")
    db_path = _prepare_database(app_dir, bundle_dir)

    from backend.main import create_app

    headless = "--headless" in sys.argv or os.environ.get("SOC_HEADLESS", "").strip().lower() in {"1", "true", "yes"}
    if not headless:
        threading.Timer(1.5, _open_browser).start()
    print(f"Starting Windows Security SOC at http://127.0.0.1:8000 (DB: {db_path}) ...")
    uvicorn.run(create_app(db_path=db_path), host="127.0.0.1", port=8000, log_level="info")


if __name__ == "__main__":
    main()
