import sys
import threading
import webbrowser
from pathlib import Path

import uvicorn

from backend.main import create_app
from backend.utils.config import apply_env


def _open_browser() -> None:
    webbrowser.open("http://127.0.0.1:8000")


def main() -> None:
    if getattr(sys, "frozen", False):
        app_dir = Path(sys.executable).resolve().parent
    else:
        app_dir = Path(__file__).resolve().parent
    apply_env(app_dir / ".env")
    db_path = str(app_dir / "events.db")

    threading.Timer(1.5, _open_browser).start()
    print("Starting Windows Security SOC at http://127.0.0.1:8000 ...")
    uvicorn.run(create_app(db_path=db_path), host="127.0.0.1", port=8000, log_level="info")


if __name__ == "__main__":
    main()
