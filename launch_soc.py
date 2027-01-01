"""PyInstaller & desktop launcher for Windows Security SOC."""

from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import shutil
import socket
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import webbrowser
from datetime import datetime
from pathlib import Path

from backend.utils.config import apply_env


def _resolve_browser_host(host: str) -> str:
    cleaned = (host or "127.0.0.1").strip()
    if cleaned in {"0.0.0.0", "::", ""}:
        return "127.0.0.1"
    return cleaned


def _is_dir_writable(directory: Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / ".soc_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _resolve_data_dir(app_dir: Path, explicit_data_dir: str | None = None) -> Path:
    raw = (explicit_data_dir or os.environ.get("DATA_DIR", "")).strip()
    if raw:
        target = Path(raw)
        target.mkdir(parents=True, exist_ok=True)
        return target
    if _is_dir_writable(app_dir):
        return app_dir
    fallback_base = os.environ.get("LOCALAPPDATA") or os.environ.get("ProgramData") or str(Path.home())
    fallback = Path(fallback_base) / "WindowsSecuritySOC"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _prepare_database(data_dir: Path, app_dir: Path, bundle_dir: Path) -> str:
    """Resolve persistent SQLite path, seeding from the embedded DB on first launch."""
    db_file = data_dir / "events.db"
    if not db_file.exists():
        for candidate in (bundle_dir / "seed.sqlite", app_dir / "seed.sqlite"):
            if candidate.exists():
                shutil.copy2(candidate, db_file)
                print(f"Initialized database from embedded seed: {db_file}")
                break
    return str(db_file)


def _is_port_in_use(host: str, port: int) -> bool:
    probe_host = _resolve_browser_host(host)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((probe_host, port)) == 0


def _is_soc_responding(host: str, port: int, timeout: float = 1.0) -> bool:
    url = f"http://{_resolve_browser_host(host)}:{port}/api/auth/status"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return isinstance(data, dict) and "auth_enabled" in data
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return False


def _open_browser_when_ready(host: str, port: int, stop_event: threading.Event, max_wait: float = 30.0) -> None:
    url = f"http://{_resolve_browser_host(host)}:{port}"
    deadline = time.monotonic() + max_wait
    while not stop_event.is_set() and time.monotonic() < deadline:
        if _is_soc_responding(host, port, timeout=0.8):
            try:
                webbrowser.open(url)
            except Exception:
                pass
            return
        stop_event.wait(0.4)


def _write_error_log(data_dir: Path, message: str) -> Path | None:
    try:
        log_path = data_dir / "soc_launcher.log"
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"\n[{stamp}]\n{message}\n")
        return log_path
    except OSError:
        return None


def _pause_if_interactive(headless: bool) -> None:
    if headless:
        return
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            input("\nPress Enter to close...")
    except (EOFError, OSError):
        pass


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Windows Security SOC Launcher")
    parser.add_argument("--host", default=None, help="Bind host (default: HOST env or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: PORT env or 8000)")
    parser.add_argument("--data-dir", default=None, help="Persistent directory for events.db and .env")
    parser.add_argument("--headless", action="store_true", help="Run without opening a browser or pausing")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser automatically")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    frozen = getattr(sys, "frozen", False)
    app_dir = Path(sys.executable).resolve().parent if frozen else Path(__file__).resolve().parent
    bundle_dir = Path(getattr(sys, "_MEIPASS", app_dir))

    # Resolve persistent writable directory (falls back to %LOCALAPPDATA% if Program Files is read-only)
    data_dir = _resolve_data_dir(app_dir, explicit_data_dir=args.data_dir)
    os.environ["DATA_DIR"] = str(data_dir)

    # Load .env BEFORE importing backend.main
    apply_env(data_dir / ".env")
    if data_dir != app_dir:
        apply_env(app_dir / ".env")

    headless = args.headless or os.environ.get("SOC_HEADLESS", "").strip().lower() in {"1", "true", "yes"}
    no_browser = headless or args.no_browser

    host = (args.host or os.environ.get("HOST", "") or ("0.0.0.0" if "PORT" in os.environ and not frozen else "127.0.0.1")).strip()
    try:
        port = int(args.port if args.port is not None else (os.environ.get("PORT", "8000").strip() or "8000"))
    except ValueError:
        print(f"ERROR: Invalid PORT value: {os.environ.get('PORT')!r}")
        _pause_if_interactive(headless)
        return 1

    if not (1 <= port <= 65535):
        print(f"ERROR: Port must be between 1 and 65535 (got {port}).")
        _pause_if_interactive(headless)
        return 1

    browser_url = f"http://{_resolve_browser_host(host)}:{port}"

    # Handle duplicate launch / port already in use gracefully
    if _is_port_in_use(host, port):
        if _is_soc_responding(host, port, timeout=1.5):
            print(f"Windows Security SOC is already running at {browser_url}.")
            if not no_browser:
                try:
                    webbrowser.open(browser_url)
                except Exception:
                    pass
            return 0
        msg = f"Port {port} is already in use by another program. Stop it or launch with --port <free_port>."
        print(f"ERROR: {msg}")
        _write_error_log(data_dir, msg)
        _pause_if_interactive(headless)
        return 1

    db_path = _prepare_database(data_dir, app_dir, bundle_dir)

    # Prevent backend.main from building a throwaway duplicate app instance at import time.
    os.environ["SOC_SKIP_AUTO_APP"] = "1"

    stop_browser_wait = threading.Event()
    try:
        import uvicorn
        from backend.main import create_app

        app = create_app(db_path=db_path)

        if not no_browser:
            threading.Thread(
                target=_open_browser_when_ready,
                args=(host, port, stop_browser_wait),
                daemon=True,
            ).start()

        print(f"Starting Windows Security SOC at {browser_url} ...")
        print(f"  Data dir : {data_dir}")
        print(f"  Database : {db_path}")
        if not (data_dir / ".env").exists() and not (app_dir / ".env").exists():
            print("  Note     : No .env found (Threat Intel/LLM will stay in honest offline/mock mode).")

        # Avoid uvicorn formatter crash if stdout/stderr is None in headless/service runs.
        use_colors = bool(sys.stdout is not None and hasattr(sys.stdout, "isatty") and sys.stdout.isatty())
        log_config = None if sys.stdout is None and sys.stderr is None else uvicorn.config.LOGGING_CONFIG
        uvicorn.run(
            app,
            host=host,
            port=port,
            log_level="info",
            use_colors=use_colors,
            log_config=log_config,
        )
        return 0
    except KeyboardInterrupt:
        print("\nWindows Security SOC stopped.")
        return 0
    except Exception:
        tb = traceback.format_exc()
        print("\nERROR: Windows Security SOC failed to start:\n")
        print(tb)
        log_path = _write_error_log(data_dir, tb)
        if log_path is not None:
            print(f"Details saved to: {log_path}")
        _pause_if_interactive(headless)
        return 1
    finally:
        stop_browser_wait.set()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
