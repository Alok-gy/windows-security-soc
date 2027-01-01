"""Headless persistent background entrypoint for SentinelAgentService.exe (Version 2).

Designed to run silently at boot via Windows Scheduled Task (SYSTEM / highest privileges)
until explicitly removed with uninstall_persistent_agent.ps1.
Version 1 (SentinelAgent.exe) remains completely unchanged.
"""

from __future__ import annotations

import logging
import multiprocessing
import os
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from agent.client import EndpointAgent
from agent.config import AgentConfig, VALID_MODES
from agent.discovery import discover_siem_server

DEFAULT_SERVER_URL = "http://ALOK:8000"
DEFAULT_SHARED_KEY = "change-this-to-a-strong-secret"


def _data_dir() -> Path:
    base = Path(os.environ.get("ProgramData", str(Path.home()))) / "SentinelAgentService"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_env_file(path: Path) -> None:
    if not path.exists():
        return
    try:
        for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                os.environ.setdefault(k, v)
    except OSError:
        pass


def _ensure_config(cfg_path: Path) -> None:
    if cfg_path.exists():
        return
    default_id = f"svc-{os.environ.get('COMPUTERNAME', 'endpoint').lower()}"
    cfg_path.write_text(
        "# Sentinel Persistent Endpoint Agent (Version 2) Configuration\n"
        f"SIEM_SERVER_URL={DEFAULT_SERVER_URL}\n"
        f"AGENT_SHARED_KEY={DEFAULT_SHARED_KEY}\n"
        f"AGENT_ID={default_id}\n"
        "AGENT_AUTO_MODE=ask_approval\n"
        "AGENT_HEARTBEAT_INTERVAL=10\n"
        "AGENT_AUTO_DISCOVER=true\n",
        encoding="utf-8",
    )


def _setup_logging(data_dir: Path) -> logging.Logger:
    log_path = data_dir / "sentinel_agent.log"
    handler = RotatingFileHandler(str(log_path), maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers.clear()
    root.addHandler(handler)
    return logging.getLogger("SentinelAgentService")


def _acquire_single_instance_lock(lock_path: Path):
    """Prevent duplicate background service instances via OS file lock."""
    fh = open(lock_path, "a+", encoding="utf-8")
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fh.seek(0)
        fh.truncate()
        fh.write(str(os.getpid()))
        fh.flush()
        return fh
    except OSError:
        fh.close()
        return None


def main() -> int:
    multiprocessing.freeze_support()
    data_dir = _data_dir()
    logger = _setup_logging(data_dir)

    lock_handle = _acquire_single_instance_lock(data_dir / "agent_service.lock")
    if lock_handle is None:
        logger.info("Another SentinelAgentService instance is already running; exiting.")
        return 0

    cfg_path = data_dir / "agent_config.env"
    _ensure_config(cfg_path)
    _load_env_file(cfg_path)

    # Store queue DB, quarantine vault, and web-filter state inside ProgramData
    os.environ.setdefault("AGENT_DATA_DIR", str(data_dir))
    os.environ.setdefault("AGENT_QUARANTINE_DIR", str(data_dir / "quarantine"))
    os.environ.setdefault("AGENT_QUEUE_DB", str(data_dir / "agent_queue.db"))
    os.environ.setdefault("SIEM_SERVER_URL", DEFAULT_SERVER_URL)
    os.environ.setdefault("AGENT_SHARED_KEY", DEFAULT_SHARED_KEY)

    # When running as SYSTEM, also watch all user profile Downloads & Desktop folders
    if not os.environ.get("AGENT_WATCH_DIRS"):
        watch_dirs: list[str] = []
        users_root = Path(os.environ.get("SystemDrive", "C:") + "\\Users")
        if users_root.exists():
            for profile in users_root.iterdir():
                if not profile.is_dir() or profile.name.lower() in {"public", "default", "default user", "all users"}:
                    continue
                for sub in ("Downloads", "Desktop"):
                    cand = profile / sub
                    if cand.exists():
                        watch_dirs.append(str(cand))
        import tempfile
        watch_dirs.append(tempfile.gettempdir())
        if watch_dirs:
            os.environ["AGENT_WATCH_DIRS"] = os.pathsep.join(watch_dirs)

    cfg = AgentConfig.from_env()
    if cfg.auto_mode not in VALID_MODES:
        cfg.auto_mode = "ask_approval"

    logger.info(
        "Starting SentinelAgentService v2 (agent_id=%s, server=%s, mode=%s, watching=%d dirs)",
        cfg.agent_id, cfg.server_url, cfg.auto_mode, len(cfg.watch_dirs),
    )

    # Supervisor loop: auto-recovers from unexpected exceptions indefinitely until stopped/uninstalled
    while True:
        try:
            agent = EndpointAgent(cfg)
            if not agent.register() and os.environ.get("AGENT_AUTO_DISCOVER", "true").lower() not in {"0", "false", "no"}:
                if not (agent.last_error and agent.last_error.startswith("HTTP ")):
                    found = discover_siem_server(timeout=2.5)
                    if found:
                        logger.info("Auto-discovered SIEM server at %s", found)
                        cfg.server_url = found
                        agent.config.server_url = found
            agent.run_forever()
            return 0
        except KeyboardInterrupt:
            logger.info("Received stop signal; shutting down SentinelAgentService.")
            return 0
        except Exception as exc:
            logger.exception("SentinelAgentService error (%s); restarting in 10s...", exc)
            time.sleep(10.0)


if __name__ == "__main__":
    raise SystemExit(main())
