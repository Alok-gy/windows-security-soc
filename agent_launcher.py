"""Standalone PyInstaller entrypoint for SentinelAgent.exe."""

from __future__ import annotations

import logging
import multiprocessing
import os
import sys
import traceback
from pathlib import Path

from agent.client import EndpointAgent
from agent.config import AgentConfig, VALID_MODES
from agent.discovery import discover_siem_server

DEFAULT_SERVER_URL = "http://ALOK:8000"
DEFAULT_SHARED_KEY = "change-this-to-a-strong-secret"


def _app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            os.environ.setdefault(k, v)


def _ensure_config_file(cfg_path: Path) -> None:
    if cfg_path.exists():
        return
    default_id = f"agent-{os.environ.get('COMPUTERNAME', 'endpoint').lower()}"
    cfg_path.write_text(
        "# Sentinel Endpoint Agent Configuration\n"
        "# Uses hostname (ALOK) so Wi-Fi DHCP IP changes won't break the connection.\n"
        "# If ALOK isn't reachable, UDP auto-discovery finds the SIEM automatically.\n"
        f"SIEM_SERVER_URL={DEFAULT_SERVER_URL}\n"
        f"AGENT_SHARED_KEY={DEFAULT_SHARED_KEY}\n"
        f"AGENT_ID={default_id}\n"
        "AGENT_AUTO_MODE=ask_approval\n"
        "AGENT_HEARTBEAT_INTERVAL=10\n"
        "AGENT_AUTO_DISCOVER=true\n",
        encoding="utf-8",
    )


def main() -> int:
    multiprocessing.freeze_support()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("SentinelAgent")

    app_dir = _app_dir()
    cfg_path = app_dir / "agent_config.env"
    _ensure_config_file(cfg_path)
    _load_env_file(cfg_path)

    # Also honor .env in %LOCALAPPDATA%\SentinelAgent\ if present
    local_env = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "SentinelAgent" / ".env"
    _load_env_file(local_env)

    os.environ.setdefault("SIEM_SERVER_URL", DEFAULT_SERVER_URL)
    os.environ.setdefault("AGENT_SHARED_KEY", DEFAULT_SHARED_KEY)

    cfg = AgentConfig.from_env()
    if cfg.auto_mode not in VALID_MODES:
        cfg.auto_mode = "ask_approval"

    print("=" * 60)
    print("  Sentinel Endpoint Agent (Standalone Executable)")
    print("=" * 60)
    print(f"  Config file : {cfg_path}")
    print(f"  Agent ID    : {cfg.agent_id}")
    print(f"  Server URL  : {cfg.server_url}")
    print(f"  Mode        : {cfg.auto_mode}")
    print(f"  Auto-Find   : ON (UDP/47510 fallback if IP changes)")
    print("=" * 60)

    # Quick auto-discovery check on startup if server URL is unreachable
    agent = EndpointAgent(cfg)
    if not agent.register() and os.environ.get("AGENT_AUTO_DISCOVER", "true").lower() not in {"0", "false", "no"}:
        if not (agent.last_error and agent.last_error.startswith("HTTP ")):
            logger.info("Trying automatic LAN discovery for SIEM server...")
            found = discover_siem_server(timeout=2.5)
            if found:
                logger.info("Discovered SIEM server at %s!", found)
                cfg.server_url = found
                agent.config.server_url = found

    try:
        agent.run_forever()
        return 0
    except KeyboardInterrupt:
        print("\nSentinel Agent stopped.")
        return 0
    except Exception:
        print("\nERROR: Sentinel Agent encountered a fatal error:")
        traceback.print_exc()
        try:
            if sys.stdin is not None and sys.stdin.isatty():
                input("\nPress Enter to close...")
        except (EOFError, OSError):
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
