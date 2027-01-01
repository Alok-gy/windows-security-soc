"""CLI entrypoint for running the Sentinel Endpoint Agent (`python -m agent`)."""

from __future__ import annotations

import argparse
import logging
import os

from pathlib import Path

def _apply_env(env_path: str = ".env") -> None:
    try:
        from backend.utils.config import apply_env
        apply_env(env_path)
        return
    except ImportError:
        pass
    p = Path(env_path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            os.environ.setdefault(k, v)

from .client import EndpointAgent
from .config import AgentConfig, VALID_MODES


def main() -> int:
    _apply_env(".env")
    parser = argparse.ArgumentParser(description="Sentinel Real-Time Endpoint Agent")
    parser.add_argument("--server", default=None, help="SIEM backend URL (default: SIEM_SERVER_URL or http://127.0.0.1:8000)")
    parser.add_argument("--agent-id", default=None, help="Unique agent ID")
    parser.add_argument("--shared-key", default=None, help="Shared API/HMAC key (default: AGENT_SHARED_KEY env)")
    parser.add_argument("--watch-dir", action="append", default=None, help="Directory to watch (repeatable)")
    parser.add_argument("--quarantine-dir", default=None, help="Quarantine vault directory")
    parser.add_argument("--mode", choices=VALID_MODES, default=None, help="Remediation policy")
    parser.add_argument("--heartbeat-interval", type=float, default=None, help="Heartbeat interval seconds")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    cfg = AgentConfig.from_env()
    if args.server:
        cfg.server_url = args.server.rstrip("/")
    if args.agent_id:
        cfg.agent_id = args.agent_id
    if args.shared_key:
        cfg.shared_key = args.shared_key
    elif os.environ.get("AGENT_SHARED_KEY"):
        cfg.shared_key = os.environ["AGENT_SHARED_KEY"]
    if args.watch_dir:
        cfg.watch_dirs = args.watch_dir
    if args.quarantine_dir:
        cfg.quarantine_dir = args.quarantine_dir
    if args.mode:
        cfg.auto_mode = args.mode
    if args.heartbeat_interval is not None:
        cfg.heartbeat_interval = max(1.0, args.heartbeat_interval)

    agent = EndpointAgent(cfg)
    agent.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
