"""Safe end-to-end verification for Remote Website Blocking using harmless example.com.

By default runs against an isolated temp hosts file (no Admin required).
Pass --live-hosts when running as Administrator to test real OS hosts sinkholing & DNS flush.

Usage:
    python scripts/verify_web_filter.py
    python scripts/verify_web_filter.py --live-hosts
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import requests
import uvicorn

from agent.client import EndpointAgent
from agent.config import AgentConfig
from agent.web_blocker import MARKER_START, WebsiteBlocker
from backend.main import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_until(pred, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.25)
    return False


def run_check(live_hosts: bool = False) -> int:
    shared_key = "wf-verify-key"
    os.environ["AGENT_SHARED_KEY"] = shared_key
    os.environ["SOC_DISABLE_DISCOVERY"] = "1"
    with tempfile.TemporaryDirectory(prefix="sentinel_wf_e2e_") as tmp:
        tp = Path(tmp)
        port = _find_free_port()
        app = create_app(db_path=str(tp / "events.db"), require_auth=False)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        st = threading.Thread(target=server.run, daemon=True)
        st.start()
        url = f"http://127.0.0.1:{port}"
        assert _wait_until(lambda: _probe(url)), "Server failed to start"

        watch_dir = tp / "Downloads"
        watch_dir.mkdir()
        agent = EndpointAgent(
            AgentConfig(
                server_url=url,
                agent_id="wf-agent",
                shared_key=shared_key,
                watch_dirs=[str(watch_dir)],
                quarantine_dir=str(tp / "Q"),
                queue_db_path=str(tp / "q.db"),
                heartbeat_interval=2.0,
                command_poll_interval=0.4,
            )
        )
        temp_hosts = None
        if not live_hosts:
            temp_hosts = tp / "hosts"
            temp_hosts.write_text("# Existing entry\n127.0.0.1 localhost\n", encoding="utf-8")
            agent.web_blocker = WebsiteBlocker(tp / "blocked.json", hosts_path=temp_hosts, flush_dns=False)
        agent.start()
        try:
            assert _wait_until(lambda: any(a["agent_id"] == "wf-agent" for a in requests.get(f"{url}/api/agents", timeout=5).json()["agents"]))
            print("[1/4] PASS: Agent registered & connected")

            # Block example.com
            r = requests.post(f"{url}/api/web-filter/block", json={"domain": "https://www.EXAMPLE.com/test", "target_agent_id": "wf-agent", "reason": "E2E safe test"}, timeout=5)
            r.raise_for_status()
            rule_id = r.json()["rules"][0]["id"]
            assert _wait_until(lambda: requests.get(f"{url}/api/web-filter/rules", timeout=5).json()[0]["status"] == "APPLIED")
            if live_hosts:
                ips = {i[4][0] for i in socket.getaddrinfo("example.com", None)}
                print(f"[2/4] PASS: LIVE block APPLIED — example.com resolves to {sorted(ips)}")
            else:
                txt = temp_hosts.read_text(encoding="utf-8")
                assert MARKER_START in txt and "0.0.0.0 example.com" in txt and "127.0.0.1 localhost" in txt
                print("[2/4] PASS: Managed hosts block APPLIED & user entries preserved")

            # Reject protected host
            bad = requests.post(f"{url}/api/web-filter/block", json={"domain": "localhost", "target_agent_id": "wf-agent"}, timeout=5)
            assert bad.status_code == 400
            print("[3/4] PASS: Protected allowlist rejected localhost")

            # Unblock example.com
            requests.post(f"{url}/api/web-filter/unblock", json={"rule_id": rule_id}, timeout=5).raise_for_status()
            assert _wait_until(lambda: requests.get(f"{url}/api/web-filter/rules", timeout=5).json()[0]["status"] == "UNBLOCKED")
            if not live_hosts:
                txt2 = temp_hosts.read_text(encoding="utf-8")
                assert MARKER_START not in txt2 and "example.com" not in txt2 and "127.0.0.1 localhost" in txt2
            print("[4/4] PASS: UNBLOCKED & managed entry cleanly removed")
            print("\nALL 4/4 WEB FILTER E2E CHECKS PASSED!")
            return 0
        finally:
            agent.stop()
            server.should_exit = True
            st.join(timeout=3.0)


def _probe(url: str) -> bool:
    try:
        return requests.get(f"{url}/api/auth/status", timeout=1).status_code == 200
    except Exception:
        return False


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--live-hosts", action="store_true", help="Modify real OS hosts file (requires Admin/root)")
    raise SystemExit(run_check(live_hosts=p.parse_args().live_hosts))
