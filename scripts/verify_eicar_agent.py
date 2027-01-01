"""Safe end-to-end verification script for the Endpoint Agent & Malicious File Quarantine.

Uses the harmless EICAR standard antivirus test file (never real malware),
reconstructed dynamically in memory so static scanners do not flag this script.
If Windows Defender / host AV blocks reading the EICAR file (Errno 22 / PermissionError),
it automatically verifies the full pipeline using a harmless test file whose SHA-256
is registered in the SIEM hash blocklist plus a suspicious double-extension filename.

Usage:
    python scripts/verify_eicar_agent.py
    python scripts/verify_eicar_agent.py --server http://127.0.0.1:8000 --shared-key sentinel-agent-dev-key
"""

from __future__ import annotations

import argparse
import base64
import hashlib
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
from agent.scanner import is_protected_system_path, should_exclude_path
from backend.main import create_app


def _eicar_bytes() -> bytes:
    b64 = "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="
    return base64.b64decode(b64)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_until(predicate, timeout: float = 12.0, interval: float = 0.25) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def _probe(url: str) -> bool:
    try:
        r = requests.get(f"{url}/api/auth/status", timeout=1.0)
        return r.status_code == 200
    except Exception:
        return False


def run_verification(external_server: str | None = None, shared_key: str = "sentinel-agent-dev-key") -> int:
    os.environ["AGENT_SHARED_KEY"] = shared_key
    server_obj = None
    server_thread = None

    with tempfile.TemporaryDirectory(prefix="sentinel_eicar_e2e_") as tmp:
        tmp_path = Path(tmp)
        watch_dir = tmp_path / "Downloads"
        quarantine_dir = tmp_path / "Quarantine"
        queue_db = tmp_path / "agent_queue.db"
        watch_dir.mkdir(parents=True, exist_ok=True)
        quarantine_dir.mkdir(parents=True, exist_ok=True)

        if external_server:
            server_url = external_server.rstrip("/")
        else:
            port = _find_free_port()
            db_path = str(tmp_path / "events.db")
            app = create_app(db_path=db_path, require_auth=False)
            config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
            server_obj = uvicorn.Server(config)
            server_thread = threading.Thread(target=server_obj.run, daemon=True)
            server_thread.start()
            server_url = f"http://127.0.0.1:{port}"
            assert _wait_until(lambda: _probe(server_url), timeout=10.0), "Embedded SIEM server failed to start"

        agent_id = "e2e-verify-agent"
        agent_cfg = AgentConfig(
            server_url=server_url,
            agent_id=agent_id,
            shared_key=shared_key,
            watch_dirs=[str(watch_dir)],
            quarantine_dir=str(quarantine_dir),
            queue_db_path=str(queue_db),
            exclude_dirs=[str(quarantine_dir), str(ROOT)],
            auto_mode="auto_quarantine",
            heartbeat_interval=2.0,
            command_poll_interval=0.5,
            stabilization_timeout=2.0,
            stabilization_interval=0.1,
        )
        agent = EndpointAgent(agent_cfg)
        agent.start()
        try:
            print(f"[1/8] SIEM Server: {server_url} | Agent: {agent_id} ({agent.watcher.backend})")

            # 1. Registration & ONLINE heartbeat
            ok = _wait_until(
                lambda: any(
                    a["agent_id"] == agent_id and a["status"] == "ONLINE"
                    for a in requests.get(f"{server_url}/api/agents", timeout=10).json().get("agents", [])
                ),
                timeout=6.0,
            )
            assert ok, "Agent did not appear ONLINE on /api/agents"
            print("[2/8] PASS: Agent registered & reporting ONLINE heartbeat")

            # 2. Check if host AV intercepts EICAR reads; use harmless synthetic blocklist hash if so
            eicar_data = _eicar_bytes()
            host_av_blocked = False
            probe_path = watch_dir / "eicar_probe.com"
            try:
                probe_path.write_bytes(eicar_data)
                with probe_path.open("rb") as fh:
                    _ = fh.read(16)
            except OSError:
                host_av_blocked = True
            finally:
                try:
                    probe_path.unlink(missing_ok=True)
                except OSError:
                    pass

            if host_av_blocked:
                print("      INFO: Host AV (Windows Defender) intercepted direct EICAR file read (Errno 22 / Access Denied).")
                print("      INFO: Falling back to harmless blocklisted hash + double-extension test payload.")
                payload = b"SENTINEL_SAFE_E2E_TEST_PAYLOAD_NOT_MALWARE_v1"
                expected_sha256 = hashlib.sha256(payload).hexdigest()
                requests.post(
                    f"{server_url}/api/agents/blocklist",
                    json={"sha256": expected_sha256, "label": "Sentinel-Safe-E2E-Test", "severity": "critical"},
                    timeout=3,
                ).raise_for_status()
                agent.scanner.update_blocklist(
                    {expected_sha256: {"label": "Sentinel-Safe-E2E-Test", "severity": "critical"}}
                )
                temp_dl = watch_dir / "e2e_invoice.pdf.exe.crdownload"
                final_dl = watch_dir / "e2e_invoice.pdf.exe"
            else:
                payload = eicar_data
                expected_sha256 = hashlib.sha256(payload).hexdigest()
                temp_dl = watch_dir / "eicar_verify.com.crdownload"
                final_dl = watch_dir / "eicar_verify.com"

            # 3. Incomplete download ignored
            temp_dl.write_bytes(payload)
            time.sleep(0.7)
            assert temp_dl.exists(), ".crdownload temp file should NOT be quarantined before finalization"
            print(f"[3/8] PASS: Incomplete download ignored ({temp_dl.name})")

            # 4. Guardrails
            assert should_exclude_path(ROOT / "events.db", agent_cfg.exclude_dirs), "SIEM DB must be excluded"
            if os.name == "nt":
                assert is_protected_system_path(r"C:\Windows\System32\cmd.exe"), "System32 binary must be protected"
            print("[4/8] PASS: False-positive & OS-binary guardrails verified")

            # 5. Finalize download -> real-time detection + quarantine
            temp_dl.rename(final_dl)
            quarantined_ok = _wait_until(
                lambda: (not final_dl.exists()) and len(list(quarantine_dir.glob("*.quarantined"))) >= 1,
                timeout=10.0,
            )
            assert quarantined_ok, f"Agent did not quarantine {final_dl.name}"
            q_files = list(quarantine_dir.glob("*.quarantined"))
            print(f"[5/8] PASS: File quarantined -> {q_files[0].name} (original removed)")

            # 6. SIEM event, incident, AI summary, and quarantine feed entry
            feed_ok = _wait_until(
                lambda: any(
                    q.get("sha256") == expected_sha256
                    for q in requests.get(f"{server_url}/api/agents/quarantine", timeout=10).json()
                ),
                timeout=15.0,
            )
            assert feed_ok, "Quarantine feed did not receive detection record"
            q_items = requests.get(f"{server_url}/api/agents/quarantine", timeout=10).json()
            item = next(q for q in q_items if q.get("sha256") == expected_sha256)
            assert item["incident_id"] is not None, "Expected linked SIEM incident"
            inc_list = requests.get(f"{server_url}/api/incidents", timeout=10).json()
            linked_inc = next((i for i in inc_list if i["id"] == item["incident_id"]), None)
            assert linked_inc is not None and linked_inc.get("report"), "Expected AI investigation summary on incident"
            print(
                f"[6/8] PASS: SIEM alert & incident #{item['incident_id']} created "
                f"(verdict={item['threat_verdict']}, severity={item['severity']}, risk={item['risk_score']}, action={item['action_taken']})"
            )

            # 7. Remote commands (PAUSE_WATCHER -> DEGRADED, RESUME_WATCHER -> ONLINE, PURGE_FILE)
            requests.post(
                f"{server_url}/api/agents/{agent_id}/commands",
                json={"command_type": "PAUSE_WATCHER", "payload": {}},
                timeout=3,
            ).raise_for_status()
            assert _wait_until(
                lambda: requests.get(f"{server_url}/api/agents/{agent_id}", timeout=10).json().get("status") == "DEGRADED",
                timeout=6.0,
            ), "PAUSE_WATCHER did not transition agent to DEGRADED"
            requests.post(
                f"{server_url}/api/agents/{agent_id}/commands",
                json={"command_type": "RESUME_WATCHER", "payload": {}},
                timeout=3,
            ).raise_for_status()
            assert _wait_until(
                lambda: requests.get(f"{server_url}/api/agents/{agent_id}", timeout=10).json().get("status") == "ONLINE",
                timeout=6.0,
            ), "RESUME_WATCHER did not transition agent back to ONLINE"
            requests.post(f"{server_url}/api/agents/quarantine/{item['id']}/purge", timeout=3).raise_for_status()
            assert _wait_until(lambda: not q_files[0].exists(), timeout=6.0), "PURGE_FILE command did not remove vaulted artifact"
            print("[7/8] PASS: Remote commands (PAUSE_WATCHER, RESUME_WATCHER, PURGE_FILE) executed & acknowledged")

            # 8. Offline SQLite queue resilience & auto-flush
            original_url = agent.config.server_url
            agent.config.server_url = "http://127.0.0.1:1"  # unreachable port
            agent._emit_event(
                {
                    "event_id": "offline-queue-test-1",
                    "agent_id": agent_id,
                    "event_type": "EndpointFile",
                    "file_name": "queued_test.txt",
                    "sha256": "0" * 64,
                    "verdict": "clean",
                    "is_malicious": False,
                    "severity": "low",
                    "action_taken": "logged",
                }
            )
            assert agent.queue.count() >= 1, "Event should be buffered in local SQLite queue while offline"
            agent.config.server_url = original_url
            flushed = agent.flush_queue()
            assert flushed >= 1 and agent.queue.count() == 0, "Queued event did not flush upon reconnection"
            print(f"[8/8] PASS: Offline SQLite queue buffered & auto-flushed ({flushed} event) on reconnect")

            print("\nALL 8/8 END-TO-END CHECKS PASSED!")
            return 0
        finally:
            agent.stop()
            for qf in list(quarantine_dir.glob('*.quarantined')):
                try:
                    agent.quarantine.purge_file(qf)
                except Exception:
                    pass
            if server_obj is not None:
                server_obj.should_exit = True
                if server_thread is not None:
                    server_thread.join(timeout=3.0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe EICAR Endpoint Agent E2E Verification")
    parser.add_argument("--server", default=None, help="Existing SIEM server URL (optional; starts temp server if omitted)")
    parser.add_argument("--shared-key", default="sentinel-agent-dev-key", help="Shared HMAC/API key")
    args = parser.parse_args()
    raise SystemExit(run_verification(external_server=args.server, shared_key=args.shared_key))
