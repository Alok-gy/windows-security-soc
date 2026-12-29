"""One-command offline verification script for all security & bug fixes.

Safe to run anytime: uses temporary SQLite databases, mocked HTTP/netsh calls,
and never modifies Windows Firewall or calls external paid APIs.

Usage:
    python scripts/verify_fixes.py
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

# Ensure project root is importable regardless of current working directory.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Force offline mode for all checks.
os.environ["GEMINI_API_KEY"] = ""

from fastapi.testclient import TestClient

from backend.collector.sysmon_collector import parse_sysmon_xml
from backend.evidence.forwarder import EvidenceForwarder
from backend.evidence.server import create_evidence_app
from backend.main import create_app
from backend.normalization.normalizer import normalize_event
from backend.soar.firewall import WindowsFirewallEnforcer
from backend.soar.playbook_engine import SOARPlaybookEngine
from backend.utils.db import connect_sqlite
from backend.utils.ioc_extractor import extract_iocs

PASSED = 0
FAILED = 0


def check(name: str, fn) -> None:
    global PASSED, FAILED
    try:
        fn()
        PASSED += 1
        print(f"  [PASS] {name}")
    except Exception as exc:
        FAILED += 1
        print(f"  [FAIL] {name} -> {exc}")


def check_evidence_auth() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        app = create_evidence_app(f"{tmp}/ledger", agent_tokens={"pc1": "secret"}, signing_key="k")
        c = TestClient(app)
        assert c.get("/v1/health/agents").status_code == 401, "health endpoint should require auth"
        assert c.get("/v1/checkpoints").status_code == 401, "checkpoints endpoint should require auth"
        hdr = {"X-Agent-Id": "pc1", "X-Agent-Token": "secret"}
        assert c.get("/v1/health/agents", headers=hdr).status_code == 200
        assert c.get("/v1/checkpoints", headers=hdr).status_code == 200


def check_forwarder_409() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        fwd = EvidenceForwarder(
            db_path=f"{tmp}/q.db",
            server_url="http://127.0.0.1:8001",
            device_id="pc1",
            agent_token="secret",
        )
        for i in range(4):
            fwd.enqueue(event_id=f"e{i}", source="Win", event_time=None, payload={"i": i})
        fake_409 = SimpleNamespace(
            status_code=409,
            text="replay",
            json=lambda: {"detail": "replay", "accepted_count": 1},
        )
        with patch("backend.evidence.forwarder.requests.post", return_value=fake_409):
            res = fwd.flush()
        assert res["sent"] == 1 and res["remaining"] == 3, f"unexpected result: {res}"


def check_firewall_guardrails() -> None:
    with (
        patch.dict(os.environ, {"EVIDENCE_SERVER_URL": "https://backup.example.test:8443"}, clear=False),
        patch("backend.soar.firewall.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("203.0.113.99", 0))]),
    ):
        fw = WindowsFirewallEnforcer(
            enabled=True,
            runner=lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="Ok.", stderr=""),
        )
        for ip in ("192.168.1.1", "10.0.0.1", "127.0.0.1", "203.0.113.99"):
            res = fw.block_ip(ip)
            assert not res["enforced"] and res.get("blocked_by_guardrail"), f"{ip} was not blocked by guardrail"

    # Rollback inbound if outbound fails
    calls = []

    def partial_runner(cmd, **kw):
        calls.append(cmd)
        if "dir=out" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="denied")
        return SimpleNamespace(returncode=0, stdout="Ok.", stderr="")

    rb = WindowsFirewallEnforcer(enabled=True, runner=partial_runner).block_ip("185.220.101.35")
    assert not rb["enforced"] and any("delete" in c for c in calls), "inbound rollback did not run"

    # Unblock error must be surfaced
    unb = WindowsFirewallEnforcer(
        enabled=True,
        runner=lambda cmd, **kw: SimpleNamespace(returncode=1, stdout="", stderr="needs admin"),
    ).unblock_ip("185.220.101.35")
    assert not unb["enforced"] and "error" in unb, "unblock failure was silently ignored"


def check_soar_word_boundaries() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        fw = WindowsFirewallEnforcer(enabled=True)
        eng = SOARPlaybookEngine(f"{tmp}/soar.db", firewall=fw)
        out = eng.execute_for_approval(
            1,
            0,
            "Review script execution and disable account",
            {"timeline": [{"source_ip": "185.220.101.35"}], "report": {}},
        )
        assert out["blocked_ips"] == [], "'script' wrongly matched 'ip'"
        assert out["quarantined_assets"] == [], "created fake 'compromised-user'"

        guarded = eng.execute_for_approval(
            2,
            0,
            "Block malicious IP on firewall",
            {"timeline": [{"source_ip": "192.168.1.50"}], "report": {}},
        )
        assert guarded["blocked_ips"] == [] and guarded["executed_actions"][0]["status"] == "skipped"


def check_event_4624_and_sysmon_ioc() -> None:
    ev4624 = normalize_event(
        {
            "record_number": 1,
            "timestamp": "2026-12-29T12:00:00+00:00",
            "channel": "Security",
            "event_id": 4624,
            "computer_name": "LAB-PC",
            "strings": ["x"] * 17 + [r"C:\Windows\System32\svchost.exe", "198.51.100.44"],
        }
    )
    assert ev4624["source_ip"] == "198.51.100.44", f"wrong 4624 IP: {ev4624['source_ip']}"

    no_rec = normalize_event({"timestamp": "2026-12-29T12:00:00+00:00", "event_id": 4625})
    assert no_rec["event_id"] is None, "bare numeric Windows Event ID should not collide"

    sysmon_xml = r"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>3</EventID><EventRecordID>10</EventRecordID>
      <TimeCreated SystemTime="2026-12-29T12:00:00Z"/><Computer>LAB-PC</Computer></System>
      <EventData>
        <Data Name="Image">C:\Windows\System32\curl.exe</Data>
        <Data Name="SourceIp">10.0.0.5</Data>
        <Data Name="DestinationIp">198.51.100.20</Data>
      </EventData>
    </Event>"""
    iocs = extract_iocs([normalize_event(parse_sysmon_xml(sysmon_xml))])
    assert "198.51.100.20" in iocs["ip_addresses"], f"Sysmon destination_ip missing from IOCs: {iocs}"


def check_sqlite_wal() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        conn = connect_sqlite(f"{tmp}/wal.db")
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
            timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        finally:
            conn.close()
        assert mode == "wal", f"expected wal, got {mode}"
        assert timeout == 5000, f"expected 5000, got {timeout}"


def check_csrf_missing_header() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        client = TestClient(create_app(f"{tmp}/csrf.db", require_auth=True))
        assert client.post("/api/auth/login", json={"username": "analyst", "password": "socadmin123"}).status_code == 200
        assert client.post("/api/demo/reset").status_code == 403, "missing X-CSRF-Token should be blocked"


def main() -> int:
    print("\nRunning quick verification for all SOC fixes...\n")
    check("Evidence receiver locks /v1/health/agents & /v1/checkpoints", check_evidence_auth)
    check("Evidence forwarder keeps unaccepted logs on HTTP 409", check_forwarder_409)
    check("Firewall blocks private IPs, protects hostnames, rolls back & checks unblock", check_firewall_guardrails)
    check("SOAR uses word boundaries, skips guardrails & avoids fake user", check_soar_word_boundaries)
    check("Event 4624 IP index, bare EventID safety & Sysmon destination IP IOC", check_event_4624_and_sysmon_ioc)
    check("SQLite WAL mode + 5000ms busy_timeout enabled", check_sqlite_wal)
    check("Dashboard blocks missing X-CSRF-Token on cookie auth", check_csrf_missing_header)

    print(f"\nSummary: {PASSED} passed, {FAILED} failed.\n")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
