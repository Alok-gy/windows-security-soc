"""Tests for Step 1 (auto evidence forwarding + API) and Step 2 (Sysmon XML + Windows Firewall SOAR)."""

from __future__ import annotations

import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.collector.sysmon_collector import extract_primary_hash, parse_sysmon_xml
from backend.evidence.forwarder import EvidenceForwarder
from backend.main import create_app
from backend.normalization.normalizer import normalize_event
from backend.soar.firewall import WindowsFirewallEnforcer, rule_name_for_ip
from backend.soar.playbook_engine import SOARPlaybookEngine
from backend.storage.pipeline import PipelineOrchestrator

SYSMON_PROC_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>1</EventID>
    <EventRecordID>4242</EventRecordID>
    <TimeCreated SystemTime="2026-12-28T15:00:00.000000Z" />
    <Computer>LAB-PC</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
    <Data Name="CommandLine">powershell.exe -enc SQBFAFgA</Data>
    <Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="ProcessId">5120</Data>
    <Data Name="User">LAB-PC\\alice</Data>
    <Data Name="Hashes">MD5=0123456789ABCDEF0123456789ABCDEF,SHA256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Data>
  </EventData>
</Event>"""

SYSMON_DNS_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>22</EventID>
    <EventRecordID>4243</EventRecordID>
    <TimeCreated SystemTime="2026-12-28T15:01:00.000000Z" />
    <Computer>LAB-PC</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\powershell.exe</Data>
    <Data Name="User">LAB-PC\\alice</Data>
    <Data Name="QueryName">bad-c2.example.net</Data>
    <Data Name="QueryResults">185.220.101.35</Data>
  </EventData>
</Event>"""

SYSMON_NET_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>3</EventID>
    <EventRecordID>4244</EventRecordID>
    <TimeCreated SystemTime="2026-12-28T15:02:00.000000Z" />
    <Computer>LAB-PC</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\curl.exe</Data>
    <Data Name="User">LAB-PC\\alice</Data>
    <Data Name="SourceIp">10.0.0.15</Data>
    <Data Name="DestinationIp">198.51.100.20</Data>
    <Data Name="DestinationPort">4444</Data>
    <Data Name="Protocol">tcp</Data>
  </EventData>
</Event>"""


class TestStep1AutoEvidenceForwarding(unittest.TestCase):
    def test_from_env_disabled_when_unset_and_enabled_when_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}\\ev.db"
            with patch.dict(os.environ, {}, clear=False):
                for k in ("EVIDENCE_SERVER_URL", "EVIDENCE_DEVICE_ID", "EVIDENCE_AGENT_TOKEN"):
                    os.environ.pop(k, None)
                self.assertIsNone(EvidenceForwarder.from_env(db))

            with patch.dict(
                os.environ,
                {
                    "EVIDENCE_SERVER_URL": "http://127.0.0.1:8001",
                    "EVIDENCE_DEVICE_ID": "host-01",
                    "EVIDENCE_AGENT_TOKEN": "tok-abc",
                },
                clear=False,
            ):
                fwd = EvidenceForwarder.from_env(db)
                self.assertIsNotNone(fwd)
                self.assertTrue(fwd.get_status()["enabled"])

    def test_pipeline_auto_enqueues_and_api_exposes_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}\\pipe_ev.db"
            fwd = EvidenceForwarder(
                db_path=db,
                server_url="http://127.0.0.1:8001",
                device_id="host-01",
                agent_token="tok-abc",
            )
            orch = PipelineOrchestrator(db_path=db, evidence_forwarder=fwd)
            res = orch.process_raw_events(
                [
                    {
                        "event_instance_id": "LAB:Security:100",
                        "timestamp": "2026-12-28T15:00:00+00:00",
                        "channel": "Security",
                        "event_id": 4625,
                        "strings": ["x", "x", "x", "x", "x", "alice"] + ["x"] * 13 + ["198.51.100.10"],
                    }
                ],
                include_history=False,
            )
            self.assertEqual(res["evidence_enqueued"], 1)
            self.assertEqual(fwd.queue_backlog(), 1)

            client = TestClient(create_app(db))
            st = client.get("/api/evidence/status")
            self.assertEqual(st.status_code, 200)
            self.assertIn("enabled", st.json())


class TestStep2SysmonAndFirewallSOAR(unittest.TestCase):
    def test_sysmon_xml_parsing_and_normalization(self):
        raw_proc = parse_sysmon_xml(SYSMON_PROC_XML)
        self.assertIsNotNone(raw_proc)
        self.assertEqual(raw_proc["event_id"], 1)
        self.assertEqual(raw_proc["process_name"], "powershell.exe")
        self.assertEqual(raw_proc["file_hash"], "a" * 64)

        norm_proc = normalize_event(raw_proc)
        self.assertEqual(norm_proc["file_hash"], "a" * 64)
        self.assertEqual(norm_proc["metadata"]["command_line"], "powershell.exe -enc SQBFAFgA")
        self.assertEqual(norm_proc["metadata"]["pid"], "5120")

        raw_dns = parse_sysmon_xml(SYSMON_DNS_XML)
        self.assertEqual(raw_dns["event_id"], 22)
        self.assertEqual(raw_dns["domain"], "bad-c2.example.net")
        self.assertEqual(normalize_event(raw_dns)["domain"], "bad-c2.example.net")

        raw_net = parse_sysmon_xml(SYSMON_NET_XML)
        self.assertEqual(raw_net["event_id"], 3)
        self.assertEqual(raw_net["destination_ip"], "198.51.100.20")
        self.assertEqual(normalize_event(raw_net)["metadata"]["destination_port"], "4444")

        self.assertIsNone(parse_sysmon_xml("<broken xml"))
        self.assertEqual(extract_primary_hash("MD5=0123456789ABCDEF0123456789ABCDEF"), "0123456789abcdef0123456789abcdef")

    def test_firewall_guardrails_and_safe_subprocess_calls(self):
        calls = []

        def fake_runner(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return SimpleNamespace(returncode=0, stdout="Ok.", stderr="")

        with patch.dict(os.environ, {"EVIDENCE_SERVER_URL": "http://198.51.100.250:8001"}, clear=False):
            fw = WindowsFirewallEnforcer(enabled=True, protected_ips={"203.0.113.2"}, runner=fake_runner)

            for unsafe in ("127.0.0.1", "::1", "0.0.0.0", "169.254.1.5", "203.0.113.2", "198.51.100.250", "not-an-ip"):
                res = fw.block_ip(unsafe)
                self.assertFalse(res["enforced"], unsafe)
                self.assertTrue(res.get("blocked_by_guardrail"), unsafe)

            # Safe external IP triggers list-form netsh with shell=False
            ok = fw.block_ip("185.220.101.35")
            self.assertTrue(ok["enforced"])
            self.assertEqual(len(calls), 2)
            self.assertTrue(all(kw.get("shell") is False for _, kw in calls))
            self.assertEqual(calls[0][0][0], "netsh")
            self.assertIn(f"name={rule_name_for_ip('185.220.101.35', 'in')}", calls[0][0])

            # Unblock removes both rules
            unb = fw.unblock_ip("185.220.101.35")
            self.assertTrue(unb["enforced"])
            self.assertEqual(len(calls), 4)

    def test_soar_defaults_to_simulation_and_uses_firewall_when_enabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}\\soar_fw.db"
            fw_sim = WindowsFirewallEnforcer(enabled=False)
            eng_sim = SOARPlaybookEngine(db_path=db, firewall=fw_sim)
            out_sim = eng_sim.execute_for_approval(
                incident_id=1,
                action_index=0,
                action_text="Block malicious IP on firewall",
                incident_data={"timeline": [{"source_ip": "185.220.101.35"}], "report": {}},
            )
            self.assertFalse(out_sim["blocked_ips"][0]["firewall"]["enforced"])
            self.assertEqual(out_sim["blocked_ips"][0]["firewall"]["mode"], "audited_simulation")

            calls = []
            fw_live = WindowsFirewallEnforcer(
                enabled=True,
                runner=lambda cmd, **kw: calls.append(cmd) or SimpleNamespace(returncode=0, stdout="Ok.", stderr=""),
            )
            eng_live = SOARPlaybookEngine(db_path=db, firewall=fw_live)
            out_live = eng_live.execute_for_approval(
                incident_id=2,
                action_index=0,
                action_text="Block malicious IP on firewall",
                incident_data={"timeline": [{"source_ip": "185.220.101.36"}], "report": {}},
            )
            self.assertTrue(out_live["blocked_ips"][0]["firewall"]["enforced"])
            self.assertEqual(len(calls), 2)



class TestReviewSecurityAndBugFixes(unittest.TestCase):
    def test_forwarder_409_keeps_unaccepted_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}\\fwd409.db"
            fwd = EvidenceForwarder(
                db_path=db,
                server_url="http://127.0.0.1:8001",
                device_id="host-01",
                agent_token="tok-abc",
            )
            for i in range(1, 5):
                fwd.enqueue(event_id=f"e-{i}", source="Win", event_time=None, payload={"n": i})

            fake_resp = SimpleNamespace(
                status_code=409,
                text="replay",
                json=lambda: {"detail": "replay at seq 2", "accepted_count": 1},
            )
            with patch("backend.evidence.forwarder.requests.post", return_value=fake_resp):
                res = fwd.flush(batch_size=10)
            self.assertEqual(res["status_code"], 409)
            self.assertEqual(res["sent"], 1)
            self.assertEqual(res["remaining"], 3)
            self.assertEqual(fwd.queue_backlog(), 3)

    def test_firewall_private_ip_hostname_rollback_and_unblock_error(self):
        calls = []

        def fake_runner_ok(cmd, **kwargs):
            calls.append(cmd)
            return SimpleNamespace(returncode=0, stdout="Ok.", stderr="")

        with (
            patch.dict(os.environ, {"EVIDENCE_SERVER_URL": "https://ledger.example.test:8443"}, clear=False),
            patch(
                "backend.soar.firewall.socket.getaddrinfo",
                return_value=[(2, 1, 6, "", ("203.0.113.99", 0))],
            ),
        ):
            fw = WindowsFirewallEnforcer(enabled=True, runner=fake_runner_ok)
            for unsafe in ("10.0.0.1", "192.168.1.1", "203.0.113.99"):
                res = fw.block_ip(unsafe)
                self.assertFalse(res["enforced"], unsafe)
                self.assertTrue(res.get("blocked_by_guardrail"), unsafe)

        # Inbound succeeds, outbound fails -> inbound must be rolled back
        rb_calls = []

        def fake_runner_partial(cmd, **kwargs):
            rb_calls.append(cmd)
            if "dir=out" in cmd:
                return SimpleNamespace(returncode=1, stdout="", stderr="access denied")
            return SimpleNamespace(returncode=0, stdout="Ok.", stderr="")

        fw_rb = WindowsFirewallEnforcer(enabled=True, runner=fake_runner_partial)
        res_rb = fw_rb.block_ip("185.220.101.35")
        self.assertFalse(res_rb["enforced"])
        self.assertTrue(any("delete" in c and "dir=out" not in c for c in rb_calls))

        # Unblock failure must report enforced=False
        fw_unb_fail = WindowsFirewallEnforcer(
            enabled=True,
            runner=lambda cmd, **kw: SimpleNamespace(returncode=1, stdout="", stderr="elevation required"),
        )
        res_unb = fw_unb_fail.unblock_ip("185.220.101.35")
        self.assertFalse(res_unb["enforced"])
        self.assertIn("error", res_unb)

    def test_soar_word_boundaries_no_fake_user_and_guardrail_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}\\soar_wb.db"
            fw = WindowsFirewallEnforcer(enabled=True)
            eng = SOARPlaybookEngine(db_path=db, firewall=fw)
            # "script" contains "ip" and must NOT trigger block_malicious_ip
            advisory = eng.execute_for_approval(
                incident_id=1,
                action_index=0,
                action_text="Review script execution and disable account",
                incident_data={"timeline": [{"source_ip": "185.220.101.35"}], "report": {}},
            )
            self.assertEqual(advisory["blocked_ips"], [])
            self.assertEqual(advisory["quarantined_assets"], [])  # no fake "compromised-user"

            # Private IP blocked by guardrail must NOT be marked blocked in DB
            guarded = eng.execute_for_approval(
                incident_id=2,
                action_index=0,
                action_text="Block malicious IP on firewall",
                incident_data={"timeline": [{"source_ip": "192.168.1.50"}], "report": {}},
            )
            self.assertEqual(guarded["blocked_ips"], [])
            self.assertEqual(guarded["executed_actions"][0]["status"], "skipped")
            self.assertEqual(eng.store.get_status()["blocked_ips_count"], 0)

    def test_4624_ip_index_event_instance_id_and_sysmon_destination_ioc(self):
        from backend.utils.ioc_extractor import extract_iocs

        strings_4624 = ["x"] * 17 + [r"C:\Windows\System32\svchost.exe", "198.51.100.44"]
        ev4624 = normalize_event(
            {
                "record_number": 77,
                "timestamp": "2026-12-29T12:00:00+00:00",
                "channel": "Security",
                "event_id": 4624,
                "computer_name": "LAB-PC",
                "strings": strings_4624,
            }
        )
        self.assertEqual(ev4624["source_ip"], "198.51.100.44")

        no_rec = normalize_event({"timestamp": "2026-12-29T12:00:00+00:00", "event_id": 4625})
        self.assertIsNone(no_rec["event_id"])

        norm_net = normalize_event(parse_sysmon_xml(SYSMON_NET_XML))
        iocs = extract_iocs([norm_net])
        self.assertIn("198.51.100.20", iocs["ip_addresses"])

    def test_csrf_missing_header_is_rejected_for_cookie_auth(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = TestClient(create_app(f"{tmp}\\csrf_miss.db", require_auth=True))
            login = client.post("/api/auth/login", json={"username": "analyst", "password": "socadmin123"})
            self.assertEqual(login.status_code, 200)
            # Cookie present, X-CSRF-Token omitted -> must be 403
            resp = client.post("/api/demo/reset")
            self.assertEqual(resp.status_code, 403)


if __name__ == "__main__":
    unittest.main()
