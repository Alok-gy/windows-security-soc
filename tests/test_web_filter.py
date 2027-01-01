"""Unit and integration tests for Remote Website Blocking (Web Filter)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from agent.auth import build_auth_headers
from agent.web_blocker import MARKER_END, MARKER_START, WebsiteBlocker
from backend.agents.web_filter import normalize_domain, validate_blockable_domain
from backend.main import create_app


class TestWebFilterValidation(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(normalize_domain("https://Example.COM:8443/login?a=1#frag"), "example.com")
        self.assertEqual(normalize_domain("http://www.example.com/path"), "example.com")
        self.assertEqual(normalize_domain("  SUB.Example.Org.  "), "sub.example.org")
        with self.assertRaises(ValueError):
            normalize_domain("192.168.1.10")
        with self.assertRaises(ValueError):
            normalize_domain("not a domain")

    def test_protected_allowlist(self):
        for bad in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "http://localhost:8000", "msftconnecttest.com", "windowsupdate.com", "my-siem-box"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                validate_blockable_domain(bad, extra_protected=["my-siem-box"])


class TestWebsiteBlockerHosts(unittest.TestCase):
    def test_idempotent_hosts_block_and_unblock_preserves_user_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / "hosts"
            state = Path(tmp) / "blocked.json"
            original = "# User header\n127.0.0.1 localhost\n10.0.0.5 internal.corp\n"
            hosts.write_text(original, encoding="utf-8")

            wb = WebsiteBlocker(state, hosts_path=hosts, flush_dns=False)
            res = wb.block_domain("example.com", include_subdomains=True)
            self.assertEqual(res["status"], "APPLIED")
            txt = hosts.read_text(encoding="utf-8")
            self.assertIn("10.0.0.5 internal.corp", txt)
            self.assertIn(MARKER_START, txt)
            self.assertIn("0.0.0.0 example.com", txt)
            self.assertIn("0.0.0.0 www.example.com", txt)
            self.assertIn(":: example.com", txt)
            self.assertIn(":: www.example.com", txt)
            self.assertIn(MARKER_END, txt)

            # Re-applying same rule stays idempotent (exactly 1 marker pair)
            wb.block_domain("example.com", include_subdomains=True)
            txt2 = hosts.read_text(encoding="utf-8")
            self.assertEqual(txt2.count(MARKER_START), 1)
            self.assertEqual(txt2.count("0.0.0.0 example.com"), 1)

            # Unblocking removes the managed block cleanly and preserves user lines
            ures = wb.unblock_domain("example.com")
            self.assertEqual(ures["status"], "APPLIED")
            txt3 = hosts.read_text(encoding="utf-8")
            self.assertNotIn(MARKER_START, txt3)
            self.assertNotIn("example.com", txt3)
            self.assertIn("10.0.0.5 internal.corp", txt3)

    def test_insufficient_privileges_reports_failed_without_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            wb = WebsiteBlocker(Path(tmp) / "blocked.json", hosts_path=hosts, flush_dns=False)
            with patch("agent.web_blocker.has_hosts_write_permission", return_value=False):
                res = wb.block_domain("example.com")
            self.assertEqual(res["status"], "FAILED")
            self.assertIn("Insufficient privileges", res["error"])


class TestWebFilterAPI(unittest.TestCase):
    def test_block_ack_sync_and_unblock_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "wf.db")
            os.environ["AGENT_SHARED_KEY"] = "wf-test-key"
            try:
                client = TestClient(create_app(db_path=db_path, require_auth=False))

                # Register agent
                reg_body = json.dumps({"agent_id": "pc-1", "hostname": "PC-ONE", "ip_address": "10.0.0.2"}).encode()
                reg_h = build_auth_headers(agent_id="pc-1", shared_key="wf-test-key", method="POST", path="/api/agents/register", body=reg_body)
                reg_h["Content-Type"] = "application/json"
                self.assertEqual(client.post("/api/agents/register", content=reg_body, headers=reg_h).status_code, 200)

                # Protected host rejected
                self.assertEqual(client.post("/api/web-filter/block", json={"domain": "localhost", "target_agent_id": "pc-1"}).status_code, 400)
                self.assertEqual(client.post("/api/web-filter/block", json={"domain": "http://127.0.0.1:8000", "target_agent_id": "pc-1"}).status_code, 400)

                # Block https://www.EXAMPLE.com/path -> normalized to example.com
                blk = client.post(
                    "/api/web-filter/block",
                    json={"domain": "https://www.EXAMPLE.com/path?x=1", "target_agent_id": "pc-1", "reason": "Test block"},
                )
                self.assertEqual(blk.status_code, 201)
                self.assertEqual(blk.json()["domain"], "example.com")
                rule_id = blk.json()["rules"][0]["id"]
                cmd_id = blk.json()["commands"][0]["id"]

                # Agent fetches BLOCK_WEBSITE command
                fh = build_auth_headers(agent_id="pc-1", shared_key="wf-test-key", method="GET", path="/api/agents/pc-1/commands")
                cmds = client.get("/api/agents/pc-1/commands", headers=fh).json()
                self.assertEqual(len(cmds), 1)
                self.assertEqual(cmds[0]["command_type"], "BLOCK_WEBSITE")
                self.assertEqual(cmds[0]["payload"]["domain"], "example.com")

                # Agent acks APPLIED
                ab = json.dumps({"status": "executed", "result": {"status": "APPLIED", "rule_id": rule_id}}).encode()
                ah = build_auth_headers(agent_id="pc-1", shared_key="wf-test-key", method="POST", path=f"/api/agents/pc-1/commands/{cmd_id}/ack", body=ab)
                ah["Content-Type"] = "application/json"
                self.assertEqual(client.post(f"/api/agents/pc-1/commands/{cmd_id}/ack", content=ab, headers=ah).status_code, 200)

                rules = client.get("/api/web-filter/rules").json()
                self.assertEqual(rules[0]["status"], "APPLIED")

                # Re-registering returns active blocked_domains for reboot persistence
                reg2 = client.post("/api/agents/register", content=reg_body, headers=reg_h).json()
                self.assertEqual([d["domain"] for d in reg2["blocked_domains"]], ["example.com"])

                # Unblock -> agent fetches UNBLOCK_WEBSITE -> acks -> UNBLOCKED
                ub = client.post("/api/web-filter/unblock", json={"rule_id": rule_id})
                self.assertEqual(ub.status_code, 200)
                ucmd_id = ub.json()["commands"][0]["id"]
                uab = json.dumps({"status": "executed", "result": {"status": "APPLIED", "rule_id": rule_id}}).encode()
                uah = build_auth_headers(agent_id="pc-1", shared_key="wf-test-key", method="POST", path=f"/api/agents/pc-1/commands/{ucmd_id}/ack", body=uab)
                uah["Content-Type"] = "application/json"
                self.assertEqual(client.post(f"/api/agents/pc-1/commands/{ucmd_id}/ack", content=uab, headers=uah).status_code, 200)

                rules2 = client.get("/api/web-filter/rules").json()
                self.assertEqual(rules2[0]["status"], "UNBLOCKED")

                # Delete rule completely
                dr = client.delete(f"/api/web-filter/rules/{rule_id}")
                self.assertEqual(dr.status_code, 200)
                self.assertTrue(dr.json()["deleted"])
                self.assertEqual(client.get("/api/web-filter/rules").json(), [])
                self.assertEqual(client.delete(f"/api/web-filter/rules/{rule_id}").status_code, 404)
            finally:
                os.environ.pop("AGENT_SHARED_KEY", None)


if __name__ == "__main__":
    unittest.main()
