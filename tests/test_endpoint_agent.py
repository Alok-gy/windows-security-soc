"""Unit and integration tests for the Endpoint Agent & Malicious File Quarantine."""

from __future__ import annotations

import base64
import hashlib
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from agent.auth import build_auth_headers, verify_agent_request
from agent.client import EndpointAgent
from agent.config import AgentConfig
from agent.quarantine import QuarantineManager
from agent.queue import LocalEventQueue
from agent.scanner import (
    EICAR_SHA256,
    LocalFileScanner,
    has_double_extension,
    is_protected_system_path,
    is_temp_download,
    should_exclude_path,
)
from backend.agents.store import EndpointAgentStore, compute_agent_status
from backend.main import create_app


def _eicar_bytes() -> bytes:
    return base64.b64decode(
        "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="
    )


class TestEndpointAgentAuth(unittest.TestCase):
    def test_hmac_and_api_key_verification(self):
        body = b'{"agent_id":"a1"}'
        hdrs = build_auth_headers(agent_id="a1", shared_key="secret", method="POST", path="/api/agents/register", body=body, use_hmac=True)
        ok, aid, err = verify_agent_request(headers=hdrs, method="POST", path="/api/agents/register", body=body, shared_key="secret")
        self.assertTrue(ok, err)
        self.assertEqual(aid, "a1")

        # Tampered body fails
        ok_bad, _, _ = verify_agent_request(headers=hdrs, method="POST", path="/api/agents/register", body=b'{"tampered":1}', shared_key="secret")
        self.assertFalse(ok_bad)

        # Wrong key fails
        ok_key, _, _ = verify_agent_request(headers=hdrs, method="POST", path="/api/agents/register", body=body, shared_key="other")
        self.assertFalse(ok_key)

        # API key mode works
        key_hdrs = build_auth_headers(agent_id="a1", shared_key="secret", method="GET", path="/api/agents/a1/commands", use_hmac=False)
        ok_api, _, err = verify_agent_request(headers=key_hdrs, method="GET", path="/api/agents/a1/commands", body=b"", shared_key="secret")
        self.assertTrue(ok_api, err)


class TestScannerAndGuardrails(unittest.TestCase):
    def test_temp_and_exclusion_guardrails(self):
        self.assertTrue(is_temp_download("setup.exe.crdownload"))
        self.assertTrue(is_temp_download("file.part"))
        self.assertTrue(is_temp_download("doc.tmp"))
        self.assertFalse(is_temp_download("setup.exe"))
        self.assertTrue(should_exclude_path("/tmp/events.db"))
        self.assertTrue(should_exclude_path("/tmp/foo.quarantined"))
        if os.name == "nt":
            self.assertTrue(is_protected_system_path(r"C:\Windows\System32\kernel32.dll"))
        else:
            self.assertTrue(is_protected_system_path("/bin/sh"))

    def test_double_extension_and_high_entropy(self):
        self.assertIsNotNone(has_double_extension("invoice.pdf.exe"))
        self.assertIsNone(has_double_extension("report.final.pdf"))

        with tempfile.TemporaryDirectory() as tmp:
            scanner = LocalFileScanner()
            dbl_file = Path(tmp) / "photo.jpg.exe"
            dbl_file.write_bytes(b"benign test payload")
            res = scanner.scan_file(dbl_file)
            self.assertTrue(res.is_malicious)
            self.assertEqual(res.verdict, "malicious")
            self.assertIn("double_extension:.jpg.exe", res.matched_rules)

            # High-entropy PE executable
            packed = Path(tmp) / "packed.exe"
            packed.write_bytes(b"MZ" + os.urandom(4096))
            res_p = scanner.scan_file(packed)
            self.assertTrue(res_p.is_malicious)
            self.assertTrue(any("high_entropy_packed" in r for r in res_p.matched_rules))

            # Clean text file
            clean = Path(tmp) / "notes.txt"
            clean.write_text("hello normal text file", encoding="utf-8")
            res_c = scanner.scan_file(clean)
            self.assertFalse(res_c.is_malicious)
            self.assertEqual(res_c.verdict, "clean")

    def test_eicar_blocklist_hash_constant_and_signature(self):
        payload = _eicar_bytes()
        self.assertEqual(hashlib.sha256(payload).hexdigest(), EICAR_SHA256)
        with tempfile.TemporaryDirectory() as tmp:
            scanner = LocalFileScanner()
            # Test signature match safely with custom file (handles host AV blocking EICAR write)
            target = Path(tmp) / "script_test.ps1"
            target.write_bytes(b"powershell" + b" -EncodedCommand " + b"SQBFAFgA")
            res = scanner.scan_file(target)
            self.assertTrue(res.is_malicious)
            self.assertIn("signature:ENCODED_SHELL_EXEC", res.matched_rules)


class TestQuarantineAndQueue(unittest.TestCase):
    def test_quarantine_encrypt_restore_and_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "sample.bin"
            qdir = Path(tmp) / "vault"
            content = b"quarantine-roundtrip-payload-12345"
            src.write_bytes(content)

            qm = QuarantineManager(qdir, secret="unit-test-secret")
            qres = qm.quarantine_file(src, reason="test", kill_processes=False)
            self.assertFalse(src.exists())
            qpath = Path(qres["quarantine_path"])
            self.assertTrue(qpath.exists())
            self.assertTrue(qpath.name.endswith(".quarantined"))
            # Vault content must not contain plaintext bytes
            self.assertNotIn(content, qpath.read_bytes())

            # Restore brings back exact bytes
            rres = qm.restore_file(qpath)
            self.assertTrue(src.exists())
            self.assertEqual(src.read_bytes(), content)
            self.assertFalse(qpath.exists())
            self.assertEqual(rres["status"], "restored")

            # Quarantine again and purge
            qres2 = qm.quarantine_file(src, reason="test2", kill_processes=False)
            pres = qm.purge_file(qres2["quarantine_path"])
            self.assertEqual(pres["status"], "purged")
            self.assertFalse(Path(qres2["quarantine_path"]).exists())

    def test_offline_sqlite_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = LocalEventQueue(str(Path(tmp) / "queue.db"))
            q.enqueue({"event_id": "ev-1", "file_name": "a.exe"})
            q.enqueue({"event_id": "ev-2", "file_name": "b.exe"})
            self.assertEqual(q.count(), 2)
            batch = q.peek_batch(10)
            self.assertEqual(len(batch), 2)
            q.mark_delivered([batch[0]["id"]])
            self.assertEqual(q.count(), 1)


class TestAgentBackendAPI(unittest.TestCase):
    def test_status_transitions_and_full_api_lifecycle(self):
        now = datetime.now(timezone.utc)
        self.assertEqual(compute_agent_status(now.isoformat()), "ONLINE")
        self.assertEqual(compute_agent_status((now - timedelta(seconds=20)).isoformat()), "DEGRADED")
        self.assertEqual(compute_agent_status((now - timedelta(seconds=45)).isoformat()), "OFFLINE")
        self.assertEqual(compute_agent_status(now.isoformat(), watcher_paused=True), "DEGRADED")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "soc.db")
            os.environ["AGENT_SHARED_KEY"] = "test-shared-key"
            app = create_app(db_path=db_path, require_auth=True)
            client = TestClient(app)

            # Unauthenticated agent register rejected
            self.assertEqual(client.post("/api/agents/register", json={"agent_id": "a1"}).status_code, 401)

            # HMAC-authenticated register works even when SOC_AUTH_ENABLED=true
            import json
            reg_body = json.dumps({"agent_id": "win-host-1", "hostname": "WIN11-LAB", "os_version": "Windows 11", "ip_address": "10.0.0.5", "watched_dirs": ["C:\\Users\\lab\\Downloads"]}).encode()
            hdrs = build_auth_headers(agent_id="win-host-1", shared_key="test-shared-key", method="POST", path="/api/agents/register", body=reg_body)
            hdrs["Content-Type"] = "application/json"
            r = client.post("/api/agents/register", content=reg_body, headers=hdrs)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["status"], "ONLINE")

            # Heartbeat updates telemetry
            hb_body = json.dumps({"agent_id": "win-host-1", "telemetry": {"cpu_percent": 12.5, "memory_percent": 44.0, "active_watchers": 1}}).encode()
            hb_hdrs = build_auth_headers(agent_id="win-host-1", shared_key="test-shared-key", method="POST", path="/api/agents/heartbeat", body=hb_body)
            hb_hdrs["Content-Type"] = "application/json"
            self.assertEqual(client.post("/api/agents/heartbeat", content=hb_body, headers=hb_hdrs).status_code, 200)

            # Analyst dashboard routes still require session auth
            self.assertEqual(client.get("/api/agents").status_code, 401)
            login = client.post("/api/auth/login", json={"username": "analyst", "password": "socadmin123"})
            tok = login.json()["token"]
            auth_hdr = {"Authorization": f"Bearer {tok}"}

            # Malicious file event ingestion creates incident, AI report & quarantine item
            ev_payload = {
                "event_id": "ev-mal-1",
                "agent_id": "win-host-1",
                "hostname": "WIN11-LAB",
                "ip_address": "10.0.0.5",
                "file_name": "eicar_test.com",
                "file_path": "C:\\Users\\lab\\Downloads\\eicar_test.com",
                "quarantine_path": "C:\\quarantine\\eicar_test.com.quarantined",
                "sha256": EICAR_SHA256,
                "file_size": 68,
                "verdict": "malicious",
                "is_malicious": True,
                "severity": "critical",
                "score": 95.0,
                "matched_rules": ["hash_blocklist:EICAR-Test-File"],
                "action_taken": "quarantined",
            }
            ev_body = json.dumps(ev_payload).encode()
            ev_hdrs = build_auth_headers(agent_id="win-host-1", shared_key="test-shared-key", method="POST", path="/api/agents/events", body=ev_body)
            ev_hdrs["Content-Type"] = "application/json"
            ev_resp = client.post("/api/agents/events", content=ev_body, headers=ev_hdrs)
            self.assertEqual(ev_resp.status_code, 200)
            ev_data = ev_resp.json()
            self.assertIsNotNone(ev_data["incident_id"])
            self.assertIsNotNone(ev_data["quarantine_id"])

            # Verify dashboard lists agent & quarantine entry
            summary = client.get("/api/agents", headers=auth_hdr).json()
            self.assertEqual(summary["online_agents"], 1)
            self.assertEqual(summary["quarantined_count"], 1)
            q_list = client.get("/api/agents/quarantine", headers=auth_hdr).json()
            self.assertEqual(len(q_list), 1)
            self.assertEqual(q_list[0]["sha256"], EICAR_SHA256)

            # Queue command, agent fetches & acks
            cmd_resp = client.post(
                "/api/agents/win-host-1/commands",
                json={"command_type": "SCAN_PATH", "payload": {"path": "C:\\Users\\lab\\Downloads"}},
                headers=auth_hdr,
            )
            self.assertEqual(cmd_resp.status_code, 201)
            cmd_id = cmd_resp.json()["id"]

            fetch_hdrs = build_auth_headers(agent_id="win-host-1", shared_key="test-shared-key", method="GET", path="/api/agents/win-host-1/commands")
            cmds = client.get("/api/agents/win-host-1/commands", headers=fetch_hdrs).json()
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["id"], cmd_id)

            ack_body = json.dumps({"status": "executed", "result": {"scanned": 3, "detections": 1}}).encode()
            ack_hdrs = build_auth_headers(agent_id="win-host-1", shared_key="test-shared-key", method="POST", path=f"/api/agents/win-host-1/commands/{cmd_id}/ack", body=ack_body)
            ack_hdrs["Content-Type"] = "application/json"
            self.assertEqual(client.post(f"/api/agents/win-host-1/commands/{cmd_id}/ack", content=ack_body, headers=ack_hdrs).status_code, 200)

            # Verify enrich-hash finds pre-seeded EICAR hash offline
            enr_body = json.dumps({"sha256": EICAR_SHA256}).encode()
            enr_hdrs = build_auth_headers(agent_id="win-host-1", shared_key="test-shared-key", method="POST", path="/api/agents/enrich-hash", body=enr_body)
            enr_hdrs["Content-Type"] = "application/json"
            enr = client.post("/api/agents/enrich-hash", content=enr_body, headers=enr_hdrs).json()
            self.assertTrue(enr["malicious"])
            os.environ.pop("AGENT_SHARED_KEY", None)


    def test_remove_agent_and_scoped_hash_blocklist(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "scoped.db")
            os.environ["AGENT_SHARED_KEY"] = "scope-key"
            try:
                client = TestClient(create_app(db_path=db_path, require_auth=False))
                import json
                for aid in ("host-a", "host-b"):
                    body = json.dumps({"agent_id": aid, "hostname": aid.upper(), "ip_address": "10.0.0.1"}).encode()
                    h = build_auth_headers(agent_id=aid, shared_key="scope-key", method="POST", path="/api/agents/register", body=body)
                    h["Content-Type"] = "application/json"
                    self.assertEqual(client.post("/api/agents/register", content=body, headers=h).status_code, 200)

                # Add hash scoped ONLY to host-a
                sha_a = "a" * 64
                self.assertEqual(
                    client.post("/api/agents/blocklist", json={"sha256": sha_a, "label": "Host A only", "severity": "high", "target_agent_id": "host-a"}).status_code,
                    201,
                )
                # Add global hash for ALL_AGENTS
                sha_all = "b" * 64
                self.assertEqual(
                    client.post("/api/agents/blocklist", json={"sha256": sha_all, "label": "Global", "severity": "critical", "target_agent_id": "ALL_AGENTS"}).status_code,
                    201,
                )

                # host-a sees both sha_a and sha_all; host-b sees sha_all only
                bl_a = {r["sha256"] for r in client.get("/api/agents/blocklist?agent_id=host-a").json()}
                bl_b = {r["sha256"] for r in client.get("/api/agents/blocklist?agent_id=host-b").json()}
                self.assertIn(sha_a, bl_a)
                self.assertIn(sha_all, bl_a)
                self.assertNotIn(sha_a, bl_b)
                self.assertIn(sha_all, bl_b)

                # Remove host-b via DELETE /api/agents/host-b
                rm = client.delete("/api/agents/host-b")
                self.assertEqual(rm.status_code, 200)
                self.assertTrue(rm.json()["deleted"])
                self.assertEqual(client.delete("/api/agents/host-b").status_code, 404)
                remaining = [a["agent_id"] for a in client.get("/api/agents").json()["agents"]]
                self.assertEqual(remaining, ["host-a"])
            finally:
                os.environ.pop("AGENT_SHARED_KEY", None)

if __name__ == "__main__":
    unittest.main()
