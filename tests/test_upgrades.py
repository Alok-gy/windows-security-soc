"""Tests for Phase 1–4 upgrades: dedupe, retention, determinism, correlation, ML window, and SentinelX evidence."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.correlation import CorrelationEngine, CorrelationSignal, IncidentStore
from backend.evidence import EvidenceForwarder, ReplayError, SegmentedEvidenceLedger, verify_ledger
from backend.evidence.server import create_evidence_app
from backend.ml import IsolationForestAnomalyDetector
from backend.storage.demo_rules import seed_default_rules
from backend.storage.pipeline import PipelineOrchestrator
from backend.storage.sqlite_store import SQLiteEventStore
from backend.threat_intel import ThreatIntelDispatcher
from backend.threat_intel.mock import MockProvider


class TestStorageDedupeAndRetention(unittest.TestCase):
    def test_insert_or_ignore_deduplicates_event_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteEventStore(f"{tmp}\\events.db")
            ev = {
                "event_id": "LAB:Security:42",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": "Authentication",
                "action": "login_failed",
                "status": "failed",
            }
            id1 = store.store_event(ev)
            id2 = store.store_event(ev)
            self.assertEqual(id1, id2)
            self.assertEqual(store.count_events(), 1)

    def test_rotate_and_archive_creates_gzip_and_sha256_and_preserves_recent(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}\\events.db"
            arch_dir = f"{tmp}\\archive"
            store = SQLiteEventStore(db_path)
            old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
            new_ts = datetime.now(timezone.utc).isoformat()
            for i in range(4):
                store.store_event({"event_id": f"old-{i}", "timestamp": old_ts, "action": "login_failed"})
            for i in range(2):
                store.store_event({"event_id": f"new-{i}", "timestamp": new_ts, "action": "login_success"})

            res = store.rotate_and_archive(retention_days=30, max_rows=100, archive_dir=arch_dir)
            self.assertEqual(res["archived_count"], 4)
            self.assertEqual(store.count_events(), 2)

            arch_path = Path(res["archive_path"])
            sha_path = Path(res["checksum_path"])
            self.assertTrue(arch_path.exists())
            self.assertTrue(sha_path.exists())
            actual_sha = hashlib.sha256(arch_path.read_bytes()).hexdigest()
            self.assertIn(actual_sha, sha_path.read_text(encoding="utf-8"))

            with gzip.open(arch_path, "rt", encoding="utf-8") as handle:
                archived_rows = [json.loads(line) for line in handle if line.strip()]
            self.assertEqual(len(archived_rows), 4)


class TestDeterministicScoringAndMLWindow(unittest.TestCase):
    def test_run_simulation_is_deterministic_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            orch = PipelineOrchestrator(
                db_path=f"{tmp}\\det.db",
                threat_intel_dispatcher=ThreatIntelDispatcher(providers=[MockProvider()]),
            )
            seed_default_rules(orch)
            orch.report_store.set_meta("default_rules_seeded", "1")

            res1 = orch.run_simulation("privilege_escalation", source_ip="198.51.100.10")
            res2 = orch.run_simulation("privilege_escalation", source_ip="198.51.100.10")
            self.assertEqual(res1["incidents"][0]["severity"], res2["incidents"][0]["severity"])
            self.assertEqual(res1["incidents"][0]["risk"]["score"], res2["incidents"][0]["risk"]["score"])
            self.assertEqual(res1["incidents"][0]["risk"]["level"], res2["incidents"][0]["risk"]["level"])

    def test_ml_rolling_window_context_and_raw_mode(self):
        det = IsolationForestAnomalyDetector()
        prior = [
            {
                "event_id": f"p-{i}",
                "timestamp": "2026-12-28T10:00:00+00:00",
                "action": "login_failed",
                "status": "failed",
                "username": "alice",
                "source_ip": "198.51.100.50",
            }
            for i in range(4)
        ]
        incoming = [
            {
                "event_id": "inc-5",
                "timestamp": "2026-12-28T10:02:00+00:00",
                "action": "login_failed",
                "status": "failed",
                "username": "alice",
                "source_ip": "198.51.100.50",
            }
        ]
        no_ctx = det.score_batch(incoming)
        with_ctx = det.score_batch(incoming, context_events=prior + incoming)
        self.assertEqual(no_ctx[0].features["batch_burst_count"], 1.0)
        self.assertEqual(with_ctx[0].features["batch_burst_count"], 5.0)
        self.assertTrue(with_ctx[0].is_anomaly)

        raw_mode = det.score_batch(incoming, context_events=prior + incoming, use_indicator_gate=False)
        self.assertIn("raw_is_anomaly", raw_mode[0].to_dict())
        self.assertEqual(raw_mode[0].is_anomaly, raw_mode[0].raw_is_anomaly)


class TestEntityCorrelation(unittest.TestCase):
    def test_merges_disjoint_events_sharing_source_ip_and_existing_incident(self):
        now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
        events = [
            {"event_id": "e1", "timestamp": now.isoformat(), "source_ip": "203.0.113.55", "username": "bob", "hostname": "WK1"},
            {"event_id": "e2", "timestamp": (now + timedelta(minutes=2)).isoformat(), "source_ip": "203.0.113.55", "username": "bob", "hostname": "WK1"},
        ]
        s1 = CorrelationSignal("detection", "medium", "Failed Login", now.isoformat(), ["e1"], {})
        s2 = CorrelationSignal("detection", "high", "PowerShell", (now + timedelta(minutes=2)).isoformat(), ["e2"], {})

        eng = CorrelationEngine()
        first_batch = eng.correlate([s1, s2], events, now=now)
        self.assertEqual(len(first_batch), 1)
        self.assertTrue(any(r.startswith("shared_source_ip:203.0.113.55") for r in first_batch[0].correlation_reasons))
        self.assertTrue(any(r.startswith("shared_username:bob") for r in first_batch[0].correlation_reasons))

        # Now persist and correlate a third signal against existing_incidents
        with tempfile.TemporaryDirectory() as tmp:
            store = IncidentStore(f"{tmp}\\inc.db")
            saved_id = store.save(first_batch[0])
            existing = store.list(limit=10, status_filter=("open",))
            e3 = {"event_id": "e3", "timestamp": (now + timedelta(minutes=5)).isoformat(), "source_ip": "203.0.113.55", "username": "carol", "hostname": "WK1"}
            s3 = CorrelationSignal("ml_anomaly", "critical", "ML Spike", (now + timedelta(minutes=5)).isoformat(), ["e3"], {})
            merged = eng.correlate([s3], [e3], now=now + timedelta(minutes=5), existing_incidents=existing)
            self.assertEqual(len(merged), 1)
            self.assertEqual(merged[0].id, saved_id)
            self.assertEqual(set(merged[0].evidence_event_ids), {"e1", "e2", "e3"})


class TestSentinelXEvidenceLedgerAndServer(unittest.TestCase):
    def test_segmented_ledger_rotation_replay_rejection_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = Path(tmp) / "ledger"
            key = "super-secret-hmac-key-for-tests"
            ledger = SegmentedEvidenceLedger(ledger_dir, signing_key=key, max_records_per_segment=2)

            for seq in range(1, 6):
                ledger.append(
                    device_id="host-01",
                    event_id=f"ev-{seq}",
                    source="Security",
                    event_time="2026-12-28T12:00:00+00:00",
                    sequence_number=seq,
                    payload={"action": "login_failed", "seq": seq},
                )

            # Replay must be rejected
            with self.assertRaises(ReplayError):
                ledger.append(
                    device_id="host-01",
                    event_id="ev-replay",
                    source="Security",
                    event_time="2026-12-28T12:00:01+00:00",
                    sequence_number=5,
                    payload={"action": "login_failed"},
                )

            # Two sealed checkpoints expected (seq 1-2, seq 3-4); seq 5 active
            self.assertEqual(len(ledger.list_checkpoints()), 2)
            good = verify_ledger(ledger_dir, signing_key=key)
            self.assertTrue(good.valid, good.errors)
            self.assertEqual(good.records_checked, 5)

            # Verify CLI exits 0 on clean ledger
            cli_ok = subprocess.run(
                [sys.executable, "verify_ledger.py", "--ledger-dir", str(ledger_dir), "--signing-key", key],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parents[1]),
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stdout + cli_ok.stderr)

            # Tamper a record inside seg-000001.jsonl -> must fail verification & CLI non-zero
            seg1 = ledger_dir / "segments" / "seg-000001.jsonl"
            orig_seg1 = seg1.read_text(encoding="utf-8")
            seg1.write_text(orig_seg1.replace("login_failed", "login_success", 1), encoding="utf-8")
            bad_mod = verify_ledger(ledger_dir, signing_key=key)
            self.assertFalse(bad_mod.valid)
            cli_bad = subprocess.run(
                [sys.executable, "verify_ledger.py", "--ledger-dir", str(ledger_dir), "--signing-key", key],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parents[1]),
            )
            self.assertNotEqual(cli_bad.returncode, 0)

            # Restore, then delete line -> must fail
            seg1.write_text(orig_seg1.splitlines()[0] + "\n", encoding="utf-8")
            self.assertFalse(verify_ledger(ledger_dir, signing_key=key).valid)

            # Restore, then delete whole segment -> must fail
            seg1.unlink()
            self.assertFalse(verify_ledger(ledger_dir, signing_key=key).valid)

    def test_evidence_server_auth_replay_heartbeat_and_forwarder_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = Path(tmp) / "srv_ledger"
            app = create_evidence_app(
                ledger_dir,
                agent_tokens={"laptop-01": "tok-123"},
                signing_key="srv-signing-key",
                heartbeat_delayed_seconds=30,
                heartbeat_offline_seconds=60,
            )
            client = TestClient(app)

            # Missing auth -> 401 (including read-only health/checkpoint endpoints)
            self.assertEqual(client.post("/v1/events", json={"events": []}).status_code, 401)
            self.assertEqual(client.get("/v1/health/agents").status_code, 401)
            self.assertEqual(client.get("/v1/checkpoints").status_code, 401)

            headers = {"X-Agent-Id": "laptop-01", "X-Agent-Token": "tok-123"}
            batch = {
                "events": [
                    {
                        "device_id": "laptop-01",
                        "event_id": "e-1",
                        "source": "Security",
                        "event_time": "2026-12-28T12:00:00+00:00",
                        "sequence_number": 1,
                        "payload": {"action": "login_failed"},
                    }
                ]
            }
            self.assertEqual(client.post("/v1/events", json=batch, headers=headers).status_code, 201)
            # Replay -> 409
            self.assertEqual(client.post("/v1/events", json=batch, headers=headers).status_code, 409)
            # Mismatched device_id -> 403
            spoof = {"events": [{**batch["events"][0], "device_id": "other-pc", "sequence_number": 2}]}
            self.assertEqual(client.post("/v1/events", json=spoof, headers=headers).status_code, 403)

            # Heartbeat -> active, then simulate staleness -> delayed / offline with honest wording
            hb = client.post(
                "/v1/heartbeat",
                json={"device_id": "laptop-01", "source_status": {"Security": "ok"}, "queue_backlog": 0},
                headers=headers,
            )
            self.assertEqual(hb.status_code, 200)
            agents = client.get("/v1/health/agents", headers=headers).json()["agents"]
            self.assertEqual(agents[0]["status"], "active")

            # Verify tail truncation on active segment is detected via state.json mismatch
            state_file = ledger_dir / "state.json"
            state_obj = json.loads(state_file.read_text(encoding="utf-8"))
            state_obj["last_hash"] = "f" * 64
            state_file.write_text(json.dumps(state_obj), encoding="utf-8")
            self.assertFalse(verify_ledger(ledger_dir, signing_key="srv-signing-key").valid)

            # Verify heartbeat timeout wording via mocked datetime
            future = datetime.now(timezone.utc) + timedelta(seconds=120)
            with patch("backend.evidence.server.datetime") as mock_dt:
                mock_dt.now.return_value = future
                mock_dt.fromisoformat.side_effect = datetime.fromisoformat
                stale = client.get("/v1/health/agents", headers=headers).json()["agents"][0]
                self.assertEqual(stale["status"], "offline")
                self.assertIn("outage, shutdown, or possible interference", stale["note"])

            # Bounded forwarder drops oldest when exceeding max_queue_size
            fwd = EvidenceForwarder(
                db_path=f"{tmp}\\fwd.db",
                server_url="http://127.0.0.1:8001",
                device_id="laptop-01",
                agent_token="tok-123",
                max_queue_size=2,
            )
            fwd.enqueue(event_id="q1", source="Sys", event_time=None, payload={"n": 1})
            fwd.enqueue(event_id="q2", source="Sys", event_time=None, payload={"n": 2})
            fwd.enqueue(event_id="q3", source="Sys", event_time=None, payload={"n": 3})
            self.assertEqual(fwd.queue_backlog(), 2)
            self.assertEqual(fwd.dropped_count, 1)


if __name__ == "__main__":
    unittest.main()
