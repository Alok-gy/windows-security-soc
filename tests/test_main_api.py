import tempfile
import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from backend.correlation.incident_store import IncidentStore
from backend.correlation.models import CorrelationSignal, Incident
from backend.main import create_app
from backend.storage.pipeline import PipelineStore


class TestIncidentClassificationAPI(unittest.TestCase):
    def test_classification_is_editable_and_visible_in_overview(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\classification.db"
            now = datetime.now(timezone.utc).isoformat()
            incident_id = IncidentStore(db_path).save(Incident(
                title="Classification test",
                severity="high",
                created_at=now,
                updated_at=now,
                signals=[
                    CorrelationSignal(
                        signal_type="detection",
                        severity="high",
                        title="Test alarm",
                        evaluated_at=now,
                        matched_event_ids=[],
                        raw={},
                    )
                ],
                evidence_event_ids=[],
                timeline=[],
            ))
            PipelineStore(db_path).save_report(
                incident_id,
                {
                    "summary": "Summary",
                    "risk_assessment": "Risk",
                    "recommended_actions": [],
                    "mitigation_plan": "Plan",
                    "investigation_steps": [
                        {"step": 4, "title": "Analyst classification", "simple_explanation": "Old label", "details": "Old reason", "evidence": []}
                    ],
                },
                threat_intel=[],
                iocs={},
            )

            client = TestClient(create_app(db_path))
            response = client.post(
                f"/api/incidents/{incident_id}/classification",
                json={
                    "classification": "true_positive",
                    "reason": "The alarm matches the observed activity.",
                },
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["classification"], "true_positive")

            overview = client.get("/api/overview")
            self.assertEqual(overview.status_code, 200)
            item = overview.json()["incidents"][0]
            self.assertEqual(item["classification"], "true_positive")
            self.assertEqual(item["classification_reason"], "The alarm matches the observed activity.")
            self.assertEqual(
                item["report"]["investigation_steps"][0]["details"],
                "Reason: The alarm matches the observed activity.",
            )
            self.assertIn("full_analysis", item["report"])
            self.assertIn("analysis", item["report"])
            self.assertEqual(item["report"]["full_analysis"]["summary"], "Summary")

            invalid = client.post(
                f"/api/incidents/{incident_id}/classification",
                json={"classification": "unknown", "reason": "x"},
            )
            self.assertEqual(invalid.status_code, 400)

    def test_reinvestigation_endpoint_returns_complete_report(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\reinvestigation.db"
            now = datetime.now(timezone.utc).isoformat()
            incident_id = IncidentStore(db_path).save(Incident(
                title="Reinvestigation test",
                severity="medium",
                created_at=now,
                updated_at=now,
                signals=[
                    CorrelationSignal(
                        signal_type="detection",
                        severity="medium",
                        title="Test alarm",
                        evaluated_at=now,
                        matched_event_ids=[],
                        raw={},
                    )
                ],
                evidence_event_ids=[],
                timeline=[],
            ))
            PipelineStore(db_path).save_report(
                incident_id,
                {
                    "summary": "Summary",
                    "risk_assessment": "Risk",
                    "recommended_actions": [],
                    "mitigation_plan": "Plan",
                    "investigation_steps": [],
                },
                threat_intel=[],
                iocs={},
            )

            client = TestClient(create_app(db_path))
            response = client.post(f"/api/incidents/{incident_id}/investigation")
            self.assertEqual(response.status_code, 200)
            report = response.json()["report"]
            self.assertEqual(len(report["investigation_steps"]), 5)
            self.assertEqual(len(report["full_analysis"]["investigation_steps"]), 5)
            self.assertEqual(len(report["analysis"]["steps"]), 5)

    def test_startup_seeds_default_rules_and_baselines(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\startup_seed.db"
            client = TestClient(create_app(db_path))

            rules = client.get("/api/detection-rules")
            self.assertEqual(rules.status_code, 200)
            self.assertEqual(len(rules.json()), 12)

            baselines = client.get("/api/baselines")
            self.assertEqual(baselines.status_code, 200)
            self.assertEqual(len(baselines.json()), 5)

    def test_total_events_not_capped_at_50_and_ml_train_validates_limit(self):
        from backend.storage.sqlite_store import SQLiteEventStore

        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\counts.db"
            store = SQLiteEventStore(db_path)
            for idx in range(55):
                store.store_event({
                    "event_id": f"e-{idx}",
                    "timestamp": "2026-12-05T18:00:00+00:00",
                    "event_type": "Synthetic",
                    "action": "login_success",
                    "status": "success",
                })
            client = TestClient(create_app(db_path))
            overview = client.get("/api/overview")
            self.assertEqual(overview.status_code, 200)
            self.assertEqual(overview.json()["total_events"], 55)

            bad_train = client.post("/api/ml/train", json={"limit": "not-a-number"})
            self.assertEqual(bad_train.status_code, 400)

    def test_live_collector_start_and_stop(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\collector_toggle.db"
            client = TestClient(create_app(db_path))

            started = client.post("/api/collector/start?interval_seconds=10")
            self.assertEqual(started.status_code, 200)
            self.assertTrue(started.json()["running"])

            stopped = client.post("/api/collector/stop")
            self.assertEqual(stopped.status_code, 200)
            self.assertFalse(stopped.json()["running"])

            status = client.get("/api/collector/status")
            self.assertEqual(status.status_code, 200)
            self.assertFalse(status.json()["running"])

    def test_collector_start_channel_selection_and_validation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\collector_channels.db"
            client = TestClient(create_app(db_path))

            bad = client.post("/api/collector/start?channels=NotAChannel")
            self.assertEqual(bad.status_code, 400)

            started = client.post("/api/collector/start?interval_seconds=10&channels=System&channels=Security")
            try:
                self.assertEqual(started.status_code, 200)
                body = started.json()
                self.assertTrue(body["running"])
                self.assertEqual(body["channels"], ["System", "Security"])
                self.assertIsInstance(body["channel_access"], dict)
            finally:
                stopped = client.post("/api/collector/stop")
                self.assertEqual(stopped.status_code, 200)
                self.assertFalse(stopped.json()["running"])

    def test_demo_reset_clears_runtime_data_and_preserves_rules_and_baselines(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\reset_demo.db"
            client = TestClient(create_app(db_path))

            sim = client.post("/api/pipeline/simulate?scenario=suspicious_process")
            self.assertEqual(sim.status_code, 200)

            before = client.get("/api/overview").json()
            self.assertGreater(before["total_events"], 0)
            self.assertGreater(before["total_incidents"], 0)

            reset_resp = client.post("/api/demo/reset")
            self.assertEqual(reset_resp.status_code, 200)
            reset_body = reset_resp.json()
            self.assertEqual(reset_body["status"], "reset")
            self.assertEqual(reset_body["preserved"]["detection_rules"], 12)
            self.assertEqual(reset_body["preserved"]["baseline_rules"], 5)

            after = client.get("/api/overview").json()
            self.assertEqual(after["total_events"], 0)
            self.assertEqual(after["total_incidents"], 0)
            self.assertEqual(after["incidents"], [])
            self.assertEqual(after["closed_incidents"], [])
            self.assertEqual(len(client.get("/api/detection-rules").json()), 12)
            self.assertEqual(len(client.get("/api/baselines").json()), 5)

    def test_overview_pagination_slices_active_and_closed_incidents(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\pagination.db"
            store = IncidentStore(db_path)
            now = datetime.now(timezone.utc).isoformat()
            for idx in range(25):
                store.save(Incident(
                    title=f"Active incident {idx}",
                    severity="medium",
                    status="open",
                    created_at=now,
                    updated_at=now,
                    signals=[],
                    evidence_event_ids=[],
                    timeline=[],
                ))
            for idx in range(3):
                store.save(Incident(
                    title=f"Closed incident {idx}",
                    severity="low",
                    status="closed",
                    created_at=now,
                    updated_at=now,
                    signals=[],
                    evidence_event_ids=[],
                    timeline=[],
                ))

            client = TestClient(create_app(db_path))
            resp = client.get("/api/overview?limit=10&active_page=2&closed_page=1")
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(len(body["incidents"]), 10)
            self.assertEqual(len(body["closed_incidents"]), 3)
            self.assertEqual(body["total_incidents"], 25)
            self.assertEqual(body["closed_incidents_count"], 3)
            self.assertEqual(body["status_counts"]["open"], 25)
            self.assertEqual(body["status_counts"]["closed"], 3)
            self.assertEqual(body["pagination"]["active_page"], 2)
            self.assertEqual(body["pagination"]["active_total"], 25)
            self.assertEqual(body["pagination"]["active_pages"], 3)
            self.assertEqual(body["pagination"]["closed_total"], 3)

    def test_auth_login_and_protected_endpoints_when_required(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\auth_required.db"
            client = TestClient(create_app(db_path, require_auth=True))

            status = client.get("/api/auth/status")
            self.assertEqual(status.status_code, 200)
            self.assertEqual(status.json(), {"auth_enabled": True, "authenticated": False, "username": None})

            self.assertEqual(client.get("/api/overview").status_code, 401)
            self.assertEqual(client.get("/api/detection-rules").status_code, 401)

            bad_login = client.post("/api/auth/login", json={"username": "analyst", "password": "wrong"})
            self.assertEqual(bad_login.status_code, 401)

            good_login = client.post("/api/auth/login", json={"username": "analyst", "password": "socadmin123"})
            self.assertEqual(good_login.status_code, 200)
            self.assertTrue(good_login.json()["authenticated"])
            self.assertEqual(good_login.json()["username"], "analyst")

            self.assertEqual(client.get("/api/overview").status_code, 200)
            self.assertEqual(client.get("/api/detection-rules").status_code, 200)

            logout = client.post("/api/auth/logout")
            self.assertEqual(logout.status_code, 200)
            self.assertFalse(logout.json()["authenticated"])
            self.assertEqual(client.get("/api/overview").status_code, 401)


if __name__ == "__main__":
    unittest.main()
