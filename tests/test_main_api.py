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


if __name__ == "__main__":
    unittest.main()
