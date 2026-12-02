import tempfile
import unittest

from backend.baseline.models import BaselineRule
from backend.detection.models import DetectionRule, RuleCondition
from backend.storage.pipeline import PipelineOrchestrator


class TestPipelineOrchestrator(unittest.TestCase):
    def test_full_pipeline_with_simulation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\test_pipeline.db"
            orchestrator = PipelineOrchestrator(db_path=db_path)

            # 1. Seed a detection rule
            orchestrator.detection_store.create(
                DetectionRule(
                    name="Multiple Failed Logins",
                    event_type="Authentication",
                    conditions=[RuleCondition("failed_login_count", "greater_than", 3)],
                    severity="high",
                    time_window_minutes=15,
                )
            )

            # 2. Seed a baseline rule
            orchestrator.baseline_store.create(
                BaselineRule(
                    name="Failed Login Normal Range",
                    baseline_type="failed_login_count",
                    normal_min=0,
                    normal_max=2,
                    alert_threshold=3,
                    severity="medium",
                    window_minutes=15,
                )
            )

            # 3. Run a simulation scenario
            res = orchestrator.run_simulation("failed_logins")

            self.assertEqual(res["processed_events_count"], 5)
            self.assertGreaterEqual(res["alerts_count"], 1)
            self.assertGreaterEqual(res["deviations_count"], 1)
            self.assertGreaterEqual(res["incidents_count"], 1)

            incident_item = res["incidents"][0]
            self.assertIn("incident", incident_item)
            self.assertIn("risk", incident_item)
            self.assertIn("ai_report", incident_item)
            self.assertIn("threat_intel", incident_item)
            self.assertEqual(len(incident_item["ai_report"]["investigation_steps"]), 5)
            self.assertIn("threat_intel_analysis", incident_item["ai_report"])

            # 4. Check dashboard summary
            summary = orchestrator.get_dashboard_summary()
            self.assertGreaterEqual(summary["total_events"], 5)
            self.assertGreaterEqual(summary["total_incidents"], 1)
            self.assertEqual(len(summary["incidents"]), 1)
            self.assertEqual(summary["incidents"][0]["classification"], "pending")
            self.assertEqual(len(summary["incidents"][0]["report"]["investigation_steps"]), 5)

    def test_deleted_rules_are_not_reseeded_on_subsequent_runs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\test_no_reseed.db"
            orchestrator = PipelineOrchestrator(db_path=db_path)
            orchestrator.run_simulation("failed_logins")
            for rule in orchestrator.detection_store.list():
                orchestrator.detection_store.delete(rule.rule_id)
            self.assertEqual(orchestrator.detection_store.list(), [])

            orchestrator.run_simulation("failed_logins")
            self.assertEqual(orchestrator.detection_store.list(), [])


if __name__ == "__main__":
    unittest.main()
