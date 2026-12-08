import tempfile
import unittest

from backend.baseline.models import BaselineRule
from backend.detection.models import DetectionRule, RuleCondition
from backend.storage.pipeline import PipelineOrchestrator
from backend.threat_intel import ThreatIntelDispatcher
from backend.threat_intel.mock import MockProvider


class TestEndToEndScenarios(unittest.TestCase):
    """End-to-end scenario validations matching college presentation criteria."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = f"{self.temp_dir.name}\\e2e.db"
        self.orchestrator = PipelineOrchestrator(
            db_path=self.db_path,
            threat_intel_dispatcher=ThreatIntelDispatcher(providers=[MockProvider()]),
        )

        # Baseline: Failed logins normal range 0-2, alert > 4
        self.orchestrator.baseline_store.create(
            BaselineRule(
                name="Normal Failed Logins",
                baseline_type="failed_login_count",
                event_type="Authentication",
                normal_min=0,
                normal_max=2,
                alert_threshold=4,
                severity="medium",
                window_minutes=20,
            )
        )

        # Rule 1: Brute force login rule
        self.orchestrator.detection_store.create(
            DetectionRule(
                name="Brute Force Detection",
                event_type="Authentication",
                conditions=[RuleCondition("failed_login_count", "greater_than", 4)],
                severity="high",
                time_window_minutes=20,
            )
        )

        # Rule 2: Account compromise (brute force + success)
        self.orchestrator.detection_store.create(
            DetectionRule(
                name="Account Compromise",
                event_type="Authentication",
                logic="AND",
                conditions=[
                    RuleCondition("failed_login_count", "greater_than", 3),
                    RuleCondition("action", "equal_to", "login_success"),
                ],
                severity="critical",
                time_window_minutes=20,
            )
        )

        # Rule 3: Suspicious process rule
        self.orchestrator.detection_store.create(
            DetectionRule(
                name="PowerShell Execution Rule",
                event_type="Process",
                conditions=[RuleCondition("process_name", "contains", "powershell")],
                severity="high",
                time_window_minutes=20,
            )
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_e2e_scenario_1_failed_logins(self):
        """Scenario 1: 5 failed logins triggers detection and baseline deviation."""
        result = self.orchestrator.run_simulation("failed_logins")

        self.assertEqual(result["processed_events_count"], 5)
        self.assertGreaterEqual(result["alerts_count"], 1)
        self.assertGreaterEqual(result["deviations_count"], 1)
        self.assertGreaterEqual(result["incidents_count"], 1)

        # Find the login incident
        login_inc = next((inc for inc in result["incidents"] if "Brute Force Detection" in [s["title"] for s in inc["incident"]["signals"]]), None)
        self.assertIsNotNone(login_inc)
        self.assertIn("risk", login_inc)
        self.assertIn("ai_report", login_inc)

    def test_e2e_scenario_2_login_then_success(self):
        """Scenario 2: Failed logins followed by successful login -> Account Compromise."""
        result = self.orchestrator.run_simulation("login_then_success", randomize_severity=False)

        self.assertEqual(result["processed_events_count"], 6)
        self.assertGreaterEqual(result["incidents_count"], 1)

        comp_inc = next((inc for inc in result["incidents"] if "Account Compromise" in [s["title"] for s in inc["incident"]["signals"]]), None)
        self.assertIsNotNone(comp_inc)
        self.assertEqual(comp_inc["incident"]["severity"], "critical")

    def test_e2e_scenario_3_suspicious_process(self):
        """Scenario 3: Failed logins + success + powershell.exe execution."""
        result = self.orchestrator.run_simulation("suspicious_process")

        self.assertEqual(result["processed_events_count"], 7)
        self.assertGreaterEqual(result["alerts_count"], 2)

        # Verify PowerShell incident exists
        ps_inc = next((inc for inc in result["incidents"] if "PowerShell Execution Rule" in [s["title"] for s in inc["incident"]["signals"]]), None)
        self.assertIsNotNone(ps_inc)
        ps_actions = [t["action"] for t in ps_inc["incident"]["timeline"]]
        self.assertIn("process_created", ps_actions)

    def test_e2e_scenario_4_malicious_ip_threat_intel(self):
        """Scenario 4: Threat Intelligence flags malicious network indicator."""
        result = self.orchestrator.run_simulation("malicious_ip")

        self.assertEqual(result["processed_events_count"], 8)
        # Check all TI findings across all generated incidents
        all_ti = []
        for inc in result["incidents"]:
            all_ti.extend(inc["threat_intel"])

        self.assertTrue(any(item["malicious"] is True and item["indicator"].startswith("185.220.101.") for item in all_ti))
        stored_titles = [item.title for item in self.orchestrator.incident_store.list(limit=10)]
        self.assertIn("Malicious IP Attack", stored_titles)


if __name__ == "__main__":
    unittest.main()
