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

    def test_seeded_scenarios_create_single_incident(self):
        from backend.storage.demo_rules import seed_default_rules
        from backend.threat_intel import ThreatIntelDispatcher
        from backend.threat_intel.mock import MockProvider

        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\test_single_incident.db"
            orchestrator = PipelineOrchestrator(
                db_path=db_path,
                threat_intel_dispatcher=ThreatIntelDispatcher(providers=[MockProvider()]),
            )
            seed_default_rules(orchestrator)
            orchestrator.report_store.set_meta("default_rules_seeded", "1")

            for scenario, source_ip in [
                ("malicious_ip", "185.220.101.34"),
                ("suspicious_process", "216.58.206.14"),
                ("ransomware", "1.1.1.1"),
            ]:
                res = orchestrator.run_simulation(scenario, source_ip=source_ip)
                self.assertEqual(res["incidents_count"], 1, f"{scenario} produced {res['incidents_count']} incidents")

    def test_seeded_scenarios_preserve_low_medium_high_critical_severities(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from backend.storage.demo_rules import seed_default_rules
        from backend.threat_intel import ThreatIntelDispatcher
        from backend.threat_intel.mock import MockProvider

        fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        expected = {
            "failed_logins": "low",
            "network_scan": "low",
            "suspicious_process": "medium",
            "file_access": "medium",
            "login_then_success": "high",
            "privilege_escalation": "high",
            "malicious_ip": "critical",
            "data_exfiltration": "critical",
            "ransomware": "critical",
        }
        class _FixedDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is not None else fixed_now.replace(tzinfo=None)

        with (
            tempfile.TemporaryDirectory() as temp_dir,
            patch("backend.collector.simulator.datetime", _FixedDatetime),
            patch("backend.correlation.correlation_engine.datetime", _FixedDatetime),
        ):
            for scenario, expected_sev in expected.items():
                orchestrator = PipelineOrchestrator(
                    db_path=f"{temp_dir}\\{scenario}.db",
                    threat_intel_dispatcher=ThreatIntelDispatcher(providers=[MockProvider()]),
                )
                seed_default_rules(orchestrator)
                orchestrator.report_store.set_meta("default_rules_seeded", "1")
                res = orchestrator.run_simulation(scenario, randomize_severity=False)
                self.assertEqual(res["incidents_count"], 1, f"{scenario} count")
                self.assertEqual(res["incidents"][0]["severity"], expected_sev, f"{scenario} severity")

    def test_all_attacks_randomize_severity_and_risk_by_severity(self):
        from backend.scoring.scoring_engine import SEVERITY_RISK_BANDS
        from backend.storage.demo_rules import seed_default_rules
        from backend.threat_intel import ThreatIntelDispatcher
        from backend.threat_intel.mock import MockProvider

        scenarios = (
            "failed_logins",
            "network_scan",
            "suspicious_process",
            "file_access",
            "login_then_success",
            "privilege_escalation",
            "malicious_ip",
            "data_exfiltration",
            "ransomware",
        )
        seen_severities = set()
        with tempfile.TemporaryDirectory() as temp_dir:
            orchestrator = PipelineOrchestrator(
                db_path=f"{temp_dir}\\random_attacks.db",
                threat_intel_dispatcher=ThreatIntelDispatcher(providers=[MockProvider()]),
            )
            seed_default_rules(orchestrator)
            orchestrator.report_store.set_meta("default_rules_seeded", "1")

            for _ in range(2):
                for scenario in scenarios:
                    res = orchestrator.run_simulation(scenario, randomize_severity=True)
                    self.assertGreaterEqual(res["incidents_count"], 1)
                    for inc in res["incidents"]:
                        sev = inc["severity"]
                        self.assertIn(sev, SEVERITY_RISK_BANDS)
                        seen_severities.add(sev)
                        low_b, high_b = SEVERITY_RISK_BANDS[sev]
                        self.assertEqual(inc["risk"]["level"], sev)
                        self.assertGreaterEqual(inc["risk"]["score"], low_b)
                        self.assertLessEqual(inc["risk"]["score"], high_b)

            mixed = orchestrator.run_mixed_simulation(count=6, randomize_severity=True)
            self.assertGreaterEqual(mixed["incidents_count"], 1)
            for inc in mixed["incidents"]:
                sev = inc["severity"]
                self.assertIn(sev, SEVERITY_RISK_BANDS)
                low_b, high_b = SEVERITY_RISK_BANDS[sev]
                self.assertEqual(inc["risk"]["level"], sev)
                self.assertGreaterEqual(inc["risk"]["score"], low_b)
                self.assertLessEqual(inc["risk"]["score"], high_b)

            summary = orchestrator.get_dashboard_summary(incident_limit=30)
            for item in summary["incidents"]:
                sev = item["severity"]
                low_b, high_b = SEVERITY_RISK_BANDS[sev]
                self.assertEqual(item["risk"]["risk_level"], sev)
                self.assertGreaterEqual(item["risk"]["risk_score"], low_b)
                self.assertLessEqual(item["risk"]["risk_score"], high_b)

        self.assertGreaterEqual(len(seen_severities), 2)

    def test_not_flagged_ip_never_escalates_to_critical_risk(self):
        from backend.storage.demo_rules import seed_default_rules
        from backend.threat_intel import ThreatIntelDispatcher
        from backend.threat_intel.mock import MockProvider

        with tempfile.TemporaryDirectory() as temp_dir:
            orchestrator = PipelineOrchestrator(
                db_path=f"{temp_dir}\\not_flagged_ip.db",
                threat_intel_dispatcher=ThreatIntelDispatcher(providers=[MockProvider()]),
            )
            seed_default_rules(orchestrator)
            orchestrator.report_store.set_meta("default_rules_seeded", "1")

            for randomize in (True, False):
                res = orchestrator.run_simulation(
                    "malicious_ip",
                    source_ip="8.8.8.8",
                    randomize_severity=randomize,
                )
                self.assertEqual(res["incidents_count"], 1)
                inc = res["incidents"][0]
                self.assertEqual(inc["severity"], "low")
                self.assertEqual(inc["risk"]["level"], "low")
                self.assertLess(inc["risk"]["score"], 40.0)
                self.assertEqual(inc["title"], "Unflagged IP Activity Check")

            flagged_res = orchestrator.run_simulation(
                "malicious_ip",
                source_ip="185.220.101.34",
                randomize_severity=False,
            )
            self.assertEqual(flagged_res["incidents_count"], 1)
            self.assertEqual(flagged_res["incidents"][0]["severity"], "critical")
            self.assertEqual(flagged_res["incidents"][0]["risk"]["level"], "critical")


if __name__ == "__main__":
    unittest.main()
