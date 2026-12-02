import tempfile
import unittest
from datetime import datetime, timezone

from backend.baseline import BaselineEngine, BaselineRule, BaselineRuleStore
from backend.correlation import CorrelationEngine, CorrelationSignal, IncidentStore
from backend.detection import DetectionEngine, DetectionRule, DetectionRuleStore, RuleCondition
from backend.normalization import normalize_event
from backend.scoring import RiskScoringEngine, ScoreStore
from backend.storage.pipeline import PipelineStore
from backend.storage.sqlite_store import SQLiteEventStore
from backend.threat_intel import ThreatIntelDispatcher
from backend.threat_intel.mock import MockProvider
from backend.utils.ioc_extractor import extract_iocs


class TestIntegrationFlows(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = f"{self.temp_dir.name}\\integration.db"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_integration_normalization_to_sqlite(self):
        """Integration 1: Collector raw events -> normalizer -> SQLite event store."""
        store = SQLiteEventStore(self.db_path)
        raw = {
            "record_number": 100,
            "timestamp": "2026-09-28T10:00:00Z",
            "channel": "Security",
            "source_name": "Microsoft-Windows-Security-Auditing",
            "event_id": 4624,
            "action": "login_success",
            "status": "success",
            "username": "student",
            "source_ip": "192.168.1.50",
            "computer_name": "LAB-PC",
        }
        normalized = normalize_event(raw)
        row_id = store.store_event(normalized)
        self.assertIsInstance(row_id, int)

        recent = store.get_recent_events(limit=5)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["username"], "student")
        self.assertEqual(recent[0]["action"], "login_success")

    def test_integration_rules_store_and_evaluation(self):
        """Integration 2: DetectionRuleStore persistence -> DetectionEngine evaluation."""
        store = DetectionRuleStore(self.db_path)
        rule = store.create(
            DetectionRule(
                name="Integration Test Rule",
                event_type="Process",
                conditions=[RuleCondition("process_name", "contains", "cmd.exe")],
                severity="medium",
            )
        )
        saved = store.get(rule.rule_id)
        self.assertIsNotNone(saved)

        events = [{"event_id": "e1", "timestamp": "2026-09-28T10:00:00Z", "process_name": "cmd.exe"}]
        alerts = DetectionEngine().evaluate_rules([saved], events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_name, "Integration Test Rule")

    def test_integration_baseline_store_and_deviation(self):
        """Integration 3: BaselineRuleStore persistence -> BaselineEngine deviation."""
        store = BaselineRuleStore(self.db_path)
        baseline = store.create(
            BaselineRule(
                name="Integration Baseline",
                baseline_type="failed_login_count",
                normal_max=1,
                alert_threshold=2,
            )
        )
        events = [
            {"event_id": "e1", "timestamp": "2026-09-28T10:00:00Z", "action": "login_failed"},
            {"event_id": "e2", "timestamp": "2026-09-28T10:01:00Z", "action": "login_failed"},
            {"event_id": "e3", "timestamp": "2026-09-28T10:02:00Z", "action": "login_failed"},
        ]
        deviations = BaselineEngine().evaluate_rules([baseline], events)
        self.assertEqual(len(deviations), 1)
        self.assertEqual(deviations[0].actual_value, 3.0)

    def test_integration_incident_and_scoring_store(self):
        """Integration 4: CorrelationEngine -> IncidentStore -> RiskScoringEngine -> ScoreStore."""
        inc_store = IncidentStore(self.db_path)
        score_store = ScoreStore(self.db_path)

        signal = CorrelationSignal(
            signal_type="detection",
            severity="high",
            title="Suspicious Signal",
            evaluated_at=datetime.now(timezone.utc).isoformat(),
            matched_event_ids=["e1"],
            raw={},
        )
        events = [{"event_id": "e1", "timestamp": datetime.now(timezone.utc).isoformat(), "action": "login_failed"}]
        incidents = CorrelationEngine().correlate([signal], events)
        self.assertEqual(len(incidents), 1)

        inc_id = inc_store.save(incidents[0])
        scored = RiskScoringEngine().score_incident(incidents[0], incident_id=inc_id)
        score_store.save(inc_id, scored)

        loaded_score = score_store.get(inc_id)
        self.assertIsNotNone(loaded_score)
        self.assertEqual(loaded_score["incident_id"], inc_id)
        self.assertGreater(loaded_score["risk_score"], 0)

    def test_integration_ioc_extraction_and_threat_intel(self):
        """Integration 5: Incident timeline -> extract_iocs -> ThreatIntelDispatcher."""
        timeline = [
            {"source_ip": "203.0.113.10", "domain": "malicious.test", "file_hash": "a" * 32},
            {"source_ip": "127.0.0.1"},
        ]
        iocs = extract_iocs(timeline)
        dispatcher = ThreatIntelDispatcher(providers=[MockProvider()])
        results = dispatcher.enrich_iocs(iocs)

        self.assertGreaterEqual(len(results), 1)
        self.assertTrue(all(r.malicious for r in results))

    def test_integration_human_approval_lifecycle(self):
        """Integration 6: PipelineStore report & human decision workflow."""
        store = PipelineStore(self.db_path)
        store.save_report(
            incident_id=99,
            report={
                "summary": "AI Summary",
                "risk_assessment": "Critical",
                "recommended_actions": ["Block IP", "Reset User"],
                "mitigation_plan": "Plan A",
                "is_mock": True,
            },
            threat_intel=[],
            iocs={},
        )
        approvals = store.get_approvals(99)
        self.assertEqual(len(approvals), 2)
        self.assertEqual(approvals[0]["status"], "pending")

        store.record_decision(99, 0, "approved", notes="Blocked on border gateway")
        updated = store.get_approvals(99)
        self.assertEqual(updated[0]["status"], "approved")
        self.assertEqual(updated[0]["notes"], "Blocked on border gateway")


if __name__ == "__main__":
    unittest.main()
