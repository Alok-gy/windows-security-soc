import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from backend.collector.simulator import generate_scenario
from backend.detection import DetectionEngine, DetectionRule, DetectionRuleStore, RuleCondition


class TestDetectionEngine(unittest.TestCase):
    def test_failed_login_count_rule_triggers(self):
        events = generate_scenario("failed_logins")
        rule = DetectionRule(
            name="Multiple Failed Logins",
            event_type="Authentication",
            conditions=[RuleCondition("failed_login_count", "greater_than", 4)],
            time_window_minutes=10,
            severity="high",
        )
        alert = DetectionEngine().evaluate(rule, events)
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, "high")
        self.assertEqual(len(alert.matched_event_ids), 5)

    def test_threshold_rule_does_not_trigger_when_count_is_equal(self):
        events = generate_scenario("failed_logins")[:5]
        rule = DetectionRule(
            name="Too Many Failed Logins",
            conditions=[RuleCondition("failed_login_count", "greater_than", 5)],
        )
        self.assertIsNone(DetectionEngine().evaluate(rule, events))

    def test_process_contains_rule_triggers(self):
        rule = DetectionRule(
            name="PowerShell Process",
            event_type="Process",
            conditions=[RuleCondition("process_name", "contains", "powerShell")],
        )
        events = generate_scenario("suspicious_process")
        alert = DetectionEngine().evaluate(rule, events)
        self.assertIsNotNone(alert)
        self.assertEqual(alert.matched_event_ids, [events[-1]["event_id"]])

    def test_and_rule_requires_both_conditions(self):
        rule = DetectionRule(
            name="Possible Account Compromise",
            event_type="Authentication",
            logic="AND",
            conditions=[
                RuleCondition("failed_login_count", "greater_than", 4),
                RuleCondition("action", "equal_to", "login_success"),
            ],
        )
        self.assertIsNotNone(DetectionEngine().evaluate(rule, generate_scenario("login_then_success")))
        self.assertIsNone(DetectionEngine().evaluate(rule, generate_scenario("failed_logins")))

    def test_or_rule_triggers_when_one_condition_matches(self):
        rule = DetectionRule(
            name="Suspicious Activity",
            logic="OR",
            conditions=[
                RuleCondition("process_name", "contains", "powershell"),
                RuleCondition("source_ip", "equal_to", "192.0.2.1"),
            ],
        )
        self.assertIsNotNone(DetectionEngine().evaluate(rule, generate_scenario("suspicious_process")))

    def test_old_event_outside_window_is_ignored(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        events = [{
            "event_id": "old-1",
            "timestamp": (now - timedelta(minutes=20)).isoformat(),
            "event_type": "Authentication",
            "action": "login_failed",
        }]
        rule = DetectionRule(
            name="Recent Failure",
            conditions=[RuleCondition("failed_login_count", "greater_than", 0)],
            time_window_minutes=10,
        )
        self.assertIsNone(DetectionEngine().evaluate(rule, events, now=now))


class TestDetectionRuleStore(unittest.TestCase):
    def test_rule_round_trip_update_and_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DetectionRuleStore(f"{directory}\\rules.db")
            rule = DetectionRule(
                name="PowerShell Rule",
                event_type="Process",
                conditions=[RuleCondition("process_name", "contains", "powershell")],
                severity="medium",
            )
            created = store.create(rule)
            self.assertIsNotNone(created.rule_id)
            loaded = store.get(created.rule_id)
            self.assertEqual(loaded.to_dict(), created.to_dict())

            updated = DetectionRule(
                name="Updated PowerShell Rule",
                event_type="Process",
                conditions=[RuleCondition("process_name", "starts_with", "power")],
                severity="high",
            )
            self.assertEqual(store.update(created.rule_id, updated).severity, "high")
            self.assertEqual(len(store.list()), 1)
            self.assertTrue(store.delete(created.rule_id))
            self.assertEqual(store.list(), [])


if __name__ == "__main__":
    unittest.main()
