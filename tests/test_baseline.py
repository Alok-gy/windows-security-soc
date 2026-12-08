import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from backend.baseline import BaselineEngine, BaselineRule, BaselineRuleStore


class TestBaselineEngine(unittest.TestCase):
    def test_failed_login_baseline_detects_deviation(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        events = [
            {
                "event_id": f"failed-{index}",
                "timestamp": (now - timedelta(minutes=index)).isoformat(),
                "event_type": "Authentication",
                "action": "login_failed",
                "username": "student",
            }
            for index in range(5)
        ]
        rule = BaselineRule(
            name="Normal Failed Logins",
            baseline_type="failed_login_count",
            event_type="Authentication",
            username="student",
            normal_min=0,
            normal_max=2,
            alert_threshold=5,
            window_minutes=10,
        )
        deviation = BaselineEngine().evaluate(rule, events, now=now)
        self.assertIsNotNone(deviation)
        self.assertEqual(deviation.actual_value, 5)
        self.assertEqual(len(deviation.matched_event_ids), 5)

    def test_process_baseline_stays_normal_below_maximum(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        events = [
            {
                "event_id": "process-1",
                "timestamp": now.isoformat(),
                "event_type": "Process",
                "action": "process_created",
                "process_name": "notepad.exe",
            }
        ]
        rule = BaselineRule(name="Normal Processes", baseline_type="process_count", normal_max=2)
        self.assertIsNone(BaselineEngine().evaluate(rule, events, now=now))

    def test_executable_activity_is_detected(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        events = [{
            "event_id": "file-1",
            "timestamp": now.isoformat(),
            "event_type": "System",
            "action": "file_created",
            "file_name": "payload.exe",
        }]
        rule = BaselineRule(
            name="No Executable Activity",
            baseline_type="executable_activity",
            normal_max=0,
            alert_threshold=0,
        )
        deviation = BaselineEngine().evaluate(rule, events, now=now)
        self.assertIsNotNone(deviation)
        self.assertEqual(deviation.matched_event_ids, ["file-1"])

    def test_login_outside_configured_hours_is_detected(self):
        event_time = datetime(2026, 9, 28, 23, 0, tzinfo=timezone.utc)
        events = [{
            "event_id": "late-login",
            "timestamp": event_time.isoformat(),
            "event_type": "Authentication",
            "action": "login_success",
        }]
        rule = BaselineRule(
            name="Working Hours Login",
            baseline_type="login_hours",
            event_type="Authentication",
            normal_max=0,
            alert_threshold=0,
            window_minutes=1440,
            start_time="08:00",
            end_time="20:00",
        )
        deviation = BaselineEngine().evaluate(rule, events, now=event_time)
        self.assertIsNotNone(deviation)
        self.assertEqual(deviation.actual_value, 1)

    def test_login_inside_configured_hours_is_normal(self):
        event_time = datetime(2026, 9, 28, 10, 0, tzinfo=timezone.utc)
        events = [{
            "event_id": "work-login",
            "timestamp": event_time.isoformat(),
            "event_type": "Authentication",
            "action": "login_success",
        }]
        rule = BaselineRule(
            name="Working Hours Login",
            baseline_type="login_hours",
            normal_max=0,
            alert_threshold=0,
            window_minutes=1440,
            start_time="08:00",
            end_time="20:00",
        )
        self.assertIsNone(BaselineEngine().evaluate(rule, events, now=event_time))

    def test_login_hours_without_out_of_hours_events_does_not_fire_with_normal_min(self):
        event_time = datetime(2026, 9, 28, 10, 0, tzinfo=timezone.utc)
        rule = BaselineRule(
            name="Standard Working Hours Logins",
            baseline_type="login_hours",
            event_type="Authentication",
            normal_min=8,
            normal_max=19,
            window_minutes=60,
            start_time="08:00",
            end_time="19:00",
        )
        self.assertIsNone(BaselineEngine().evaluate(rule, [], now=event_time))

    def test_event_count_baseline_ignores_routine_info_windows_logs(self):
        now = datetime(2026, 12, 6, 12, 30, tzinfo=timezone.utc)
        info_logs = [
            {
                "event_id": f"ALOK:System:{i}",
                "timestamp": now.isoformat(),
                "event_type": "System",
                "action": "Microsoft-Windows-TPM-WMI (#1041)",
                "status": "info",
            }
            for i in range(25)
        ]
        rule = BaselineRule(
            name="Normal Event Burst Volume",
            baseline_type="event_count",
            event_type="Any",
            normal_min=0,
            normal_max=5,
            alert_threshold=8,
            window_minutes=20,
        )
        self.assertIsNone(BaselineEngine().evaluate(rule, info_logs, now=now))

    def test_disabled_baseline_is_not_evaluated(self):
        rule = BaselineRule(name="Disabled", baseline_type="event_count", alert_threshold=0, enabled=False)
        self.assertIsNone(BaselineEngine().evaluate(rule, [{"event_id": "1"}]))


class TestBaselineRuleStore(unittest.TestCase):
    def test_rule_round_trip_update_and_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            store = BaselineRuleStore(f"{directory}\\baselines.db")
            created = store.create(BaselineRule(
                name="Failed Login Baseline",
                baseline_type="failed_login_count",
                normal_min=0,
                normal_max=2,
                alert_threshold=5,
            ))
            self.assertIsNotNone(created.baseline_id)
            loaded = store.get(created.baseline_id)
            self.assertEqual(loaded.to_dict(), created.to_dict())

            updated = BaselineRule(
                name="Updated Failed Login Baseline",
                baseline_type="failed_login_count",
                normal_min=0,
                normal_max=3,
                alert_threshold=6,
                severity="high",
            )
            self.assertEqual(store.update(created.baseline_id, updated).severity, "high")
            self.assertEqual(len(store.list()), 1)
            self.assertTrue(store.delete(created.baseline_id))
            self.assertEqual(store.list(), [])


if __name__ == "__main__":
    unittest.main()
