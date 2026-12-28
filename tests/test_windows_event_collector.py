import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from backend.collector import windows_event_collector as module
from backend.collector.simulator import generate_scenario


class TestWindowsEventCollector(unittest.TestCase):
    def test_config_rejects_empty_channels(self):
        with self.assertRaises(ValueError):
            module.CollectorConfig(channels=())

    def test_event_id_removes_windows_qualifier_bits(self):
        self.assertEqual(module._event_id(0x4000002A), 42)

    def test_record_is_json_friendly(self):
        event = SimpleNamespace(
            RecordNumber=7,
            TimeGenerated=datetime(2026, 9, 28, tzinfo=timezone.utc),
            SourceName="Microsoft-Windows-Security-Auditing",
            EventID=4624,
            EventType=4,
            EventCategory=12544,
            ComputerName="LAB-PC",
            Sid=None,
            StringInserts=["student"],
            Data=b"abc",
        )
        record = module.WindowsEventCollector()._record_to_dict(event, "Security")
        self.assertEqual(record["event_id"], 4624)
        self.assertEqual(record["data"], "616263")
        self.assertEqual(record["channel"], "Security")

    def test_collect_once_reads_each_configured_channel(self):
        class FakeApi:
            EVENTLOG_SEQUENTIAL_READ = 1
            EVENTLOG_FORWARDS_READ = 2

            def __init__(self):
                self.read = False

            def OpenEventLog(self, computer, channel):
                return channel

            def ReadEventLog(self, handle, flags, offset, count):
                if self.read:
                    return []
                self.read = True
                return [SimpleNamespace(RecordNumber=1, EventID=1, StringInserts=[], Data=b"")]

            def CloseEventLog(self, handle):
                self.read = False

        fake_api = FakeApi()
        module.win32evtlog = fake_api
        records = module.WindowsEventCollector(module.CollectorConfig(channels=("System", "Application"))).collect_once()
        self.assertEqual([record["channel"] for record in records], ["System", "Application"])

    def test_collect_since_skips_seen_record_numbers(self):
        class FakeApi:
            EVENTLOG_SEQUENTIAL_READ = 1
            EVENTLOG_FORWARDS_READ = 2
            EVENTLOG_BACKWARDS_READ = 4

            def __init__(self):
                self.read_count = 0

            def OpenEventLog(self, computer, channel):
                return channel

            def ReadEventLog(self, handle, flags, offset, count):
                self.read_count += 1
                if self.read_count > 1:
                    return []
                return [
                    SimpleNamespace(RecordNumber=12, EventID=12, StringInserts=[], Data=b""),
                    SimpleNamespace(RecordNumber=11, EventID=11, StringInserts=[], Data=b""),
                    SimpleNamespace(RecordNumber=10, EventID=10, StringInserts=[], Data=b""),
                ]

            def CloseEventLog(self, handle):
                pass

        module.win32evtlog = FakeApi()
        collector = module.WindowsEventCollector(module.CollectorConfig(channels=("Security",), records_per_channel=5))
        records, cursors = collector.collect_since({"Security": 10})
        self.assertEqual([record["record_number"] for record in records], [11, 12])
        self.assertEqual(cursors["Security"], 12)

    def test_simulator_is_safe_and_deterministic_in_shape(self):
        events = generate_scenario("suspicious_process")
        self.assertEqual(len(events), 7)
        self.assertEqual(events[-1]["process_name"], "powershell.exe")
        self.assertTrue(all(event["channel"] == "Synthetic" for event in events))

    def test_check_channel_access_flags_permission_error_as_requires_admin(self):
        class FakeApi:
            def OpenEventLog(self, computer, channel):
                if channel == "Security":
                    raise PermissionError("Access is denied")
                return channel

            def CloseEventLog(self, handle):
                pass

        original = module.win32evtlog
        module.win32evtlog = FakeApi()
        try:
            report = module.WindowsEventCollector().check_channel_access(["System", "Security"])
        finally:
            module.win32evtlog = original

        self.assertTrue(report["System"]["accessible"])
        self.assertFalse(report["System"]["requires_admin"])
        self.assertFalse(report["Security"]["accessible"])
        self.assertTrue(report["Security"]["requires_admin"])

    def test_collect_since_emits_alert_on_channel_error(self):
        class FailingApi:
            EVENTLOG_SEQUENTIAL_READ = 1
            EVENTLOG_FORWARDS_READ = 2
            EVENTLOG_BACKWARDS_READ = 4

            def OpenEventLog(self, computer, channel):
                raise PermissionError("Access is denied")

        original = module.win32evtlog
        module.win32evtlog = FailingApi()
        try:
            records, cursors = module.WindowsEventCollector(
                module.CollectorConfig(channels=("Security",), records_per_channel=5)
            ).collect_since({"Security": 100})
        finally:
            module.win32evtlog = original

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["action"], "channel_access_error")
        self.assertEqual(records[0]["status"], "failed")
        self.assertEqual(cursors["Security"], 100)

    def test_collect_since_detects_cursor_reset_and_captures_new_events(self):
        class ResetApi:
            EVENTLOG_SEQUENTIAL_READ = 1
            EVENTLOG_FORWARDS_READ = 2
            EVENTLOG_BACKWARDS_READ = 4

            def __init__(self):
                self.read_count = 0

            def OpenEventLog(self, computer, channel):
                return channel

            def ReadEventLog(self, handle, flags, offset, count):
                self.read_count += 1
                if self.read_count > 1:
                    return []
                return [
                    SimpleNamespace(RecordNumber=2, EventID=4688, StringInserts=[], Data=b""),
                    SimpleNamespace(RecordNumber=1, EventID=1102, StringInserts=[], Data=b""),
                ]

            def CloseEventLog(self, handle):
                pass

        original = module.win32evtlog
        module.win32evtlog = ResetApi()
        try:
            records, cursors = module.WindowsEventCollector(
                module.CollectorConfig(channels=("Security",), records_per_channel=5)
            ).collect_since({"Security": 500})
        finally:
            module.win32evtlog = original

        self.assertEqual(records[0]["action"], "log_cursor_reset")
        self.assertEqual(records[0]["status"], "warning")
        self.assertIsNone(records[0]["event_id"])
        self.assertEqual([r["record_number"] for r in records[1:]], [1, 2])
        self.assertEqual(cursors["Security"], 2)

    def test_collect_since_detects_empty_cleared_log_without_repeating(self):
        class EmptyApi:
            EVENTLOG_SEQUENTIAL_READ = 1
            EVENTLOG_FORWARDS_READ = 2
            EVENTLOG_BACKWARDS_READ = 4

            def OpenEventLog(self, computer, channel):
                return channel

            def ReadEventLog(self, handle, flags, offset, count):
                return []

            def CloseEventLog(self, handle):
                pass

        original = module.win32evtlog
        module.win32evtlog = EmptyApi()
        try:
            collector = module.WindowsEventCollector(
                module.CollectorConfig(channels=("Security",), records_per_channel=5)
            )
            records1, cursors1 = collector.collect_since({"Security": 500})
            records2, cursors2 = collector.collect_since(cursors1)
        finally:
            module.win32evtlog = original

        self.assertEqual(len(records1), 1)
        self.assertEqual(records1[0]["action"], "log_cursor_reset")
        self.assertEqual(records1[0]["status"], "warning")
        self.assertIsNone(records1[0]["event_id"])
        self.assertEqual(cursors1["Security"], 0)
        self.assertEqual(records2, [])
        self.assertEqual(cursors2["Security"], 0)

    def test_collect_since_catches_up_burst_and_flags_gap_at_limit(self):
        class BurstApi:
            EVENTLOG_SEQUENTIAL_READ = 1
            EVENTLOG_FORWARDS_READ = 2
            EVENTLOG_BACKWARDS_READ = 4

            def __init__(self, total_records):
                self.remaining = list(range(total_records, 0, -1))

            def OpenEventLog(self, computer, channel):
                return channel

            def ReadEventLog(self, handle, flags, offset, count):
                if not self.remaining:
                    return []
                chunk = self.remaining[:4]
                self.remaining = self.remaining[4:]
                return [SimpleNamespace(RecordNumber=n, EventID=4625, StringInserts=[], Data=b"") for n in chunk]

            def CloseEventLog(self, handle):
                pass

        original = module.win32evtlog
        try:
            # Burst of 12 new records > records_per_channel=3, within max_catchup_records=20 -> all caught up
            module.win32evtlog = BurstApi(20)
            collector = module.WindowsEventCollector(
                module.CollectorConfig(channels=("Security",), records_per_channel=3, max_catchup_records=20)
            )
            recs, curs = collector.collect_since({"Security": 8})
            self.assertEqual([r["record_number"] for r in recs], list(range(9, 21)))
            self.assertEqual(curs["Security"], 20)

            # Burst larger than max_catchup_records=5 -> emits event_gap_detected warning
            module.win32evtlog = BurstApi(25)
            limited = module.WindowsEventCollector(
                module.CollectorConfig(channels=("Security",), records_per_channel=2, max_catchup_records=5)
            )
            recs2, _ = limited.collect_since({"Security": 1})
            gap_events = [r for r in recs2 if r.get("action") == "event_gap_detected"]
            self.assertEqual(len(gap_events), 1)
            self.assertEqual(gap_events[0]["status"], "warning")
            self.assertEqual(gap_events[0]["expected_from_record"], 2)
            self.assertEqual(gap_events[0]["oldest_read_record"], 21)
        finally:
            module.win32evtlog = original


if __name__ == "__main__":
    unittest.main()
