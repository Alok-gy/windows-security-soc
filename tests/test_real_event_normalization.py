import unittest

from backend.normalization.normalizer import normalize_event


class TestRealWindowsEventNormalization(unittest.TestCase):
    def test_failed_logon_event_becomes_detection_signal(self):
        event = normalize_event(
            {
                "record_number": 101,
                "timestamp": "2026-11-06T18:00:00+00:00",
                "channel": "Security",
                "event_id": 4625,
                "computer_name": "LAB-PC",
                "strings": ["x", "x", "x", "x", "x", "alice"] + ["x"] * 13 + ["10.0.0.5"],
            }
        )

        self.assertEqual(event["event_id"], "LAB-PC:Security:101")
        self.assertEqual(event["event_type"], "Authentication")
        self.assertEqual(event["action"], "login_failed")
        self.assertEqual(event["status"], "failed")
        self.assertEqual(event["username"], "alice")
        self.assertEqual(event["source_ip"], "10.0.0.5")
        self.assertEqual(event["metadata"]["windows_event_id"], 4625)

    def test_process_creation_event_extracts_process_name(self):
        strings = ["x", "alice", "x", "x", "x", r"C:\\Windows\\System32\\powershell.exe"]
        event = normalize_event(
            {
                "record_number": 202,
                "timestamp": "2026-11-06T18:00:00+00:00",
                "channel": "Security",
                "event_id": 4688,
                "computer_name": "LAB-PC",
                "strings": strings,
            }
        )

        self.assertEqual(event["event_type"], "Process")
        self.assertEqual(event["action"], "process_created")
        self.assertEqual(event["process_name"], r"C:\\Windows\\System32\\powershell.exe")

    def test_demo_eventcreate_and_generic_windows_events_normalize_fields(self):
        demo_ip_event = normalize_event(
            {
                "record_number": 41889,
                "timestamp": "2026-12-05T18:14:30+00:00",
                "channel": "Application",
                "source_name": "EventCreate",
                "event_id": 902,
                "event_type": 1,
                "computer_name": "ALOK",
                "strings": ["SOC Demo: Simulated multiple failed login attempts from malicious IP 185.220.101.40"],
            }
        )
        self.assertEqual(demo_ip_event["action"], "login_failed")
        self.assertEqual(demo_ip_event["status"], "failed")
        self.assertEqual(demo_ip_event["source_ip"], "185.220.101.40")

        generic_win = normalize_event(
            {
                "record_number": 500,
                "timestamp": "2026-12-05T18:00:00+00:00",
                "channel": "Application",
                "source_name": "SecurityCenter",
                "event_id": 15,
                "event_type": 4,
                "computer_name": "ALOK",
                "strings": ["Windows Defender", "SECURITY_PRODUCT_STATE_ON"],
            }
        )
        self.assertEqual(generic_win["action"], "SecurityCenter (#15)")
        self.assertEqual(generic_win["status"], "info")


if __name__ == "__main__":
    unittest.main()
