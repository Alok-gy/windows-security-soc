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


if __name__ == "__main__":
    unittest.main()
