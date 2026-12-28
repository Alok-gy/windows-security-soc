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

    def test_log_clear_and_audit_policy_events_normalize_and_map_mitre(self):
        from backend.mitre.attack_mapper import map_incident_to_mitre
        from backend.storage.pipeline import PipelineOrchestrator
        import tempfile

        cleared = normalize_event(
            {
                "record_number": 1,
                "timestamp": "2026-12-27T18:00:00+00:00",
                "channel": "System",
                "event_id": 104,
                "computer_name": "LAB-PC",
                "strings": ["admin", "LAB", "System"],
            }
        )
        self.assertEqual(cleared["action"], "log_cleared")
        self.assertEqual(cleared["event_type"], "System")

        policy = normalize_event(
            {
                "record_number": 2,
                "timestamp": "2026-12-27T18:00:05+00:00",
                "channel": "Security",
                "event_id": 4719,
                "computer_name": "LAB-PC",
                "strings": ["x", "admin"],
            }
        )
        self.assertEqual(policy["action"], "audit_policy_changed")
        self.assertEqual(policy["event_type"], "Security")

        mitre_clear = map_incident_to_mitre(
            {"title": "Event Log Cleared / Tampering", "timeline": [cleared]}
        )
        self.assertIn("T1070.001", [t["id"] for t in mitre_clear])

        mitre_policy = map_incident_to_mitre(
            {"title": "Audit Policy or Telemetry Failure", "timeline": [policy]}
        )
        self.assertIn("T1562.002", [t["id"] for t in mitre_policy])

        with tempfile.TemporaryDirectory() as temp_dir:
            orch = PipelineOrchestrator(db_path=f"{temp_dir}\\tamper.db")
            res = orch.process_raw_events(
                [
                    {
                        "record_number": 1,
                        "timestamp": "2026-12-27T18:00:00+00:00",
                        "channel": "Security",
                        "event_id": 1102,
                        "computer_name": "LAB-PC",
                        "strings": ["x", "admin"],
                    }
                ],
                include_history=False,
            )
            self.assertGreaterEqual(res["alerts_count"], 1)
            self.assertGreaterEqual(res["incidents_count"], 1)


if __name__ == "__main__":
    unittest.main()
