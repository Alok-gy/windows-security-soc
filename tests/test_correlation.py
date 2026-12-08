import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from backend.correlation import CorrelationEngine, CorrelationSignal, IncidentStore


class TestCorrelationEngine(unittest.TestCase):
    def test_correlates_signals_with_overlapping_event_ids(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        normalized_events = [
            {"event_id": "e1", "timestamp": (now - timedelta(minutes=2)).isoformat(), "username": "student", "hostname": "SIMULATED-PC"},
            {"event_id": "e2", "timestamp": (now - timedelta(minutes=1)).isoformat(), "username": "student", "hostname": "SIMULATED-PC"},
        ]

        s1 = CorrelationSignal(
            signal_type="detection",
            severity="high",
            title="Multiple failed logins",
            evaluated_at=(now - timedelta(minutes=2)).isoformat(),
            matched_event_ids=["e1", "e2"],
            raw={},
        )
        s2 = CorrelationSignal(
            signal_type="baseline",
            severity="medium",
            title="Failed-login baseline deviation",
            evaluated_at=(now - timedelta(minutes=1)).isoformat(),
            matched_event_ids=["e2"],
            raw={},
        )

        engine = CorrelationEngine()
        incidents = engine.correlate([s1, s2], normalized_events, now=now)
        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertEqual(incident.severity, "high")
        self.assertEqual({*incident.evidence_event_ids}, {"e1", "e2"})
        self.assertEqual(len(incident.signals), 2)
        self.assertGreaterEqual(len(incident.timeline), 2)

    def test_creates_separate_incident_without_overlap(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        normalized_events = [
            {"event_id": "e1", "timestamp": (now - timedelta(minutes=2)).isoformat()},
            {"event_id": "e2", "timestamp": (now - timedelta(minutes=1)).isoformat()},
        ]
        s1 = CorrelationSignal(
            signal_type="detection",
            severity="high",
            title="A",
            evaluated_at=(now - timedelta(minutes=2)).isoformat(),
            matched_event_ids=["e1"],
            raw={},
        )
        s2 = CorrelationSignal(
            signal_type="baseline",
            severity="medium",
            title="B",
            evaluated_at=(now - timedelta(minutes=1)).isoformat(),
            matched_event_ids=["e2"],
            raw={},
        )
        incidents = CorrelationEngine().correlate([s1, s2], normalized_events, now=now)
        # Overlap is empty -> different incidents
        self.assertEqual(len(incidents), 2)

    def test_bridging_signal_merges_previously_disjoint_incidents(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        normalized_events = [
            {"event_id": "e1", "timestamp": (now - timedelta(minutes=2)).isoformat()},
            {"event_id": "e2", "timestamp": (now - timedelta(minutes=1)).isoformat()},
        ]
        s1 = CorrelationSignal(
            signal_type="detection",
            severity="high",
            title="Brute Force Detection",
            evaluated_at=now.isoformat(),
            matched_event_ids=["e1"],
            raw={},
        )
        s2 = CorrelationSignal(
            signal_type="detection",
            severity="medium",
            title="PowerShell Execution Rule",
            evaluated_at=now.isoformat(),
            matched_event_ids=["e2"],
            raw={},
        )
        s3 = CorrelationSignal(
            signal_type="baseline",
            severity="high",
            title="Baseline Deviation: Normal Event Burst Volume",
            evaluated_at=now.isoformat(),
            matched_event_ids=["e1", "e2"],
            raw={},
        )
        incidents = CorrelationEngine().correlate([s1, s2, s3], normalized_events, now=now)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(set(incidents[0].evidence_event_ids), {"e1", "e2"})
        self.assertEqual(len(incidents[0].signals), 3)


class TestIncidentStore(unittest.TestCase):
    def test_incident_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            store = IncidentStore(f"{directory}\\incidents.db")
            now = datetime.now(timezone.utc)
            signal = CorrelationSignal(
                signal_type="detection",
                severity="high",
                title="Test",
                evaluated_at=now.isoformat(),
                matched_event_ids=["e1"],
                raw={"x": 1},
            )
            incident = type("Inc", (), {})
            # Build a minimal incident object compatible with store.save.
            from backend.correlation.models import Incident
            inc = Incident(
                title="Test Incident",
                severity="high",
                created_at=now.isoformat(),
                updated_at=now.isoformat(),
                signals=[signal],
                evidence_event_ids=["e1"],
                timeline=[
                    {
                        "event_id": "e1",
                        "timestamp": now.isoformat(),
                        "event_type": "Authentication",
                        "action": "login_failed",
                        "status": "failed",
                        "username": "student",
                        "source_ip": "203.0.113.10",
                        "hostname": "LAB-PC",
                        "process_name": None,
                        "file_name": None,
                    }
                ],
            )
            inserted_id = store.save(inc)
            self.assertIsInstance(inserted_id, int)
            incidents = store.list(limit=10)
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0].title, inc.title)
            self.assertEqual(incidents[0].signals[0].matched_event_ids, ["e1"])
            self.assertEqual(incidents[0].status, "open")

            second_event = dict(inc.timeline[0])
            second_event["event_id"] = "e2"
            duplicate_id = store.save(Incident(
                title=inc.title,
                severity="critical",
                created_at=now.isoformat(),
                updated_at=now.isoformat(),
                signals=[signal],
                evidence_event_ids=["e1", "e2"],
                timeline=[second_event],
            ))
            self.assertEqual(duplicate_id, inserted_id)
            refreshed = store.get(inserted_id)
            self.assertIsNotNone(refreshed)
            self.assertEqual(refreshed.severity, "critical")
            self.assertEqual(set(refreshed.evidence_event_ids), {"e1", "e2"})
            self.assertEqual({event["event_id"] for event in refreshed.timeline}, {"e1", "e2"})

            self.assertTrue(store.update_status(inserted_id, "closed"))
            self.assertEqual(store.list(limit=10, status_filter="open"), [])
            closed = store.list(limit=10, status_filter="closed")
            self.assertEqual(len(closed), 1)
            self.assertEqual(closed[0].id, inserted_id)
            self.assertEqual(closed[0].status, "closed")

            self.assertTrue(store.update_comment(inserted_id, "Escalated to SOC analyst"))
            commented = store.get(inserted_id)
            self.assertIsNotNone(commented)
            self.assertEqual(commented.analyst_comment, "Escalated to SOC analyst")

    def test_disjoint_evidence_same_title_creates_separate_incident(self):
        with tempfile.TemporaryDirectory() as directory:
            store = IncidentStore(f"{directory}\\incidents.db")
            now = datetime.now(timezone.utc)
            signal = CorrelationSignal(
                signal_type="detection",
                severity="high",
                title="Test",
                evaluated_at=now.isoformat(),
                matched_event_ids=["e1"],
                raw={"x": 1},
            )
            from backend.correlation.models import Incident
            first_id = store.save(Incident(
                title="PowerShell Execution Rule",
                severity="medium",
                created_at=now.isoformat(),
                updated_at=now.isoformat(),
                signals=[signal],
                evidence_event_ids=["e1"],
                timeline=[],
            ))
            second_id = store.save(Incident(
                title="PowerShell Execution Rule",
                severity="medium",
                created_at=now.isoformat(),
                updated_at=now.isoformat(),
                signals=[signal],
                evidence_event_ids=["e99"],
                timeline=[],
            ))
            self.assertNotEqual(second_id, first_id)


if __name__ == "__main__":
    unittest.main()
