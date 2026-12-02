import unittest
import os
from backend.collector.simulator import generate_scenario
from backend.normalization.normalizer import normalize_event
from backend.storage.sqlite_store import SQLiteEventStore


class TestNormalizationAndStorage(unittest.TestCase):
    def setUp(self):
        self.db_path = "test_events.db"
        # Remove the file if it exists from a previous run
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.store = SQLiteEventStore(self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_store_and_retrieve_events(self):
        # Generate a scenario
        raw_events = generate_scenario("suspicious_process")
        self.assertEqual(len(raw_events), 7)

        # Normalize and store each event
        stored_ids = []
        for raw in raw_events:
            normalized = normalize_event(raw)
            # The normalizer should return a dict with the common schema
            self.assertIn("event_id", normalized)
            self.assertIn("timestamp", normalized)
            # Store the event
            row_id = self.store.store_event(normalized)
            stored_ids.append(row_id)

        # We should have 7 row IDs
        self.assertEqual(len(stored_ids), 7)
        # The IDs should be sequential (since we are inserting in order)
        # But note: SQLite might not guarantee that if we have concurrent writes, but we are not.
        # We'll just check that they are increasing.
        for i in range(1, len(stored_ids)):
            self.assertGreaterEqual(stored_ids[i], stored_ids[i-1])

        # Retrieve the events
        retrieved = self.store.get_recent_events(limit=10)
        self.assertEqual(len(retrieved), 7)

        # Check that the first retrieved event (most recent) has the last stored event's data?
        # Since we are ordering by id DESC, the first in the list is the last we stored.
        # Let's compare the last raw event (which was the 7th) with the first retrieved.
        # We'll check a few fields.

        # Note: The normalization step may have changed the structure, so we compare the normalized version of the last raw event with the first retrieved.
        last_raw = raw_events[-1]
        last_normalized = normalize_event(last_raw)
        first_retrieved = retrieved[0]

        # We'll check the fields that we know are set by the simulator and normalization.
        # The normalization sets: event_id, timestamp, event_type, hostname, and then copies action, status, username, source_ip, process_name if present.
        # The last raw event from the simulator for "suspicious_process" is:
        #   _event(now, "process_created", username=username, process_name="powershell.exe")
        # So we expect:
        #   action: "process_created"
        #   status: "failed" (default in the simulator for this call? Actually, the simulator sets status="failed" by default, but we didn't override for the process_created event.
        #   Let's look at the simulator code: 
        #       In generate_scenario, for the process_created event we call _event with the given username and process_name, and status defaults to "failed".
        #   So we expect status="failed".

        # We'll check:
        self.assertEqual(first_retrieved["action"], "process_created")
        self.assertEqual(first_retrieved["status"], "failed")
        self.assertEqual(first_retrieved["username"], "student")
        self.assertEqual(first_retrieved["process_name"], "powershell.exe")
        # The event_type should be the channel, which for the simulator is "Synthetic"
        self.assertEqual(first_retrieved["event_type"], "Synthetic")
        # The hostname should be "SIMULATED-PC"
        self.assertEqual(first_retrieved["hostname"], "SIMULATED-PC")

    def test_preserves_ioc_fields_when_present(self):
        normalized = normalize_event({
            "event_id": "evt-ioc-1",
            "timestamp": "2026-09-28T10:00:00Z",
            "channel": "Synthetic",
            "action": "network_connection",
            "source_ip": "8.8.8.8",
            "destination_ip": "1.1.1.1",
            "file_hash": "a" * 64,
            "url": "https://malicious.example/payload.exe",
            "domain": "malicious.example",
        })
        self.assertEqual(normalized["file_hash"], "a" * 64)
        self.assertEqual(normalized["url"], "https://malicious.example/payload.exe")
        self.assertEqual(normalized["domain"], "malicious.example")
        self.assertEqual(normalized["metadata"]["destination_ip"], "1.1.1.1")


if __name__ == "__main__":
    unittest.main()
