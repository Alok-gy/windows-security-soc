import tempfile
import unittest

from backend.storage.pipeline import PipelineStore


class TestHumanApproval(unittest.TestCase):
    def test_record_and_query_decisions(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = f"{temp_dir}\\test_approvals.db"
            store = PipelineStore(db_path=db_path)

            incident_id = 1
            report = {
                "summary": "Suspicious login sequence.",
                "risk_assessment": "High",
                "recommended_actions": [
                    "Isolate host",
                    "Reset credentials",
                    "Block IP address",
                ],
                "mitigation_plan": "Run forensic investigation.",
                "is_mock": True,
            }

            store.save_report(incident_id, report, threat_intel=[], iocs={})

            # Check initial pending status
            approvals = store.get_approvals(incident_id)
            self.assertEqual(len(approvals), 3)
            self.assertEqual(approvals[0]["status"], "pending")
            self.assertEqual(approvals[0]["action_text"], "Isolate host")

            # Approve Action 0
            decision1 = store.record_decision(incident_id, 0, "approved", notes="Host isolated on network.")
            self.assertEqual(decision1["status"], "approved")

            # Reject Action 1
            decision2 = store.record_decision(incident_id, 1, "rejected", notes="User verified identity out-of-band.")
            self.assertEqual(decision2["status"], "rejected")

            # Re-fetch report
            full_report = store.get_report(incident_id)
            self.assertIsNotNone(full_report)
            updated_approvals = full_report["approvals"]
            self.assertEqual(updated_approvals[0]["status"], "approved")
            self.assertEqual(updated_approvals[1]["status"], "rejected")
            self.assertEqual(updated_approvals[2]["status"], "pending")


if __name__ == "__main__":
    unittest.main()
