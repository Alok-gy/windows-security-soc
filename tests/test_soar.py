import tempfile
import unittest

from backend.soar.playbook_engine import SOARPlaybookEngine


class TestSOARPlaybookEngine(unittest.TestCase):
    def test_block_ip_and_unblock_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}/soar.db"
            engine = SOARPlaybookEngine(db)
            res = engine.execute_for_approval(
                incident_id=12,
                action_index=0,
                action_text="Block malicious IP 185.220.101.40 on firewall",
                incident_data={
                    "timeline": [{"source_ip": "185.220.101.40", "username": "alice"}],
                    "report": {"iocs": {"ips": ["185.220.101.40"]}},
                },
            )
            self.assertEqual(len(res["blocked_ips"]), 1)
            self.assertEqual(res["blocked_ips"][0]["ip"], "185.220.101.40")

            status = engine.store.get_status()
            self.assertEqual(status["blocked_ips_count"], 1)
            self.assertEqual(status["executions_count"], 1)

            unblocked = engine.store.unblock_ip("185.220.101.40")
            self.assertIsNotNone(unblocked)
            self.assertEqual(unblocked["status"], "unblocked")
            self.assertEqual(engine.store.get_status()["blocked_ips_count"], 0)

    def test_disable_account_and_isolate_host_with_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}/soar_assets.db"
            engine = SOARPlaybookEngine(db)
            res = engine.execute_for_approval(
                incident_id=15,
                action_index=1,
                action_text="Disable compromised user account and isolate host endpoint",
                incident_data={
                    "timeline": [{"username": "jdoe", "host": "WIN-SEC-01"}],
                    "report": {},
                },
            )
            self.assertEqual(len(res["quarantined_assets"]), 2)
            status = engine.store.get_status()
            self.assertEqual(status["quarantined_assets_count"], 2)

            restored = engine.store.restore_asset("account:jdoe")
            self.assertIsNotNone(restored)
            self.assertEqual(restored["status"], "restored")
            self.assertEqual(engine.store.get_status()["quarantined_assets_count"], 1)

    def test_uses_pipeline_ip_addresses_hostname_and_watchlist_add(self):
        from backend.threat_intel.watchlist import SuspiciousIPStore

        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}/soar_pipeline_keys.db"
            engine = SOARPlaybookEngine(db)
            watchlist = SuspiciousIPStore(db)
            res = engine.execute_for_approval(
                incident_id=21,
                action_index=0,
                action_text="Block malicious IP and isolate affected host",
                incident_data={
                    "timeline": [{"hostname": "SIMULATED-PC", "username": "student"}],
                    "report": {"iocs": {"ip_addresses": ["198.51.100.42"]}},
                },
                watchlist_store=watchlist,
            )
            self.assertEqual([b["ip"] for b in res["blocked_ips"]], ["198.51.100.42"])
            self.assertIn("198.51.100.42", watchlist.ip_set())
            self.assertEqual(res["quarantined_assets"][0]["asset_name"], "SIMULATED-PC")
