import os
import unittest

from backend.threat_intel import ThreatIntelDispatcher
from backend.threat_intel.abuseipdb import AbuseIPDBProvider
from backend.threat_intel.base import ThreatIntelResult
from backend.threat_intel.mock import MockProvider
from backend.threat_intel.otx import OTXProvider
from backend.threat_intel.virustotal import VirusTotalProvider
from backend.utils.config import load_env


class TestMockThreatIntel(unittest.TestCase):
    def setUp(self):
        self.provider = MockProvider()

    def test_mock_ip_lookup(self):
        res = self.provider.lookup_ip("203.0.113.10")
        self.assertIsNotNone(res)
        self.assertTrue(res.malicious)
        self.assertEqual(res.confidence, 90)

        res_clean = self.provider.lookup_ip("192.0.2.1")
        self.assertFalse(res_clean.malicious)

    def test_mock_domain_lookup(self):
        self.assertTrue(self.provider.lookup_domain("malicious.com").malicious)
        self.assertFalse(self.provider.lookup_domain("safe.com").malicious)

    def test_mock_hash_lookup(self):
        self.assertTrue(self.provider.lookup_hash("abc").malicious)


class TestDispatcher(unittest.TestCase):
    def test_enrich_iocs_collects_malicious_results(self):
        dispatcher = ThreatIntelDispatcher(providers=[MockProvider()])
        iocs = {
            "ip_addresses": ["203.0.113.10", "192.0.2.1"],
            "domains": ["malicious.test"],
            "file_hashes": ["a" * 32]
        }
        results = dispatcher.enrich_iocs(iocs)

        # Mock yields results for 2 IPs + 1 domain + 1 hash = 4 results
        self.assertEqual(len(results), 4)
        self.assertTrue(all(isinstance(r, ThreatIntelResult) for r in results))
        malicious = [r for r in results if r.malicious]
        clean = [r for r in results if not r.malicious]
        self.assertEqual(len(malicious), 3)
        self.assertEqual(len(clean), 1)

    def test_empty_provider_list_does_not_fabricate_results(self):
        dispatcher = ThreatIntelDispatcher(providers=[])
        results = dispatcher.enrich_iocs({
            "ip_addresses": ["203.0.113.10"],
            "domains": ["malicious.test"],
            "file_hashes": ["a" * 32],
        })
        self.assertEqual(results, [])

    def test_real_provider_skips_private_and_loopback_ips(self):
        from backend.threat_intel.base import ThreatIntelProvider

        class FakeRealProvider(ThreatIntelProvider):
            def __init__(self):
                self.queried = []

            def lookup_ip(self, ip: str):
                self.queried.append(ip)
                return ThreatIntelResult(provider=self.name, indicator=ip, indicator_type="ip", malicious=False)

        provider = FakeRealProvider()
        dispatcher = ThreatIntelDispatcher(providers=[provider])
        results = dispatcher.enrich_iocs({
            "ip_addresses": ["127.0.0.1", "192.168.1.50", "10.0.0.5", "203.0.113.10", "8.8.8.8"],
        })
        self.assertEqual(provider.queried, ["8.8.8.8"])
        self.assertEqual(len(results), 1)


class TestRealProvidersGracefulMissing(unittest.TestCase):
    """Ensure providers don't crash without API keys."""

    def test_vt_unconfigured(self):
        vt = VirusTotalProvider(api_key="")
        self.assertFalse(vt.is_configured())
        self.assertIsNone(vt.lookup_ip("192.0.2.1"))

    def test_abuseipdb_unconfigured(self):
        ab = AbuseIPDBProvider(api_key="")
        self.assertFalse(ab.is_configured())
        self.assertIsNone(ab.lookup_ip("192.0.2.1"))

    def test_otx_unconfigured(self):
        otx = OTXProvider(api_key="")
        self.assertFalse(otx.is_configured())
        self.assertIsNone(otx.lookup_ip("192.0.2.1"))


class TestSuspiciousIPWatchlist(unittest.TestCase):
    def test_watchlist_crud_and_validation(self):
        import tempfile
        from backend.threat_intel import SuspiciousIPStore

        with tempfile.TemporaryDirectory() as tmp:
            store = SuspiciousIPStore(f"{tmp}\\watchlist.db")
            initial = store.list()
            self.assertGreaterEqual(len(initial), 6)

            added = store.add("45.33.32.156", label="Scanme test host")
            self.assertEqual(added["ip"], "45.33.32.156")
            self.assertIn("45.33.32.156", store.ip_set())

            with self.assertRaises(ValueError):
                store.add("127.0.0.1", label="loopback")
            with self.assertRaises(ValueError):
                store.add("not-an-ip", label="bad")

            self.assertTrue(store.delete("45.33.32.156"))
            self.assertNotIn("45.33.32.156", store.ip_set())

    def test_watchlist_triggers_detection_signal_in_pipeline(self):
        import tempfile
        from backend.storage.pipeline import PipelineOrchestrator

        with tempfile.TemporaryDirectory() as tmp:
            orch = PipelineOrchestrator(db_path=f"{tmp}\\wl_pipe.db")
            orch.suspicious_ip_store.add("45.33.32.156", label="Custom Watchlist IP")
            res = orch.run_simulation("network_scan", source_ip="45.33.32.156")
            self.assertGreaterEqual(res["incidents_count"], 1)
            signal_titles = [
                sig["title"]
                for inc in res["incidents"]
                for sig in inc["incident"]["signals"]
            ]
            self.assertIn("Suspicious IP Watchlist Match", signal_titles)

    def test_all_simulation_scenarios_include_public_suspicious_ip(self):
        from backend.collector.simulator import generate_scenario
        from backend.utils.ioc_extractor import is_public_routable_ip

        scenarios = (
            "failed_logins",
            "network_scan",
            "suspicious_process",
            "file_access",
            "login_then_success",
            "privilege_escalation",
            "malicious_ip",
            "data_exfiltration",
            "ransomware",
        )
        for scenario in scenarios:
            events = generate_scenario(scenario)
            self.assertTrue(
                any(is_public_routable_ip(str(ev.get("source_ip") or "")) for ev in events),
                f"Expected public suspicious IP in scenario {scenario}",
            )
            override_events = generate_scenario(scenario, source_ip="45.148.10.242")
            self.assertTrue(
                any(ev.get("source_ip") == "45.148.10.242" for ev in override_events),
                f"Expected custom IP override in scenario {scenario}",
            )

    def test_mixed_150_ip_pool_and_batch_generation(self):
        from backend.collector.ip_pool import FLAGGED_IPS, MIXED_IP_POOL, NOT_FLAGGED_IPS, validate_pool
        from backend.collector.simulator import generate_mixed_ip_batch

        validate_pool()
        self.assertEqual(len(FLAGGED_IPS), 75)
        self.assertEqual(len(NOT_FLAGGED_IPS), 75)
        self.assertEqual(len(MIXED_IP_POOL), 150)

        batch = generate_mixed_ip_batch(count=6)
        ips = {ev.get("source_ip") for ev in batch if ev.get("source_ip")}
        self.assertTrue(any(ip in FLAGGED_IPS for ip in ips))
        self.assertTrue(any(ip in NOT_FLAGGED_IPS for ip in ips))

