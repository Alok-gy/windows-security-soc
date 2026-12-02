import unittest

from backend.threat_intel.analyzer import analyze_threat_intel
from backend.threat_intel.abuseipdb import AbuseIPDBProvider
from backend.threat_intel.otx import OTXProvider
from backend.threat_intel.virustotal import VirusTotalProvider


class TestThreatIntelAnalysis(unittest.TestCase):
    def test_analysis_uses_provider_evidence(self):
        analysis = analyze_threat_intel([
            {
                "provider": "VirusTotal",
                "indicator": "198.51.100.42",
                "indicator_type": "ip",
                "malicious": True,
                "confidence": None,
                "tags": ["botnet"],
                "raw": {
                    "stats": {"malicious": 3, "harmless": 7},
                    "reputation": -12,
                },
            },
            {
                "provider": "AbuseIPDB",
                "indicator": "198.51.100.42",
                "indicator_type": "ip",
                "malicious": True,
                "confidence": 96,
                "tags": [],
                "raw": {"totalReports": 24, "countryCode": "US"},
            },
        ])

        self.assertEqual(analysis["malicious_response_count"], 2)
        self.assertIn("reputation score: -12", analysis["feedback_points"][0])
        self.assertIn("3/10 malicious engine detections", analysis["feedback_points"][0])
        self.assertIn("confidence score: 96%", analysis["feedback_points"][1])
        self.assertTrue(any("2 of 2" in point for point in analysis["feedback_points"]))

    def test_no_provider_data_is_not_reported_as_clean(self):
        analysis = analyze_threat_intel([])

        self.assertEqual(analysis["summary"], "No threat-intelligence provider returned data. No reputation-based conclusion was made.")
        self.assertEqual(analysis["feedback_points"][-1], "Missing threat-intelligence data was not treated as a clean result.")
        self.assertEqual(analysis["unknown_response_count"], 0)

    def test_only_provider_confirmed_public_ips_are_reported_as_malicious(self):
        analysis = analyze_threat_intel([
            {
                "provider": "VirusTotal",
                "indicator": "8.8.8.8",
                "indicator_type": "ip",
                "malicious": True,
                "confidence": None,
                "tags": [],
                "raw": {},
            },
            {
                "provider": "VirusTotal",
                "indicator": "198.51.100.42",
                "indicator_type": "ip",
                "malicious": True,
                "confidence": None,
                "tags": [],
                "raw": {},
            },
        ])

        self.assertEqual(analysis["confirmed_malicious_ip_addresses"], ["8.8.8.8"])
        self.assertIn("8.8.8.8", analysis["malicious_ip_feedback"][0])
        self.assertNotIn("198.51.100.42", analysis["confirmed_malicious_ip_addresses"])

    def test_provider_parsers_preserve_network_signature_fields(self):
        unknown = analyze_threat_intel([
            {
                "provider": "VirusTotal",
                "indicator": "203.0.113.10",
                "indicator_type": "ip",
                "malicious": None,
                "confidence": None,
                "tags": [],
                "raw": {},
            }
        ])
        self.assertEqual(unknown["malicious_response_count"], 0)
        self.assertEqual(unknown["not_flagged_response_count"], 0)
        self.assertEqual(unknown["unknown_response_count"], 1)
        self.assertIn("did not provide a verdict", unknown["summary"])
        self.assertIn("no malicious/not-malicious verdict", unknown["feedback_points"][0])
        vt = VirusTotalProvider(api_key="test")._parse_result(
            {"data": {"attributes": {"last_analysis_stats": {}, "reputation": 4, "network": "203.0.113.0/24", "asn": 64500, "as_owner": "Example ASN"}}},
            "203.0.113.10",
            "ip",
        )
        abuse = AbuseIPDBProvider(api_key="test")
        abuse_data = {
            "data": {
                "abuseConfidenceScore": 17,
                "totalReports": 2,
                "isp": "Example ISP",
                "usageType": "Data Center/Web Hosting/Transit",
                "countryCode": "US",
            }
        }
        otx = OTXProvider(api_key="test")._parse_result(
            {"pulse_info": {"count": 1}, "asn": "AS64500", "country": "US"},
            "203.0.113.10",
            "ip",
        )

        self.assertEqual(vt.raw["network_signature"]["as_owner"], "Example ASN")
        self.assertEqual(vt.raw["reputation"], 4)
        self.assertIsNone(vt.malicious)
        abuse_result = abuse._parse_result(abuse_data["data"], "203.0.113.10")
        self.assertEqual(abuse_result.raw["network_signature"]["isp"], "Example ISP")
        self.assertEqual(abuse_result.confidence, 17)
        self.assertEqual(otx.raw["network_signature"]["asn"], "AS64500")
        abuse_unknown = abuse._parse_result({}, "203.0.113.10")
        self.assertIsNone(abuse_unknown.confidence)
        self.assertIsNone(abuse_unknown.malicious)
        self.assertNotIn("totalReports", abuse_unknown.raw)
        otx_unknown = OTXProvider(api_key="test")._parse_result({"pulse_info": {}}, "203.0.113.10", "ip")
        self.assertIsNone(otx_unknown.malicious)
        self.assertNotIn("pulse_count", otx_unknown.raw)


if __name__ == "__main__":
    unittest.main()
