import unittest

from backend.utils.ioc_extractor import _is_domain, _is_hash, _is_ip, extract_iocs


class TestIOCExtractor(unittest.TestCase):
    def test_extracts_distinct_iocs_safely(self):
        events = [
            {"source_ip": "203.0.113.1", "domain": "example.com", "username": "admin"},
            {"ip": "203.0.113.1", "file_hash": "a" * 32, "url": "http://malicious.test/file"},
            {"destination_ip": "999.999.999.999", "file_hash": "short"}  # Invalid IP and hash
        ]
        iocs = extract_iocs(events)

        self.assertEqual(iocs["ip_addresses"], ["203.0.113.1"])
        self.assertEqual(iocs["domains"], ["example.com"])
        self.assertEqual(iocs["file_hashes"], ["a" * 32])
        self.assertEqual(iocs["urls"], ["http://malicious.test/file"])
        self.assertEqual(iocs["usernames"], ["admin"])

    def test_validators(self):
        self.assertTrue(_is_ip("192.0.2.1"))
        self.assertFalse(_is_ip("not-an-ip"))

        self.assertTrue(_is_domain("example.com"))
        self.assertTrue(_is_domain("sub.example.co.uk"))
        self.assertFalse(_is_domain("local"))

        self.assertTrue(_is_hash("a" * 32))
        self.assertTrue(_is_hash("a" * 64))
        self.assertFalse(_is_hash("a" * 31))

