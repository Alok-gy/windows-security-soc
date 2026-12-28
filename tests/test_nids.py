"""Comprehensive unit and API tests for the NIDS subsystem."""

from __future__ import annotations

import ipaddress
import struct
import tempfile
import unittest

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.nids import (
    DEFAULT_SIGNATURES,
    NIDSEngine,
    NIDSSignature,
    SignatureEngine,
    generate_network_scenario,
    parse_pcap_bytes,
    shannon_entropy,
)


def _build_synthetic_pcap(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Construct a minimal valid little-endian libpcap buffer with 1 Ethernet+IPv4+TCP packet."""
    # Ethernet header (14 bytes, EtherType IPv4=0x0800)
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 1, 5 << 4, 0x18, 8192, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        6,  # TCP
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    frame = eth + ip_hdr + tcp_hdr + payload
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1735400000, 123456, len(frame), len(frame))
    return global_hdr + pkt_hdr + frame


class TestNIDSSignatureEngine(unittest.TestCase):
    def test_port_scan_and_syn_flood_and_rdp(self):
        eng = SignatureEngine()
        scan_alerts = eng.evaluate_batch(DEFAULT_SIGNATURES, generate_network_scenario("port_scan"))
        self.assertTrue(any(a["sid"] == 100001 for a in scan_alerts))

        flood_alerts = eng.evaluate_batch(DEFAULT_SIGNATURES, generate_network_scenario("syn_flood"))
        self.assertTrue(any(a["sid"] == 100002 for a in flood_alerts))

        rdp_alerts = eng.evaluate_batch(DEFAULT_SIGNATURES, generate_network_scenario("rdp_bruteforce"))
        self.assertTrue(any(a["sid"] == 100003 for a in rdp_alerts))

    def test_payload_dns_entropy_and_c2_and_watchlist(self):
        eng = SignatureEngine()
        sqli_alerts = eng.evaluate_batch(DEFAULT_SIGNATURES, generate_network_scenario("sqli_http"))
        sids = {a["sid"] for a in sqli_alerts}
        self.assertIn(100006, sids)  # SQLi
        self.assertIn(100007, sids)  # Command injection
        self.assertIn(100010, sids)  # Cleartext Basic Auth

        dns_alerts = eng.evaluate_batch(DEFAULT_SIGNATURES, generate_network_scenario("dns_tunnel"))
        self.assertTrue(any(a["sid"] == 100008 for a in dns_alerts))
        self.assertGreater(shannon_entropy("aGVsbG8tdGhpcy1pcy1leGZpbC1kYXRhLTk4NzY1NDMyMTAx"), 3.6)

        c2_alerts = eng.evaluate_batch(
            DEFAULT_SIGNATURES,
            generate_network_scenario("c2_beacon"),
            watchlist_ips={"185.220.101.35"},
        )
        c2_sids = {a["sid"] for a in c2_alerts}
        self.assertIn(100009, c2_sids)
        self.assertIn(900001, c2_sids)


class TestPCAPParser(unittest.TestCase):
    def test_parses_ethernet_ipv4_tcp_sqli_packet(self):
        payload = b"GET /login?u=admin' union select 1,2-- HTTP/1.1\r\nHost: demo\r\n\r\n"
        pcap = _build_synthetic_pcap("198.51.100.25", "10.0.0.15", 54321, 80, payload)
        flows = parse_pcap_bytes(pcap)
        self.assertEqual(len(flows), 1)
        f = flows[0]
        self.assertEqual(f["src_ip"], "198.51.100.25")
        self.assertEqual(f["dst_port"], 80)
        self.assertEqual(f["protocol"], "HTTP")
        self.assertIn("union select", f["payload_preview"].lower())
        self.assertEqual(f["source"], "pcap")

        alerts = SignatureEngine().evaluate_batch(DEFAULT_SIGNATURES, flows)
        self.assertTrue(any(a["sid"] == 100006 for a in alerts))

    def test_rejects_invalid_pcap(self):
        with self.assertRaises(ValueError):
            parse_pcap_bytes(b"not a pcap")


class TestNIDSAPI(unittest.TestCase):
    def test_end_to_end_nids_api_and_reset_preserves_signatures(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}\\nids_test.db"
            client = TestClient(create_app(db_path))

            # Status + seeded signatures
            st = client.get("/api/nids/status")
            self.assertEqual(st.status_code, 200)
            self.assertEqual(st.json()["analytics"]["enabled_signatures"], 10)

            # Simulate port scan with SIEM escalation
            sim = client.post("/api/nids/simulate?scenario=port_scan&escalate=true")
            self.assertEqual(sim.status_code, 200)
            body = sim.json()
            self.assertEqual(body["flows_processed"], 12)
            self.assertGreaterEqual(body["alerts_count"], 1)
            self.assertGreaterEqual(body["siem_escalations"], 1)

            # Alerts list & status transition
            alerts = client.get("/api/nids/alerts").json()
            self.assertGreaterEqual(len(alerts), 1)
            aid = alerts[0]["id"]
            upd = client.post(f"/api/nids/alerts/{aid}/status", json={"status": "acknowledged"})
            self.assertEqual(upd.status_code, 200)
            self.assertEqual(upd.json()["status"], "acknowledged")

            # Flows filter
            flows = client.get("/api/nids/flows?protocol=TCP&search=198.51.100.42").json()
            self.assertEqual(len(flows), 12)

            # PCAP upload endpoint
            pcap_bytes = _build_synthetic_pcap(
                "203.0.113.99",
                "10.0.0.15",
                55555,
                80,
                b"GET /x?id=1' UNION SELECT * FROM users HTTP/1.1\r\n\r\n",
            )
            pcap_resp = client.post("/api/nids/pcap?escalate=false", content=pcap_bytes)
            self.assertEqual(pcap_resp.status_code, 200)
            self.assertEqual(pcap_resp.json()["packets_parsed"], 1)
            self.assertTrue(any(a["sid"] == 100006 for a in pcap_resp.json()["alerts"]))

            # Ingest bounds validation
            too_big = client.post("/api/nids/ingest", json={"flows": [{}] * 501})
            self.assertEqual(too_big.status_code, 400)

            # Custom signature CRUD
            new_sig = {
                "sid": 200050,
                "name": "Custom Port 9999 Alert",
                "protocol": "TCP",
                "dest_ports": [9999],
                "severity": "high",
                "mitre_id": "T1071",
            }
            created = client.post("/api/nids/signatures", json=new_sig)
            self.assertEqual(created.status_code, 201)
            edited = client.put("/api/nids/signatures/200050", json={**new_sig, "enabled": False})
            self.assertEqual(edited.status_code, 200)
            self.assertFalse(edited.json()["enabled"])
            deleted = client.delete("/api/nids/signatures/200050")
            self.assertEqual(deleted.status_code, 200)

            # Demo reset clears NIDS flows & alerts while preserving signatures
            reset = client.post("/api/demo/reset")
            self.assertEqual(reset.status_code, 200)
            after = client.get("/api/nids/status").json()["analytics"]
            self.assertEqual(after["total_flows"], 0)
            self.assertEqual(after["total_alerts"], 0)
            self.assertEqual(after["total_signatures"], 10)

            # Live psutil sensor scan
            scan = client.post("/api/nids/sensor/scan?escalate=false")
            self.assertEqual(scan.status_code, 200)
            self.assertEqual(scan.json()["status"], "scanned")


if __name__ == "__main__":
    unittest.main()
