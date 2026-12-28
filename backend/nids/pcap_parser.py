"""Zero-dependency pure-Python PCAP file parser (Ethernet + IPv4 + TCP/UDP/ICMP)."""

from __future__ import annotations

import ipaddress
import struct
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

PCAP_MAGIC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_NS_LE = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_NS_BE = b"\xa1\xb2\x3c\x4d"

TCP_FLAGS = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
)

PORT_PROTO_MAP = {
    21: "TCP",
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    139: "SMB",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    8080: "HTTP",
}


def _extract_ascii_preview(payload: bytes, limit: int = 240) -> str:
    if not payload:
        return ""
    chars = []
    for b in payload[: limit * 2]:
        if 32 <= b <= 126:
            chars.append(chr(b))
        elif b in (9, 10, 13):
            chars.append(" ")
        else:
            chars.append(".")
    text = "".join(chars)
    return " ".join(text.split())[:limit]


def _parse_dns_qname(payload: bytes) -> str:
    """Parse the first QNAME from a raw DNS query packet (UDP/53 payload)."""
    if len(payload) < 13:
        return ""
    pos = 12
    labels: list[str] = []
    while pos < len(payload) and len(labels) < 16:
        length = payload[pos]
        if length == 0:
            break
        if length >= 64 or pos + 1 + length > len(payload):
            break
        try:
            labels.append(payload[pos + 1 : pos + 1 + length].decode("ascii", errors="ignore"))
        except Exception:
            break
        pos += 1 + length
    return ".".join(lbl for lbl in labels if lbl)


def _format_tcp_flags(byte_val: int) -> str:
    names = [name for mask, name in TCP_FLAGS if byte_val & mask]
    return "|".join(names)


def parse_pcap_bytes(data: bytes, max_packets: int = 500) -> list[dict[str, Any]]:
    """Parse a standard libpcap (.pcap) byte stream into normalized flow dicts.

    Supports LinkType 1 (Ethernet) and LinkType 101 (Raw IPv4).
    """
    if len(data) < 24:
        raise ValueError("Invalid PCAP file: smaller than 24-byte global header")

    magic = data[:4]
    if magic == PCAP_MAGIC_LE:
        endian, is_ns = "<", False
    elif magic == PCAP_MAGIC_BE:
        endian, is_ns = ">", False
    elif magic == PCAP_MAGIC_NS_LE:
        endian, is_ns = "<", True
    elif magic == PCAP_MAGIC_NS_BE:
        endian, is_ns = ">", True
    else:
        raise ValueError("Unsupported capture format: expected standard libpcap (.pcap) magic header")

    _v_maj, _v_min, _tz, _sigfigs, _snaplen, network = struct.unpack(f"{endian}HHIIII", data[4:24])
    if network not in {1, 101, 0}:
        raise ValueError(f"Unsupported PCAP linktype {network} (supported: Ethernet=1, Raw IP=101)")

    flows: list[dict[str, Any]] = []
    offset = 24
    total_len = len(data)

    while offset + 16 <= total_len and len(flows) < max_packets:
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
        offset += 16
        if incl_len > 65535 or offset + incl_len > total_len:
            break
        pkt = data[offset : offset + incl_len]
        offset += incl_len

        ts_float = ts_sec + (ts_frac / 1_000_000_000.0 if is_ns else ts_frac / 1_000_000.0)
        try:
            iso_ts = datetime.fromtimestamp(ts_float, tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            iso_ts = datetime.now(timezone.utc).isoformat()

        # Strip link header
        if network == 1:
            if len(pkt) < 14:
                continue
            eth_type = struct.unpack("!H", pkt[12:14])[0]
            l3_offset = 14
            if eth_type == 0x8100 and len(pkt) >= 18:  # 802.1Q VLAN tag
                eth_type = struct.unpack("!H", pkt[16:18])[0]
                l3_offset = 18
            if eth_type != 0x0800:  # IPv4 only
                continue
            ip_pkt = pkt[l3_offset:]
        elif network == 0:
            if len(pkt) < 4:
                continue
            ip_pkt = pkt[4:]
        else:
            ip_pkt = pkt

        if len(ip_pkt) < 20:
            continue
        version_ihl = ip_pkt[0]
        version = version_ihl >> 4
        ihl = (version_ihl & 0x0F) * 4
        if version != 4 or ihl < 20 or len(ip_pkt) < ihl:
            continue

        proto_num = ip_pkt[9]
        src_ip = str(ipaddress.IPv4Address(ip_pkt[12:16]))
        dst_ip = str(ipaddress.IPv4Address(ip_pkt[16:20]))
        l4 = ip_pkt[ihl:]

        src_port = 0
        dst_port = 0
        flags = ""
        payload = b""
        protocol = "IP"
        dns_query = ""

        if proto_num == 6 and len(l4) >= 20:  # TCP
            src_port, dst_port = struct.unpack("!HH", l4[0:4])
            data_offset = ((l4[12] >> 4) & 0x0F) * 4
            flags = _format_tcp_flags(l4[13])
            payload = l4[data_offset:] if len(l4) > data_offset else b""
            protocol = PORT_PROTO_MAP.get(dst_port) or PORT_PROTO_MAP.get(src_port) or "TCP"
        elif proto_num == 17 and len(l4) >= 8:  # UDP
            src_port, dst_port = struct.unpack("!HH", l4[0:4])
            payload = l4[8:]
            protocol = "DNS" if dst_port == 53 or src_port == 53 else "UDP"
            if protocol == "DNS" and dst_port == 53:
                dns_query = _parse_dns_qname(payload)
        elif proto_num == 1:  # ICMP
            protocol = "ICMP"
            payload = l4[8:] if len(l4) > 8 else b""
        else:
            continue

        flows.append(
            {
                "flow_id": f"pcap-{uuid4().hex[:12]}",
                "timestamp": iso_ts,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": protocol,
                "bytes_sent": int(orig_len),
                "packets": 1,
                "flags": flags,
                "payload_preview": _extract_ascii_preview(payload),
                "dns_query": dns_query,
                "process_name": "",
                "source": "pcap",
            }
        )

    return flows
