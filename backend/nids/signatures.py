"""Suricata/Snort-inspired NIDS signature models and matching engine."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

VALID_PROTOCOLS = {"ANY", "TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "SMB", "RDP", "SSH"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_CATEGORIES = {
    "recon",
    "dos",
    "brute_force",
    "lateral_movement",
    "web_attack",
    "c2",
    "exfiltration",
    "credential_access",
    "custom",
}


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits/char) for DNS tunneling / DGA heuristics."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


@dataclass
class NIDSSignature:
    """A single network intrusion detection signature rule."""

    sid: int
    name: str
    category: str = "custom"
    protocol: str = "ANY"
    dest_ports: list[int] | None = None
    payload_regex: str | None = None
    rate_threshold: int = 1
    window_seconds: int = 60
    distinct_ports_threshold: int = 0
    dns_min_length: int = 0
    dns_min_entropy: float = 0.0
    severity: str = "medium"
    mitre_id: str = "T1071"
    description: str = ""
    enabled: bool = True

    def validate(self) -> None:
        if int(self.sid) < 1:
            raise ValueError("sid must be a positive integer")
        if not str(self.name).strip():
            raise ValueError("Signature name is required")
        proto = str(self.protocol or "ANY").upper()
        if proto not in VALID_PROTOCOLS:
            raise ValueError(f"Unsupported protocol: {self.protocol}")
        self.protocol = proto
        sev = str(self.severity or "medium").lower()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Unsupported severity: {self.severity}")
        self.severity = sev
        cat = str(self.category or "custom").lower()
        self.category = cat if cat in VALID_CATEGORIES else "custom"
        if self.payload_regex:
            try:
                re.compile(self.payload_regex, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Invalid payload_regex: {exc}") from exc
        if self.dest_ports is not None:
            clean_ports = []
            for p in self.dest_ports:
                pi = int(p)
                if not 1 <= pi <= 65535:
                    raise ValueError(f"Port out of range: {pi}")
                clean_ports.append(pi)
            self.dest_ports = sorted(set(clean_ports))
        self.rate_threshold = max(1, int(self.rate_threshold or 1))
        self.window_seconds = max(1, min(3600, int(self.window_seconds or 60)))
        self.distinct_ports_threshold = max(0, int(self.distinct_ports_threshold or 0))
        self.dns_min_length = max(0, int(self.dns_min_length or 0))
        self.dns_min_entropy = max(0.0, float(self.dns_min_entropy or 0.0))

    def to_dict(self) -> dict[str, Any]:
        return {
            "sid": int(self.sid),
            "name": self.name,
            "category": self.category,
            "protocol": self.protocol,
            "dest_ports": list(self.dest_ports) if self.dest_ports else [],
            "payload_regex": self.payload_regex or "",
            "rate_threshold": int(self.rate_threshold),
            "window_seconds": int(self.window_seconds),
            "distinct_ports_threshold": int(self.distinct_ports_threshold),
            "dns_min_length": int(self.dns_min_length),
            "dns_min_entropy": float(self.dns_min_entropy),
            "severity": self.severity,
            "mitre_id": self.mitre_id,
            "description": self.description,
            "enabled": bool(self.enabled),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NIDSSignature":
        if not isinstance(data, dict):
            raise ValueError("Signature payload must be an object")
        raw_ports = data.get("dest_ports")
        if isinstance(raw_ports, str):
            ports = [int(x.strip()) for x in raw_ports.split(",") if x.strip()]
        elif isinstance(raw_ports, list):
            ports = [int(x) for x in raw_ports if str(x).strip() != ""]
        else:
            ports = []
        sig = cls(
            sid=int(data.get("sid", 0)),
            name=str(data.get("name", "")).strip(),
            category=str(data.get("category", "custom")).strip().lower(),
            protocol=str(data.get("protocol", "ANY")).strip().upper(),
            dest_ports=ports,
            payload_regex=(str(data["payload_regex"]).strip() or None) if data.get("payload_regex") is not None else None,
            rate_threshold=int(data.get("rate_threshold", 1)),
            window_seconds=int(data.get("window_seconds", 60)),
            distinct_ports_threshold=int(data.get("distinct_ports_threshold", 0)),
            dns_min_length=int(data.get("dns_min_length", 0)),
            dns_min_entropy=float(data.get("dns_min_entropy", 0.0)),
            severity=str(data.get("severity", "medium")).strip().lower(),
            mitre_id=str(data.get("mitre_id", "T1071")).strip().upper(),
            description=str(data.get("description", "")).strip(),
            enabled=bool(data.get("enabled", True)),
        )
        sig.validate()
        return sig


DEFAULT_SIGNATURES: list[NIDSSignature] = [
    NIDSSignature(
        sid=100001,
        name="TCP Port Scan Sweep",
        category="recon",
        protocol="TCP",
        distinct_ports_threshold=8,
        window_seconds=30,
        severity="high",
        mitre_id="T1046",
        description="Detects a single source IP probing 8 or more distinct destination ports within 30 seconds.",
    ),
    NIDSSignature(
        sid=100002,
        name="SYN Flood / Volumetric Burst",
        category="dos",
        protocol="TCP",
        rate_threshold=20,
        window_seconds=15,
        severity="critical",
        mitre_id="T1498",
        description="Detects rapid TCP SYN / connection bursts (>=20 flows from one source within 15s).",
    ),
    NIDSSignature(
        sid=100003,
        name="RDP Brute-Force Probe",
        category="brute_force",
        protocol="TCP",
        dest_ports=[3389],
        rate_threshold=5,
        window_seconds=60,
        severity="high",
        mitre_id="T1110",
        description="Multiple rapid connection attempts to Windows Remote Desktop (TCP/3389).",
    ),
    NIDSSignature(
        sid=100004,
        name="SSH Brute-Force Probe",
        category="brute_force",
        protocol="TCP",
        dest_ports=[22],
        rate_threshold=5,
        window_seconds=60,
        severity="medium",
        mitre_id="T1110",
        description="Multiple rapid connection attempts to SSH (TCP/22).",
    ),
    NIDSSignature(
        sid=100005,
        name="SMB Lateral Movement Probe",
        category="lateral_movement",
        protocol="TCP",
        dest_ports=[445, 139],
        rate_threshold=3,
        window_seconds=60,
        severity="high",
        mitre_id="T1021.002",
        description="Repeated SMB/NetBIOS connections indicating lateral movement or EternalBlue scanning.",
    ),
    NIDSSignature(
        sid=100006,
        name="HTTP SQL Injection Payload",
        category="web_attack",
        protocol="ANY",
        payload_regex=r"(union\s+(all\s+)?select|'\s*or\s+1\s*=\s*1|sleep\s*\(|xp_cmdshell|information_schema)",
        rate_threshold=1,
        severity="critical",
        mitre_id="T1190",
        description="Detects SQL injection keywords inside HTTP/TCP payload previews.",
    ),
    NIDSSignature(
        sid=100007,
        name="HTTP Command Injection / Web Shell",
        category="web_attack",
        protocol="ANY",
        payload_regex=r"(cmd\.exe|powershell(?:\.exe)?\s+-|/bin/(?:ba)?sh|\bwget\s+http|\bcurl\s+http|;cat\s+/etc/passwd)",
        rate_threshold=1,
        severity="critical",
        mitre_id="T1059",
        description="Detects OS command execution attempts or web shell payloads in network traffic.",
    ),
    NIDSSignature(
        sid=100008,
        name="DNS Tunneling / High-Entropy Query",
        category="c2",
        protocol="DNS",
        dns_min_length=42,
        dns_min_entropy=3.6,
        rate_threshold=1,
        severity="high",
        mitre_id="T1071.004",
        description="Flags abnormally long, high-entropy DNS subdomains consistent with DNS tunneling or DGA.",
    ),
    NIDSSignature(
        sid=100009,
        name="Suspicious C2 / Reverse Shell Port",
        category="c2",
        protocol="ANY",
        dest_ports=[4444, 1337, 9001, 9050, 6667, 31337],
        rate_threshold=1,
        severity="critical",
        mitre_id="T1071",
        description="Traffic targeting well-known Metasploit, IRC botnet, Tor, or reverse-shell C2 ports.",
    ),
    NIDSSignature(
        sid=100010,
        name="Cleartext Credential Transmission",
        category="credential_access",
        protocol="ANY",
        dest_ports=[80, 8080, 21, 23],
        payload_regex=r"(authorization:\s*basic\s+|(?:^|[&?;\s])(?:password|passwd|pwd)=[^&\s]+)",
        rate_threshold=1,
        severity="medium",
        mitre_id="T1552.001",
        description="Flags credentials or HTTP Basic Auth headers transmitted over unencrypted ports.",
    ),
]


def _parse_ts(value: Any) -> float:
    if value is None:
        return datetime.now(timezone.utc).timestamp()
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return datetime.now(timezone.utc).timestamp()


class SignatureEngine:
    """Evaluates normalized network flows against enabled NIDS signatures."""

    def evaluate_batch(
        self,
        signatures: list[NIDSSignature],
        flows: list[dict[str, Any]],
        watchlist_ips: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Return deduplicated alerts matched across the given flow batch."""
        enabled = [s for s in signatures if s.enabled]
        alerts: list[dict[str, Any]] = []
        seen_stateful: set[tuple[int, str]] = set()
        seen_stateless: set[tuple[int, str, int | None, str]] = set()

        # Pre-group flows by source IP for stateful window rules
        by_src: dict[str, list[tuple[float, dict[str, Any]]]] = defaultdict(list)
        for flow in flows:
            src_ip = str(flow.get("src_ip") or "").strip()
            if src_ip:
                by_src[src_ip].append((_parse_ts(flow.get("timestamp")), flow))

        # 1. Watchlist IP alerts (if configured)
        if watchlist_ips:
            watchlist_hits: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for flow in flows:
                src_ip = str(flow.get("src_ip") or "").strip()
                dst_ip = str(flow.get("dst_ip") or "").strip()
                if src_ip in watchlist_ips:
                    watchlist_hits[src_ip].append(flow)
                elif dst_ip in watchlist_ips:
                    watchlist_hits[dst_ip].append(flow)
            for bad_ip, matched in watchlist_hits.items():
                sample = matched[-1]
                alerts.append(
                    {
                        "sid": 900001,
                        "signature_name": "Threat Intel Watchlist Network Match",
                        "category": "c2",
                        "severity": "critical",
                        "mitre_id": "T1071",
                        "src_ip": sample.get("src_ip") or bad_ip,
                        "dst_ip": sample.get("dst_ip") or "",
                        "dst_port": int(sample.get("dst_port") or 0),
                        "protocol": str(sample.get("protocol") or "TCP").upper(),
                        "match_reason": f"Network traffic involved watchlisted IP {bad_ip} ({len(matched)} flow(s)).",
                        "payload_excerpt": str(sample.get("payload_preview") or "")[:240],
                        "packets_count": sum(int(f.get("packets") or 1) for f in matched),
                        "detected_at": sample.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                    }
                )

        # 2. Evaluate signatures
        for sig in enabled:
            is_stateful = sig.distinct_ports_threshold > 0 or sig.rate_threshold > 1
            compiled_rx = re.compile(sig.payload_regex, re.IGNORECASE) if sig.payload_regex else None

            if is_stateful:
                for src_ip, items in by_src.items():
                    if (sig.sid, src_ip) in seen_stateful:
                        continue
                    items_sorted = sorted(items, key=lambda x: x[0])
                    matching = [
                        (ts, fl)
                        for ts, fl in items_sorted
                        if self._flow_matches_base(sig, fl, compiled_rx)
                    ]
                    if not matching:
                        continue
                    # Sliding window scan
                    window_start = 0
                    triggered_slice: list[tuple[float, dict[str, Any]]] | None = None
                    for idx, (cur_ts, _cur_fl) in enumerate(matching):
                        while window_start <= idx and cur_ts - matching[window_start][0] > sig.window_seconds:
                            window_start += 1
                        window_slice = matching[window_start : idx + 1]
                        if sig.distinct_ports_threshold > 0:
                            ports = {int(f.get("dst_port") or 0) for _, f in window_slice if int(f.get("dst_port") or 0) > 0}
                            if len(ports) >= sig.distinct_ports_threshold:
                                triggered_slice = window_slice
                                break
                        elif len(window_slice) >= sig.rate_threshold:
                            triggered_slice = window_slice
                            break
                    if triggered_slice:
                        seen_stateful.add((sig.sid, src_ip))
                        sample = triggered_slice[-1][1]
                        if sig.distinct_ports_threshold > 0:
                            ports = sorted({int(f.get("dst_port") or 0) for _, f in triggered_slice if int(f.get("dst_port") or 0) > 0})
                            reason = f"Source {src_ip} probed {len(ports)} distinct ports within {sig.window_seconds}s: {ports[:12]}"
                        else:
                            flags_note = ""
                            syn_count = sum(1 for _, f in triggered_slice if "SYN" in str(f.get("flags") or "").upper())
                            if syn_count:
                                flags_note = f" ({syn_count} SYN)"
                            reason = f"Source {src_ip} sent {len(triggered_slice)} matching flows{flags_note} within {sig.window_seconds}s (threshold: {sig.rate_threshold})."
                        alerts.append(
                            {
                                "sid": sig.sid,
                                "signature_name": sig.name,
                                "category": sig.category,
                                "severity": sig.severity,
                                "mitre_id": sig.mitre_id,
                                "src_ip": src_ip,
                                "dst_ip": str(sample.get("dst_ip") or ""),
                                "dst_port": int(sample.get("dst_port") or 0),
                                "protocol": str(sample.get("protocol") or sig.protocol).upper(),
                                "match_reason": reason,
                                "payload_excerpt": str(sample.get("payload_preview") or "")[:240],
                                "packets_count": sum(int(f.get("packets") or 1) for _, f in triggered_slice),
                                "detected_at": sample.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                            }
                        )
            else:
                for flow in flows:
                    if not self._flow_matches_base(sig, flow, compiled_rx):
                        continue
                    src_ip = str(flow.get("src_ip") or "")
                    dst_port = int(flow.get("dst_port") or 0)
                    excerpt = str(flow.get("payload_preview") or flow.get("dns_query") or "")[:120]
                    dedup_key = (sig.sid, src_ip, dst_port, excerpt[:60])
                    if dedup_key in seen_stateless:
                        continue
                    seen_stateless.add(dedup_key)

                    reason = sig.description or f"Matched signature SID:{sig.sid}"
                    if sig.dns_min_length > 0 or sig.dns_min_entropy > 0:
                        dns_q = str(flow.get("dns_query") or "")
                        label = dns_q.split(".")[0] if dns_q else ""
                        ent = shannon_entropy(label)
                        reason = f"DNS query '{dns_q[:80]}' length={len(dns_q)} entropy={ent:.2f} bits/char."
                    elif compiled_rx is not None:
                        hay = f"{flow.get('payload_preview') or ''} {flow.get('dns_query') or ''}"
                        m = compiled_rx.search(hay)
                        if m:
                            reason = f"Payload matched pattern '{m.group(0)[:60]}' on {flow.get('protocol')}/{dst_port}."
                    elif sig.dest_ports:
                        reason = f"Connection observed to flagged port {dst_port}/{flow.get('protocol')} from {src_ip}."

                    alerts.append(
                        {
                            "sid": sig.sid,
                            "signature_name": sig.name,
                            "category": sig.category,
                            "severity": sig.severity,
                            "mitre_id": sig.mitre_id,
                            "src_ip": src_ip,
                            "dst_ip": str(flow.get("dst_ip") or ""),
                            "dst_port": dst_port,
                            "protocol": str(flow.get("protocol") or "TCP").upper(),
                            "match_reason": reason,
                            "payload_excerpt": str(flow.get("payload_preview") or flow.get("dns_query") or "")[:240],
                            "packets_count": int(flow.get("packets") or 1),
                            "detected_at": flow.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                        }
                    )

        return alerts

    @staticmethod
    def _flow_matches_base(
        sig: NIDSSignature,
        flow: dict[str, Any],
        compiled_rx: re.Pattern[str] | None,
    ) -> bool:
        proto = str(flow.get("protocol") or "TCP").upper()
        if sig.protocol != "ANY":
            if sig.protocol == "DNS" and proto not in {"DNS", "UDP"} and int(flow.get("dst_port") or 0) != 53:
                return False
            elif sig.protocol != "DNS" and proto != sig.protocol:
                # Treat HTTP/HTTPS flows as TCP when signature specifies TCP
                if not (sig.protocol == "TCP" and proto in {"HTTP", "HTTPS", "SMB", "RDP", "SSH"}):
                    return False

        dst_port = int(flow.get("dst_port") or 0)
        if sig.dest_ports and dst_port not in sig.dest_ports:
            return False

        if sig.dns_min_length > 0 or sig.dns_min_entropy > 0:
            dns_q = str(flow.get("dns_query") or "").strip()
            if not dns_q:
                return False
            label = dns_q.split(".")[0]
            if sig.dns_min_length > 0 and len(dns_q) < sig.dns_min_length:
                return False
            if sig.dns_min_entropy > 0 and shannon_entropy(label) < sig.dns_min_entropy:
                return False

        if compiled_rx is not None:
            hay = f"{flow.get('payload_preview') or ''} {flow.get('dns_query') or ''}"
            if not compiled_rx.search(hay):
                return False

        return True
