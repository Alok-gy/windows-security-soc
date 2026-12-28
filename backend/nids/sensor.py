"""Multi-mode network sensor: live psutil connection monitor & attack simulator."""

from __future__ import annotations

import random
import socket
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from uuid import uuid4

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

PORT_PROTOCOL_HINTS = {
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

SUPPORTED_SCENARIOS = {
    "port_scan": "TCP Port Scan Sweep (12 ports)",
    "syn_flood": "SYN Flood / Volumetric Burst",
    "rdp_bruteforce": "RDP Brute-Force Probe (TCP/3389)",
    "smb_lateral": "SMB Lateral Movement (TCP/445)",
    "sqli_http": "HTTP SQL Injection & Web Shell",
    "dns_tunnel": "DNS Tunneling / High-Entropy Subdomain",
    "c2_beacon": "C2 Beaconing / Tor Reverse Shell",
    "mixed_traffic": "Mixed Baseline + Multi-Vector Attack",
}


def _now_iso(offset_seconds: float = 0.0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)).isoformat()


def _mk_flow(
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    protocol: str = "TCP",
    *,
    src_port: int | None = None,
    flags: str = "SYN",
    bytes_sent: int = 128,
    packets: int = 1,
    payload_preview: str = "",
    dns_query: str = "",
    process_name: str = "",
    offset_seconds: float = 0.0,
    source: str = "simulator",
) -> dict[str, Any]:
    return {
        "flow_id": f"sim-{uuid4().hex[:10]}",
        "timestamp": _now_iso(offset_seconds),
        "src_ip": src_ip,
        "src_port": src_port if src_port is not None else random.randint(49152, 65000),
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "protocol": protocol.upper(),
        "bytes_sent": int(bytes_sent),
        "packets": int(packets),
        "flags": flags,
        "payload_preview": payload_preview,
        "dns_query": dns_query,
        "process_name": process_name,
        "source": source,
    }


def generate_network_scenario(
    scenario: str = "port_scan",
    *,
    source_ip: str | None = None,
    target_ip: str = "10.0.0.15",
) -> list[dict[str, Any]]:
    """Generate safe synthetic network flows matching realistic attack patterns."""
    key = str(scenario or "port_scan").strip().lower()
    if key not in SUPPORTED_SCENARIOS:
        raise ValueError(f"Unknown NIDS scenario '{scenario}'. Valid: {', '.join(SUPPORTED_SCENARIOS)}")

    attacker_ip = (source_ip or "").strip()

    if key == "port_scan":
        ip = attacker_ip or "198.51.100.42"
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389]
        return [
            _mk_flow(ip, target_ip, p, "TCP", flags="SYN", bytes_sent=64, process_name="nmap.exe", offset_seconds=i * 0.8)
            for i, p in enumerate(ports)
        ]

    if key == "syn_flood":
        ip = attacker_ip or "203.0.113.77"
        return [
            _mk_flow(ip, target_ip, 443, "TCP", flags="SYN", bytes_sent=60, packets=12, offset_seconds=i * 0.25)
            for i in range(28)
        ]

    if key == "rdp_bruteforce":
        ip = attacker_ip or "193.142.146.35"
        return [
            _mk_flow(ip, target_ip, 3389, "RDP", flags="SYN|ACK", bytes_sent=420, packets=6, payload_preview="RDP NLA negotiation attempt", offset_seconds=i * 4.0)
            for i in range(8)
        ]

    if key == "smb_lateral":
        ip = attacker_ip or "10.0.0.28"
        return [
            _mk_flow(ip, target_ip, 445, "SMB", flags="PSH|ACK", bytes_sent=1024, packets=9, payload_preview="SMB2 TREE_CONNECT \\\\10.0.0.15\\IPC$", process_name="cmd.exe", offset_seconds=i * 5.0)
            for i in range(5)
        ]

    if key == "sqli_http":
        ip = attacker_ip or "45.155.205.93"
        return [
            _mk_flow(
                ip,
                target_ip,
                80,
                "HTTP",
                flags="PSH|ACK",
                bytes_sent=540,
                packets=4,
                payload_preview="GET /login.php?user=admin' UNION SELECT username,password FROM users-- HTTP/1.1",
                offset_seconds=0,
            ),
            _mk_flow(
                ip,
                target_ip,
                80,
                "HTTP",
                flags="PSH|ACK",
                bytes_sent=480,
                packets=3,
                payload_preview="POST /api/exec HTTP/1.1 Host: corp.local cmd=powershell.exe -enc SQBFAFgA",
                offset_seconds=2,
            ),
            _mk_flow(
                ip,
                target_ip,
                80,
                "HTTP",
                flags="PSH|ACK",
                bytes_sent=310,
                packets=2,
                payload_preview="GET /profile HTTP/1.1 Authorization: Basic YWRtaW46cGFzc3dvcmQxMjM=",
                offset_seconds=4,
            ),
        ]

    if key == "dns_tunnel":
        ip = attacker_ip or "10.0.0.19"
        return [
            _mk_flow(
                ip,
                "8.8.8.8",
                53,
                "DNS",
                flags="",
                bytes_sent=280,
                packets=2,
                dns_query="aGVsbG8tdGhpcy1pcy1leGZpbC1kYXRhLTk4NzY1NDMyMTAx.c2-tunnel.example.net",
                process_name="powershell.exe",
                offset_seconds=0,
            ),
            _mk_flow(
                ip,
                "8.8.8.8",
                53,
                "DNS",
                flags="",
                bytes_sent=260,
                packets=2,
                dns_query="c3Rha2UtdG9rZW4tNGE5ZjIxOGI3Y2QzZTJmMWE5YjA.c2-tunnel.example.net",
                process_name="powershell.exe",
                offset_seconds=3,
            ),
            _mk_flow(ip, "8.8.8.8", 53, "DNS", flags="", bytes_sent=72, packets=1, dns_query="microsoft.com", offset_seconds=5),
        ]

    if key == "c2_beacon":
        ip = attacker_ip or "185.220.101.35"
        return [
            _mk_flow(target_ip, ip, 4444, "TCP", flags="SYN|ACK", bytes_sent=890, packets=14, payload_preview="meterpreter reverse_tcp stage beacon", process_name="rundll32.exe", offset_seconds=0),
            _mk_flow(ip, target_ip, 9050, "TCP", flags="PSH|ACK", bytes_sent=640, packets=8, payload_preview="TOR SOCKS5 control channel heartbeat", offset_seconds=4),
        ]

    # mixed_traffic: realistic baseline + embedded attacks
    flows: list[dict[str, Any]] = [
        _mk_flow("10.0.0.12", "142.250.190.46", 443, "HTTPS", flags="ACK", bytes_sent=4200, packets=18, process_name="chrome.exe", offset_seconds=-20),
        _mk_flow("10.0.0.14", "13.107.42.14", 443, "HTTPS", flags="ACK", bytes_sent=2800, packets=12, process_name="msedge.exe", offset_seconds=-16),
        _mk_flow("10.0.0.12", "1.1.1.1", 53, "DNS", flags="", bytes_sent=82, packets=1, dns_query="windowsupdate.microsoft.com", offset_seconds=-12),
        _mk_flow("10.0.0.15", "10.0.0.2", 445, "SMB", flags="ACK", bytes_sent=1540, packets=5, process_name="System", offset_seconds=-8),
    ]
    flows.extend(generate_network_scenario("port_scan", target_ip=target_ip))
    flows.extend(generate_network_scenario("sqli_http", target_ip=target_ip))
    flows.extend(generate_network_scenario("dns_tunnel", target_ip=target_ip))
    return flows


class NetworkSensor:
    """Live zero-driver connection monitor using psutil.net_connections()."""

    def __init__(self, on_flows: Callable[[list[dict[str, Any]]], Any]) -> None:
        self._on_flows = on_flows
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event: threading.Event | None = None
        self._seen_keys: set[tuple[str, int, str, int, str]] = set()
        self.state: dict[str, Any] = {
            "running": False,
            "mode": "psutil_live_connections",
            "psutil_available": psutil is not None,
            "interval_seconds": 5,
            "cycles": 0,
            "last_scan_at": None,
            "last_flows_count": 0,
            "last_error": None,
        }

    def snapshot_connections(self, only_new: bool = True) -> list[dict[str, Any]]:
        """Capture active TCP/UDP network connections from the local host."""
        if psutil is None:
            raise RuntimeError("psutil is not installed; live connection monitoring is unavailable")

        flows: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc).isoformat()
        current_keys: set[tuple[str, int, str, int, str]] = set()
        proc_cache: dict[int, str] = {}

        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            conns = []
            self.state["last_error"] = "Limited socket visibility (run as Administrator for full process mapping)."

        for c in conns:
            if not c.laddr:
                continue
            src_ip = str(c.laddr.ip)
            src_port = int(c.laddr.port)
            dst_ip = str(c.raddr.ip) if c.raddr else ""
            dst_port = int(c.raddr.port) if c.raddr else 0
            if not dst_ip or dst_ip in {"127.0.0.1", "::1", "0.0.0.0", "::"}:
                continue
            # Skip IPv4-mapped loopback
            if src_ip.startswith("::ffff:"):
                src_ip = src_ip[7:]
            if dst_ip.startswith("::ffff:"):
                dst_ip = dst_ip[7:]

            status = str(c.status or "")
            base_proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            protocol = PORT_PROTOCOL_HINTS.get(dst_port, base_proto)
            key = (src_ip, src_port, dst_ip, dst_port, protocol)
            current_keys.add(key)
            if only_new and key in self._seen_keys:
                continue

            proc_name = ""
            if c.pid:
                if c.pid in proc_cache:
                    proc_name = proc_cache[c.pid]
                else:
                    try:
                        proc_name = psutil.Process(c.pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        proc_name = ""
                    proc_cache[c.pid] = proc_name

            flags = "SYN" if "SYN" in status else ("ACK" if status == "ESTABLISHED" else status)
            flows.append(
                {
                    "flow_id": f"live-{uuid4().hex[:10]}",
                    "timestamp": now,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "bytes_sent": 0,
                    "packets": 1,
                    "flags": flags,
                    "payload_preview": f"state={status}" if status else "",
                    "dns_query": "",
                    "process_name": proc_name,
                    "source": "live_psutil",
                }
            )

        self._seen_keys = current_keys
        return flows

    def _loop(self, stop_event: threading.Event, interval_seconds: int) -> None:
        while not stop_event.is_set():
            try:
                flows = self.snapshot_connections(only_new=True)
                if flows and not stop_event.is_set():
                    self._on_flows(flows)
                with self._lock:
                    self.state["cycles"] += 1
                    self.state["last_flows_count"] = len(flows)
                    self.state["last_scan_at"] = datetime.now(timezone.utc).isoformat()
            except Exception as exc:
                with self._lock:
                    self.state["last_error"] = str(exc)
            stop_event.wait(interval_seconds)
        with self._lock:
            if self._stop_event is stop_event:
                self.state["running"] = False

    def start(self, interval_seconds: int = 5) -> dict[str, Any]:
        interval = max(2, min(120, int(interval_seconds)))
        with self._lock:
            if self.state["running"]:
                return dict(self.state)
            self.state["interval_seconds"] = interval
            self.state["last_error"] = None
            stop_event = threading.Event()
            self._stop_event = stop_event
            self.state["running"] = True
            t = threading.Thread(target=self._loop, args=(stop_event, interval), daemon=True)
            self._thread = t
            t.start()
            return dict(self.state)

    def stop(self) -> dict[str, Any]:
        with self._lock:
            stop_event = self._stop_event
            thread = self._thread
            if stop_event is not None:
                stop_event.set()
            self._stop_event = None
            self._thread = None
            self.state["running"] = False
            result = dict(self.state)
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        return result

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self.state)
