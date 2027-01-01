"""Automatic LAN discovery for locating the Sentinel SIEM server when its IP changes."""

from __future__ import annotations

import json
import socket

DISCOVERY_PORT = 47510
DISCOVERY_MAGIC = b"SENTINEL_SOC_DISCOVER_V1"


def discover_siem_server(timeout: float = 2.0, listen_port: int = DISCOVERY_PORT) -> str | None:
    """Broadcast a UDP discovery probe on the LAN and return ``http://<ip>:<port>`` if found."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(timeout)
        sock.sendto(DISCOVERY_MAGIC, ("255.255.255.255", listen_port))
        while True:
            data, addr = sock.recvfrom(2048)
            try:
                info = json.loads(data.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            if info.get("service") == "sentinel-soc":
                port = int(info.get("port") or 8000)
                return f"http://{addr[0]}:{port}"
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()
