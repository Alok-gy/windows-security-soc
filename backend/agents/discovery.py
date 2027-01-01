"""Lightweight UDP LAN discovery responder so endpoint agents find the SIEM even when its IP changes."""

from __future__ import annotations

import json
import logging
import os
import socket
import threading

logger = logging.getLogger(__name__)

DISCOVERY_PORT = 47510
DISCOVERY_MAGIC = b"SENTINEL_SOC_DISCOVER_V1"


class SIEMDiscoveryResponder:
    """Listens on UDP 47510 and answers agent discovery broadcasts with the SIEM HTTP port."""

    def __init__(self, http_port: int = 8000, listen_port: int = DISCOVERY_PORT) -> None:
        self.http_port = int(http_port)
        self.listen_port = int(listen_port)
        self.hostname = socket.gethostname()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None

    def start(self) -> bool:
        if self._thread is not None and self._thread.is_alive():
            return True
        if os.environ.get("SOC_DISABLE_DISCOVERY", "").strip().lower() in {"1", "true", "yes"}:
            return False
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", self.listen_port))
            sock.settimeout(1.0)
            self._sock = sock
        except OSError as exc:
            logger.debug("Discovery responder could not bind UDP/%s: %s", self.listen_port, exc)
            return False

        self._stop.clear()
        t = threading.Thread(target=self._serve, name="siem-udp-discovery", daemon=True)
        t.start()
        self._thread = t
        logger.info("SIEM LAN discovery responder listening on UDP/%s (advertising HTTP port %s)", self.listen_port, self.http_port)
        return True

    def _serve(self) -> None:
        sock = self._sock
        if sock is None:
            return
        reply = json.dumps(
            {
                "service": "sentinel-soc",
                "hostname": self.hostname,
                "port": self.http_port,
            }
        ).encode("utf-8")
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if data.strip() == DISCOVERY_MAGIC:
                try:
                    sock.sendto(reply, addr)
                except OSError:
                    continue

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None
