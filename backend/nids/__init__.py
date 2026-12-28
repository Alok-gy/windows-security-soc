"""Network Intrusion Detection System (NIDS) subsystem.

Provides zero-dependency live host connection monitoring (via psutil),
Suricata-inspired signature & sliding-window anomaly detection, pure-Python
PCAP parsing, synthetic attack traffic generation, and SIEM/SOAR escalation.
"""

from .engine import NIDSEngine
from .pcap_parser import parse_pcap_bytes
from .sensor import NetworkSensor, generate_network_scenario, SUPPORTED_SCENARIOS
from .signatures import DEFAULT_SIGNATURES, NIDSSignature, SignatureEngine, shannon_entropy
from .store import NIDSStore

__all__ = [
    "DEFAULT_SIGNATURES",
    "NIDSEngine",
    "NIDSSignature",
    "NIDSStore",
    "NetworkSensor",
    "SUPPORTED_SCENARIOS",
    "SignatureEngine",
    "generate_network_scenario",
    "parse_pcap_bytes",
    "shannon_entropy",
]
