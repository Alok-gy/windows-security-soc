"""Lightweight real-time endpoint agent for Windows Security SOC."""

from .config import AgentConfig
from .client import EndpointAgent

__all__ = ["AgentConfig", "EndpointAgent"]
__version__ = "1.0.0"
