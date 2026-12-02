"""Event correlation: connect detection and baseline signals into incidents."""

from .models import CorrelationSignal, Incident
from .correlation_engine import CorrelationEngine
from .incident_store import IncidentStore

__all__ = ["CorrelationEngine", "CorrelationSignal", "Incident", "IncidentStore"]
