from abc import ABC, abstractmethod
from typing import Any

from app.provenance import derive_sources
from app.schemas import Evidence, SecurityEvent, Severity
from app.signals import find_signal


class SecurityModule(ABC):
    """Base class for every security check.

    A module takes an event and returns a list of Evidence.
    `cost` is "cheap" or "deep" and will be used for adaptive routing.
    """

    name: str
    description: str
    cost: str = "cheap"
    version: str = "1.0"

    @abstractmethod
    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        ...

    def make_evidence(
        self,
        event: SecurityEvent,
        *,
        finding: str,
        severity: Severity,
        confidence: float,
        data: dict[str, Any],
        explanation: str,
    ) -> Evidence:
        """Build a schema-1.0 Evidence. The finding text must exist in the signal catalog."""
        signal = find_signal(self.name, finding)
        return Evidence(
            event_id=event.event_id,
            module=self.name,
            signal=signal.id,
            finding=finding,
            direction=signal.direction,
            severity=severity,
            confidence=confidence,
            evidence=data,
            sources=derive_sources(data),
            explanation=explanation,
        )

    def no_target(
        self, event: SecurityEvent, reason: str = "The event payload has no usable 'url'."
    ) -> Evidence:
        return self.make_evidence(
            event,
            finding="No usable URL in event",
            severity=Severity.INFO,
            confidence=0.0,
            data={},
            explanation=reason,
        )
