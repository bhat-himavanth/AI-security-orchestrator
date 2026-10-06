from abc import ABC, abstractmethod
from typing import Any

from app.schemas import Evidence, SecurityEvent, Severity


class SecurityModule(ABC):
    """Base class for every security check.

    A module takes an event and returns a list of Evidence.
    `cost` is "cheap" or "deep" and will be used for adaptive routing.
    """

    name: str
    description: str
    cost: str = "cheap"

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
        return Evidence(
            event_id=event.event_id,
            module=self.name,
            finding=finding,
            severity=severity,
            confidence=confidence,
            evidence=data,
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
