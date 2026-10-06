from abc import ABC, abstractmethod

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

    def not_implemented(self, event: SecurityEvent) -> list[Evidence]:
        """Placeholder evidence used until a module's real logic exists."""
        return [
            Evidence(
                event_id=event.event_id,
                module=self.name,
                finding="Module not implemented yet",
                severity=Severity.INFO,
                confidence=0.0,
                explanation="Placeholder until the real check is built in Phase 3.",
            )
        ]
