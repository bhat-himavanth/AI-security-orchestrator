from app.schemas import Evidence, SecurityEvent
from app.security_modules.base import SecurityModule


class ReputationChecker(SecurityModule):
    name = "reputation"
    description = "Looks up whether a domain is known malicious, known safe, or unknown."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        return self.not_implemented(event)
