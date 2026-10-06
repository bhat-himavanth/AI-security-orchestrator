from app.schemas import Evidence, SecurityEvent
from app.security_modules.base import SecurityModule


class DomainAnalyzer(SecurityModule):
    name = "domain_analyzer"
    description = "Checks domain characteristics: age and suspicious TLD."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        return self.not_implemented(event)
