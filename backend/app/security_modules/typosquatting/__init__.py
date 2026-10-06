from app.schemas import Evidence, SecurityEvent
from app.security_modules.base import SecurityModule


class TyposquattingDetector(SecurityModule):
    name = "typosquatting"
    description = "Detects domains that imitate trusted brands."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        return self.not_implemented(event)
