from app.schemas import Evidence, SecurityEvent
from app.security_modules.base import SecurityModule


class UrlAnalyzer(SecurityModule):
    name = "url_analyzer"
    description = "Checks URL structure: length, HTTPS, IP-based URLs, suspicious characters."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        return self.not_implemented(event)
