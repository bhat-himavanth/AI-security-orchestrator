from app.schemas import Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.utils import get_url, load_data, parse_url


def is_listed(host: str, domain: str, entries: set[str]) -> bool:
    if host in entries or domain in entries:
        return True
    return any(host.endswith("." + entry) for entry in entries)


class ReputationChecker(SecurityModule):
    name = "reputation"
    description = "Looks up whether a domain is known malicious, known safe, or unknown."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        url = get_url(event)
        if url is None:
            return [self.no_target(event)]

        parsed = parse_url(url)
        if parsed is None:
            return [self.no_target(event, "The URL could not be parsed into a valid host.")]

        lists = load_data("reputation.json")
        malicious = set(lists["known_malicious"])
        safe = set(lists["known_safe"])
        host, domain = parsed.host, parsed.registered_domain

        if is_listed(host, domain, malicious):
            return [
                self.make_evidence(
                    event,
                    finding="Known malicious domain",
                    severity=Severity.CRITICAL,
                    confidence=0.99,
                    data={"domain": domain, "reputation": "known_malicious", "source": "local blocklist"},
                    explanation=f"{domain} is on the local blocklist.",
                )
            ]

        if is_listed(host, domain, safe):
            return [
                self.make_evidence(
                    event,
                    finding="Known safe domain",
                    severity=Severity.INFO,
                    confidence=0.9,
                    data={"domain": domain, "reputation": "known_safe", "source": "local allowlist"},
                    explanation=f"{domain} is on the local allowlist.",
                )
            ]

        return [
            self.make_evidence(
                event,
                finding="Domain reputation unknown",
                severity=Severity.INFO,
                confidence=0.5,
                data={"domain": domain, "reputation": "unknown"},
                explanation=f"{domain} is on neither the local blocklist nor the allowlist.",
            )
        ]
