import os

from app.intel import store
from app.schemas import Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.utils import get_url, load_data, parse_url

from .rdap import lookup_domain_age


class DomainAnalyzer(SecurityModule):
    name = "domain_analyzer"
    description = "Checks domain characteristics: age and suspicious TLD."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        url = get_url(event)
        if url is None:
            return [self.no_target(event)]

        parsed = parse_url(url)
        if parsed is None:
            return [self.no_target(event, "The URL could not be parsed into a valid host.")]

        if parsed.is_ip:
            return [
                self.make_evidence(
                    event,
                    finding="No domain to analyze",
                    severity=Severity.INFO,
                    confidence=0.0,
                    data={"host": parsed.host},
                    explanation="The host is an IP address, so there is no domain name to check.",
                )
            ]

        rules = load_data("heuristics.json")["domain"]
        domain = parsed.registered_domain
        found: list[Evidence] = []

        tld_data = self._suspicious_tld(parsed.tld, rules)
        if tld_data is not None:
            found.append(
                self.make_evidence(
                    event,
                    finding="Suspicious top-level domain",
                    severity=Severity.MEDIUM,
                    confidence=0.6,
                    data={"domain": domain, "tld": parsed.tld, **tld_data},
                    explanation=f".{parsed.tld} is a TLD frequently used in abusive domains.",
                )
            )

        found.append(self._age_evidence(event, domain, rules["age_days"]))
        return found

    def _suspicious_tld(self, tld: str, rules: dict) -> dict | None:
        """Use TLD risk computed from the feeds when available, otherwise the fallback list."""
        if store.has_tld_stats():
            risk = store.tld_risk(tld)
            if risk and risk["flagged"]:
                return {"basis": "computed from feeds", "bad_hosts": risk["bad_hosts"], "lift": risk["lift"]}
            return None
        if tld in rules["fallback_suspicious_tlds"]:
            return {"basis": "fallback list"}
        return None

    def _age_evidence(self, event: SecurityEvent, domain: str, limits: dict) -> Evidence:
        age, source = self._find_age(event, domain)

        if age is None:
            return self.make_evidence(
                event,
                finding="Domain age unavailable",
                severity=Severity.INFO,
                confidence=0.0,
                data={"domain": domain, "domain_age_days": None},
                explanation="No registration date was supplied and no live lookup succeeded.",
            )

        if age <= limits["recent"]:
            finding, severity, confidence = "Recently registered domain", Severity.HIGH, 0.91
        elif age <= limits["new"]:
            finding, severity, confidence = "Newly registered domain", Severity.MEDIUM, 0.75
        elif age <= limits["young"]:
            finding, severity, confidence = "Young domain", Severity.LOW, 0.5
        else:
            finding, severity, confidence = "Established domain", Severity.INFO, 0.8

        return self.make_evidence(
            event,
            finding=finding,
            severity=severity,
            confidence=confidence,
            data={"domain": domain, "domain_age_days": age, "source": source},
            explanation=f"Domain was registered {age} day(s) ago.",
        )

    def _find_age(self, event: SecurityEvent, domain: str) -> tuple[int | None, str | None]:
        supplied = event.payload.get("domain_age_days")
        if isinstance(supplied, int) and not isinstance(supplied, bool) and supplied >= 0:
            return supplied, "event"

        if os.getenv("ENABLE_RDAP_LOOKUP", "false").lower() == "true":
            age = lookup_domain_age(domain)
            if age is not None:
                return age, "rdap"

        return None, None
