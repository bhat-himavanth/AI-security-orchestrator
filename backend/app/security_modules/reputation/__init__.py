from app.intel import store
from app.schemas import Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.utils import get_url, load_data, parse_url


def is_listed(host: str, domain: str, entries: set[str]) -> bool:
    if host in entries or domain in entries:
        return True
    return any(host.endswith("." + entry) for entry in entries)


class ReputationChecker(SecurityModule):
    name = "reputation"
    description = "Checks local overrides, threat feeds and the popularity ranking."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        url = get_url(event)
        if url is None:
            return [self.no_target(event)]

        parsed = parse_url(url)
        if parsed is None:
            return [self.no_target(event, "The URL could not be parsed into a valid host.")]

        overrides = load_data("reputation.json")
        feeds = store.feed_status()
        host, domain = parsed.host, parsed.registered_domain

        def freshness(sources: list[str]) -> dict:
            return {name: feeds[name].get("updated") for name in sources if name in feeds}

        def verdict(finding, severity, confidence, data, explanation) -> Evidence:
            return self.make_evidence(
                event,
                finding=finding,
                severity=severity,
                confidence=confidence,
                data={"domain": domain, **data},
                explanation=explanation,
            )

        feed_sources = store.listed_url(parsed.normalized_url)

        if is_listed(host, domain, set(overrides["known_malicious"])):
            main = verdict("Known malicious domain", Severity.CRITICAL, 0.99,
                           {"reputation": "known_malicious", "source": "local blocklist"},
                           f"{domain} is on the local blocklist.")
        elif feed_sources:
            main = verdict("Known malicious URL", Severity.CRITICAL, 0.99,
                           {"reputation": "known_malicious", "sources": feed_sources,
                            "list_updated": freshness(feed_sources)},
                           "This exact URL is listed in a threat feed.")
        elif is_listed(host, domain, set(overrides["known_safe"])):
            main = verdict("Known safe domain", Severity.INFO, 0.9,
                           {"reputation": "known_safe", "source": "local allowlist"},
                           f"{domain} is on the local allowlist.")
        else:
            rank = store.popular_rank(domain)
            host_sources = store.listed_host(host) if rank is None else []
            if host_sources:
                main = verdict("Host serves known malicious URLs", Severity.HIGH, 0.85,
                               {"reputation": "suspicious", "sources": host_sources,
                                "list_updated": freshness(host_sources)},
                               f"Other URLs on {host} are listed in a threat feed.")
            elif rank is not None:
                main = verdict("Popular domain", Severity.INFO, 0.7,
                               {"reputation": "popular", "rank": rank},
                               f"{domain} is ranked #{rank} in the popularity list. Popular does not prove safe.")
            else:
                main = verdict("Domain reputation unknown", Severity.INFO, 0.5,
                               {"reputation": "unknown"},
                               f"{domain} is not in any list that is currently loaded.")

        found = [main]

        problems = {
            name: {"loaded": info["loaded"], "age_hours": info.get("age_hours")}
            for name, info in feeds.items()
            if info["type"] == "url_list" and info["stale"]
        }
        if problems:
            found.append(
                self.make_evidence(
                    event,
                    finding="Threat feed data stale or missing",
                    severity=Severity.INFO,
                    confidence=0.0,
                    data={"feeds": problems},
                    explanation="Some threat feeds are missing or out of date, so 'unknown' is less reliable.",
                )
            )
        return found
