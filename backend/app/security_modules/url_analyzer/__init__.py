from app.schemas import Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.utils import blocked_scheme, get_url, load_data, parse_url


class UrlAnalyzer(SecurityModule):
    name = "url_analyzer"
    description = "Checks URL structure: length, HTTPS, IP-based URLs, suspicious characters."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        url = get_url(event)
        if url is None:
            return [self.no_target(event)]

        scheme = blocked_scheme(url)
        if scheme:
            return [
                self.make_evidence(
                    event,
                    finding="Non-web URL scheme",
                    severity=Severity.HIGH,
                    confidence=0.95,
                    data={"scheme": scheme},
                    explanation=f"A {scheme}: link runs code or embeds content instead of opening a web page.",
                )
            ]

        parsed = parse_url(url)
        if parsed is None:
            return [
                self.make_evidence(
                    event,
                    finding="Malformed URL",
                    severity=Severity.MEDIUM,
                    confidence=0.7,
                    data={"length": len(url)},
                    explanation="The URL could not be parsed into a valid host.",
                )
            ]

        rules = load_data("heuristics.json")["url"]
        found: list[Evidence] = []

        def flag(finding, severity, confidence, data, explanation):
            found.append(
                self.make_evidence(
                    event,
                    finding=finding,
                    severity=severity,
                    confidence=confidence,
                    data=data,
                    explanation=explanation,
                )
            )

        if parsed.scheme != "https":
            flag("Connection is not HTTPS", Severity.MEDIUM, 0.6,
                 {"scheme": parsed.scheme or "none"},
                 "The link does not use HTTPS, so the page is not encrypted.")

        if parsed.is_ip:
            flag("Host is an IP address", Severity.HIGH, 0.9,
                 {"host": parsed.host},
                 "Legitimate services rarely use a raw IP address in links.")

        if parsed.has_userinfo:
            flag("URL contains an @ sign", Severity.HIGH, 0.85,
                 {"host": parsed.host},
                 "Text before the @ is ignored by browsers and can disguise the real destination.")

        if len(url) > rules["max_length"]:
            flag("Unusually long URL", Severity.MEDIUM, 0.6,
                 {"length": len(url), "limit": rules["max_length"]},
                 f"The URL is {len(url)} characters long, which can hide the real destination.")

        if not parsed.is_ip and parsed.host.count(".") > rules["max_subdomain_dots"]:
            flag("Many subdomain levels", Severity.MEDIUM, 0.6,
                 {"host": parsed.host, "dots": parsed.host.count(".")},
                 "Deeply nested subdomains are often used to imitate trusted sites.")

        if any(label.startswith("xn--") for label in parsed.host.split(".")):
            flag("Punycode domain", Severity.MEDIUM, 0.7,
                 {"host": parsed.host},
                 "Internationalized domains can use look-alike characters from other alphabets.")

        hyphens = parsed.host.replace("xn--", "").count("-")
        if hyphens >= rules["min_hyphens"]:
            flag("Many hyphens in host", Severity.LOW, 0.5,
                 {"host": parsed.host, "hyphens": hyphens},
                 "Long hyphenated hosts are common in throwaway phishing domains.")

        if parsed.registered_domain in rules["shorteners"]:
            flag("URL shortener", Severity.MEDIUM, 0.6,
                 {"host": parsed.host},
                 "A shortened link hides where it really leads.")

        if parsed.port not in (None, 80, 443):
            flag("Non-standard port", Severity.LOW, 0.5,
                 {"port": parsed.port},
                 "The link points to an unusual port.")

        searchable = (parsed.host + parsed.path_and_query).lower()
        words = [word for word in rules["suspicious_words"] if word in searchable]
        if len(words) >= 2:
            flag("Several credential-related words", Severity.MEDIUM, 0.65,
                 {"words": words},
                 "The link contains several words typical of credential-harvesting pages.")
        elif words:
            flag("Credential-related word", Severity.LOW, 0.5,
                 {"words": words},
                 "The link contains a word typical of credential-harvesting pages.")

        if not found:
            flag("No suspicious URL characteristics", Severity.INFO, 0.7,
                 {"host": parsed.host},
                 "None of the URL structure checks triggered.")

        return found
