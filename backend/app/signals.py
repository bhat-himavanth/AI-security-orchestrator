"""The catalog of every signal a module may report.

A signal is a stable, machine-readable name for one kind of finding. Fusion weights (Phase 5),
ablation experiments (Phase 14) and the audit log refer to signals, never to free text.
To add a finding: add it here first, then use its title in the module.
"""
from dataclasses import dataclass

from app.schemas import Direction


@dataclass(frozen=True)
class Signal:
    id: str
    module: str  # the module that reports it, or "any" when several modules share it
    title: str   # the finding text shown to people
    direction: Direction


RISK, BENIGN, GAP, NEUTRAL = Direction.RISK, Direction.BENIGN, Direction.GAP, Direction.NEUTRAL

_ALL = [
    # shared
    Signal("event.no_url", "any", "No usable URL in event", GAP),
    Signal("host.not_a_domain", "any", "No domain to analyze", NEUTRAL),
    # url_analyzer
    Signal("url.not_https", "url_analyzer", "Connection is not HTTPS", RISK),
    Signal("url.ip_host", "url_analyzer", "Host is an IP address", RISK),
    Signal("url.userinfo", "url_analyzer", "URL contains an @ sign", RISK),
    Signal("url.long", "url_analyzer", "Unusually long URL", RISK),
    Signal("url.deep_subdomains", "url_analyzer", "Many subdomain levels", RISK),
    Signal("url.punycode", "url_analyzer", "Punycode domain", RISK),
    Signal("url.many_hyphens", "url_analyzer", "Many hyphens in host", RISK),
    Signal("url.shortener", "url_analyzer", "URL shortener", RISK),
    Signal("url.odd_port", "url_analyzer", "Non-standard port", RISK),
    Signal("url.credential_words", "url_analyzer", "Several credential-related words", RISK),
    Signal("url.credential_word", "url_analyzer", "Credential-related word", RISK),
    Signal("url.malformed", "url_analyzer", "Malformed URL", RISK),
    Signal("url.non_web_scheme", "url_analyzer", "Non-web URL scheme", RISK),
    Signal("url.clean", "url_analyzer", "No suspicious URL characteristics", NEUTRAL),
    # domain_analyzer
    Signal("domain.suspicious_tld", "domain_analyzer", "Suspicious top-level domain", RISK),
    Signal("domain.age_recent", "domain_analyzer", "Recently registered domain", RISK),
    Signal("domain.age_new", "domain_analyzer", "Newly registered domain", RISK),
    Signal("domain.age_young", "domain_analyzer", "Young domain", RISK),
    Signal("domain.age_established", "domain_analyzer", "Established domain", BENIGN),
    Signal("domain.age_unavailable", "domain_analyzer", "Domain age unavailable", GAP),
    # typosquatting
    Signal("brand.official_domain", "typosquatting", "Trusted brand domain", BENIGN),
    Signal("brand.popular_domain", "typosquatting", "Popular domain", BENIGN),
    Signal("brand.impersonation", "typosquatting", "Possible brand impersonation", RISK),
    Signal("brand.none_detected", "typosquatting", "No brand impersonation detected", NEUTRAL),
    # reputation
    Signal("rep.malicious_domain", "reputation", "Known malicious domain", RISK),
    Signal("rep.malicious_url", "reputation", "Known malicious URL", RISK),
    Signal("rep.known_safe", "reputation", "Known safe domain", BENIGN),
    Signal("rep.host_listed", "reputation", "Host serves known malicious URLs", RISK),
    Signal("rep.popular", "reputation", "Popular domain", BENIGN),
    Signal("rep.unknown", "reputation", "Domain reputation unknown", GAP),
    Signal("rep.feeds_stale", "reputation", "Threat feed data stale or missing", GAP),
]

SIGNALS: dict[str, Signal] = {signal.id: signal for signal in _ALL}
_BY_MODULE_AND_TITLE = {(signal.module, signal.title): signal for signal in _ALL}

assert len(SIGNALS) == len(_ALL), "duplicate signal id"
assert len(_BY_MODULE_AND_TITLE) == len(_ALL), "duplicate (module, title) pair"


def find_signal(module: str, title: str) -> Signal:
    for key in ((module, title), ("any", title)):
        if key in _BY_MODULE_AND_TITLE:
            return _BY_MODULE_AND_TITLE[key]
    raise KeyError(f"finding '{title}' of module '{module}' is not in the signal catalog (app/signals.py)")
