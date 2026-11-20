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

# API events (Phase 25). Kept apart from the link signals, so the phishing tools (aggregator, ATT&CK tagger, AI view)
# see exactly the catalog they were built and trained on.
_API = [
    # api_request: what one request carries
    Signal("api.sql_injection", "api_request", "SQL injection pattern in a request", RISK),
    Signal("api.script_injection", "api_request", "Script injection pattern in a request", RISK),
    Signal("api.path_traversal", "api_request", "Path traversal pattern in a request", RISK),
    Signal("api.command_injection", "api_request", "Command or code injection pattern in a request", RISK),
    Signal("api.jndi_lookup", "api_request", "JNDI lookup string in a request", RISK),
    Signal("api.line_break_injection", "api_request", "Line break injected into a request", RISK),
    Signal("api.serialized_object", "api_request", "Serialized object in a request", RISK),
    Signal("api.parameter_mismatch", "api_request", "Parameter does not fit the API schema", RISK),
    Signal("api.sensitive_file", "api_request", "Request for a backup, hidden or configuration file", RISK),
    Signal("api.internal_address", "api_request", "Internal or metadata address in a parameter", RISK),
    Signal("api.unlisted_endpoint", "api_request", "Endpoint not in the API inventory", RISK),
    Signal("api.retired_endpoint", "api_request", "Deprecated endpoint called", RISK),
    Signal("api.method_mismatch", "api_request", "Method not declared for the endpoint", RISK),
    Signal("api.undeclared_fields", "api_request", "Undeclared fields in a request body", RISK),
    Signal("api.privileged_field_write", "api_request", "Privileged field written by the client", RISK),
    Signal("api.oversized_request", "api_request", "Oversized or deeply nested request", RISK),
    Signal("api.scripted_agent", "api_request", "Scripted or empty user agent", RISK),
    Signal("api.scanner_agent", "api_request", "Attack tool named in the user agent", RISK),
    Signal("api.no_inventory", "api_request", "No API inventory loaded", GAP),
    Signal("api.request_clean", "api_request", "No suspicious request content", NEUTRAL),
    # api_behaviour: what the client did over the time window
    Signal("api.rate_burst", "api_behaviour", "Request rate far above normal", RISK),
    Signal("api.id_enumeration", "api_behaviour", "Many object ids walked", RISK),
    Signal("api.object_denials", "api_behaviour", "Many object requests refused", RISK),
    Signal("api.foreign_object", "api_behaviour", "Object of another owner returned", RISK),
    Signal("api.endpoint_sweep", "api_behaviour", "Client walked most of the API", RISK),
    Signal("api.not_found_storm", "api_behaviour", "Many requests for missing paths", RISK),
    Signal("api.flow_abuse", "api_behaviour", "Sensitive business flow repeated beyond its limit", RISK),
    Signal("api.repeated_findings", "api_behaviour", "Attack patterns in many requests", RISK),
    Signal("api.known_bad_source", "api_behaviour", "Client address on a blocklist", RISK),
    Signal("api.allowlisted_client", "api_behaviour", "Client on the allowlist", BENIGN),
    Signal("api.behaviour_normal", "api_behaviour", "Request volume and pattern normal", NEUTRAL),
    # api_auth: logins, tokens and roles
    Signal("api.login_failures", "api_auth", "Many failed logins from one client", RISK),
    Signal("api.many_accounts", "api_auth", "Many different accounts tried", RISK),
    Signal("api.account_spread", "api_auth", "Account used from many addresses", RISK),
    Signal("api.token_shared", "api_auth", "Token used from many addresses", RISK),
    Signal("api.unsigned_token", "api_auth", "Unsigned token (alg none)", RISK),
    Signal("api.expired_token_accepted", "api_auth", "Expired token accepted", RISK),
    Signal("api.token_claims", "api_auth", "Token issuer or audience not expected", RISK),
    Signal("api.role_mismatch", "api_auth", "Privileged function called by a lower role", RISK),
    Signal("api.auth_normal", "api_auth", "Logins and tokens normal", NEUTRAL),
    # api_response: what came back
    Signal("api.secret_exposed", "api_response", "Secret or key in a response", RISK),
    Signal("api.personal_data_volume", "api_response", "Much personal data in responses", RISK),
    Signal("api.stack_trace", "api_response", "Stack trace in a response", RISK),
    Signal("api.database_error", "api_response", "Database error text in a response", RISK),
    Signal("api.error_storm", "api_response", "Many server errors for one client", RISK),
    Signal("api.no_response_data", "api_response", "No response samples to check", GAP),
    Signal("api.response_clean", "api_response", "Nothing sensitive in responses", NEUTRAL),
]

SIGNALS: dict[str, Signal] = {signal.id: signal for signal in _ALL}  # the link (phishing) catalog
API_SIGNALS: dict[str, Signal] = {signal.id: signal for signal in _API}
ALL_SIGNALS: dict[str, Signal] = {**SIGNALS, **API_SIGNALS}  # what evidence is validated against
_BY_MODULE_AND_TITLE = {(signal.module, signal.title): signal for signal in _ALL + _API}

assert len(ALL_SIGNALS) == len(_ALL) + len(_API), "duplicate signal id"
assert len(_BY_MODULE_AND_TITLE) == len(_ALL) + len(_API), "duplicate (module, title) pair"


def find_signal(module: str, title: str) -> Signal:
    for key in ((module, title), ("any", title)):
        if key in _BY_MODULE_AND_TITLE:
            return _BY_MODULE_AND_TITLE[key]
    raise KeyError(f"finding '{title}' of module '{module}' is not in the signal catalog (app/signals.py)")
