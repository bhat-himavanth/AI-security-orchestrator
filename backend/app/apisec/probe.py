"""The cheap checks on one API request: regular expressions, set lookups and a little parsing. No network, no model.

probe() returns counts (0 or 1 per check, the number of items for personal data) and the few values the time
windows need (endpoint, object id, flow, login outcome, account, token). Nothing it returns holds request content.
"""
import base64
import html
import ipaddress
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from app.apisec.inventory import Inventory
from app.apisec.records import ApiRecord

WRITE_METHODS = {"POST", "PUT", "PATCH"}
RISKY_SCHEMES = {"file", "gopher", "dict", "ldap", "ldaps", "ftp", "jar", "netdoc", "tftp"}
METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.com"}
SCANNED_HEADERS = ("referer", "cookie", "x-forwarded-for", "x-api-version", "origin", "x-requested-with")


@dataclass
class Probe:
    counts: dict[str, int] = field(default_factory=dict)
    endpoint: int | None = None      # index of the inventory endpoint, None when the path is not listed
    object_id: str | None = None     # value of the object part of the path, e.g. 1001 in /users/1001
    flow: str | None = None          # sensitive flow this request belongs to, e.g. otp or checkout
    flow_limit: int | None = None
    login: int = 0                   # 0 not a login, 1 failed login, 2 successful login
    account: str | None = None       # the account the request ran as or tried to log in as (hashed before it is kept)
    token: str | None = None         # token id, or the token itself when there is no id (hashed before it is kept)

    def add(self, name: str, amount: int = 1) -> None:
        if amount:
            self.counts[name] = self.counts.get(name, 0) + amount


@lru_cache(maxsize=8)
def _compiled(patterns: tuple, flags: int) -> dict[str, re.Pattern]:
    return {name: re.compile(text, flags) for name, text in patterns}


def compiled(config: dict, section: str, flags: int = 0) -> dict[str, re.Pattern]:
    return _compiled(tuple(sorted(config[section].items())), flags)


def decoded(text: str) -> str:
    """The text, its URL-decoded forms (once and twice) and its HTML-unescaped form, so %27 or &lt; hide nothing."""
    once = unquote_plus(text)
    return "\n".join(dict.fromkeys([text, once, unquote_plus(once), html.unescape(once)]))


def body_text(body: Any) -> str:
    if body is None:
        return ""
    return body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)


def body_object(body: Any) -> Any:
    """The body as JSON when it is JSON (also when it arrived as a string), else as it is."""
    if isinstance(body, str):
        try:
            return json.loads(body)
        except ValueError:
            return body
    return body


def leaf_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from leaf_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from leaf_strings(item)


def depth(value: Any) -> int:
    deepest, stack = 0, [(value, 1)]
    while stack:
        item, level = stack.pop()
        deepest = max(deepest, level)
        children = item.values() if isinstance(item, dict) else item if isinstance(item, list) else []
        stack.extend((child, level + 1) for child in children)
    return deepest


def internal_host(host: str) -> bool:
    """True for loopback, private, link-local and metadata addresses, also when written as one number (2130706433)."""
    host = host.strip("[]").lower()
    if host in METADATA_HOSTS or host == "localhost" or host.endswith((".internal", ".local", ".localhost")):
        return True
    try:
        if re.fullmatch(r"0x[0-9a-f]{1,8}|\d{8,10}", host):
            address = ipaddress.IPv4Address(int(host, 0))  # a number too big for IPv4 raises: it is a number, not a host
        else:
            address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local or address.is_reserved or address.is_unspecified


def points_inside(value: str) -> bool:
    """Does a parameter value point the server at an internal address or a risky scheme (server-side request forgery)?"""
    value = unquote_plus(value.strip())
    if "://" in value:
        try:
            parts = urlsplit(value)
        except ValueError:
            return False
        return parts.scheme.lower() in RISKY_SCHEMES or internal_host(parts.hostname or "")
    host = value.split("/", 1)[0].rsplit(":", 1)[0] if re.fullmatch(r"[\w.\-\[\]:]+(/\S*)?", value) else ""
    # a bare value counts only when it looks like a host: a plain number (an id, an ISBN) is not one
    return bool(host) and ("." in host or host.startswith("0x") or host == "localhost") and internal_host(host)


def read_jwt(token: str) -> tuple[dict, dict, str] | None:
    """Header, claims and signature of a JWT, without verifying it. None when it is not a JWT."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        header, claims = (json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))) for part in parts[:2])
    except (ValueError, TypeError):
        return None
    return (header, claims, parts[2]) if isinstance(header, dict) and isinstance(claims, dict) else None


PARAMETER_TYPES = {  # from the narrowest to the widest; a learned schema names the narrowest that fits every value seen
    "int": re.compile(r"-?\d{1,18}"),
    "number": re.compile(r"-?\d+([.,]\d+)?"),
    "word": re.compile(r"[\w\s.,@:/+\-\ufffd]*"),
    "text": re.compile(r"[^\x00-\x1f<>\"'`;|\\{}$]*"),
}


def form_fields(raw, body) -> list[tuple[str, str]]:
    """Body fields: a JSON object's top-level values, or the fields of a form-encoded body (a=1&b=2)."""
    if isinstance(body, dict):
        return [(str(key), value if isinstance(value, str) else json.dumps(value)) for key, value in body.items()]
    if isinstance(raw, str) and "=" in raw and not raw.lstrip().startswith(("{", "[")):
        return parse_qsl(raw, keep_blank_values=True)
    return []


def fits(name: str, value: str, schema: dict, config: dict) -> bool:
    """Does a parameter fit the endpoint's schema: a known name, a value of the declared type, not far longer than seen?"""
    rule = schema.get(name)
    if rule is None:
        return False
    text = unquote_plus(value)
    kind = rule.get("type", "any")
    if kind in PARAMETER_TYPES and not PARAMETER_TYPES[kind].fullmatch(text):
        return False
    longest = rule.get("max")
    return longest is None or len(text) <= longest * config["limits"].get("parameter_length_slack", 1.5) + 4


def luhn(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        number = int(char)
        if position % 2:
            number = number * 2 - 9 if number > 4 else number * 2
        total += number
    return total % 10 == 0


def personal_items(sample: str, patterns: dict[str, re.Pattern]) -> int:
    emails = len(patterns["email"].findall(sample))
    cards = sum(1 for found in patterns["card"].finditer(sample) if 13 <= len(digits := re.sub(r"\D", "", found.group())) <= 19 and luhn(digits))
    return emails + cards


def probe(record: ApiRecord, inventory: Inventory, config: dict) -> Probe:
    result = Probe()
    ok = 200 <= record.status < 300
    path = record.path.split("?", 1)[0]
    query = record.query or (record.path.split("?", 1)[1] if "?" in record.path else "")
    body = body_object(record.body)
    text = body_text(record.body)

    # injection patterns, in every place an attacker controls
    places = [path, query, text, record.user_agent] + [record.headers.get(name, "") for name in SCANNED_HEADERS]
    scanned = decoded("\n".join(place for place in places if place))
    every_header = decoded("\n".join(record.headers.values()))
    for family, pattern in compiled(config, "patterns", re.IGNORECASE).items():
        # Log4Shell strings work from any header, so that family is looked for in all of them
        if pattern.search(scanned) or (family == "jndi" and pattern.search(every_header)):
            result.add(family)

    # backup, hidden and configuration files: what word-list scanners ask for first
    if re.search(config.get("sensitive_paths", "$^"), unquote_plus(path).lower()):
        result.add("sensitive_file")

    # a line break inside a path, a parameter or a header value forges log lines or injects headers
    values = [path] + [value for _, value in parse_qsl(query, keep_blank_values=True)] + list(record.headers.values())
    if any(re.search(r"[\r\n]", unquote_plus(value)) for value in values if value):
        result.add("crlf")

    # server-side request forgery: a parameter that points inside
    values = [value for _, value in parse_qsl(query, keep_blank_values=False)] + list(leaf_strings(body))
    if any(points_inside(value) for value in values if len(value) <= 2048):
        result.add("internal_address")

    # the inventory: is this endpoint known, current, called with its method, by a role that may call it?
    issues_tokens = False
    if len(inventory):
        match = inventory.match(record.method, path)
        endpoint = match.endpoint
        if endpoint is None:
            result.add("method_mismatch" if match.path_known else "unlisted_endpoint")
        else:
            result.endpoint = endpoint.index
            issues_tokens = endpoint.issues_tokens
            if endpoint.deprecated:
                result.add("retired_endpoint")
            if endpoint.roles and record.auth.role and record.auth.role.lower() not in endpoint.roles:
                result.add("role_mismatch")
                result.add("role_mismatch_ok", int(ok))
            if endpoint.object_param and endpoint.object_param in match.params:
                result.object_id = match.params[endpoint.object_param]
                if ok and record.owner and record.auth.subject and record.owner != record.auth.subject:
                    result.add("foreign_object")
            if endpoint.flow:
                result.flow, result.flow_limit = endpoint.flow, endpoint.flow_limit
            if record.method in WRITE_METHODS and endpoint.fields is not None and isinstance(body, dict):
                extra = {key.lower() for key in body} - {name.lower() for name in endpoint.fields}
                if extra:
                    result.add("undeclared_fields")
                    if extra & {name.lower() for name in config["privileged_fields"]}:
                        result.add("privileged_write")
                        result.add("privileged_write_ok", int(ok))
            if endpoint.params is not None:
                given = parse_qsl(query, keep_blank_values=True) + form_fields(record.body, body)
                if any(not fits(name, value, endpoint.params, config) for name, value in given):
                    result.add("parameter_mismatch")
            if endpoint.login:
                result.login = 2 if (record.login_success if record.login_success is not None else ok) else 1
                if isinstance(body, dict):
                    result.account = next((str(body[name]) for name in config["login_fields"] if body.get(name)), None)

    if not issues_tokens and (not len(inventory) or result.endpoint is None):
        # an endpoint the inventory does not describe: a login or token path answers with keys on purpose
        issues_tokens = bool(re.search(config.get("token_paths", "$^"), path.lower()))

    # size: huge bodies, deep nesting, giant page sizes
    limits = config["limits"]
    pages = [value for name, value in parse_qsl(query) if name.lower() in config["page_params"]]
    if (len(text) > limits["max_body_chars"] or depth(body) > limits["max_body_depth"]
            or (record.req_bytes or 0) > limits["max_request_bytes"]
            or any(value.isdigit() and int(value) > limits["max_page_size"] for value in pages)):
        result.add("oversized")

    agent = record.user_agent.lower()
    if any(name in agent for name in config["scanner_agents"]):
        result.add("scanner_agent")
    elif not agent.strip() or any(name in agent for name in config["scripted_agents"]):
        result.add("scripted_agent")

    # tokens: unsigned, expired but accepted, issued by or for someone else
    bearer = record.auth.jwt or record.headers.get("authorization", "")
    bearer = bearer[7:] if bearer.lower().startswith("bearer ") else bearer
    jwt = read_jwt(bearer) if bearer else None
    if jwt:
        header, claims, signature = jwt
        if str(header.get("alg", "")).lower() == "none" or not signature:
            result.add("unsigned_token")
            result.add("unsigned_token_ok", int(ok))
        expires = claims.get("exp")
        if isinstance(expires, (int, float)) and expires < record.epoch() and ok:
            result.add("expired_token_ok")
        expected = config["tokens"]
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        if (expected["expected_issuers"] and claims.get("iss") not in expected["expected_issuers"]) or \
                (expected["expected_audiences"] and not set(audiences) & set(expected["expected_audiences"])):
            result.add("token_claims")
    result.token = record.auth.token_id or (str(jwt[1].get("jti")) if jwt and jwt[1].get("jti") else None) or (bearer or None)
    if result.account is None:
        result.account = record.auth.subject or (str(jwt[1]["sub"]) if jwt and jwt[1].get("sub") else None)

    # what came back
    sample = record.response.sample or ""
    if sample:
        found = compiled(config, "response_patterns")
        result.add("response_sample")
        result.add("secret", int(not issues_tokens and bool(found["secret"].search(sample))))
        result.add("personal_data", personal_items(sample, found))
        result.add("stack_trace", int(bool(found["stack_trace"].search(sample))))
        result.add("database_error", int(bool(found["database_error"].search(sample))))
    return result
