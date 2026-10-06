import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from app.schemas import SecurityEvent

DATA_DIR = Path(__file__).resolve().parents[1] / "data"

# Registered domains under these suffixes need three labels, e.g. example.co.uk
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "co.in", "ac.in", "gov.in", "org.in", "net.in",
    "co.jp", "com.br", "co.za",
}


@dataclass
class ParsedUrl:
    scheme: str
    host: str
    port: int | None
    path_and_query: str
    has_userinfo: bool
    is_ip: bool
    registered_domain: str
    tld: str


def load_data(filename: str) -> dict:
    """Read a JSON file from app/data. Read on every call, so edits apply immediately."""
    return json.loads((DATA_DIR / filename).read_text(encoding="utf-8"))


def get_url(event: SecurityEvent) -> str | None:
    url = event.payload.get("url")
    if isinstance(url, str) and url.strip():
        return url.strip()
    return None


def parse_url(url: str) -> ParsedUrl | None:
    """Break a URL into the parts the checks need. Returns None if it cannot be parsed."""
    try:
        parts = urlsplit(url if "://" in url else "//" + url)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    labels = host.split(".")
    if is_ip or len(labels) <= 2:
        registered = host
    elif ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        registered = ".".join(labels[-3:])
    else:
        registered = ".".join(labels[-2:])

    query = "?" + parts.query if parts.query else ""
    return ParsedUrl(
        scheme=parts.scheme,
        host=host,
        port=port,
        path_and_query=parts.path + query,
        has_userinfo="@" in parts.netloc,
        is_ip=is_ip,
        registered_domain=registered,
        tld=labels[-1],
    )
