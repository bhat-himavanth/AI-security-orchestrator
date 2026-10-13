import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import urlsplit

from publicsuffixlist import PublicSuffixList

from app.intel.paths import DATA_DIR, feeds_dir
from app.schemas import SecurityEvent

_suffix_cache: dict = {"stamp": "unset", "psl": None}


@dataclass
class ParsedUrl:
    scheme: str
    host: str
    port: int | None
    path_and_query: str
    has_userinfo: bool
    is_ip: bool
    registered_domain: str
    public_suffix: str
    label: str
    tld: str
    normalized_url: str


def load_data(filename: str) -> dict:
    """Read a JSON file from app/data. Read on every call, so edits apply immediately."""
    return json.loads((DATA_DIR / filename).read_text(encoding="utf-8"))


def public_suffix_list() -> PublicSuffixList:
    """The downloaded Public Suffix List if present, otherwise the copy bundled with the library."""
    path = feeds_dir() / "public_suffix_list.dat"
    stamp = (str(path), path.stat().st_mtime_ns) if path.exists() else None
    if _suffix_cache["stamp"] != stamp:
        if stamp is None:
            psl = PublicSuffixList()
        else:
            with path.open(encoding="utf-8") as handle:
                psl = PublicSuffixList(handle)
        _suffix_cache.update(stamp=stamp, psl=psl)
    return _suffix_cache["psl"]


def split_host(host: str) -> tuple[str, str]:
    """Return (registered domain, public suffix), e.g. ('example.co.uk', 'co.uk')."""
    psl = public_suffix_list()
    suffix = psl.publicsuffix(host) or host.rsplit(".", 1)[-1]
    registered = psl.privatesuffix(host) or host
    return registered, suffix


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

    if is_ip:
        registered, suffix, label = host, host, host
    else:
        registered, suffix = split_host(host)
        label = registered[: -len(suffix) - 1] if registered.endswith("." + suffix) else registered

    query = "?" + parts.query if parts.query else ""
    return ParsedUrl(
        scheme=parts.scheme,
        host=host,
        port=port,
        path_and_query=parts.path + query,
        has_userinfo="@" in parts.netloc,
        is_ip=is_ip,
        registered_domain=registered,
        public_suffix=suffix,
        label=label,
        tld=host.rsplit(".", 1)[-1],
        normalized_url=f"{parts.scheme.lower() or 'http'}://{parts.netloc.lower()}{parts.path or '/'}{query}",
    )
