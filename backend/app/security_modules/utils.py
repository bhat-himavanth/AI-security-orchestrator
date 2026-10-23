import ipaddress
import json
import re
import socket
import unicodedata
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
    unicode_host: str = ""


def load_data(filename: str) -> dict:
    """Read a JSON file from app/data. Read on every call, so edits apply immediately."""
    return json.loads((DATA_DIR / filename).read_text(encoding="utf-8"))


NUMERIC_HOST = re.compile(r"(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}")
_confusable_cache: dict = {"stamp": "unset", "table": {}}


def canonical_ip(host: str) -> str | None:
    """Browsers read 3232235777, 0xC0A80101 and 0300.0250.1.1 as 192.168.1.1. Return the dotted form, or None for a name."""
    if not NUMERIC_HOST.fullmatch(host):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return None


def blocked_scheme(url: str) -> str | None:
    """Name the scheme when the link is not a web link at all (javascript:, data:, ...). Browsers ignore tabs and line breaks inside it."""
    cleaned = re.sub(r"[\x00-\x20]+", "", url).lower()
    for scheme in load_data("heuristics.json")["url"]["blocked_schemes"]:
        if cleaned.startswith(scheme + ":"):
            return scheme
    return None


def confusable_table() -> dict[str, str]:
    """Letters from other alphabets that look like Latin ones. The downloaded Unicode table when present, else the bundled one."""
    path = feeds_dir() / "confusables.json"
    stamp = (str(path), path.stat().st_mtime_ns) if path.exists() else None
    if _confusable_cache["stamp"] != stamp:
        table = None
        if stamp is not None:
            try:
                table = json.loads(path.read_text(encoding="utf-8"))["map"]
            except (OSError, ValueError, KeyError):
                table = None
        if not isinstance(table, dict):
            table = load_data("confusables.json")["map"]
        _confusable_cache.update(stamp=stamp, table=table)
    return _confusable_cache["table"]


def skeleton(text: str) -> str:
    """Lower-case text with look-alike letters replaced by Latin ones, so a Cyrillic 'o' inside 'microsoft' reads as 'o'."""
    table = confusable_table()
    return "".join(table.get(char, char) for char in unicodedata.normalize("NFKC", text).lower())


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
    if blocked_scheme(url):
        return None
    try:
        parts = urlsplit(url if "://" in url else "//" + url)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None

    raw_host = host
    unicode_host = host
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    elif any(label.startswith("xn--") for label in host.split(".")):
        try:
            unicode_host = host.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    ip_text = canonical_ip(host)
    if ip_text:
        host = unicode_host = ip_text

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
        normalized_url=f"{parts.scheme.lower() or 'http'}://{parts.netloc.lower().replace(raw_host, host, 1)}{parts.path or '/'}{query}",
        unicode_host=unicode_host,
    )
