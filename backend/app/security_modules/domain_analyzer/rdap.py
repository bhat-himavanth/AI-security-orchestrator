import json
from datetime import datetime, timezone
from urllib.request import Request, urlopen

RDAP_URL = "https://rdap.org/domain/{domain}"
TIMEOUT_SECONDS = 3

_cache: dict[str, int] = {}


def lookup_domain_age(domain: str) -> int | None:
    """Ask the public RDAP service when a domain was registered.

    Returns the age in days, or None if the lookup fails. Only the domain
    name is sent, never the URL, path or any email content.
    """
    if domain in _cache:
        return _cache[domain]

    request = Request(RDAP_URL.format(domain=domain), headers={"Accept": "application/rdap+json"})
    try:
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            data = json.load(response)
    except (OSError, ValueError):
        return None

    if not isinstance(data, dict):
        return None

    for item in data.get("events", []):
        if item.get("eventAction") == "registration":
            age = _age_in_days(item.get("eventDate", ""))
            if age is not None:
                _cache[domain] = age
                return age
    return None


def _age_in_days(timestamp: str) -> int | None:
    try:
        registered = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if registered.tzinfo is None:
        registered = registered.replace(tzinfo=timezone.utc)
    return max((datetime.now(timezone.utc) - registered).days, 0)
