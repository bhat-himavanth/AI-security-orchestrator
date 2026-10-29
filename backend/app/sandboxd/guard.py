"""Which addresses the sandbox may open. Everything else is refused before any network traffic is made.

The sandbox fetches addresses that an attacker chose. Without this check an attacker could point it at your own network
(the API, n8n, the mail server, the cloud metadata address) and read the answer from the result. So the check is strict:
only http and https, only a few ports, only names with a dot that resolve to public addresses, and the same check is applied
again to every request the page makes and every redirect it follows.

The browser's own connections are checked a second time, at the moment of connecting, by egress.py, which connects to the address it
checked. So a name that answers with a public address now and a private one later (DNS rebinding) gains nothing.
"""
import ipaddress
import os
import re
import socket
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048
ALLOWED_PORTS = {80, 443, 8080, 8443}
FORBIDDEN_ENDINGS = ("localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "home.arpa", "corp", "private", "onion")
NUMERIC_LABEL = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$", re.IGNORECASE)
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class Refused(Exception):
    """The address may not be opened. 'reason' is a short code that is safe to show."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _public(address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        elif address in NAT64:
            address = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address.is_global and not address.is_multicast


def check_target(host: str, port: int, allow=frozenset(), resolver=socket.getaddrinfo) -> list[str]:
    """Which public addresses a host name may be reached at, or Refused. Used for every connection the browser makes.

    The caller must connect to one of the addresses returned, not look the name up again: a name that answers with a public
    address now and a private one a moment later (DNS rebinding) is only harmless if the address checked is the address used.
    """
    host = host.rstrip(".").lower()
    if (host, port) in allow:
        return [host]
    if port not in ALLOWED_PORTS:
        raise Refused("port")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not _public(literal):
            raise Refused("private_address")
    else:
        labels = host.split(".")
        if NUMERIC_LABEL.match(labels[-1]):
            raise Refused("odd_address_form")  # 2130706433, 0x7f.1, 127.1 and friends: other ways to write an address
        if len(labels) < 2:
            raise Refused("single_label_name")  # api, n8n, testmail, localhost: names that only exist inside a network
        if any(host == ending or host.endswith("." + ending) for ending in FORBIDDEN_ENDINGS):
            raise Refused("internal_name")
        try:
            host.encode("idna")
        except UnicodeError:
            raise Refused("bad_name")
    try:
        found = resolver(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise Refused("unresolvable")
    addresses = []
    for item in found:
        address = ipaddress.ip_address(item[4][0].split("%")[0])
        if not _public(address):
            raise Refused("private_address")
        if str(address) not in addresses:
            addresses.append(str(address))
    if not addresses:
        raise Refused("unresolvable")
    return addresses


def check_url(url: str, allow=frozenset(), resolver=socket.getaddrinfo) -> str:
    """Return the address when it may be opened, otherwise raise Refused.

    allow: pairs (host, port) that are let through without the address check. Empty in production; only the self-test uses it
    (for pages it serves from the loopback address). resolver: replaced in tests.
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise Refused("bad_url")
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise Refused("bad_url")
    if parts.scheme not in ("http", "https"):
        raise Refused("scheme")
    if parts.username is not None or parts.password is not None:
        raise Refused("credentials_in_url")
    if not host:
        raise Refused("no_host")
    check_target(host, port or (443 if parts.scheme == "https" else 80), allow, resolver)
    return url


def allowed_for_tests(environ=os.environ) -> frozenset:
    """Pairs (host, port) from SANDBOX_TEST_ALLOW="127.0.0.1:9000,...". Test setups only; empty (and not to be set) in production."""
    allow = set()
    for item in environ.get("SANDBOX_TEST_ALLOW", "").split(","):
        if ":" in item:
            host, port = item.rsplit(":", 1)
            allow.add((host.strip().lower(), int(port)))
    return frozenset(allow)
