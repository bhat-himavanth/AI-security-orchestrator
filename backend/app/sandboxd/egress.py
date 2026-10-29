"""The only way out of the browser: a small forwarding proxy that connects to the address it checked.

The browser is told to send every connection (pages, scripts, redirects, frames, web sockets) through this proxy. For each one the
proxy looks the name up once, refuses it unless every address is public (guard.check_target), and connects to one of the addresses
it just checked. Two attacks that a check on the address text cannot stop therefore fail:

  DNS rebinding   a name that answers 'public' to the check and 'private' to the connection: the proxy never asks twice
  web sockets     they do not pass through the page's request routing, but they pass through here

It speaks just enough HTTP for a browser: CONNECT tunnels for https (and wss), and plain http requests forwarded one at a time with
'Connection: close'. It does not read or keep anything it carries.
"""
import select
import socket
import socketserver
import threading
from urllib.parse import urlsplit

from app.sandboxd import guard
from app.sandboxd.guard import Refused

MAX_HEAD = 65536
MAX_BODY = 5_000_000
MAX_BYTES = 30_000_000  # from a server to the browser, per connection
MAX_CONNECTIONS = 300
IDLE_SECONDS = 30
CONNECT_SECONDS = 10
HOP_BY_HOP = {"proxy-connection", "connection", "keep-alive", "proxy-authorization", "te", "trailer"}


class Egress:
    """One proxy for one visit. start() gives the port the browser must use; the counters say what it did."""

    def __init__(self, allow=frozenset(), resolver=socket.getaddrinfo, connector=socket.create_connection, max_connections: int = MAX_CONNECTIONS):
        self.allow, self.resolver, self.connector, self.max_connections = allow, resolver, connector, max_connections
        self.lock = threading.Lock()
        self.connections, self.blocked, self.hosts = 0, 0, set()
        self.refusals: list[str] = []
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        self.server.daemon_threads = True
        self.server.egress = self

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def start(self) -> int:
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self.port

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # ----- one connection from the browser

    def open_upstream(self, host: str, port: int) -> socket.socket:
        """Check the name, then connect to one of the addresses that was checked. Raises Refused."""
        with self.lock:
            if self.connections >= self.max_connections:
                self.blocked += 1
                self.refusals.append("too_many_connections")
                raise Refused("too_many_connections")
            self.connections += 1
        try:
            addresses = guard.check_target(host, port, self.allow, self.resolver)
        except Refused as refusal:
            with self.lock:
                self.blocked += 1
                self.refusals.append(refusal.reason)
            raise
        last = None
        for address in addresses:
            try:
                upstream = self.connector((address, port), timeout=CONNECT_SECONDS)
                upstream.settimeout(IDLE_SECONDS)
                with self.lock:
                    self.hosts.add(host.lower().rstrip("."))
                return upstream
            except OSError as error:
                last = error
        raise ConnectionError(str(last))

    def serve(self, client: socket.socket) -> None:
        client.settimeout(IDLE_SECONDS)
        try:
            head, rest = _read_head(client)
            if head is None:
                return
            lines = head.split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3:
                return _reply(client, 400)
            method, target, _ = parts
            if method == "CONNECT":
                self.tunnel(client, target, rest)
            else:
                self.forward(client, method, target, lines[1:], rest)
        except (OSError, ValueError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def tunnel(self, client: socket.socket, target: str, rest: bytes) -> None:
        host, _, port = target.rpartition(":")
        try:
            upstream = self.open_upstream(host.strip("[]"), int(port))
        except Refused:
            return _reply(client, 403)
        except (ConnectionError, ValueError):
            return _reply(client, 502)
        with upstream:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            _relay(client, upstream)

    def forward(self, client: socket.socket, method: str, target: str, header_lines: list[str], rest: bytes) -> None:
        url = urlsplit(target)
        if url.scheme != "http" or not url.hostname:
            return _reply(client, 400)
        headers = []
        for line in header_lines:
            name, _, value = line.partition(":")
            low = name.strip().lower()
            if low == "upgrade" or (low == "connection" and "upgrade" in value.lower()):
                with self.lock:
                    self.blocked += 1
                    self.refusals.append("upgrade")
                return _reply(client, 403)  # a web socket over plain http: refused
            if low == "transfer-encoding":
                return _reply(client, 400)
            if low in HOP_BY_HOP or not name.strip():
                continue
            headers.append(line)
        length = next((int(line.partition(":")[2]) for line in headers if line.partition(":")[0].strip().lower() == "content-length"), 0)
        if not 0 <= length <= MAX_BODY:
            return _reply(client, 413)
        try:
            upstream = self.open_upstream(url.hostname, url.port or 80)
        except Refused:
            return _reply(client, 403)
        except ConnectionError:
            return _reply(client, 502)
        with upstream:
            path = (url.path or "/") + (f"?{url.query}" if url.query else "")
            upstream.sendall((f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(headers) + "\r\nConnection: close\r\n\r\n").encode("latin-1", "replace"))
            body = rest
            while len(body) < length:
                chunk = client.recv(65536)
                if not chunk:
                    break
                body += chunk
            if body:
                upstream.sendall(body[:length])
            sent = 0
            while sent < MAX_BYTES:
                data = upstream.recv(65536)
                if not data:
                    break
                client.sendall(data)
                sent += len(data)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.egress.serve(self.request)


def _read_head(client: socket.socket):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = client.recv(65536)
        if not chunk:
            return None, b""
        data += chunk
        if len(data) > MAX_HEAD:
            return None, b""
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("latin-1"), rest


REFUSED_HEADER = "X-Egress-Refused"


def _reply(client: socket.socket, code: int) -> None:
    reason = {400: "Bad Request", 403: "Forbidden", 413: "Payload Too Large", 502: "Bad Gateway"}.get(code, "Error")
    mark = f"{REFUSED_HEADER}: 1\r\n" if code == 403 else ""
    try:
        client.sendall(f"HTTP/1.1 {code} {reason}\r\n{mark}Content-Length: 0\r\nConnection: close\r\n\r\n".encode())
    except OSError:
        pass


def _relay(a: socket.socket, b: socket.socket) -> None:
    """Copy bytes both ways until one side closes, goes quiet or the limit is reached."""
    received = 0
    pair = {a: b, b: a}
    while True:
        ready, _, _ = select.select([a, b], [], [], IDLE_SECONDS)
        if not ready:
            return
        for source in ready:
            try:
                data = source.recv(65536)
            except OSError:
                return
            if not data:
                return
            if source is b:
                received += len(data)
                if received > MAX_BYTES:
                    return
            try:
                pair[source].sendall(data)
            except OSError:
                return
