"""Readers for the public datasets used to evaluate the API module (Phase 26).

Each reader turns the rows of one dataset into labelled samples: an API record (the shape of app/apisec/records.py),
whether it is an attack, what kind, and which client sent it. Readers stream their file, so a 400 MB dataset never
has to fit in memory, and stop after `limit` samples.

  atrdf   API Traffic Research Dataset Framework (Cisco and Ariel University): generated API requests and responses,
          one label per request (SQL injection, XSS, directory traversal, RCE, Log4J, cookie injection, log forging)
  csic    HTTP DATASET CSIC 2010: generated requests to a web shop, normal or anomalous (attacks and malformed input)
  rba     Login Data Set for Risk-Based Authentication (Wiefling et al.): 33M logins synthesized from a real service;
          one label per address (Is Attack IP) and per login (Is Account Takeover)
  robots  Web robot detection server logs (Lagopoulos et al.): one month of real logs of a university library search
          engine. The dataset's own human/robot labels are per session and cannot be joined to the log lines, so the
          label here is a stand-in: the client declares itself a crawler in its user agent
  srbh    SR-BH 2020 (Riera et al.): requests caught by a honeypot, normal or one of several CAPEC attack classes
  bacml   BAC-ML-1M (enhanced_bac_results.csv): access-control test results, attack or not, BOLA or forced browsing

The SR-BH and BAC-ML readers follow the columns their publishers document; read the first lines of the file with
`python -m app.apisec.evaluate peek <dataset> <file>` if a reader reports that a column is missing.
"""
import csv
import io
import json
import re
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

HEADER_VALUE_MAX = 2048
BODY_MAX = 16000
SAMPLE_MAX = 4096


@dataclass
class Sample:
    record: dict          # fields of app.apisec.records.ApiRecord
    attack: bool
    kind: str             # the dataset's own class name, or "benign"
    client: str           # who sent it: a real address, or a per-request id for request-level datasets


def clip(text: str, limit: int) -> str:
    """Keep both ends of a long value: attacks often sit at the end (a Log4J string after a cookie)."""
    text = str(text)
    if len(text) <= limit:
        return text
    half = (limit - 3) // 2
    return text[:half] + "..." + text[-half:]


def small_headers(headers: dict) -> dict:
    return {str(name)[:64]: clip(value, HEADER_VALUE_MAX) for name, value in list(headers.items())[:30]}


def json_or_text(body):
    if body in (None, ""):
        return None
    if isinstance(body, (dict, list)):
        return body
    text = str(body)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, (dict, list)) and len(text) <= BODY_MAX:
            return parsed
    except ValueError:
        pass
    return clip(text, BODY_MAX)


def iter_json_array(path: Path, chunk: int = 1 << 22):
    """Objects of a top-level JSON array, read piece by piece (a position moves through the text; it is never copied per object)."""
    decoder = json.JSONDecoder()
    skip = re.compile(r"[\s,\[\]]*")
    with open(path, encoding="utf-8", errors="replace") as handle:
        buffer, position, done = handle.read(chunk), 0, False
        while True:
            position = skip.match(buffer, position).end()
            if position >= len(buffer):
                if done:
                    return
                piece = handle.read(chunk)
                done = not piece
                buffer, position = buffer[position:] + piece, 0
                continue
            try:
                item, end = decoder.raw_decode(buffer, position)
            except ValueError:
                if done:
                    return
                piece = handle.read(chunk)
                done = not piece
                buffer, position = buffer[position:] + piece, 0
                continue
            yield item
            position = end


def atrdf(path: str, limit: int | None = None):
    files = sorted(Path(path).glob("**/*_train.json")) if Path(path).is_dir() else [Path(path)]
    count = 0
    for file in files:
        for number, item in enumerate(iter_json_array(file)):
            request, response = item.get("request", {}), item.get("response", {})
            parts = urlsplit(request.get("url", "/"))
            headers = small_headers(request.get("headers", {}))
            tag = request.get("Attack_Tag")
            record = {
                "client_ip": f"atrdf-{file.stem}-{number}", "method": request.get("method", "GET"), "path": parts.path or "/",
                "query": clip(parts.query, 4096), "status": int(response.get("status_code") or 200),
                "user_agent": clip(headers.get("User-Agent", ""), 512), "headers": headers, "body": json_or_text(request.get("body")),
                "response": {"sample": clip(response.get("body") or "", SAMPLE_MAX)},
            }
            yield Sample(record, tag is not None, tag or "benign", record["client_ip"])
            count += 1
            if limit and count >= limit:
                return


def _csic_requests(text: str):
    """Split a CSIC file into requests: a request line, headers, a blank line, and for POST a body line."""
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i].rstrip("\r")
        match = re.match(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/1\.[01]$", line)
        if not match:
            i += 1
            continue
        method, url = match.groups()
        headers, i = {}, i + 1
        while i < len(lines) and lines[i].strip():
            name, _, value = lines[i].rstrip("\r").partition(":")
            headers[name.strip()] = value.strip()
            i += 1
        body = ""
        if method in ("POST", "PUT", "PATCH"):
            while i < len(lines) and not lines[i].strip():
                i += 1
            if i < len(lines) and not re.match(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) ", lines[i]):
                body = lines[i].rstrip("\r")
                i += 1
        yield method, url, headers, body


def csic(path: str, limit: int | None = None):
    """The two test files: normalTrafficTest.txt (normal) and anomalousTrafficTest.txt (anomalous). The training file is
    left out on purpose: nothing here is trained, and the test files are the ones the dataset defines for testing."""
    folder = Path(path)
    count = 0
    for name, attack in (("normalTrafficTest.txt", False), ("anomalousTrafficTest.txt", True)):
        text = (folder / name).read_text(encoding="latin-1")
        for number, (method, url, headers, body) in enumerate(_csic_requests(text)):
            parts = urlsplit(url)
            record = {
                "client_ip": f"csic-{int(attack)}-{number}", "method": method, "path": parts.path or "/", "query": clip(parts.query, 4096),
                "status": 200, "user_agent": clip(headers.get("User-Agent", ""), 512), "headers": small_headers(headers),
                "body": clip(body, BODY_MAX) if body else None,
            }
            yield Sample(record, attack, "anomalous" if attack else "benign", record["client_ip"])
            count += 1
            if limit and count >= limit:
                return


def _open_csv(path: Path, member: str):
    if path.suffix == ".zip":
        archive = zipfile.ZipFile(path)
        return io.TextIOWrapper(archive.open(member), encoding="utf-8", newline="")
    return open(path, encoding="utf-8", newline="")


def rba(path: str, limit: int | None = None):
    """Each login becomes POST /login with the account in the body; success gives 200, failure 401."""
    with _open_csv(Path(path), "rba-dataset.csv") as handle:
        for count, row in enumerate(csv.DictReader(handle), start=1):
            stamp = datetime.fromisoformat(row["Login Timestamp"]).replace(tzinfo=timezone.utc).timestamp()
            success = row["Login Successful"] == "True"
            record = {
                "ts": stamp, "client_ip": row["IP Address"], "method": "POST", "path": "/login", "status": 200 if success else 401,
                "user_agent": clip(row["User Agent String"], 512), "body": {"username": "u" + row["User ID"]},
                "geo": (row["Country"] or "")[:8] or None, "login_success": success,
            }
            kind = "account_takeover" if row["Is Account Takeover"] == "True" else "attack_ip" if row["Is Attack IP"] == "True" else "benign"
            yield Sample(record, row["Is Attack IP"] == "True", kind, row["IP Address"])
            if limit and count >= limit:
                return


CRAWLER = re.compile(r"bot\b|bot/|crawl|spider|slurp|archiver|fetcher|scrap|python-|curl/|wget|java/|go-http|httpclient|ia_archiver|feed", re.I)


def robots(path: str, limit: int | None = None):
    """One request per line of public_v2.json ("id":{...},). Requests come in time order."""
    line_pattern = re.compile(r'^\s*"[^"]+"\s*:\s*(\{.*\})\s*,?\s*$')
    count = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            found = line_pattern.match(line)
            if not found:
                continue
            try:
                row = json.loads(found.group(1))
            except ValueError:
                continue
            agent = row.get("useragent") or ""
            resource = row.get("resource") or "/"
            parts = urlsplit(resource if resource.startswith("/") else "/" + resource)
            record = {
                "ts": row.get("timestamp"), "client_ip": row.get("ip") or "unknown", "method": (row.get("method") or "GET")[:10],
                "path": parts.path or "/", "query": clip(parts.query, 4096), "status": int(row.get("response") or 200),
                "user_agent": clip(agent if agent != "-" else "", 512),
                "headers": {"referer": clip(row.get("referrer") or "", HEADER_VALUE_MAX)} if row.get("referrer") not in (None, "-") else {},
            }
            crawler = bool(CRAWLER.search(agent))
            yield Sample(record, crawler, "declared_crawler" if crawler else "browser_agent", record["client_ip"])
            count += 1
            if limit and count >= limit:
                return


def _pick(row: dict, *names: str) -> str:
    lowered = {key.lower().strip(): value for key, value in row.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()] or ""
    raise KeyError(f"none of the columns {names} is in the file (it has: {', '.join(list(row)[:12])}...)")


# A request can carry several CAPEC classes; it is counted under the most specific one, in this order.
SRBH_ORDER = ["66", "242", "88", "248", "34", "33", "126", "274", "16", "153", "194", "272", "310"]


def srbh(path: str, limit: int | None = None):
    """data_capec_multilabel.csv: one request per row, its parts in columns, one 0/1 column per CAPEC class; class 000 is normal."""
    with open(path, encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        classes = None
        for count, row in enumerate(reader, start=1):
            if classes is None:
                classes = [name for name in row if re.match(r"^\s*\d+\s*-\s", name)]
            hits = [name.strip() for name in classes if str(row[name]).strip() in ("1", "1.0", "True", "true")]
            if not hits:  # a few rows carry no class at all: they are left out, not guessed
                continue
            attack = any(not name.startswith("000") for name in hits)
            url = _pick(row, "request_http_request", "url", "request")
            parts = urlsplit(url if url.startswith(("http", "/")) else "/" + url)
            method = _pick(row, "request_http_method", "method") or "GET"
            body = ""
            try:
                body = _pick(row, "request_body", "body")
            except KeyError:
                pass
            headers = {}
            for name in ("user_agent", "referer", "cookie", "x_forwarded_for", "accept"):
                for key in (f"request_{name}", name):
                    if row.get(key):
                        headers[name.replace("_", "-")] = clip(row[key], HEADER_VALUE_MAX)
            status = 200
            try:
                status = int(float(_pick(row, "response_http_status_code", "status", "response_code") or 200))
            except (KeyError, ValueError):
                pass
            record = {
                "client_ip": f"srbh-{count}", "method": method.upper()[:10], "path": parts.path or "/", "query": clip(parts.query, 4096),
                "status": status if 100 <= status <= 599 else 200, "user_agent": headers.get("user-agent", "")[:512],
                "headers": headers, "body": json_or_text(body),
            }
            kinds = sorted((name for name in hits if not name.startswith("000")),
                           key=lambda name: SRBH_ORDER.index(name.split("-")[0].strip()) if name.split("-")[0].strip() in SRBH_ORDER else 99)
            yield Sample(record, attack, kinds[0] if kinds else "benign", record["client_ip"])
            if limit and count >= limit:
                return


def bacml(path: str, limit: int | None = None):
    """enhanced_bac_results.csv: one access-control test per row with the role, the resource, the expected and the granted
    access and whether it is an attack. Each row becomes one request by a user of that role; a granted access to a resource
    the role should not reach is answered 200, a denied one 403."""
    with open(path, encoding="utf-8", errors="replace", newline="") as handle:
        for count, row in enumerate(csv.DictReader(handle), start=1):
            role = _pick(row, "role", "user_role").strip().lower() or "user"
            resource = _pick(row, "resource", "endpoint", "url", "path") or "/"
            granted = _pick(row, "granted_access", "actual_access", "access_granted", "granted").strip().lower() in ("1", "true", "yes", "allowed", "granted")
            label = _pick(row, "is_attack", "attack", "label").strip().lower() in ("1", "true", "yes", "attack", "malicious")
            kind = "benign"
            try:
                kind = _pick(row, "attack_type", "vulnerability_type", "type").strip() or ("attack" if label else "benign")
            except KeyError:
                kind = "attack" if label else "benign"
            user = ""
            try:
                user = _pick(row, "user_id", "user", "session_id")
            except KeyError:
                pass
            parts = urlsplit(resource if resource.startswith(("http", "/")) else "/" + resource)
            record = {
                "client_ip": f"bac-{user or count}", "method": "GET", "path": parts.path or "/", "query": clip(parts.query, 4096),
                "status": 200 if granted else 403, "user_agent": "Mozilla/5.0", "auth": {"subject": user or None, "role": role[:64]},
            }
            yield Sample(record, label, kind if label else "benign", record["client_ip"])
            if limit and count >= limit:
                return


READERS = {"atrdf": atrdf, "csic": csic, "rba": rba, "robots": robots, "srbh": srbh, "bacml": bacml}
LEVEL = {"atrdf": "request", "csic": "request", "srbh": "request", "rba": "client", "robots": "client", "bacml": "client"}

