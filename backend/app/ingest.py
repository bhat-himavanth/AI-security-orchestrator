"""Mail ingestion: turn a mail message into events, get one verdict for the message, and (optionally) act on a mailbox.

    python -m app.ingest links FILE.eml                         show which links would be analysed (offline; prints the links)
    python -m app.ingest eml FILE.eml [FILE.eml ...]            send messages to the running API and print the verdicts
    python -m app.ingest poll [--apply] [--loop SECONDS]        read new mail from an IMAP mailbox, send it to the API
    python -m app.ingest deliver FILE.eml [FILE.eml ...]        put .eml files into a mailbox as new mail (to try the poller on a test server)

The poller needs IMAP_HOST, IMAP_USER and IMAP_PASSWORD in the environment (IMAP_PORT 993 and IMAP_FOLDER INBOX by default;
IMAP_SSL=false is accepted only for a local test server).
Without --apply it only reads (the mailbox is opened read-only), prints what it would do, and remembers nothing.

Privacy: the message text is read in memory, only the links are kept, and only links are analysed. The subject, the sender and
the body are never stored, logged or printed. The message is identified by a hash of its Message-ID.
"""
import argparse
import base64
import binascii
import email
import hashlib
import imaplib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email import policy
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from pydantic import BaseModel, Field, model_validator

from app.decision import Action
from app.intel.paths import DATA_DIR
from app.schemas import SecurityEvent
from app.security_modules.utils import load_data

TEXT_URL = re.compile(r"""(?:https?://|www\.)[^\s"'<>\)\]]+""", re.IGNORECASE)
SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")
FOLDER_NAME = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")
MAILBOX_ACTIONS = {"none", "flag", "move"}
MODES = ("adaptive", "baseline_only", "ai_always")


class IngestError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.message, self.status = message, status


class ApiDown(Exception):
    """The API did not answer, or failed on its side. Nothing is marked as done."""


class ApiRejected(Exception):
    """The API refused this message (too large, unreadable). It will not work on a retry either."""

    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.status = status


# ---------- settings ----------

def load_config() -> dict:
    found = load_data("ingest.json")
    validate_config(found)
    return found


def validate_config(found: dict) -> None:
    """Fail loudly on a broken settings file instead of reading mail wrongly."""
    for key in ("max_message_bytes", "max_links", "max_url_length", "max_parts"):
        if not isinstance(found["limits"].get(key), int) or found["limits"][key] < 1:
            raise ValueError(f"limits.{key} must be a positive whole number")
    if not all(isinstance(item, str) and item == item.lower() for item in found["skip_schemes"]):
        raise ValueError("skip_schemes must be lower-case words")
    unwrap = found["unwrap"]
    if not isinstance(unwrap["enabled"], bool) or not 1 <= unwrap["max_depth"] <= 10:
        raise ValueError("unwrap.enabled must be true or false and unwrap.max_depth between 1 and 10")
    seen = set()
    for wrapper in unwrap["wrappers"]:
        if wrapper["id"] in seen:
            raise ValueError(f"duplicate wrapper id '{wrapper['id']}'")
        seen.add(wrapper["id"])
        if not wrapper["host_suffixes"] or not wrapper["params"]:
            raise ValueError(f"wrapper '{wrapper['id']}' needs host_suffixes and params")
    actions = [action.value for action in Action]
    if sorted(found["verdict_order"]) != sorted(actions):
        raise ValueError(f"verdict_order must list exactly {actions}")
    mailbox = found["mailbox"]
    if sorted(mailbox["actions"]) != sorted(actions) or not set(mailbox["actions"].values()) <= MAILBOX_ACTIONS:
        raise ValueError(f"mailbox.actions needs every action and values from {sorted(MAILBOX_ACTIONS)}")
    for key in ("folder", "quarantine_folder"):
        if not FOLDER_NAME.match(mailbox[key]):
            raise ValueError(f"mailbox.{key} may only hold letters, digits, dot, dash, underscore and slash")
    if not isinstance(mailbox["first_run_messages"], int) or mailbox["first_run_messages"] < 0:
        raise ValueError("mailbox.first_run_messages must be 0 or more")


# ---------- reading links ----------

class _Collector(HTMLParser):
    """Collect the places a click can lead to (links, image maps, form targets) and the visible text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.targets: list[str] = []
        self.text: list[str] = []
        self._hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._hidden += 1
        wanted = {"a": "href", "area": "href", "form": "action"}.get(tag)
        if wanted:
            for name, value in attrs:
                if name == wanted and value:
                    self.targets.append(value)

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._hidden:
            self._hidden -= 1

    def handle_data(self, data):
        if not self._hidden:
            self.text.append(data)


def _unwrap_once(url: str, found: dict) -> str | None:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    for wrapper in found["unwrap"]["wrappers"]:
        if not any(host == suffix or host.endswith("." + suffix) for suffix in wrapper["host_suffixes"]):
            continue
        if "path_prefix" in wrapper and not parts.path.startswith(wrapper["path_prefix"]):
            continue
        query = parse_qs(parts.query)
        for name in wrapper["params"]:
            for value in query.get(name, []):
                value = value.strip()
                if re.match(r"^https?://", value, re.IGNORECASE):
                    return value
    return None


def unwrap(url: str, found: dict) -> tuple[str, int]:
    """Security gateways rewrite every link to point at themselves. Analysing the wrapper would judge the gateway, not the destination."""
    depth = 0
    while found["unwrap"]["enabled"] and depth < found["unwrap"]["max_depth"]:
        target = _unwrap_once(url, found)
        if not target:
            break
        url, depth = target, depth + 1
    return url, depth


def _candidate(raw_url: str, from_text: bool, found: dict, stats: dict) -> str | None:
    url = raw_url.strip()
    if from_text:
        url = url.rstrip(".,;:!?'\"")
        if url.lower().startswith("www."):
            url = "http://" + url
    if not url:
        return None
    squeezed = re.sub(r"[\x00-\x20]+", "", url)  # browsers ignore tabs and line breaks, so this is how a link is read
    if squeezed.startswith("#"):
        stats["relative_skipped"] += 1
        return None
    scheme = SCHEME.match(squeezed)
    if scheme:
        if scheme.group(1).lower() in found["skip_schemes"]:
            stats["scheme_skipped"] += 1
            return None
    elif squeezed.startswith("//"):
        url = "https:" + squeezed
    else:
        stats["relative_skipped"] += 1  # "/login" or "page.html": there is no host to judge
        return None
    url, depth = unwrap(url, found)
    stats["unwrapped"] += int(depth > 0)
    if len(url) > found["limits"]["max_url_length"]:
        stats["too_long"] += 1
        return None
    return url


def collect_links(plains: list[str], htmls: list[str], found: dict, stats: dict) -> list[str]:
    """Links in the order of likelihood to be clicked: targets in HTML first, then links written out in the text."""
    targets, written = [], []
    for html_text in htmls:
        collector = _Collector()
        try:
            collector.feed(html_text)
            collector.close()
        except Exception:  # broken markup must not stop the message
            stats["html_errors"] += 1
        targets.extend(collector.targets)
        written.extend(TEXT_URL.findall(" ".join(collector.text)))
    for text in plains:
        written = TEXT_URL.findall(text) + written
    ordered, seen = [], set()
    for raw_url, from_text in [(item, False) for item in targets] + [(item, True) for item in written]:
        url = _candidate(raw_url, from_text, found, stats)
        if url is None:
            continue
        if url in seen:
            stats["duplicates"] += 1
            continue
        seen.add(url)
        ordered.append(url)
    return ordered


def new_stats() -> dict:
    return {"parts_read": 0, "parts_truncated": False, "attachments_skipped": 0, "relative_skipped": 0, "scheme_skipped": 0,
            "too_long": 0, "duplicates": 0, "unwrapped": 0, "html_errors": 0}


@dataclass
class Parsed:
    ref: str
    links: list[str]
    links_found: int
    stats: dict = field(default_factory=dict)


def _part_text(part) -> str:
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        try:
            return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")


def _finish(ref: str, plains: list[str], htmls: list[str], stats: dict, found: dict) -> Parsed:
    links = collect_links(plains, htmls, found, stats)
    return Parsed(ref=ref, links=links[:found["limits"]["max_links"]], links_found=len(links), stats=stats)


def parse_message(raw: bytes, found: dict | None = None) -> Parsed:
    """Read one RFC 822 message. Only the links leave this function."""
    found = found or load_config()
    if not raw or not raw.strip():
        raise IngestError("the message is empty")
    if len(raw) > found["limits"]["max_message_bytes"]:
        raise IngestError("the message is larger than the limit", 413)
    message = email.message_from_bytes(raw, policy=policy.default)
    plains, htmls, stats = [], [], new_stats()
    for number, part in enumerate(message.walk(), start=1):
        if number > found["limits"]["max_parts"]:
            stats["parts_truncated"] = True
            break
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment":
            stats["attachments_skipped"] += 1
            continue
        kind = part.get_content_type()
        if kind in ("text/plain", "text/html"):
            stats["parts_read"] += 1
            (htmls if kind == "text/html" else plains).append(_part_text(part))
    try:
        message_id = str(message.get("Message-ID") or "").strip()
    except Exception:
        message_id = ""
    basis = message_id.encode("utf-8", "replace") if message_id else raw[:100000]
    return _finish(hashlib.sha256(basis).hexdigest()[:16], plains, htmls, stats, found)


class IngestRequest(BaseModel):
    """A message as raw text, raw base64, or as the text and html parts a workflow tool already split."""

    raw: str | None = Field(default=None, max_length=8_000_000)
    raw_base64: str | None = Field(default=None, max_length=11_000_000)
    text: str | None = Field(default=None, max_length=8_000_000)
    html: str | None = Field(default=None, max_length=8_000_000)
    message_id: str | None = Field(default=None, max_length=998)

    @model_validator(mode="after")
    def one_kind_of_input(self):
        raw_given = self.raw is not None or self.raw_base64 is not None
        parts_given = self.text is not None or self.html is not None
        if self.raw is not None and self.raw_base64 is not None:
            raise ValueError("give raw or raw_base64, not both")
        if raw_given == parts_given:
            raise ValueError("give either raw / raw_base64 or text / html")
        return self


def parse_request(request: IngestRequest, found: dict | None = None) -> Parsed:
    found = found or load_config()
    if request.raw is not None:
        return parse_message(request.raw.encode("utf-8", "surrogateescape"), found)
    if request.raw_base64 is not None:
        try:
            return parse_message(base64.b64decode(request.raw_base64, validate=True), found)
        except binascii.Error:
            raise IngestError("raw_base64 is not valid base64")
    text, html = request.text or "", request.html or ""
    if len(text) + len(html) > found["limits"]["max_message_bytes"]:
        raise IngestError("the message is larger than the limit", 413)
    if not (text.strip() or html.strip()):
        raise IngestError("the message is empty")
    basis = request.message_id.strip() if request.message_id and request.message_id.strip() else (text + html)[:100000]
    return _finish(hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16], [text] if text else [], [html] if html else [], new_stats(), found)


def build_events(parsed: Parsed) -> list[SecurityEvent]:
    return [SecurityEvent(event_id=f"m{parsed.ref}-{number}", payload={"url": url}) for number, url in enumerate(parsed.links, start=1)]


# ---------- the verdict ----------

def summarize(event_id: str, audited: dict) -> dict:
    """Keep what the caller needs. No link, no domain, no text."""
    export, approval, action = audited["export"], audited.get("approval"), audited.get("action")
    if hasattr(export, "model_dump"):  # called inside the service the export is still a model; over HTTP it is a dict
        export = export.model_dump()
    plain = lambda value: getattr(value, "value", value)  # inside the service these are enum members; over HTTP they are words
    return {
        "event_id": event_id, "recommended_action": plain(export["recommended_action"]), "final_action": plain(export["final_action"]),
        "queue": plain(export["queue"]), "execution": plain(export["execution"]),
        "approval_id": approval["id"] if approval else None, "approval_merged": bool(approval and approval.get("merged")),
        "action_status": action["status"] if action else None,
    }


def assemble(parsed: Parsed, results: list[dict], found: dict | None = None) -> dict:
    """One verdict per message: the strongest action of any link."""
    found = found or load_config()
    order = found["verdict_order"]
    verdict, verdict_event = order[0], None
    for item in results:
        if verdict_event is None or order.index(item["final_action"]) > order.index(verdict):
            verdict, verdict_event = item["final_action"], item["event_id"]
    stats = parsed.stats
    return {
        "message_ref": parsed.ref, "links_found": parsed.links_found, "links_analyzed": len(results),
        "links_not_analyzed": parsed.links_found - len(results),
        "skipped": {key: stats[key] for key in ("attachments_skipped", "relative_skipped", "scheme_skipped", "too_long", "duplicates", "unwrapped", "html_errors", "parts_truncated")},
        "verdict": verdict, "verdict_event": verdict_event, "reason": None if results else "no_links",
        "results": results,
    }


# ---------- the mailbox poller ----------

def http_post(api_url: str, raw: bytes, mode: str | None, timeout: float = 900) -> dict:
    body = json.dumps({"raw_base64": base64.b64encode(raw).decode()}).encode()
    url = api_url.rstrip("/") + "/ingest/email" + (f"?mode={mode}" if mode else "")
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code >= 500:
            raise ApiDown(f"HTTP {error.code}")
        raise ApiRejected(error.code)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ApiDown(type(error).__name__)


def http_report(api_url: str, outcome: dict) -> bool:
    """Tell the service what was done to a message. The audit token is read the same way the service reads it."""
    try:
        from app.audit import api_token, load_config as audit_config
        request = urllib.request.Request(api_url.rstrip("/") + "/ingest/outcome", data=json.dumps(outcome).encode(),
                                         headers={"Content-Type": "application/json", audit_config()["auth"]["header"]: api_token()})
        with urllib.request.urlopen(request, timeout=30):
            return True
    except Exception:
        return False


def settings_from_env(env=os.environ) -> dict:
    missing = [name for name in ("IMAP_HOST", "IMAP_USER", "IMAP_PASSWORD") if not env.get(name)]
    if missing:
        raise ValueError(f"set {', '.join(missing)} in the environment")
    host = env["IMAP_HOST"]
    encrypted = env.get("IMAP_SSL", "true").strip().lower() not in ("0", "false", "no")
    if not encrypted and not (host in ("localhost", "127.0.0.1", "::1") or "." not in host):
        raise ValueError("IMAP_SSL=false is only allowed for a local test server (localhost or a docker service name): the password would travel unencrypted")
    return {"host": host, "port": int(env.get("IMAP_PORT") or (993 if encrypted else 143)), "user": env["IMAP_USER"],
            "password": env["IMAP_PASSWORD"], "folder": env.get("IMAP_FOLDER") or None, "encrypted": encrypted}


def connect_imap(settings: dict):
    client = (imaplib.IMAP4_SSL if settings.get("encrypted", True) else imaplib.IMAP4)(settings["host"], settings["port"])
    client.login(settings["user"], settings["password"])
    return client


def state_path() -> Path:
    return Path(os.getenv("INGEST_STATE_FILE") or DATA_DIR / "ingest" / "state.json")


def state_key(settings: dict, folder: str) -> str:
    return hashlib.sha256(f"{settings['host']}|{settings['user']}|{folder}".encode()).hexdigest()[:16]  # the address itself is not written down


def load_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def _flat(data) -> bytes:
    return b" ".join(item if isinstance(item, bytes) else item[0] for item in data or [] if item)


def _move(imap, uid: int, folder: str) -> bool:
    try:
        typ, _ = imap.uid("MOVE", str(uid), folder)
        if typ == "OK":
            return True
    except imaplib.IMAP4.error:
        pass  # this server or this Python has no MOVE: copy, then mark the original deleted
    typ, _ = imap.uid("COPY", str(uid), folder)
    if typ != "OK":
        return False
    typ, _ = imap.uid("STORE", str(uid), "+FLAGS", r"(\Deleted)")
    return typ == "OK"


def _flag(imap, uid: int) -> bool:
    typ, _ = imap.uid("STORE", str(uid), "+FLAGS", r"(\Flagged)")
    return typ == "OK"


def poll_once(connect, post, found: dict, settings: dict, apply: bool = False, mode: str | None = None, path: Path | None = None, say=print, report=None) -> dict:
    """Read new mail, get a verdict for each message, and with apply=True act on the mailbox.
    Stops without marking anything done when the API cannot be reached, so the message is retried."""
    path = path or state_path()
    mailbox = found["mailbox"]
    folder = settings.get("folder") or mailbox["folder"]
    summary = {"new": 0, "processed": 0, "verdicts": {}, "rejected": 0, "too_large": 0, "applied": 0, "stopped": None}
    imap = connect(settings)
    try:
        typ, _ = imap.select(folder, readonly=not apply)
        if typ != "OK":
            raise ValueError(f"cannot open the folder '{folder}'")
        validity = ((imap.response("UIDVALIDITY")[1] or [b"0"])[0] or b"0").decode()
        typ, data = imap.uid("SEARCH", None, "ALL")
        uids = sorted(int(item) for item in _flat(data).split())
        state = load_state(path)
        key = state_key(settings, folder)
        entry = state.get(key)
        if entry and entry.get("uidvalidity") == validity:
            todo = [uid for uid in uids if uid > entry["last_uid"]]
        else:
            if entry:
                say("The mailbox was rebuilt by the server (UIDVALIDITY changed): starting again from the newest messages.")
            todo = uids[-mailbox["first_run_messages"]:] if mailbox["first_run_messages"] else []
        summary["new"] = len(todo)
        if apply and not (entry and entry.get("uidvalidity") == validity) and uids and not todo:
            state[key] = {"uidvalidity": validity, "last_uid": max(uids)}
            save_state(path, state)
        if apply and mailbox["quarantine_folder"]:
            imap.create(mailbox["quarantine_folder"])  # exists already is fine; the answer is ignored
        for uid in todo:
            typ, data = imap.uid("FETCH", str(uid), "(RFC822.SIZE)")
            size = re.search(rb"RFC822\.SIZE (\d+)", _flat(data))
            if size and int(size.group(1)) > found["limits"]["max_message_bytes"]:
                summary["too_large"] += 1
                say(f"uid {uid}: skipped, larger than the limit")
            else:
                typ, data = imap.uid("FETCH", str(uid), "(BODY.PEEK[])")  # PEEK: reading does not mark the message as read
                raw = next((item[1] for item in data or [] if isinstance(item, tuple)), b"")
                try:
                    result = post(raw, mode)
                except ApiDown as error:
                    summary["stopped"] = f"the API did not answer ({error}); nothing after uid {uid - 1} was marked as done"
                    say(f"STOP: {summary['stopped']}")
                    break
                except ApiRejected as error:
                    summary["rejected"] += 1
                    say(f"uid {uid}: refused by the API ({error}), skipped")
                else:
                    verdict = result["verdict"]
                    action = mailbox["actions"][verdict]
                    summary["processed"] += 1
                    summary["verdicts"][verdict] = summary["verdicts"].get(verdict, 0) + 1
                    note = "nothing to do" if action == "none" else f"would {action}" + (f" to {mailbox['quarantine_folder']}" if action == "move" else "")
                    if apply and action != "none":
                        done = _move(imap, uid, mailbox["quarantine_folder"]) if action == "move" else _flag(imap, uid)
                        summary["applied"] += int(done)
                        if report and not report({"message_ref": result["message_ref"], "verdict": verdict, "action": action, "done": bool(done)}):
                            say("  note: the change could not be recorded in the audit log")
                        note = (note.replace("would ", "") + " done") if done else "FAILED: " + note.replace("would ", "")
                    say(f"uid {uid}: {result['links_analyzed']} of {result['links_found']} links analysed, verdict {verdict}{' (mail rules)' if result.get('verdict_source') == 'mail' else ''}: {note}"
                        + ("" if apply else " (dry run)"))
            if apply:
                state[key] = {"uidvalidity": validity, "last_uid": uid}
                save_state(path, state)
    finally:
        try:
            imap.logout()
        except Exception:
            pass
    return summary


# ---------- command line ----------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.ingest", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    links = commands.add_parser("links")
    links.add_argument("file")
    eml = commands.add_parser("eml")
    eml.add_argument("files", nargs="+")
    eml.add_argument("--mode", choices=MODES)
    eml.add_argument("--api", default=os.getenv("API_URL", "http://localhost:8000"))
    eml.add_argument("--json", action="store_true")
    deliver = commands.add_parser("deliver")
    deliver.add_argument("files", nargs="+")
    poll = commands.add_parser("poll")
    poll.add_argument("--apply", action="store_true")
    poll.add_argument("--loop", type=int, metavar="SECONDS")
    poll.add_argument("--mode", choices=MODES)
    poll.add_argument("--api", default=os.getenv("API_URL", "http://localhost:8000"))
    args = parser.parse_args(argv)

    try:
        found = load_config()
        if args.command == "links":
            parsed = parse_message(Path(args.file).read_bytes(), found)
            print(f"message {parsed.ref}: {parsed.links_found} links found, {len(parsed.links)} would be analysed")
            for number, url in enumerate(parsed.links, start=1):
                print(f"  {number}. {url}")
            print(f"  skipped: { {key: value for key, value in parsed.stats.items() if value and key != 'parts_read'} or 'nothing' }")
        elif args.command == "eml":
            for name in args.files:
                result = http_post(args.api, Path(name).read_bytes(), args.mode)
                if args.json:
                    print(json.dumps(result, indent=2))
                    continue
                print(f"{Path(name).name}: {result['links_analyzed']} of {result['links_found']} links analysed, verdict {result['verdict']}"
                      + (" (no links)" if result["reason"] == "no_links" else "")
                      + (f" [raised by the mail rules: {', '.join(result['mail']['rules'])}]" if result.get("verdict_source") == "mail" else ""))
                for item in result["results"]:
                    print(f"  {item['event_id']}: {item['final_action']} (queue {item['queue']}, {item['execution']})")
        elif args.command == "deliver":
            settings = settings_from_env()
            folder = settings["folder"] or found["mailbox"]["folder"]
            imap = connect_imap(settings)
            try:
                for name in args.files:
                    typ, _ = imap.append(folder, None, imaplib.Time2Internaldate(time.time()), Path(name).read_bytes())
                    print(f"{Path(name).name}: {'delivered to ' + folder if typ == 'OK' else 'FAILED'}")
            finally:
                imap.logout()
        else:
            settings = settings_from_env()
            while True:
                summary = poll_once(connect_imap, lambda raw, mode: http_post(args.api, raw, mode), found, settings, args.apply, args.mode,
                                    report=lambda outcome: http_report(args.api, outcome))
                print(f"done: {summary['new']} new, {summary['processed']} analysed, verdicts {summary['verdicts']}, "
                      f"{summary['applied']} changed in the mailbox" + ("" if args.apply else " (dry run: nothing changed, nothing remembered)"))
                if summary["stopped"] or not args.loop:
                    return 1 if summary["stopped"] else 0
                time.sleep(args.loop)
    except (ValueError, OSError, IngestError, ApiDown, ApiRejected, imaplib.IMAP4.error) as error:
        print(f"ERROR: {getattr(error, 'message', None) or error}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
