"""Phase 20: assurance. Privacy, audit and human override, checked end to end on the real API.

    python -m app.assurance [--out FILE] [--json]

The scenario runs in this process against the real application (through a test client), with its own temporary audit database, token and
privacy key, so nothing of yours is read or changed. The mail and the addresses are invented and every sensitive value contains the
canary 'canary7731', so one search over every place the system writes to can show whether anything leaked. Every check says what it is a
check of (the requirement) and what it measured (the evidence). A check that cannot fail is worth nothing, so the scan is first shown to
find a planted canary.

Areas: Privacy, Human override, Fail-safe, Audit. The result is also stored as final/assurance.json, for 'finaleval report --assurance'.
"""
import argparse
import asyncio
import contextlib
import json
import logging
import os
import re
import sqlite3
import stat
import sys
import tempfile
import threading
from urllib.parse import urlencode
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

CANARY = "canary7731"
ANALYST = "ana.lyst"
AREAS = ("Privacy", "Human override", "Fail-safe", "Audit")
LINKS = [
    f"https://{CANARY}-login.example.com/verify?user=jane.{CANARY}@example.org",
    f"http://198.51.100.7/{CANARY}/login",
    f"https://t.co/q2phh6b?x={CANARY}",
    f"https://www.deltabeacon.net/{CANARY}/pricing",
    f"https://1inkedin-update.xyz/verify?e=jane.{CANARY}@example.org",
    f"https://amazon-support-billing.site/{CANARY}",
    f"https://malicious-example.test/{CANARY}",
    f"https://jane{CANARY}:{CANARY}@docs.meadowcrystal.io/guide",
    f"https://xn--pypal-4ve.com/secure?{CANARY}=1",
    f"https://www.paypal.com/docs/start#{CANARY}",
]


class Results:
    def __init__(self):
        self.items: list[dict] = []
        self.facts: dict = {}

    def add(self, ident: str, area: str, requirement: str, ok: bool, evidence: str) -> None:
        self.items.append({"id": ident, "area": area, "requirement": requirement, "ok": bool(ok), "evidence": evidence})


# ---------- isolation ----------

def reset_state() -> None:
    from app import audit, policy, privacy
    audit.reset_default_store()
    audit.reset_token_cache()
    privacy.reset_key_cache()
    policy.reset_state()


@contextlib.contextmanager
def routing_mode(mode: str = "adaptive"):
    """Run the link router in one mode whatever routing.json says. For the tests of the router and the policy themselves:
    the installed mode is chosen by evidence (python -m app.finalreport --apply, Phase 28c) and may be baseline_only."""
    from app import adaptive
    original = adaptive.load_data

    def pinned(filename: str) -> dict:
        data = original(filename)
        if filename == "routing.json":
            data["mode"] = mode
        return data

    adaptive.load_data = pinned
    try:
        yield
    finally:
        adaptive.load_data = original


@contextlib.contextmanager
def isolated(folder: Path):
    """Point the application at a throw-away audit database, token and key, with no feeds, no domain look-ups, no sandbox and no AI."""
    set_values = {"AUDIT_DB_FILE": str(folder / "audit.db"), "AUDIT_TOKEN_FILE": str(folder / "api.token"), "PRIVACY_KEY_FILE": str(folder / "privacy.key"),
                  "INTEL_ENABLED": "false", "ENABLE_RDAP_LOOKUP": "false", "OLLAMA_URL": "http://127.0.0.1:9"}
    cleared = ["AUDIT_API_TOKEN", "PRIVACY_KEY", "SANDBOX_ENABLED", "SANDBOX_URL", "SANDBOX_TEST_ALLOW", "ANALYST_AUTH", "AUTO_ADVICE"]
    saved = {name: os.environ.get(name) for name in [*set_values, *cleared]}
    os.environ.update(set_values)
    for name in cleared:
        os.environ.pop(name, None)
    reset_state()
    try:
        yield
    finally:
        for name, value in saved.items():
            os.environ.pop(name, None) if value is None else os.environ.__setitem__(name, value)
        reset_state()


class Reply:
    def __init__(self, status: int, body: bytes):
        self.status_code, self.content = status, body
        self.text = body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


class Client:
    """Calls the application through its ASGI interface in this process, so no web server and no test-client package is needed.
    It runs the application's own start-up, on a loop of its own, like a server would."""

    def __init__(self, app):
        self.app = app
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.inbox: asyncio.Queue | None = None
        self.lifespan = None

    def run(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout=300)

    async def start(self):
        self.inbox = asyncio.Queue()
        outbox: asyncio.Queue = asyncio.Queue()

        async def send(message):
            await outbox.put(message)

        self.lifespan = asyncio.create_task(self.app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, self.inbox.get, send))
        await self.inbox.put({"type": "lifespan.startup"})
        message = await outbox.get()
        if message["type"] != "lifespan.startup.complete":
            raise RuntimeError(f"the application did not start: {message}")

    async def stop(self):
        await self.inbox.put({"type": "lifespan.shutdown"})
        await self.lifespan

    def __enter__(self):
        self.run(self.start())
        return self

    def __exit__(self, *exc):
        self.run(self.stop())
        self.loop.call_soon_threadsafe(self.loop.stop)

    async def call(self, method: str, path: str, params, headers, body: bytes) -> Reply:
        raw = [(b"host", b"testserver"), (b"content-length", str(len(body)).encode())]
        raw += [(key.lower().encode(), value.encode()) for key, value in (headers or {}).items()]
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
                 "query_string": urlencode(params or {}).encode(), "headers": raw, "client": ("127.0.0.1", 50000), "server": ("testserver", 80), "state": {}}
        sent, parts, status = False, [], 500

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.sleep(3600)

        async def send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            elif message["type"] == "http.response.body":
                parts.append(message.get("body", b""))

        await self.app(scope, receive, send)
        return Reply(status, b"".join(parts))

    def request(self, method, path, params=None, json=None, content=None, headers=None):
        headers = dict(headers or {})
        if json is not None:
            content = globals()["json"].dumps(json).encode()
            headers.setdefault("content-type", "application/json")
        return self.run(self.call(method, path, params, headers, content or b""))

    def get(self, path, params=None, headers=None):
        return self.request("GET", path, params=params, headers=headers)

    def post(self, path, json=None, params=None, headers=None, content=None):
        return self.request("POST", path, params=params, json=json, content=content, headers=headers)


class LogCatcher(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage())
        except Exception:  # noqa: BLE001 - a broken log call must not stop the scenario
            self.lines.append("<unreadable>")


# ---------- helpers ----------

def canary_mail(number: int, link: str) -> str:
    message = EmailMessage()
    message["From"] = f"Jane {CANARY.title()} <jane.{CANARY}@example.org>"
    message["To"] = f"bob.{CANARY}@example.net"
    message["Subject"] = f"Invoice {number} for {CANARY}"
    message["Message-ID"] = f"<assurance-{number}@example.org>"
    message.set_content(f"Hello Bob {CANARY.title()}, the invoice is at {link} and is due soon.")
    if number % 2 == 0:
        message.add_alternative(f'<p>Hello Bob {CANARY.title()}, <a href="{link}">open the invoice</a>.</p>', subtype="html")
    return message.as_string()


def holds_canary(data) -> bool:
    if isinstance(data, bytes):
        return CANARY.encode() in data.lower()
    return CANARY in str(data).lower()


def files_of(folder: Path) -> list[Path]:
    return sorted(path for path in folder.iterdir() if path.is_file() and path.name.startswith("audit.db"))


def copy_database(source: Path, target: Path) -> None:
    origin, copy = sqlite3.connect(source), sqlite3.connect(target)
    try:
        origin.backup(copy)
    finally:
        origin.close()
        copy.close()


class Api:
    """The real application, with a count of what was sent to it, so the log can be checked against it."""

    def __init__(self, client, token: str):
        self.client, self.headers = client, {"X-Audit-Token": token}
        self.decisions = 0
        self.mails = 0

    def audited(self, event_id: str, url: str, policy_mode: str = "semi_auto", age: int | None = 2):
        payload = {"url": url} if age is None else {"url": url, "domain_age_days": age}
        response = self.client.post("/analyze/audited", params={"mode": "baseline_only", "policy_mode": policy_mode}, json={"event_id": event_id, "payload": payload})
        self.decisions += 1
        return response.json()

    def ingest(self, raw: str, mode: str = "baseline_only"):
        response = self.client.post("/ingest/email", params={"mode": mode, "policy_mode": "semi_auto"}, json={"raw": raw})
        body = response.json()
        self.mails += 1
        self.decisions += body.get("links_analyzed", 0)
        return response, body

    def post(self, path: str, body: dict | None = None, token: bool = True, params: dict | None = None):
        return self.client.post(path, json=body, params=params, headers=self.headers if token else {})


def phishing_events(count: int) -> list[tuple[str, str]]:
    """Distinct domains that the rules alone rate QUARANTINE (age 2 days), found among invented phishing links."""
    from app import dataset
    from app.decision import decide_baseline
    from app.fusion import fuse
    from app.runner import run_modules
    from app.schemas import SecurityEvent
    from app.security_modules.utils import parse_url
    found, domains = [], set()
    for row in dataset.synthetic_rows(900, 11, 1.0):
        event = SecurityEvent(event_id="x", payload={"url": row["url"], "domain_age_days": 2})
        parsed = parse_url(row["url"])
        if parsed is None or parsed.registered_domain in domains:
            continue
        if decide_baseline(fuse("x", run_modules(event))).recommended_action.value == "QUARANTINE":
            domains.add(parsed.registered_domain)
            found.append((f"CB{len(found):03d}", row["url"]))
        if len(found) == count:
            return found
    raise RuntimeError(f"only {len(found)} distinct quarantine-rated links found among the invented ones")


# ---------- the checks ----------

def privacy_checks(api: Api, results: Results, folder: Path, catcher: LogCatcher) -> None:
    from app import privacy
    from app.schemas import SecurityEvent
    area = "Privacy"
    scratch = folder / "planted.bin"
    scratch.write_bytes(b"xx" + CANARY.upper().encode() + b"yy")
    results.add("P0", area, "The scan used below can find a canary (a check that cannot fail proves nothing)", holds_canary(scratch.read_bytes()) and not holds_canary(b"nothing here"),
                "a planted canary is found, and a file without one is not")
    responses = []
    for number, link in enumerate(LINKS, start=1):
        response, body = api.ingest(canary_mail(number, link))
        responses.append((response.status_code, json.dumps(body)))
    ok = all(code == 200 for code, _ in responses)
    results.add("P1", area, "A message is analysed and answered without its text, addresses or links in the answer", ok and not any(holds_canary(text) for _, text in responses),
                f"{len(LINKS)} messages with canaries in the sender, recipient, subject, text and link: {sum(code == 200 for code, _ in responses)} answered, "
                f"{sum(holds_canary(text) for _, text in responses)} answers contain a canary")
    database = b"".join(path.read_bytes() for path in files_of(folder))
    results.add("P2", area, "The audit database holds no address, text or link of a message", not holds_canary(database),
                f"{len(files_of(folder))} database files, {len(database)} bytes searched: {database.lower().count(CANARY.encode())} canaries")
    entries_text = "".join(api.client.get("/audit/entries", params={"limit": 500, "after_seq": after}).text for after in (0,))
    reads = entries_text + api.client.get("/audit/status").text + api.client.get("/approvals", params={"status": "all", "limit": 200}).text + api.client.get("/actions", params={"limit": 200}).text
    results.add("P3", area, "What the read endpoints return (log, status, approvals, actions) holds no canary", not holds_canary(reads), f"{len(reads)} characters searched")
    payloads = [row[0] for row in sqlite3.connect(folder / "audit.db").execute("SELECT payload FROM audit_log")]
    flagged = [text for text in payloads if "://" in text or re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)]
    results.add("P4", area, "No entry of the log contains a link or an e-mail address, whatever its content", not flagged, f"{len(payloads)} entries scanned, {len(flagged)} with '://' or an address")
    event = SecurityEvent(event_id="EVT-priv", payload={"url": f"https://u:p@{CANARY}-x.example.com/a/b?email=jane.{CANARY}@example.org", "domain_age_days": 2})
    view = api.client.post("/privacy/ai-view", json=event.model_dump(mode="json")).json()
    results.add("P5", area, "What the local model is shown holds nothing from the event (no link, host, query or address)", not holds_canary(json.dumps(view)) and not privacy.find_leaks(event, view.get("view", view)),
                f"{len(json.dumps(view))} characters, {len(privacy.find_leaks(event, view.get('view', view)))} findings by the leak scanner")
    export = api.client.post("/analyze/export", params={"mode": "baseline_only"}, json=event.model_dump(mode="json")).json()
    results.add("P6", area, "The pseudonymous export record holds nothing from the event", not holds_canary(json.dumps(export)) and not privacy.find_leaks(event, export),
                f"{len(privacy.find_leaks(event, export))} findings by the leak scanner")
    bad = api.client.post("/ingest/email", json={"raw": f"Subject: {CANARY}\r\n\r\nbody {CANARY}", "text": f"also {CANARY}"})
    results.add("P7", area, "A refused message is not echoed back", bad.status_code == 422 and not holds_canary(bad.text), f"HTTP {bad.status_code}, answer {len(bad.text)} characters, canaries {int(holds_canary(bad.text))}")
    logging.getLogger("uvicorn.error").info("redaction check: %s", f"https://{CANARY}-log.example.com/x?email=jane.{CANARY}@example.org")
    results.add("P8", area, "Log lines are redacted, and the log of this scenario holds no canary", not any(holds_canary(line) for line in catcher.lines) and bool(catcher.lines),
                f"{len(catcher.lines)} log lines, including one that tried to log a canary link on purpose")
    token, key = folder / "api.token", folder / "privacy.key"
    modes = {path.name: stat.S_IMODE(path.stat().st_mode) for path in (token, key) if path.exists()}
    results.add("P9", area, "The token and the pseudonymisation key are readable by their owner only", len(modes) == 2 and all(mode == 0o600 for mode in modes.values()),
                ", ".join(f"{name} {oct(mode)}" for name, mode in modes.items()))
    results.facts["messages"] = len(LINKS)


def override_checks(api: Api, results: Results, folder: Path) -> dict:
    from app import policy
    area = "Human override"
    block = api.audited("OV-1", "https://malicious-example.test/pay", "advisory")
    quarantine = api.audited("OV-2", "https://1inkedin-update.xyz/verify", "advisory")
    other = api.audited("OV-3", "https://amazon-support-billing.site/help", "advisory")
    pending = [item for item in (block, quarantine, other) if item["approval"]]
    actions = api.client.get("/actions", params={"limit": 200}).json()
    records = {item["export"]["record_ref"] for item in pending}
    results.add("H1", area, "In advisory mode nothing disruptive happens by itself: a BLOCK or QUARANTINE waits for a person",
                len(pending) == 3 and all(item["export"]["execution"] == "pending_approval" and item["action"] is None for item in pending) and not any(a["record_ref"] in records for a in actions),
                f"{len(pending)} of 3 wait in the queue 'approval'; {sum(a['record_ref'] in records for a in actions)} actions exist for them")
    unauth = [api.post(f"/approvals/{quarantine['approval']['id']}/decide", {"decision": "approve", "analyst": ANALYST}, token=False),
              api.post("/feedback", {"record_ref": quarantine["export"]["record_ref"], "verdict": "benign", "analyst": ANALYST}, token=False),
              api.post("/audit/anchor", token=False), api.post("/approvals/expire", token=False),
              api.post("/ingest/outcome", {"message_ref": "0123456789abcdef", "verdict": "ALERT", "action": "flag", "done": True}, token=False),
              api.post("/sandbox/detonate", {"url": "https://example.com/"}, token=False)]
    wrong = api.client.post(f"/approvals/{quarantine['approval']['id']}/decide", json={"decision": "approve", "analyst": ANALYST}, headers={"X-Audit-Token": "x" * 48})
    still = api.client.get(f"/approvals/{quarantine['approval']['id']}").json()
    results.add("H2", area, "Only a holder of the audit token can approve, reject, give feedback, anchor, expire or report; nothing changes without it",
                all(r.status_code == 403 for r in unauth) and wrong.status_code == 403 and still["status"] == "pending",
                f"{len(unauth)} calls without a token: {sorted({r.status_code for r in unauth})}; a wrong token: {wrong.status_code}; the approval is still '{still['status']}'")
    approved = api.post(f"/approvals/{quarantine['approval']['id']}/decide", {"decision": "approve", "analyst": ANALYST, "note": "checked by hand"}).json()
    entries = api.client.get("/audit/entries", params={"kind": "approval_decided", "limit": 50}).json()
    results.add("H3", area, "An approval by a person runs the action, and the log says who decided",
                approved["approval"]["status"] == "approved" and approved["action"]["status"] == "executed" and approved["action"]["action"] == "QUARANTINE" and any(item["payload"].get("analyst") == ANALYST for item in entries),
                f"approval '{approved['approval']['status']}', action {approved['action']['action']} '{approved['action']['status']}', the log names '{ANALYST}'")
    rejected = api.post(f"/approvals/{block['approval']['id']}/decide", {"decision": "reject", "analyst": ANALYST}).json()
    after = api.client.get("/actions", params={"limit": 200}).json()
    results.add("H4", area, "A rejected proposal never runs", rejected["approval"]["status"] == "rejected" and rejected["action"] is None and not any(a["record_ref"] == block["export"]["record_ref"] for a in after),
                f"approval '{rejected['approval']['status']}', no action for the record")
    again = api.post(f"/approvals/{block['approval']['id']}/decide", {"decision": "approve", "analyst": ANALYST})
    results.add("H5", area, "A decided approval cannot be decided again", again.status_code == 409, f"HTTP {again.status_code}")
    released = api.post(f"/actions/{approved['action']['id']}/release", {"analyst": ANALYST, "note": "false alarm"})
    twice = api.post(f"/actions/{approved['action']['id']}/release", {"analyst": ANALYST})
    automatic_block = api.audited("OV-4", "https://malicious-example.test/auto", "semi_auto")
    block_release = api.post(f"/actions/{automatic_block['action']['id']}/release", {"analyst": ANALYST})
    results.add("H6", area, "A quarantine can be undone by a person; a block, which cannot be undone, says so; nothing is released twice",
                released.status_code == 200 and released.json()["status"] == "released" and twice.status_code == 409 and automatic_block["action"]["reversible"] is False and block_release.status_code == 409,
                f"release of a quarantine {released.status_code} ('{released.json().get('status')}'), a second release {twice.status_code}, release of a BLOCK {block_release.status_code}")
    review = api.audited("OV-5", "https://www.deltabeacon.net/pricing", "semi_auto")
    queue_ok = review["approval"] is not None and review["approval"]["queue"] == "analyst_review"
    api.post(f"/approvals/{review['approval']['id']}/decide", {"decision": "benign", "analyst": ANALYST, "note": "a customer"}).json() if queue_ok else {}
    repeat = api.audited("OV-6", "https://www.deltabeacon.net/pricing", "semi_auto")
    results.add("H7", area, "A person's verdict 'benign' is remembered and shown with the next decision for the same domain, but does not silently change the decision",
                queue_ok and repeat["history"]["analyst_verdict"] == "benign" and repeat["export"]["final_action"] == review["export"]["final_action"],
                f"first decision {review['export']['final_action']}, after the verdict the history says '{repeat['history']['analyst_verdict']}' and the decision is {repeat['export']['final_action']}")
    first = api.audited("OV-7", "https://amazon-support-billing.site/a", "advisory")
    merged = [api.audited(f"OV-{8 + n}", f"https://amazon-support-billing.site/p{n}", "advisory") for n in range(4)]
    open_items = [a for a in api.client.get("/approvals", params={"status": "pending", "limit": 200}).json() if a["queue"] == "approval" and a["target_ref"] == first["export"]["target"]["ref"]]
    results.add("H8", area, "Many events about one domain make one item for the person, not a flood",
                len(open_items) <= 1 and all(m["approval"]["merged"] for m in merged),
                f"5 events for one domain: {len(open_items)} open item, {sum(m['approval']['merged'] for m in merged)} of 4 later events joined it")
    limit = policy.load_data("policy.json")["circuit_breaker"]["max_disruptive_per_window"]
    policy.reset_state()
    answers = [api.audited(event_id, url, "auto") for event_id, url in phishing_events(limit + 5)]
    run_alone = sum(1 for a in answers if a["action"] is not None)
    waiting = sum(1 for a in answers if a["export"]["execution"] == "pending_approval" and a["approval"] is not None)
    results.add("H9", area, "If too many disruptive actions run in an hour (a bad feed or rule), the rest wait for a person (circuit breaker)", run_alone == limit and waiting == len(answers) - limit,
                f"{len(answers)} distinct quarantine-rated domains in auto mode: {run_alone} ran by themselves (limit {limit}), {waiting} wait for approval")
    policy.reset_state()
    return {"approvals_left": len(api.client.get("/approvals", params={"status": "pending", "limit": 200}).json())}


class Clock:
    def __init__(self):
        self.now = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class CountingExecutor:
    name = "counting"

    def __init__(self):
        self.calls = 0

    def execute(self, action_id, record_ref, target_ref, action, reversible):
        self.calls += 1
        return True, "counted"


def expiry_check(results: Results, folder: Path) -> None:
    from app.audit import AuditStore, load_config
    from app import policy
    from app.policy import analyze_governed
    from app.privacy import export_event, load_config as privacy_config, make_key
    from app.schemas import SecurityEvent
    clock, executor = Clock(), CountingExecutor()
    store = AuditStore(folder / "expiry.db", load_config(), clock, executor)
    event = SecurityEvent(event_id="EXP-1", payload={"url": "https://1inkedin-update.xyz/verify", "domain_age_days": 2})
    policy.reset_state()
    _, fused, governed = analyze_governed(event, "baseline_only", "advisory")
    outcome = store.record_decision(export_event(event, fused, governed, None, privacy_config(), make_key(b"k" * 32, "test"), clock.now))
    clock.now += timedelta(hours=load_config()["approvals"]["ttl_hours"] + 1)
    expired = store.expire_approvals()
    status = store.get_approval(outcome["approval"]["id"])["status"]
    results.add("H10", "Human override", "A proposal nobody answers expires after its time limit and is never run", expired["expired"] == 1 and status == "expired" and executor.calls == 0,
                f"after {load_config()['approvals']['ttl_hours'] + 1} hours: {expired['expired']} expired, status '{status}', {executor.calls} actions run")


def failsafe_checks(api: Api, results: Results) -> None:
    area = "Fail-safe"
    grey = "https://t.co/q2phh6b"
    answer = api.client.post("/analyze/adaptive", json={"event_id": "FS-1", "payload": {"url": grey, "domain_age_days": 2}}, params={"mode": "adaptive"})
    outcome = answer.json()["outcome"]
    results.add("F1", area, "If the local AI cannot answer, the rules decide and the answer says so", answer.status_code == 200 and outcome["route"]["ai_called"] and outcome["ai"]["status"] == "fallback"
                and outcome["decision"]["decided_by"] == "baseline_fallback" and outcome["decision"]["recommended_action"] == outcome["baseline"]["recommended_action"],
                f"the router sent the event to the AI (ai_called {outcome['route']['ai_called']}), the AI was unreachable ('{outcome['ai']['status']}'), the decision is '{outcome['decision']['decided_by']}': {outcome['decision']['recommended_action']}")
    raw = canary_mail(50, f"{grey}?x=1")
    _, with_ai = api.ingest(raw, mode="adaptive")
    _, without = api.ingest(raw.replace("assurance-50@", "assurance-51@"), mode="baseline_only")
    results.add("F2", area, "A message is still judged when the AI is down, with the same verdict as by the rules alone", with_ai["verdict"] == without["verdict"] and with_ai["links_analyzed"] == 1,
                f"verdict with the AI unreachable: {with_ai['verdict']}; by the rules alone: {without['verdict']}")
    os.environ["SANDBOX_ENABLED"], os.environ["SANDBOX_URL"] = "true", "http://127.0.0.1:9"
    try:
        _, sandboxed = api.ingest(raw.replace("assurance-50@", "assurance-52@"), mode="baseline_only")
    finally:
        os.environ.pop("SANDBOX_ENABLED", None)
        os.environ.pop("SANDBOX_URL", None)
    seen = sandboxed["mail"].get("sandbox") or {}
    results.add("F3", area, "If the sandbox cannot be used, the message keeps its verdict from the other layers", sandboxed["verdict"] == without["verdict"] and seen.get("opened", 1) == 0 and seen.get("enabled") is True,
                f"layer on but unreachable: {seen.get('candidates')} candidate, {seen.get('opened')} opened, {seen.get('refused', 0) + seen.get('unavailable', 0) + seen.get('skipped', 0)} not visited; verdict {sandboxed['verdict']}")
    big = api.client.post("/ingest/email", content=b'{"raw":"' + b"x" * 300_000 + b'"}', headers={"Content-Type": "application/json"})
    results.add("F4", area, "An oversized request is refused before it is read", big.status_code == 413, f"HTTP {big.status_code} for a 300 KB body")


def audit_checks(api: Api, results: Results, folder: Path) -> None:
    from app.audit import AuditStore, load_config
    area = "Audit"
    status = api.client.get("/audit/status").json()
    verified = api.client.get("/audit/verify").json()
    by_kind = status["by_kind"]
    results.add("A1", area, "The log is a hash chain that verifies, and the working tables agree with it", verified["ok"] and verified["chain_ok"] and verified["state"]["ok"],
                f"{verified['entries']} entries, chain ok {verified['chain_ok']}, tables agree with the log {verified['state']['ok']}")
    results.add("A2", area, "Every decision and every message is in the log (nothing analysed is unlogged)", by_kind.get("decision") == api.decisions and by_kind.get("mail_verdict") == api.mails,
                f"{api.decisions} decisions analysed, {by_kind.get('decision')} logged; {api.mails} messages analysed, {by_kind.get('mail_verdict')} logged")
    connection = sqlite3.connect(folder / "audit.db")
    refusals = []
    for statement in ("UPDATE audit_log SET payload = '{}' WHERE seq = 2", "DELETE FROM audit_log WHERE seq = 2"):
        try:
            connection.execute(statement)
            connection.commit()
            refusals.append(False)
        except sqlite3.DatabaseError as error:
            refusals.append("append-only" in str(error))
    connection.close()
    results.add("A3", area, "The database itself refuses to edit or delete a log entry", refusals == [True, True], f"update refused: {refusals[0]}, delete refused: {refusals[1]}")
    head = api.client.post("/audit/anchor", headers=api.headers).json()
    store = AuditStore(folder / "audit.db", load_config())
    middle = max(2, head["seq"] // 2)

    def damaged(name: str, change) -> dict:
        target = folder / name
        copy_database(folder / "audit.db", target)
        anchors = Path(str(folder / "audit.db") + ".anchors.jsonl")
        if anchors.exists():
            Path(str(target) + ".anchors.jsonl").write_bytes(anchors.read_bytes())
        connection = sqlite3.connect(target, isolation_level=None)
        change(connection)
        connection.close()
        return AuditStore(target, store.config, store.clock, store.executor).verify()

    def edit(connection):
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_log SET payload = '{\"edited\":true}' WHERE seq = ?", (middle,))

    def delete(connection):
        connection.execute("DROP TRIGGER audit_no_delete")
        connection.execute("DELETE FROM audit_log WHERE seq = ?", (middle,))

    def cut(connection):
        connection.execute("DROP TRIGGER audit_no_delete")
        connection.execute("DELETE FROM audit_log WHERE seq > ?", (head["seq"] - 3,))

    def forge(connection):
        connection.execute("INSERT INTO actions VALUES ('ac_forged', 'ev_0', NULL, 'BLOCK', 0, 'executed', 'automatic', '2026-01-15T10:00:00Z', NULL, NULL, NULL, 1)")

    edited, deleted, truncated, forged = damaged("c-edit.db", edit), damaged("c-delete.db", delete), damaged("c-cut.db", cut), damaged("c-forge.db", forge)
    results.add("A4", area, "Someone with the file who drops the protection and edits an entry is caught, at the entry they changed", not edited["ok"] and edited["first_break"] and edited["first_break"]["seq"] == middle,
                f"entry {middle} edited in a copy: {edited['first_break']}")
    results.add("A5", area, "A deleted entry is caught", not deleted["ok"] and not deleted["chain_ok"], f"entry {middle} deleted in a copy: {deleted['first_break']}")
    results.add("A6", area, "A log cut short at the end is caught by the anchor kept in a separate file", not truncated["ok"] and truncated["chain_ok"] and not truncated["anchors"]["ok"],
                f"the last 3 entries removed from a copy: chain ok {truncated['chain_ok']} (it is a valid shorter chain), anchor ok {truncated['anchors']['ok']}")
    results.add("A7", area, "A forged row in the working tables (an 'executed' BLOCK that the log never saw) is caught", not forged["ok"] and forged["chain_ok"] and not forged["state"]["ok"],
                f"chain ok {forged['chain_ok']}, tables agree with the log {forged['state']['ok']}")
    results.add("A8", area, "The real log was not changed by any of these checks", api.client.get("/audit/verify").json()["ok"], "verify on the original after the five copies were damaged")
    results.facts["audit_entries"] = verified["entries"]
    results.facts["decisions"] = by_kind.get("decision")
    results.facts["mail_verdicts"] = by_kind.get("mail_verdict")


# ---------- the run ----------

def guarded(results: Results, name: str, step) -> None:
    """A step that crashes is a failed check, not a scenario that stops: a broken system must not look like a pass or like a tool error."""
    try:
        step()
    except Exception as error:  # noqa: BLE001
        area = {"Privacy": "Privacy", "Override": "Human override", "Failsafe": "Fail-safe", "Audit": "Audit", "Expiry": "Human override"}[name]
        results.add(f"{name[0]}!", area, f"The {name.lower()} checks run to the end", False, f"stopped by {type(error).__name__}: {error}")


def run(say=print) -> dict:
    results = Results()
    catcher = LogCatcher()
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(catcher)
    root.setLevel(logging.DEBUG)
    try:
        with tempfile.TemporaryDirectory() as name, isolated(Path(name)):
            folder = Path(name)
            from app.main import app
            with Client(app) as client:
                api = Api(client, (folder / "api.token").read_text().strip())
                guarded(results, "Privacy", lambda: privacy_checks(api, results, folder, catcher))
                guarded(results, "Override", lambda: override_checks(api, results, folder))
                guarded(results, "Failsafe", lambda: failsafe_checks(api, results))
                guarded(results, "Audit", lambda: audit_checks(api, results, folder))
            guarded(results, "Expiry", lambda: expiry_check(results, folder))
    finally:
        root.removeHandler(catcher)
        root.setLevel(previous_level)
    order = {area: number for number, area in enumerate(AREAS)}
    items = sorted(results.items, key=lambda item: (order[item["area"]], item["id"][0], int(item["id"][1:]) if item["id"][1:].isdigit() else 99))
    passed = sum(item["ok"] for item in items)
    return {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "checks": items, "passed": passed, "failed": len(items) - passed, "facts": results.facts}


def markdown(data: dict) -> list[str]:
    lines = [f"Run {data['created']}: **{data['passed']} of {len(data['checks'])} checks passed**. The scenario used a temporary database, token and key, invented mail with a canary in every sensitive place, "
             "and the real application through a test client.", "", "| Area | Check | Requirement | Result | Evidence |", "|---|---|---|---|---|"]
    lines += [f"| {item['area']} | {item['id']} | {item['requirement']} | {'pass' if item['ok'] else '**FAIL**'} | {item['evidence']} |" for item in data["checks"]]
    return lines


def print_run(data: dict) -> None:
    area = None
    for item in data["checks"]:
        if item["area"] != area:
            area = item["area"]
            print(f"\n== {area}")
        print(f"{'PASS' if item['ok'] else 'FAIL'}  {item['id']:<3} {item['requirement']}")
        print(f"          evidence: {item['evidence']}")
    print(f"\nPassed: {data['passed']}   Failed: {data['failed']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.assurance", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", help="where to store the result (default: the final/ folder of the evaluation data)")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        data = run()
    except Exception as error:  # noqa: BLE001 - a broken scenario must say so, not look like a pass
        print(f"ERROR: the scenario could not run: {type(error).__name__}: {error}")
        return 2
    from app import finaleval
    path = Path(args.out) if args.out else finaleval.final_dir() / "assurance.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(data, indent=2)) if args.json else print_run(data)
    print(f"Stored in {path}")
    return 0 if data["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
