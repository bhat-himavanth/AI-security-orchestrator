"""Tests for Phase 28a: the access-log poller (parsing, positions, rotation, batches, failures), its endpoints, the n8n
workflow, and retention for the API windows. No model and no web server are needed."""
import json
import os
import tempfile
import threading
from pathlib import Path

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


from pydantic import ValidationError

from app import retention
from app.apisec import collect, poller
from app.apisec.windows import Windows
from app.assurance import Client, isolated
from app.audit import get_store

folder = Path(tempfile.mkdtemp(prefix="p28a-"))
os.environ["API_POLLER_STATE"] = str(folder / "state.json")
DEFAULTS = poller.settings()
LINE = '203.0.113.9 - alice [20/Nov/2026:10:00:00 +0530] "GET /api/v1/search?q=shoes&page=2 HTTP/1.1" 200 512 "https://shop.example/" "Mozilla/5.0"'


def use(*sources, **settings):
    """Point the poller at these sources (and settings) for the next calls."""
    config = {**DEFAULTS, "sources": list(sources), **settings}
    poller.load_data = lambda name: config  # settings() still checks it
    return config


def line(n, ip="203.0.113.20", path="/api/v1/products", query="", status=200, minute=0):
    target = path + (f"?{query}" if query else "")
    return f'{ip} - - [20/Nov/2026:10:{minute:02d}:{n % 60:02d} +0000] "GET {target} HTTP/1.1" {status} 100 "-" "Mozilla/5.0"'


class Sender:
    """Stands in for the API module: records what it gets, can fail on a given batch."""

    def __init__(self, fail_on=None):
        self.batches, self.fail_on = [], fail_on

    def __call__(self, batch):
        if self.fail_on is not None and len(self.batches) + 1 == self.fail_on:
            self.fail_on = None
            raise RuntimeError("the API is down")
        self.batches.append(batch)
        return {"notable": 0, "ai_calls": 0, "by_final_action": {"ALLOW": 1}, "verdicts": []}

    def records(self):
        return [record for batch in self.batches for record in batch.records]


def fresh_state():
    Path(os.environ["API_POLLER_STATE"]).unlink(missing_ok=True)


# ---------- 1. parsing ----------
record = poller.parse_combined(LINE)
check("a combined line gives address, method, path, query, status, time, agent, size and user",
      (record.client_ip, record.method, record.path, record.query, record.status, record.user_agent, record.response.bytes, record.auth.subject)
      == ("203.0.113.9", "GET", "/api/v1/search", "q=shoes&page=2", 200, "Mozilla/5.0", 512, "alice") and record.ts == 1795149000.0, str(record.ts))  # 10:00 at +05:30 is 04:30 UTC
bare = poller.parse_combined('2001:db8::7 - - [20/Nov/2026:10:00:00 +0000] "POST /login" 401 - "-" "-"')
check("IPv6, no protocol, '-' for size, agent and user", bare.client_ip == "2001:db8::7" and bare.path == "/login" and bare.response.bytes is None
      and bare.user_agent == "" and bare.auth.subject is None and bare.status == 401)
short = poller.parse_combined('203.0.113.9 - - [20/Nov/2026:10:00:00 +0000] "GET / HTTP/1.0" 304 0')
check("the common format (no referer and agent) parses too", short.status == 304 and short.user_agent == "")
for name, text in [("garbage", "hello world"), ("a bad status", LINE.replace(" 200 ", " 999 ")), ("a bad date", LINE.replace("20/Nov/2026", "32/Nov/2026"))]:
    try:
        poller.parse_combined(text)
        check(f"{name} is refused", False)
    except (ValueError, ValidationError):
        check(f"{name} is refused", True)
js = poller.parse_json(json.dumps({"client_ip": "198.51.100.5", "method": "post", "path": "/api/v1/orders", "status": 201, "body": {"qty": 1}}))
check("a JSON line becomes an API record (with body)", js.method == "POST" and js.body == {"qty": 1})
for name, text in [("a JSON array", "[1, 2]"), ("JSON without the required fields", '{"path": "/x"}'), ("broken JSON", '{"client_ip":')]:
    try:
        poller.parse_json(text)
        check(f"{name} is refused", False)
    except (ValueError, ValidationError):
        check(f"{name} is refused", True)
sample = {"ts": 1795118400.0, "client_ip": "198.51.100.8", "method": "GET", "path": "/api/v1/users/7", "query": "x=1", "status": 403, "user_agent": "curl/8.5"}
again = poller.parse_combined(poller.to_combined(sample))
check("a record written as a combined line reads back the same",
      (again.ts, again.client_ip, again.method, again.path, again.query, again.status, again.user_agent) == tuple(sample.values()))

# ---------- 2. positions ----------
log = folder / "access.log"
log.write_text("".join(line(n) + "\n" for n in range(5)))
use({"name": "web", "path": str(log), "format": "combined", "start_at": "end"})
fresh_state()
send = Sender()
first = poller.poll_once(send)
check("start_at end: the first pass reads nothing that was there before", first["lines"] == 0 and "first pass" in first["sources"][0]["note"])
with log.open("a") as handle:
    handle.write("".join(line(n) + "\n" for n in range(5, 8)))
second = poller.poll_once(send)
check("lines written after the first pass are read and sent", second["lines"] == 3 and len(send.records()) == 3)
check("a pass with nothing new reads nothing", poller.poll_once(send)["lines"] == 0 and len(send.records()) == 3)

use({"name": "web", "path": str(log), "format": "combined", "start_at": "start"})
fresh_state()
send = Sender()
check("start_at start: the whole file is read", poller.poll_once(send)["records"] == 8)
with log.open("a") as handle:
    handle.write(line(8) + "\n" + line(9)[:40])
part = poller.poll_once(send)
check("a line without its newline waits for the next pass", part["lines"] == 1 and part["sources"][0]["behind_bytes"] == 40)
with log.open("a") as handle:
    handle.write(line(9)[40:] + "\n")
done = poller.poll_once(send)
check("once complete, that line is read whole", done["records"] == 1 and send.records()[-1].ts == poller.parse_combined(line(9)).ts)

# ---------- 3. batches and failures ----------
big = folder / "big.log"
big.write_text("".join(line(n, minute=n // 60) + "\n" for n in range(1200)))
use({"name": "big", "path": str(big), "format": "combined", "start_at": "start"}, batch_size=500)
fresh_state()
send = Sender()
result = poller.poll_once(send)
check("1,200 lines go in batches of 500, 500 and 200", [len(b.records) for b in send.batches] == [500, 500, 200] and result["batches"] == 3)
check("every batch names its source", {b.source for b in send.batches} == {"poller-big"})

fresh_state()
send = Sender(fail_on=2)
broken = poller.poll_once(send)
state = json.loads(Path(os.environ["API_POLLER_STATE"]).read_text())
check("when a batch fails, the pass stops and says so", "stopped: RuntimeError" in broken["sources"][0]["note"])
check("the position stays after the last accepted batch", state["big"]["offset"] == len("".join(line(n, minute=n // 60) + "\n" for n in range(500)).encode()))
poller.poll_once(send)
check("the next pass sends the failed batch again: nothing lost, nothing sent twice that was accepted",
      len(send.records()) == 1200 and [r.ts for r in send.records()] == [poller.parse_combined(line(n, minute=n // 60)).ts for n in range(1200)])

use({"name": "big", "path": str(big), "format": "combined", "start_at": "start"}, max_lines_per_poll=700)
fresh_state()
send = Sender()
capped = poller.poll_once(send)
check("a pass reads at most max_lines_per_poll lines and reports how far behind it is", capped["lines"] == 700 and capped["sources"][0]["behind_bytes"] > 0)
check("the next pass goes on from there", poller.poll_once(send)["lines"] == 500 and len(send.records()) == 1200)

# ---------- 4. rotation, truncation, bad lines ----------
use({"name": "web", "path": str(log), "format": "combined", "start_at": "end"})
fresh_state()
send = Sender()
poller.poll_once(send)
log.rename(folder / "access.log.1")
log.write_text(line(1) + "\n" + line(2) + "\n")
rotated = poller.poll_once(send)
check("a rotated log (new file, same name) is read from its start", rotated["lines"] == 2 and "new file" in rotated["sources"][0]["note"])
log.write_text(line(3) + "\n")  # same file, now shorter
shrunk = poller.poll_once(send)
check("a truncated log is read from its start", shrunk["lines"] == 1 and "shorter" in shrunk["sources"][0]["note"])

mixed = folder / "mixed.log"
mixed.write_text(line(1) + "\n" + "not a log line\n" + "\n" + ("x" * 20000) + "\n" + line(2) + "\n")
use({"name": "mixed", "path": str(mixed), "format": "combined", "start_at": "start"}, max_line_bytes=16384)
fresh_state()
send = Sender()
bad = poller.poll_once(send)
check("bad, empty and overlong lines are counted and skipped; good lines around them are sent",
      bad["bad_lines"] == 3 and bad["records"] == 2 and len(send.records()) == 2, str(bad))
check("the position moves past the bad lines", poller.poll_once(send)["lines"] == 0)
state_text = Path(os.environ["API_POLLER_STATE"]).read_text()
check("the state file holds positions and counters only, no log content", "203.0.113" not in state_text and "products" not in state_text and "Mozilla" not in state_text)

use({"name": "gone", "path": str(folder / "missing.log"), "format": "combined"}, )
missing = poller.poll_once(Sender())
check("a missing log file is reported, not an error", missing["lines"] == 0 and "does not exist" in missing["sources"][0]["note"])
check("status shows it as missing", poller.status()["sources"][0]["exists"] is False)
(folder / "missing.log").write_text(line(1) + "\n" + line(2) + "\n")
appeared = poller.poll_once(Sender())
check("a log file that appears after the first pass is read from its start, even with start_at end",
      appeared["lines"] == 2 and "new file" in appeared["sources"][0]["note"], str(appeared["sources"][0]))

two = folder / "two.log"
two.write_text(line(1) + "\n")
use({"name": "one", "path": str(log), "format": "combined", "start_at": "start"}, {"name": "two", "path": str(two), "format": "combined", "start_at": "start"})
fresh_state()
send = Sender(fail_on=1)
both = poller.poll_once(send)
check("one failing source does not stop the next", "stopped" in both["sources"][0]["note"] and both["sources"][1]["records"] == 1)
retry = poller.poll_once(send, ["one"])
check("the failed source's lines are read again next time, even though the other source saved the state",
      retry["sources"][0]["records"] == len(log.read_text().splitlines()))
check("only the named source is read when asked", [s["source"] for s in poller.poll_once(Sender(), ["two"])["sources"]] == ["two"])
for name, config, args in [
    ("an unknown source name", None, ["three"]),
    ("a format that does not exist", {"name": "x", "path": "/x", "format": "w3c"}, None),
    ("two sources with one name", {"name": "one", "path": "/x", "format": "json"}, None),
]:
    if config:
        use({"name": "one", "path": str(log), "format": "combined"}, config)
        call = lambda: poller.poll_once(Sender())  # noqa: E731
    else:
        call = lambda: poller.poll_once(Sender(), args)  # noqa: E731
    try:
        call()
        check(f"refused: {name}", False)
    except poller.PollError:
        check(f"refused: {name}", True)
use({"name": "web", "path": str(log), "format": "combined"}, batch_size=600)
try:
    poller.poll_once(Sender())
    check("refused: batches larger than 500", False)
except poller.PollError:
    check("refused: batches larger than 500", True)

use({"name": "web", "path": str(log), "format": "combined", "start_at": "start"})
gate, release = threading.Event(), threading.Event()


def slow(batch):
    gate.set()
    release.wait(5)
    return {"notable": 0, "ai_calls": 0, "by_final_action": {}, "verdicts": []}


fresh_state()
worker = threading.Thread(target=poller.poll_once, args=(slow,))
worker.start()
gate.wait(5)
try:
    poller.poll_once(Sender())
    check("only one pass runs at a time", False)
except poller.PollError as error:
    check("only one pass runs at a time", "already running" in str(error))
release.set()
worker.join()

# ---------- 5. end to end: the simulated traffic as an access log ----------
with isolated(folder / "live"):
    lines = poller.sample()
    sim = folder / "sim.log"
    sim.write_text("\n".join(lines) + "\n")
    use({"name": "web", "path": str(sim), "format": "combined", "start_at": "start"})
    fresh_state()
    collect.reset_windows()
    result = poller.poll_once(mode="baseline_only")
    verdicts = result["sources"][0]["verdicts"]
    raised = {v["client"] for v in verdicts}
    signals = {s for v in verdicts for s in v["signals"]}
    check("the sample has the 19 scenarios as access-log lines in time order",
          len(lines) > 1000 and [poller.parse_combined(x).ts for x in lines] == sorted(poller.parse_combined(x).ts for x in lines))
    check("every line of the sample is read and sent", result["records"] == len(lines) and result["bad_lines"] == 0)
    check("attack clients are raised from a plain access log", len(raised) >= 15 and {"api.sql_injection", "api.path_traversal", "api.login_failures"} <= signals, str(sorted(signals)))
    check("no normal user is raised", not any(address.startswith("203.0.113.") for address in raised))
    check("each batch is recorded in the audit log with the poller as source",
          get_store().latest("api_batch")["payload"]["source"] == "poller-web", str(get_store().latest("api_batch")["payload"].get("source")))

    from app.main import app
    with Client(app) as api:
        sim.write_text(sim.read_text() + lines[0] + "\n")
        answer = api.post("/apisec/poll", params={"mode": "baseline_only"}, json={})
        check("POST /apisec/poll runs one pass", answer.status_code == 200 and answer.json()["lines"] == 1, answer.text[:200])
        status = api.get("/apisec/poll/status").json()
        check("GET /apisec/poll/status shows the source, its size and how far it was read",
              status["sources"][0]["source"] == "web" and status["sources"][0]["behind_bytes"] == 0 and status["sources"][0]["records"] >= len(lines))
        check("an unknown source is a 400", api.post("/apisec/poll", json={"sources": ["nope"]}).status_code == 400)

# ---------- 6. retention for the API windows ----------
now = [1000.0]
store = Windows(300, 100, 10, clock=lambda: now[0])
store.add("client", "a", 1, ("x",))
now[0] = 1200
store.add("client", "b", 2, ("x",))
now[0] = 1350
check("a key idle for longer than the window is dropped, a recent one kept", store.expire() == 1 and store.size() == 1 and store.recent("client", "b"))
now[0] = 1450
store.add("client", "b", 3, ("y",))
now[0] = 1700
check("a key touched again stays", store.expire() == 0 and store.size() == 1)
now[0] = 1800
check("and goes once it is idle too", store.expire() == 1 and store.size() == 0)
small = Windows(300, 2, 10, clock=lambda: now[0])
for key in "abc":
    small.add("client", key, 1, ("x",))
now[0] = 3000
check("keys pushed out by the size limit leave no trace behind", small.size() == 2 and small.expire() == 2 and small.size() == 0 and not small._touched)

with isolated(folder / "ret"):
    collect.reset_windows()
    check("expiring before the first batch is a no-op", collect.expire_windows() == 0)
    from app.apisec.records import ApiBatch
    collect.ingest(ApiBatch(records=[{"client_ip": "203.0.113.50", "method": "GET", "path": "/api/v1/products", "status": 200}]), "baseline_only")
    live = collect.windows(collect.load_data("apisec.json"))
    keys = live.size()
    live.clock = lambda: 10 ** 9  # far in the future: every key is idle
    collect.ingest(ApiBatch(records=[{"client_ip": "203.0.113.52", "method": "GET", "path": "/api/v1/products", "status": 200}]), "baseline_only")
    check("each batch expires the idle keys of earlier batches", live.size() == keys, f"{live.size()} vs {keys}")
    live.clock = lambda: 10 ** 10
    result = retention.run()
    check("the hourly retention run expires idle API window keys and says how many", result["api_window_keys_expired"] == keys and keys > 0 and live.size() == 0)
    collect.ingest(ApiBatch(records=[{"client_ip": "203.0.113.51", "method": "GET", "path": "/api/v1/products", "status": 200}]), "baseline_only")
    before = collect.windows(collect.load_data("apisec.json"))
    from app.privacy import Keyring, reset_key_cache, write_keyring
    write_keyring(Path(os.environ["PRIVACY_KEY_FILE"]), Keyring(current={"key": os.urandom(32).hex(), "created": retention.stamp(get_store().clock())}))
    reset_key_cache()
    retention.rotate(get_store())
    check("a key rotation empties the API windows (their keys were made with the old key)", collect.windows(collect.load_data("apisec.json")) is not before)
    check("a dry run expires nothing", "api_window_keys_expired" not in retention.run(dry_run=True))

# ---------- 7. settings ----------
# The n8n workflow, the compose file and .gitignore are outside backend/app, so the container cannot see them:
# validate_phase28a.sh checks those on the host.
check("the default source is /logs/access.log, combined, from the end", DEFAULTS["sources"] == [{"name": "web", "path": "/logs/access.log", "format": "combined", "start_at": "end"}])

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
