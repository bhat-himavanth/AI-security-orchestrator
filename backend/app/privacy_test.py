"""Offline tests for the privacy layer: configuration, keys, pseudonyms, the export record, the leak scanner,
log redaction, the zone boundaries across the whole pipeline, and failing closed.

    docker compose exec api python -m app.privacy_test
"""
import contextlib
import copy
import hashlib
import io
import json
import logging
import os
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from app import privacy
from app.adaptive_test import FakeAi, event as named_event
from app.ai import build_input
from app.evaluate import load_rows, to_event
from app.intel.paths import DATA_DIR
from app.policy import analyze_governed
from app.privacy import (
    KeyInfo, PrivacyError, PrivacyExport, age_bucket, build_export, export_event, export_file, find_leaks, get_key,
    install_log_redaction, load_config, make_key, privacy_summary, pseudonym, redact_text, reset_key_cache,
    scan_zone, sensitive_values, validate_privacy, verify_text,
)
from app.runner import run_modules
from app.schemas import SecurityEvent

passed = failed = 0


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def raises(function, *exceptions) -> bool:
    try:
        function()
    except exceptions or (Exception,):
        return True
    except Exception:
        return False
    return False


@contextlib.contextmanager
def environment(**values):
    """Set (or remove, with None) environment variables for a block, and reset the key cache around it."""
    saved = {name: os.environ.get(name) for name in values}
    for name, value in values.items():
        os.environ.pop(name, None) if value is None else os.environ.__setitem__(name, value)
    reset_key_cache()
    try:
        yield
    finally:
        for name, value in saved.items():
            os.environ.pop(name, None) if value is None else os.environ.__setitem__(name, value)
        reset_key_cache()


CONFIG = load_config()
KEY = make_key(b"k" * 32, "test")
OTHER_KEY = make_key(b"z" * 32, "test")
NOW = datetime(2026, 1, 15, 10, 30, tzinfo=timezone.utc)

HOSTILE = [
    SecurityEvent(event_id="mail-0042", payload={
        "url": "https://bob:s3cretpw@Micros0ft-login.xyz:8443/Verify/Account?email=alice.smith@victim-corp.example&token=ABCD1234efgh#frag",
        "domain_age_days": 2, "subject": "Invoice INV-77231 is overdue", "sender": "billing@acme-invoices.example"}),
    SecurityEvent(event_id="ip-77", payload={"url": "http://203.0.113.77/owa/auth?user=carol&sid=Z9Y8X7W6"}),
    SecurityEvent(event_id="idn.1", payload={"url": "https://xn--80ak6aa92e.com/pay?acct=99887766"}),
    SecurityEvent(event_id="LONGURL", payload={"url": "https://a.b.c.d.Example-Shop.CO.UK:8443/" + "x" * 150 + "?q=secretvalue", "domain_age_days": 400}),
    SecurityEvent(event_id="NOLINK", payload={"note": "free text with no link in it"}),
]
SAMPLE = [to_event(row) for row in load_rows(str(DATA_DIR / "eval" / "sample_events.jsonl"))]
ALL_EVENTS = SAMPLE + HOSTILE


class CapturingAi(FakeAi):
    """A fake model that also remembers every message it was sent."""

    def __init__(self, **verdict):
        super().__init__(**verdict)
        self.sent: list = []

    def __call__(self, config, messages, schema):
        self.sent.append(messages)
        return super().__call__(config, messages, schema)


def pipeline(event: SecurityEvent, mode: str = "baseline_only", ai=None):
    return analyze_governed(event, mode, None, ai_client=ai)


def export_of(event: SecurityEvent, key: KeyInfo = KEY, label=None, now=NOW) -> PrivacyExport:
    _, fused, governed = pipeline(event)
    return export_event(event, fused, governed, label, CONFIG, key, now)


# ---------------------------------------------------------------------------------------------
print("--- configuration")
check("the shipped privacy.json is valid", raises(lambda: validate_privacy(CONFIG)) is False)


def broken(change) -> bool:
    config = copy.deepcopy(CONFIG)
    change(config)
    return raises(lambda: validate_privacy(config), ValueError)


check("hash length below 12 is rejected", broken(lambda c: c["hash"].update(length_hex=8)))
check("hash length above 32 is rejected", broken(lambda c: c["hash"].update(length_hex=40)))
check("a boolean hash length is rejected", broken(lambda c: c["hash"].update(length_hex=True)))
check("a time granularity other than day is rejected", broken(lambda c: c.update(time_granularity="hour")))
check("age buckets must end with an entry that has no limit", broken(lambda c: c["age_buckets"][-1].update(below=999)))
check("age bucket limits must increase", broken(lambda c: c["age_buckets"][1].update(below=3)))
check("age bucket ids may not be 'unknown'", broken(lambda c: c["age_buckets"][0].update(id="unknown")))
check("a zone may only allow the event id", broken(lambda c: c["zones"]["export"].update(allow=["url"])))
check("a scannable zone needs an allow list", broken(lambda c: c["zones"]["export"].pop("allow")))
check("a zone needs a description", broken(lambda c: c["zones"]["fusion"].pop("holds")))
check("a missing section is rejected", broken(lambda c: c.pop("zones")))
check("a minimum value length below 3 is rejected", broken(lambda c: c["sensitive"].update(min_value_length=2)))
check("the zones are ingest, modules, fusion, ai_view, decision and export",
      list(CONFIG["zones"]) == ["ingest", "modules", "fusion", "ai_view", "decision", "export"])

# ---------------------------------------------------------------------------------------------
print("--- keys")
with environment(PRIVACY_KEY="e" * 40, PRIVACY_KEY_FILE=None):
    info = get_key()
    check("PRIVACY_KEY is used when set", info.source == "env" and len(info.key_id) == 8)
    check("the key is cached", get_key() is info)
with environment(PRIVACY_KEY="too-short", PRIVACY_KEY_FILE=None):
    check("a short PRIVACY_KEY is an error, not a silent fallback", raises(get_key, ValueError))

with tempfile.TemporaryDirectory() as folder:
    key_file = str(Path(folder) / "privacy.key")
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=key_file):
        first = get_key()
        mode = stat.S_IMODE(os.stat(key_file).st_mode)
        check("a key file is created on first use", first.source == "file" and Path(key_file).exists())
        check("the key file is readable only by its owner", mode == 0o600)
        check("the key file holds 64 hex characters", len(Path(key_file).read_text().strip()) == 64)
        reset_key_cache()
        check("the same key is read back after a restart", get_key().key_id == first.key_id)
    with environment(PRIVACY_KEY="e" * 40, PRIVACY_KEY_FILE=key_file):
        check("the environment variable wins over the file", get_key().source == "env")
    Path(key_file).write_text("this is not a key")
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=key_file):
        check("a corrupted key file is an error, not a silent new key", raises(get_key, ValueError))
        check("a corrupted key file is left untouched", Path(key_file).read_text() == "this is not a key")

with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE="/proc/no-such-folder/privacy.key"):
    one = get_key()
    reset_key_cache()
    two = get_key()
    check("an unwritable location gives a throwaway key", one.source == "ephemeral" and two.source == "ephemeral")
    check("each throwaway key is different", one.key_id != two.key_id)
check("a key fingerprint does not contain the key", KEY.key.hex() not in KEY.key_id and len(KEY.key_id) == 8)

# ---------------------------------------------------------------------------------------------
print("--- pseudonyms")
ref = pseudonym("domain", "example.com", KEY, CONFIG)
check("a domain reference looks like dm_ plus 16 hex characters", bool(__import__("re").fullmatch(r"dm_[0-9a-f]{16}", ref)))
check("an ip reference starts with ip_", pseudonym("ip", "203.0.113.7", KEY, CONFIG).startswith("ip_"))
check("an event reference starts with ev_", pseudonym("event", "EVT-1", KEY, CONFIG).startswith("ev_"))
check("the same value gives the same reference", ref == pseudonym("domain", "example.com", KEY, CONFIG))
check("another key gives another reference", ref != pseudonym("domain", "example.com", OTHER_KEY, CONFIG))
check("another value gives another reference", ref != pseudonym("domain", "example.org", KEY, CONFIG))
check("the kind is part of the hash", pseudonym("domain", "same", KEY, CONFIG)[3:] != pseudonym("event", "same", KEY, CONFIG)[3:])
check("it is not a plain hash, so a list of known domains cannot be tried against it",
      hashlib.sha256(b"example.com").hexdigest()[:16] not in ref and hashlib.md5(b"example.com").hexdigest()[:16] not in ref)
check("the length follows the configuration",
      len(pseudonym("domain", "example.com", KEY, {**CONFIG, "hash": {"length_hex": 24}})) == 3 + 24)
check("2000 different domains give 2000 different references",
      len({pseudonym("domain", f"site{number}.example", KEY, CONFIG) for number in range(2000)}) == 2000)

# ---------------------------------------------------------------------------------------------
print("--- age buckets")
buckets = {value: age_bucket(value, CONFIG) for value in (0, 6, 7, 29, 30, 364, 365, 8000)}
check("0 and 6 days are lt_7d", buckets[0] == "lt_7d" and buckets[6] == "lt_7d")
check("7 and 29 days are lt_30d", buckets[7] == "lt_30d" and buckets[29] == "lt_30d")
check("30 and 364 days are lt_365d", buckets[30] == "lt_365d" and buckets[364] == "lt_365d")
check("365 days and more are gte_365d", buckets[365] == "gte_365d" and buckets[8000] == "gte_365d")
check("missing, negative, boolean, text and decimal ages are unknown",
      all(age_bucket(value, CONFIG) == "unknown" for value in (None, -1, True, "5", 2.5)))

# ---------------------------------------------------------------------------------------------
print("--- the leak scanner")
SCAN_EVENT = SecurityEvent(event_id="S01", payload={
    "url": "https://login.evil-shop.example/path/to/page?id=12345&email=bob@x.example", "tag": "ab"})
check("sensitive values include the host, the path and the query values",
      {kind for kind, _ in sensitive_values(SCAN_EVENT, CONFIG)} >= {"url", "host", "domain", "path", "query"})
check("values shorter than 4 characters are not sensitive", all(len(value) >= 4 for _, value in sensitive_values(SCAN_EVENT, CONFIG)))
check("clean data gives no findings", find_leaks(SCAN_EVENT, {"risk": 0.9, "signals": ["url.long"]}, CONFIG) == [])
hit = find_leaks(SCAN_EVENT, {"a": {"b": ["fine", "visit login.evil-shop.example now"]}}, CONFIG)
check("a host in a nested list is found, with its path", {"path": "$.a.b[1]", "kind": "host"} in hit)
check("the match ignores case", find_leaks(SCAN_EVENT, ["LOGIN.EVIL-SHOP.EXAMPLE"], CONFIG) != [])
check("a URL-encoded URL is found", find_leaks(SCAN_EVENT, ["https%3A%2F%2Flogin.evil-shop.example%2Fpath"], CONFIG) != [])
check("a dictionary key is checked too", find_leaks(SCAN_EVENT, {"login.evil-shop.example": 1}, CONFIG) != [])
check("a query value is found", any(item["kind"] == "query" for item in find_leaks(SCAN_EVENT, ["id=12345"], CONFIG)))
check("numbers are not scanned", find_leaks(SCAN_EVENT, {"n": 12345}, CONFIG) == [])
check("any e-mail address is found, even one that is not in the event",
      any(item["kind"] == "email" for item in find_leaks(SCAN_EVENT, ["write to someone@else.example"], CONFIG)))
check("any URL scheme is found", any(item["kind"] == "url_scheme" for item in find_leaks(SCAN_EVENT, ["see ftp://other.example/x"], CONFIG)))
check("an IPv4 address is found", any(item["kind"] == "ip_address" for item in find_leaks(SCAN_EVENT, ["from 10.1.2.3"], CONFIG)))
check("scores, versions and dotted numbers are not mistaken for IPv4 addresses",
      find_leaks(SCAN_EVENT, ["0.96", "version 1.2.3", "1.2.3.4.5"], CONFIG) == [])
check("an event id is found as a whole token", any(item["kind"] == "event_id" for item in find_leaks(SCAN_EVENT, ["event S01 done"], CONFIG)))
check("an event id inside a longer token is not", find_leaks(SCAN_EVENT, ["S010", "xS01"], CONFIG) == [])
check("an event id can be allowed", find_leaks(SCAN_EVENT, ["S01/url_analyzer/1"], CONFIG, allow_event_id=True) == [])
check("findings never contain the leaked value", "evil-shop" not in json.dumps(hit) and "12345" not in json.dumps(hit))
check("the number of findings is capped", len(find_leaks(SCAN_EVENT, [f"login.evil-shop.example {n}" for n in range(300)], CONFIG)) <= 50)
unwritten = scan_zone(SCAN_EVENT, ["S01"], "fusion", CONFIG)
check("a zone that allows the event id accepts it", unwritten["clean"] is True)
check("a zone that does not allow the event id rejects it", scan_zone(SCAN_EVENT, ["S01"], "export", CONFIG)["clean"] is False)
check("an unknown zone is an error", raises(lambda: scan_zone(SCAN_EVENT, [], "nowhere", CONFIG), ValueError))
check("a raw zone cannot be scanned", raises(lambda: scan_zone(SCAN_EVENT, [], "ingest", CONFIG), ValueError))

# ---------------------------------------------------------------------------------------------
print("--- log redaction")
install_log_redaction()
factory_before = logging.getLogRecordFactory()
install_log_redaction()
check("installing twice changes nothing", logging.getLogRecordFactory() is factory_before)
check("redact_text removes URLs, e-mail addresses and IPv4 addresses",
      redact_text("GET https://evil.example/a?e=bob@x.example from 10.0.0.9") == "GET [url] from [ip]")
check("a URL with credentials is removed completely", "s3cretpw" not in redact_text("see https://bob:s3cretpw@evil.example/x now") and "[url]" in redact_text("see https://bob:s3cretpw@evil.example/x now"))
check("an e-mail address is replaced", redact_text("sent to bob@x.example") == "sent to [email]")
check("an IPv4 address is replaced", redact_text("from 10.0.0.9:5000") == "from [ip]:5000")
check("ordinary text is unchanged", redact_text("Phase 10 started, 16 events, score 0.96") == "Phase 10 started, 16 events, score 0.96")

stream = io.StringIO()
handler = logging.StreamHandler(stream)
handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
logger = logging.getLogger("privacy.test")
logger.handlers, logger.propagate = [handler], False
logger.setLevel(logging.DEBUG)
logger.warning("fetching https://evil.example/login?user=bob@x.example failed")
logger.warning("bad value %s for %s", "http://evil.example/a", "someone@else.example")
logger.warning("client %(who)s", {"who": "https://evil.example/b"})
logger.info("Uvicorn running on %s://%s:%d (Press CTRL+C to quit)", "http", "0.0.0.0", 8000)
logger.info('%s - "%s %s HTTP/%s" %d', "172.18.0.1:5000", "POST", "/analyze/export", "1.1", 200)
try:
    raise ValueError("cannot reach https://evil.example/secret?token=abc")
except ValueError:
    logger.exception("analysis failed")
logged = stream.getvalue()
check("URLs in log messages are removed", "evil.example/login" not in logged and "[url]" in logged)
check("URLs and e-mail addresses in log arguments are removed", "evil.example/a" not in logged and "someone@else" not in logged)
check("URLs in dictionary arguments are removed", "evil.example/b" not in logged)
check("URLs inside a traceback are removed", "evil.example/secret" not in logged and "token=abc" not in logged and "Traceback" in logged)
check("the shape of an access-log line survives", 'POST /analyze/export HTTP/1.1" 200' in logged and "[ip]:5000" in logged)
check("a message built from pieces such as %s://%s is redacted and still formats", "Uvicorn running on [url]" in logged and "0.0.0.0" not in logged and "Message:" not in logged)
check("a message that is not text does not break logging", raises(lambda: logger.warning(12345)) is False)

# ---------------------------------------------------------------------------------------------
print("--- the export record")
strong = named_event("strong")
record = export_of(strong, label="phishing")
dump = record.model_dump(mode="json")
check("an export validates against its own model", raises(lambda: PrivacyExport.model_validate(dump)) is False)
check("the export carries the profile, the version and the key id",
      record.profile == "pseudonymous" and record.export_version == "1.0" and record.key_id == KEY.key_id)
check("the record reference is a keyed hash of the event id", record.record_ref == pseudonym("event", strong.event_id, KEY, CONFIG))
check("the day comes from the injected clock", record.day == "2026-01-15")
check("the target is a domain with a reference, a suffix and a bucket",
      record.target.kind == "domain" and record.target.ref.startswith("dm_") and record.target.suffix == "xyz" and record.target.age_bucket == "lt_7d")
check("the impersonated brand is a name, not a domain", record.target.brand == "microsoft" and record.target.technique == "character_substitution")
check("the label is passed through when given", record.label == "phishing" and export_of(strong).label is None)
check("the export holds the decision and the policy outcome",
      record.final_action.value == "QUARANTINE" and record.execution == "automatic" and record.queue == "none" and record.route == "mode_baseline_only")
check("the export lists signal names, not text", len(record.signals) > 0 and all(item.signal in __import__("app.signals", fromlist=["SIGNALS"]).SIGNALS for item in record.signals))
text = record.model_dump_json()
check("the export holds no event id, host or URL", "EVT-strong" not in text and "micros0ft" not in text and "://" not in text)
check("the export has no free text field", "reason" not in dump and "explanation" not in text)
check("the same event gives the same export under the same key", export_of(strong).model_dump() == export_of(strong).model_dump())
check("another key gives other references", export_of(strong, OTHER_KEY).record_ref != record.record_ref and export_of(strong, OTHER_KEY).target.ref != record.target.ref)

same_a = export_of(SecurityEvent(event_id="A1", payload={"url": "https://WWW.Example-Shop.xyz/a"}))
same_b = export_of(SecurityEvent(event_id="B2", payload={"url": "http://login.example-shop.xyz:8080/b?x=1"}))
other = export_of(SecurityEvent(event_id="C3", payload={"url": "https://other-shop.xyz/a"}))
check("the same registered domain gives the same target reference, so campaigns can be counted", same_a.target.ref == same_b.target.ref)
check("another domain gives another target reference", same_a.target.ref != other.target.ref)
check("different events give different record references", same_a.record_ref != same_b.record_ref)
ip_record = export_of(HOSTILE[1])
check("an IP target has an ip reference and no suffix", ip_record.target.kind == "ip" and ip_record.target.ref.startswith("ip_") and ip_record.target.suffix is None)
none_record = export_of(HOSTILE[4])
check("an event without a link has an unknown target and no reference", none_record.target.kind == "unknown" and none_record.target.ref is None)
check("user information in the link is reported only as a yes or no", export_of(HOSTILE[0]).target.has_userinfo is True)
check("a two-part suffix is kept as the suffix", export_of(HOSTILE[3]).target.suffix == "co.uk")
check("a long link gives the same size of export as a short one", abs(len(export_of(HOSTILE[3]).model_dump_json()) - len(export_of(strong).model_dump_json())) < 700)

print("--- the record model refuses anything else")
check("an extra field is refused", raises(lambda: PrivacyExport.model_validate({**dump, "url": "https://x.example"}), ValidationError))
check("a URL in a vocabulary field is refused", raises(lambda: PrivacyExport.model_validate({**dump, "route": "http://x.example"}), ValidationError))
check("a space in a vocabulary field is refused", raises(lambda: PrivacyExport.model_validate({**dump, "baseline_rules": ["two words"]}), ValidationError))
check("a domain reference in the record reference is refused", raises(lambda: PrivacyExport.model_validate({**dump, "record_ref": dump["target"]["ref"]}), ValidationError))
check("a domain target with an ip reference is refused",
      raises(lambda: PrivacyExport.model_validate({**dump, "target": {**dump["target"], "ref": "ip_" + "0" * 16}}), ValidationError))
check("an unknown target with a reference is refused",
      raises(lambda: PrivacyExport.model_validate({**dump, "target": {**dump["target"], "kind": "unknown"}}), ValidationError))
check("a suffix with a slash is refused", raises(lambda: PrivacyExport.model_validate({**dump, "target": {**dump["target"], "suffix": "xyz/a"}}), ValidationError))
check("a bad day is refused", raises(lambda: PrivacyExport.model_validate({**dump, "day": "yesterday"}), ValidationError))
check("a label other than phishing or benign is refused", raises(lambda: PrivacyExport.model_validate({**dump, "label": "maybe"}), ValidationError))
check("a bad key id is refused", raises(lambda: PrivacyExport.model_validate({**dump, "key_id": "xyz"}), ValidationError))

# ---------------------------------------------------------------------------------------------
print("--- the zones across the whole pipeline")
problems: list[str] = []
runs = 0
for mode in ("baseline_only", "adaptive", "ai_always"):
    for item in ALL_EVENTS:
        ai = CapturingAi()
        results, fused, governed = pipeline(item, mode, ai)
        runs += 1
        view, _ = build_input(fused)
        zones = {
            "fusion": (fused.model_dump(mode="json"), True),
            "decision": (governed.model_dump(mode="json"), True),
            "ai_view": (view, False),
            "ai_prompt": ([message["content"] for messages in ai.sent for message in messages], False),
            "export": (build_export(item, fused, governed, None, CONFIG, KEY, NOW).model_dump(mode="json"), False),
        }
        for name, (data, allow) in zones.items():
            if find_leaks(item, data, CONFIG, allow_event_id=allow):
                problems.append(f"{mode}/{item.event_id}/{name}")
        if mode == "ai_always" and not ai.sent:
            problems.append(f"{mode}/{item.event_id}/the model was not called")
print("      runs:", runs, "problems:", problems[:6])
check(f"no zone leaks in any of {runs} runs (21 events x 3 modes; fusion, decision, model view, model prompt, export)",
      not [item for item in problems if "the model was not called" not in item])
check("the model was called, and its prompt was checked, in every ai_always run", not [item for item in problems if "not called" in item])

leaky = 0
for item in ALL_EVENTS:
    if item.payload.get("url"):
        results = [result.model_dump(mode="json") for result in run_modules(item)]
        leaky += bool(find_leaks(item, results, CONFIG, allow_event_id=True))
with_url = sum(bool(item.payload.get("url")) for item in ALL_EVENTS)
check(f"positive control: the raw module results do contain the host ({leaky} of {with_url} events), so the scanner is not blind", leaky == with_url)

# ---------------------------------------------------------------------------------------------
print("--- failing closed")
host_event = SecurityEvent(event_id="mail-9", payload={"url": "https://evil.example/x"})
_, fused, governed = pipeline(host_event)
real_build = privacy.build_export
before = dict(privacy.STATS)


def tampered(update):
    privacy.build_export = lambda *args, **kwargs: real_build(*args, **kwargs).model_copy(update=update)
    try:
        export_event(host_event, fused, governed, None, CONFIG, KEY, NOW)
    except PrivacyError as error:
        return error
    finally:
        privacy.build_export = real_build
    return None


error = tampered({"route": "evil.example"})
check("a host that fits the vocabulary pattern is still caught by the scan", error is not None and {"path": "$.route", "kind": "host"} in error.findings)
check("the error never contains the leaked value", error is not None and "evil.example" not in str(error) and "evil.example" not in json.dumps(error.findings))
error = tampered({"decided_by": "mail-9"})
check("an event id in an export is caught", error is not None and {"path": "$.decided_by", "kind": "event_id"} in error.findings)
check("blocked exports are counted", privacy.STATS["blocked"] == before["blocked"] + 2)
check("a clean export is returned and counted", export_event(host_event, fused, governed, None, CONFIG, KEY, NOW) is not None
      and privacy.STATS["exports"] == before["exports"] + 1)

# ---------------------------------------------------------------------------------------------
print("--- summary and statistics")
summary = privacy_summary()
check("the summary names the profile, the hash and the key source", summary["profile"] == "pseudonymous" and summary["hash"]["algorithm"] == "hmac-sha256"
      and summary["key"]["source"] in ("env", "file", "ephemeral"))
check("the summary never contains the key", get_key().key.hex() not in json.dumps(summary))
check("the summary lists six zones and says which can be scanned", len(summary["zones"]) == 6 and summary["zones"]["ingest"]["scannable"] is False and summary["zones"]["export"]["scannable"] is True)
check("the summary says redaction is installed", summary["redaction"]["installed"] is True)
privacy.reset_stats()
scan_zone(SCAN_EVENT, ["clean"], "export", CONFIG)
scan_zone(SCAN_EVENT, ["login.evil-shop.example"], "export", CONFIG)
check("scans and findings are counted", privacy.STATS["scans"] == 2 and privacy.STATS["scan_findings"] >= 1)

# ---------------------------------------------------------------------------------------------
print("--- exporting a file")
with tempfile.TemporaryDirectory() as folder:
    destination = str(Path(folder) / "out" / "export.jsonl")
    source = str(DATA_DIR / "eval" / "sample_events.jsonl")
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        code = export_file(source, destination, None, None)
    lines = Path(destination).read_text().splitlines()
    rows = load_rows(source)
    records = [PrivacyExport.model_validate_json(line) for line in lines]
    check("exporting the 16 sample events writes 16 records and succeeds", code == 0 and len(lines) == 16)
    check("every written line is a valid export", len(records) == 16)
    check("the labels are carried over", sum(item.label == "phishing" for item in records) == sum(row["label"] == "phishing" for row in rows))
    check("the written file passes the independent re-check", verify_text("\n".join(lines), [to_event(row) for row in rows], CONFIG) == 0)
    check("the summary printed says 0 leaks", "leaks found by the independent re-check of the written file: 0" in printed.getvalue())
    check("the re-check does find a leak when one is present (positive control)",
          verify_text("host seen: login.malicious-example.test", [to_event(rows[3])], CONFIG) >= 1)
with contextlib.redirect_stdout(io.StringIO()):
    check("'status' prints the summary and succeeds", privacy.main(["status"]) == 0)
    check("wrong arguments give a usage message and code 2", privacy.main([]) == 2)

print()
print(f"Passed: {passed}   Failed: {failed}")
sys.exit(1 if failed else 0)
