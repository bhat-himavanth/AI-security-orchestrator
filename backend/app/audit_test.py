"""Offline tests for the audit database: configuration, the token, the hash chain and its tamper evidence,
decisions, approvals, actions, executors, feedback and the cache, privacy of what is stored, and concurrency.

    docker compose exec api python -m app.audit_test
"""
import contextlib
import copy
import hashlib
import http.server
import io
import json
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import audit
from app.adaptive_test import event as named_event
from app.audit import (
    GENESIS_HASH, AuditError, AuditStore, SimulatedExecutor, WebhookExecutor, check_token, entry_hash, load_config,
    make_executor, reset_token_cache, validate_audit,
)
from app.decision import Action
from app.evaluate import load_rows, to_event
from app.intel.paths import DATA_DIR
from app.policy import analyze_governed, reset_state
from app.privacy import export_event, find_leaks, load_config as load_privacy_config, make_key, pseudonym, verify_text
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


def error_status(function) -> int | None:
    try:
        function()
    except AuditError as error:
        return error.status
    return None


@contextlib.contextmanager
def environment(**values):
    saved = {name: os.environ.get(name) for name in values}
    for name, value in values.items():
        os.environ.pop(name, None) if value is None else os.environ.__setitem__(name, value)
    reset_token_cache()
    try:
        yield
    finally:
        for name, value in saved.items():
            os.environ.pop(name, None) if value is None else os.environ.__setitem__(name, value)
        reset_token_cache()


CONFIG = load_config()
PRIVACY = load_privacy_config()
KEY = make_key(b"k" * 32, "test")
NOW = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now

    def advance(self, **delta):
        self.now += timedelta(**delta)


class FakeExecutor:
    """Remembers every call. Set ok = False to make it fail."""

    name = "fake"

    def __init__(self, ok: bool = True):
        self.ok = ok
        self.calls: list[tuple] = []

    def execute(self, action_id, record_ref, target_ref, action, reversible):
        self.calls.append((action_id, record_ref, target_ref, action, reversible))
        return (True, "fake_ok") if self.ok else (False, "error:fake")


def export_for(event: SecurityEvent, mode: str = "baseline_only", policy_mode=None):
    reset_state()  # the policy's circuit breaker would otherwise trip after 20 automatic quarantines
    _, fused, governed = analyze_governed(event, mode, policy_mode)
    return export_event(event, fused, governed, None, PRIVACY, KEY, NOW)


def url_event(event_id: str, url: str, age: int | None = 2) -> SecurityEvent:
    payload = {"url": url} if age is None else {"url": url, "domain_age_days": age}
    return SecurityEvent(event_id=event_id, payload=payload)


def new_store(folder: str, name: str = "audit.db", executor=None, clock=None) -> AuditStore:
    return AuditStore(Path(folder) / name, CONFIG, clock or Clock(), executor or FakeExecutor())


def raw(store: AuditStore) -> sqlite3.Connection:
    conn = sqlite3.connect(store.path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


with tempfile.TemporaryDirectory() as folder:
    # -----------------------------------------------------------------------------------------
    print("--- configuration")
    check("the shipped audit.json is valid", raises(lambda: validate_audit(CONFIG)) is False)

    def broken(change) -> bool:
        config = copy.deepcopy(CONFIG)
        change(config)
        return raises(lambda: validate_audit(config), ValueError)

    check("a cache mode other than annotate is rejected", broken(lambda c: c["cache"].update(mode="apply")))
    check("an approval time limit of 0 is rejected", broken(lambda c: c["approvals"].update(ttl_hours=0)))
    check("a cache time limit of 0 is rejected", broken(lambda c: c["cache"].update(ttl_days=0)))
    check("an unknown executor type is rejected", broken(lambda c: c["executor"].update(type="shell")))
    check("a webhook executor needs a URL", broken(lambda c: c["executor"].update(type="webhook", url="")))
    check("ALLOW cannot be an executable action", broken(lambda c: c["actions"].update(execute=["ALLOW"])))
    check("both approval queues need decisions", broken(lambda c: c["approvals"]["decisions"].pop("analyst_review")))
    check("an unknown decision is rejected", broken(lambda c: c["approvals"]["decisions"].update(approval=["approve", "delete"])))
    check("a very short payload limit is rejected", broken(lambda c: c["payload"].update(max_string_length=5)))
    check("a header name with spaces is rejected", broken(lambda c: c["auth"].update(header="X Audit")))
    check("a missing section is rejected", broken(lambda c: c.pop("actions")))
    check("the default executor is the simulated one", isinstance(make_executor(CONFIG), SimulatedExecutor))
    check("a webhook executor is built from the configuration",
          isinstance(make_executor({**CONFIG, "executor": {"type": "webhook", "url": "http://x.example/a", "timeout_seconds": 3}}), WebhookExecutor))

    # -----------------------------------------------------------------------------------------
    print("--- the token")
    token_file = str(Path(folder) / "api.token")
    with environment(AUDIT_API_TOKEN=None, AUDIT_TOKEN_FILE=token_file):
        value = audit.api_token()
        check("a token file is created on first use", Path(token_file).exists() and len(value) == 48)
        check("the token file is readable only by its owner", stat.S_IMODE(os.stat(token_file).st_mode) == 0o600)
        reset_token_cache()
        check("the same token is read back", audit.api_token() == value)
        check("the right token is accepted", raises(lambda: check_token(value)) is False)
        check("a wrong token is refused with 403", error_status(lambda: check_token("x" * 48)) == 403)
        check("a missing token is refused with 403", error_status(lambda: check_token(None)) == 403)
    with environment(AUDIT_API_TOKEN="t" * 20, AUDIT_TOKEN_FILE=token_file):
        check("AUDIT_API_TOKEN wins over the file", audit.api_token() == "t" * 20)
    with environment(AUDIT_API_TOKEN="short", AUDIT_TOKEN_FILE=token_file):
        check("a short AUDIT_API_TOKEN is an error", raises(audit.api_token, ValueError))
    Path(token_file).write_text("bad")
    with environment(AUDIT_API_TOKEN=None, AUDIT_TOKEN_FILE=token_file):
        check("a corrupted token file is an error, not a silent new token", raises(audit.api_token, ValueError))

    # -----------------------------------------------------------------------------------------
    print("--- the hash chain")
    store = new_store(folder, "chain.db")
    first = store.entries()[0]
    check("a new database starts with one genesis entry", len(store.entries()) == 1 and first["kind"] == "system" and first["payload"]["event"] == "genesis")
    with store._read() as conn:
        genesis_row = conn.execute("SELECT * FROM audit_log WHERE seq = 1").fetchone()
    check("the genesis entry links to the all-zero hash", genesis_row["prev_hash"] == GENESIS_HASH)
    by_hand = hashlib.sha256(f"{genesis_row['prev_hash']}\n1\n{genesis_row['ts']}\nsystem\nsystem\n{genesis_row['payload']}".encode()).hexdigest()
    check("the hash is SHA-256 over the previous hash and the entry, as documented", by_hand == genesis_row["hash"])
    check("opening the database again does not add a second genesis", len(AuditStore(store.path, CONFIG, Clock(), FakeExecutor()).entries()) == 1)

    strong = export_for(named_event("strong"))
    store.record_decision(strong)
    store.record_decision(export_for(named_event("clean")))
    entries = store.entries(limit=200)
    check("every entry links to the hash of the one before it", all(entries[i]["seq"] == i + 1 for i in range(len(entries))))
    with store._read() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
    check("prev_hash of each entry equals the hash of the previous entry", all(rows[i]["prev_hash"] == rows[i - 1]["hash"] for i in range(1, len(rows))))
    check("verify says the chain is intact", store.verify()["ok"] is True and store.verify()["entries"] == len(rows))
    check("an UPDATE of the log is refused by the database", raises(lambda: raw(store).execute("UPDATE audit_log SET kind = 'x' WHERE seq = 1"), sqlite3.DatabaseError))
    check("a DELETE from the log is refused by the database", raises(lambda: raw(store).execute("DELETE FROM audit_log WHERE seq = 1"), sqlite3.DatabaseError))
    check("the refused changes left the log intact", store.verify()["ok"] is True)
    check("entries can be filtered by kind", {item["kind"] for item in store.entries(kind="decision")} == {"decision"})
    check("entries can be read after a sequence number", [item["seq"] for item in store.entries(after_seq=2, limit=2)] == [3, 4])
    check("the number of entries per call is capped", len(store.entries(limit=100000)) <= 200)
    check("the head is the last entry", store.head() == {"seq": rows[-1]["seq"], "hash": rows[-1]["hash"]})

    # -----------------------------------------------------------------------------------------
    print("--- tamper evidence")

    def fresh(name: str) -> AuditStore:
        made = new_store(folder, name)
        for index in range(5):
            made.record_decision(export_for(url_event(f"T{index}", f"https://micros0ft-login-tamper-{index}.xyz/a")))
        return made

    def tamper(made: AuditStore, statements: list[str]) -> dict:
        conn = raw(made)
        for statement in statements:
            conn.execute(statement)
        conn.close()
        return made.verify()

    victim = fresh("t1.db")
    seq = 4
    result = tamper(victim, ["DROP TRIGGER audit_no_update", f"UPDATE audit_log SET payload = '{{\"event\":\"edited\"}}' WHERE seq = {seq}"])
    check("an edited entry is found, with its sequence number", result["ok"] is False and result["first_break"]["seq"] == seq and "content" in result["first_break"]["reason"])
    victim = fresh("t2.db")
    result = tamper(victim, ["DROP TRIGGER audit_no_update", "UPDATE audit_log SET kind = 'feedback' WHERE seq = 3"])
    check("an edited kind is found", result["first_break"]["seq"] == 3)
    victim = fresh("t3.db")
    result = tamper(victim, ["DROP TRIGGER audit_no_delete", "DELETE FROM audit_log WHERE seq = 4"])
    check("a deleted entry in the middle is found", result["ok"] is False and result["first_break"]["seq"] == 5 and "continuous" in result["first_break"]["reason"])
    victim = fresh("t4.db")
    result = tamper(victim, ["DROP TRIGGER audit_no_update", "UPDATE audit_log SET prev_hash = 'f' WHERE seq = 5"])
    check("a broken link is found", result["first_break"]["seq"] == 5)
    victim = fresh("t5.db")
    result = tamper(victim, [f"INSERT INTO audit_log VALUES ({victim.head()['seq'] + 1}, '2026-01-15T10:00:00Z', 'decision', 'ev_{'0' * 16}', '{{}}', 'wrong', 'wrong')"])
    check("a forged entry added at the end is found", result["ok"] is False and "link" in result["first_break"]["reason"])

    victim = fresh("t6.db")
    victim.anchor()
    victim.record_decision(export_for(url_event("T9", "https://micros0ft-login-tamper-9.xyz/a")))
    last = victim.head()["seq"]
    result = tamper(victim, ["DROP TRIGGER audit_no_delete", f"DELETE FROM audit_log WHERE seq = {last}"])
    check("limit: entries cut off after the last anchor cannot be seen by the chain alone, so anchor often", result["chain_ok"] is True and result["anchors"]["ok"] is True)
    victim = fresh("t7.db")
    anchor = victim.anchor()
    conn = raw(victim)
    conn.execute("DROP TRIGGER audit_no_delete")
    conn.execute(f"DELETE FROM audit_log WHERE seq > {anchor['seq'] - 1}")
    conn.close()
    result = victim.verify()
    check("a log cut below an anchor is found", result["ok"] is False and result["anchors"]["ok"] is False)
    victim = fresh("t8.db")
    victim.anchor()
    conn = raw(victim)
    conn.execute("DROP TRIGGER audit_no_update")
    rows = conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
    prev = GENESIS_HASH
    for row in rows:
        payload = '{"rewritten":true}' if row["seq"] == 3 else row["payload"]
        digest = entry_hash(prev, row["seq"], row["ts"], row["kind"], row["subject"], payload)
        conn.execute("UPDATE audit_log SET payload = ?, prev_hash = ?, hash = ? WHERE seq = ?", (payload, prev, digest, row["seq"]))
        prev = digest
    conn.close()
    result = victim.verify()
    check("a fully recomputed chain passes the chain check, which is why anchors exist", result["chain_ok"] is True)
    check("the anchor catches the fully recomputed chain", result["ok"] is False and result["anchors"]["problem"]["seq"] == victim.head()["seq"])
    check("anchors are written to a separate file", victim.anchor_path.exists() and len(victim._anchors()) == 1)

    # -----------------------------------------------------------------------------------------
    print("--- what may be written")
    guard_store = new_store(folder, "guard.db")
    check("a URL in a payload is refused", error_status(lambda: guard_store._guard({"a": "see https://x.example/y"})) == 422)
    check("an e-mail address in a payload is refused", error_status(lambda: guard_store._guard({"a": ["bob@x.example"]})) == 422)
    check("an IP address in a payload is refused", error_status(lambda: guard_store._guard({"a": {"b": "from 10.1.2.3"}})) == 422)
    check("a long text in a payload is refused", error_status(lambda: guard_store._guard({"a": "x" * 201})) == 422)
    check("a dictionary key is checked too", error_status(lambda: guard_store._guard({"https://x.example": 1})) == 422)
    check("plain references and numbers pass", raises(lambda: guard_store._guard({"a": "ev_0123456789abcdef", "b": 0.93, "c": [True, None]})) is False)
    check("a note has its URLs, e-mail addresses and IPs replaced", guard_store._note("see https://x.example/a and bob@x.example from 10.0.0.1") == "see [url] and [email] from [ip]")
    check("a long note is refused", error_status(lambda: guard_store._note("n" * 201)) == 422)
    check("a missing note becomes an empty text", guard_store._note(None) == "")

    # -----------------------------------------------------------------------------------------
    print("--- recording decisions")
    executor = FakeExecutor()
    store = new_store(folder, "decisions.db", executor)
    start = len(store.entries(limit=200))
    outcome = store.record_decision(strong)
    check("a decision entry is written and its sequence number and hash are returned", outcome["audit"]["seq"] == start + 1 and len(outcome["audit"]["hash"]) == 64)
    stored = store.entries(kind="decision")[0]
    check("the entry holds the export and no event id", stored["payload"]["export"]["record_ref"] == strong.record_ref and "EVT-strong" not in json.dumps(stored))
    check("strong evidence runs on its own: a QUARANTINE action was executed", outcome["action"]["status"] == "executed" and outcome["action"]["action"] == "QUARANTINE" and outcome["approval"] is None)
    check("the executor received the action with its reversibility", executor.calls[-1][3:] == ("QUARANTINE", True) and executor.calls[-1][1] == strong.record_ref)
    check("the action is recorded as planned and then executed in the log", [item["kind"] for item in store.entries(subject=strong.record_ref)] == ["decision", "action_planned", "action_executed"])
    before = len(executor.calls)
    clean = store.record_decision(export_for(named_event("clean")))
    check("a clean event creates no action and no approval", clean["action"] is None and clean["approval"] is None and len(executor.calls) == before)
    blocked = store.record_decision(export_for(named_event("blocklisted")))
    check("a known threat is blocked, and a BLOCK is marked as not reversible", blocked["action"]["action"] == "BLOCK" and blocked["action"]["reversible"] is False)
    review = store.record_decision(export_for(named_event("middle")))
    check("an unsure event goes to the analyst queue and no action runs", review["approval"]["queue"] == "analyst_review" and review["approval"]["proposed_action"] == "REVIEW" and review["action"] is None)
    advisory = store.record_decision(export_for(url_event("ADV1", "https://micros0ft-login-advisory-test.xyz/a"), policy_mode="advisory"))
    check("in advisory mode the QUARANTINE waits in the approval queue and does not run",
          advisory["approval"]["queue"] == "approval" and advisory["approval"]["proposed_action"] == "QUARANTINE" and advisory["action"] is None)
    alert = export_for(url_event("ALR1", "https://micros0ft-login-alert-test.xyz/a")).model_copy(update={"final_action": Action.ALERT, "queue": "none", "execution": "automatic"})
    alert_result = store.record_decision(alert)
    check("an ALERT is an executable action", alert_result["action"]["action"] == "ALERT" and alert_result["action"]["status"] == "executed")
    nolink = store.record_decision(export_for(SecurityEvent(event_id="NL1", payload={"note": "no link"})))
    check("an event without a link is stored without a cache entry", nolink["history"]["seen_before"] is False and nolink["audit"]["seq"] > 0)
    with store._read() as conn:
        check("the records table indexes every decision", conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 7)
    failing = FakeExecutor(ok=False)
    store_fail = new_store(folder, "failing.db", failing)
    failed_result = store_fail.record_decision(export_for(url_event("F1", "https://micros0ft-login-failing.xyz/a")))
    check("when the executor fails the action is marked failed", failed_result["action"]["status"] == "failed" and failed_result["action"]["detail"] == "error:fake")
    check("the failure is in the log", "action_failed" in [item["kind"] for item in store_fail.entries(limit=200)])
    failing.ok = True
    retried = store_fail.retry_action(failed_result["action"]["id"])
    check("a failed action can be retried and then executes", retried["status"] == "executed" and retried["attempts"] == 2)
    check("an executed action cannot be retried", error_status(lambda: store_fail.retry_action(retried["id"])) == 409)
    check("an unknown action is 404", error_status(lambda: store_fail.retry_action("ac_unknown")) == 404)

    class Exploding:
        name = "exploding"

        def execute(self, *args):
            raise RuntimeError("boom with https://x.example/secret")

    store_boom = new_store(folder, "boom.db", Exploding())
    boom = store_boom.record_decision(export_for(url_event("B1", "https://micros0ft-login-boom.xyz/a")))
    check("an executor that raises is treated as a failure, and its message is not stored", boom["action"]["status"] == "failed" and boom["action"]["detail"] == "error:executor")

    # -----------------------------------------------------------------------------------------
    print("--- approvals")
    approval_id = advisory["approval"]["id"]
    check("the pending list holds the two waiting items", {item["id"] for item in store.list_approvals("pending")} == {approval_id, review["approval"]["id"]})
    check("the list can be filtered by queue", [item["queue"] for item in store.list_approvals("pending", "approval")] == ["approval"])
    check("an unknown approval is 404", error_status(lambda: store.decide_approval("ap_unknown", "approve", "ana")) == 404)
    check("an analyst-review item cannot be approved, it needs a verdict", error_status(lambda: store.decide_approval(review["approval"]["id"], "approve", "ana")) == 422)
    check("an approval item cannot get a verdict", error_status(lambda: store.decide_approval(approval_id, "phishing", "ana")) == 422)
    calls_before = len(executor.calls)
    decided = store.decide_approval(approval_id, "approve", "ana.one", "looks right, see https://x.example")
    check("approving runs the proposed action", decided["approval"]["status"] == "approved" and decided["action"]["status"] == "executed" and decided["action"]["source"] == "approval")
    check("the executor was called once more", len(executor.calls) == calls_before + 1)
    check("the analyst and the redacted note are in the record", decided["approval"]["decided_by"] == "ana.one" and decided["approval"]["note"] == "looks right, see [url]")
    check("a decided approval cannot be decided again", error_status(lambda: store.decide_approval(approval_id, "reject", "ana")) == 409)
    rejected = store.record_decision(export_for(url_event("ADV2", "https://micros0ft-login-advisory-two.xyz/a"), policy_mode="advisory"))
    calls_before = len(executor.calls)
    result = store.decide_approval(rejected["approval"]["id"], "reject", "ana")
    check("rejecting runs nothing", result["approval"]["status"] == "rejected" and result["action"] is None and len(executor.calls) == calls_before)
    verdict_result = store.decide_approval(review["approval"]["id"], "phishing", "ana")
    check("a verdict resolves an analyst-review item", verdict_result["approval"]["status"] == "resolved" and verdict_result["action"] is None)
    review_ref = store.get_approval(review["approval"]["id"])["record_ref"]
    with store._read() as conn:
        check("the verdict became feedback", conn.execute("SELECT verdict FROM feedback WHERE record_ref = ?", (review_ref,)).fetchone()[0] == "phishing")
    check("the verdict is in the log", any(item["payload"].get("via") == "approval" for item in store.entries(kind="feedback")))
    check("a bad analyst name is refused by the request model", raises(lambda: audit.DecideRequest(decision="approve", analyst="Bad Name!")))
    state = store.verify()
    check("after all this the chain and the working tables agree", state["ok"] is True and state["state"]["ok"] is True)

    clock = Clock()
    store_ttl = new_store(folder, "ttl.db", clock=clock)
    waiting = store_ttl.record_decision(export_for(url_event("TTL1", "https://micros0ft-login-ttl-one.xyz/a"), policy_mode="advisory"))
    clock.advance(hours=71)
    check("an item younger than the limit does not expire", store_ttl.expire_approvals()["expired"] == 0)
    clock.advance(hours=2)
    expired = store_ttl.expire_approvals()
    check("an item older than the limit expires", expired["expired"] == 1 and expired["ids"] == [waiting["approval"]["id"]])
    check("expiry is in the log", "approval_expired" in [item["kind"] for item in store_ttl.entries(limit=200)])
    check("an expired item cannot be decided", error_status(lambda: store_ttl.decide_approval(waiting["approval"]["id"], "approve", "ana")) == 409)
    check("expiring again does nothing", store_ttl.expire_approvals()["expired"] == 0)
    check("the working tables still agree with the log", store_ttl.verify()["ok"] is True)

    # -----------------------------------------------------------------------------------------
    print("--- releasing and retrying actions")
    quarantine_id = outcome["action"]["id"]
    calls_before = len(executor.calls)
    released = store.release_action(quarantine_id, "ana", "false alarm")
    check("a quarantine can be released", released["status"] == "released" and executor.calls[-1][3] == "RELEASE" and len(executor.calls) == calls_before + 1)
    check("the release is in the log with the analyst", any(item["kind"] == "action_released" and item["payload"]["analyst"] == "ana" for item in store.entries(limit=200)))
    check("an action cannot be released twice", error_status(lambda: store.release_action(quarantine_id, "ana")) == 409)
    check("a BLOCK cannot be released", error_status(lambda: store.release_action(blocked["action"]["id"], "ana")) == 409)
    check("a failed action cannot be released", error_status(lambda: store_boom.release_action(boom["action"]["id"], "ana")) == 409)
    store_rel = new_store(folder, "release.db", FakeExecutor())
    done = store_rel.record_decision(export_for(url_event("R1", "https://micros0ft-login-release-one.xyz/a")))["action"]
    store_rel.executor.ok = False
    still = store_rel.release_action(done["id"], "ana")
    check("when the release fails the action stays executed", still["status"] == "executed" and "action_failed" in [item["kind"] for item in store_rel.entries(limit=200)])
    check("a failed release does not confuse the state check", store_rel.verify()["state"]["ok"] is True)
    store_rel.executor.ok = True
    check("the release can be tried again", store_rel.release_action(done["id"], "ana")["status"] == "released")
    check("the list of actions can be filtered by status", {item["status"] for item in store.list_actions("released")} == {"released"})

    # -----------------------------------------------------------------------------------------
    print("--- the webhook executor")
    received: list[dict] = []
    behaviour = {"status": 200, "delay": 0.0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            time.sleep(behaviour["delay"])
            self.send_response(behaviour["status"])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/hook"
    hook = WebhookExecutor(url, timeout=0.4)
    ok, detail = hook.execute("ac_1", "ev_" + "a" * 16, "dm_" + "b" * 16, "QUARANTINE", True)
    check("a webhook answering 200 is a success", ok is True and detail == "http_200")
    check("the webhook received the action reference, the references, the action and reversibility",
          received[-1] == {"action_ref": "ac_1", "record_ref": "ev_" + "a" * 16, "target_ref": "dm_" + "b" * 16, "action": "QUARANTINE", "reversible": True})
    behaviour["status"] = 500
    check("a webhook answering 500 is a failure with its code", hook.execute("ac_2", "ev_" + "a" * 16, None, "BLOCK", False) == (False, "error:http_500"))
    behaviour.update(status=200, delay=1.0)
    check("a webhook that answers too slowly is a timeout", hook.execute("ac_3", "ev_" + "a" * 16, None, "ALERT", True) == (False, "error:timeout"))
    server.shutdown()
    check("a webhook that cannot be reached is a connection error, without the URL in the detail",
          WebhookExecutor("http://127.0.0.1:9/hook", 0.4).execute("ac_4", "ev_" + "a" * 16, None, "ALERT", True) == (False, "error:connection"))

    # -----------------------------------------------------------------------------------------
    print("--- feedback and the cache (it annotates, it never decides)")
    clock = Clock()
    store_c = new_store(folder, "cache.db", clock=clock)
    event_one = url_event("C1", "https://micros0ft-login-cache-test.xyz/a")
    first_run = store_c.record_decision(export_for(event_one))
    check("the first time a target is seen there is no history", first_run["history"] == {"seen_before": False, "repeat_count": 0, "last_final_action": None, "analyst_verdict": None})
    second_export = export_for(url_event("C2", "https://login.MICROS0FT-login-cache-test.xyz:8443/b?x=1"))
    second_run = store_c.record_decision(second_export)
    check("the same registered domain is recognized, whatever the subdomain, port or case",
          second_run["history"]["seen_before"] is True and second_run["history"]["repeat_count"] == 1 and second_run["history"]["last_final_action"] == "QUARANTINE")
    check("the history never changes the decision", second_export.final_action.value == first_run["action"]["action"] == "QUARANTINE")
    target = second_export.target.ref
    check("the cache entry shows how often the target was seen", store_c.cache_entry(target)["hits"] == 2)
    check("an unknown target is 404", error_status(lambda: store_c.cache_entry("dm_" + "0" * 16)) == 404)
    check("a malformed target is 422", error_status(lambda: store_c.cache_entry("example.com")) == 422)
    check("feedback for an unknown record is 404", error_status(lambda: store_c.submit_feedback("ev_" + "0" * 16, "benign", "ana")) == 404)
    feedback = store_c.submit_feedback(second_export.record_ref, "benign", "ana", "a customer site")
    check("feedback is accepted for a stored record", feedback["verdict"] == "benign" and feedback["target_ref"] == target)
    third = store_c.record_decision(export_for(url_event("C3", "https://micros0ft-login-cache-test.xyz/c")))
    check("a later decision shows the analyst's verdict as history", third["history"]["analyst_verdict"] == "benign" and third["history"]["repeat_count"] == 2)
    check("and the decision itself is still the system's own", third["action"]["action"] == "QUARANTINE")
    store_c.submit_feedback(second_export.record_ref, "phishing", "ana2")
    check("the latest verdict wins", store_c.cache_entry(target)["analyst_verdict"] == "phishing")
    check("both verdicts stay in the log", [item["payload"]["verdict"] for item in store_c.entries(kind="feedback")] == ["benign", "phishing"])
    clock.advance(days=31)
    old = store_c.cache_entry(target)
    check("after the cache time limit a target counts as new again, but the analyst's verdict is kept", old["seen_before"] is False and old["repeat_count"] == 0 and old["analyst_verdict"] == "phishing")
    clock.advance(days=340)
    check("after the analyst time limit the verdict is dropped as well", store_c.cache_entry(target)["analyst_verdict"] is None)

    # -----------------------------------------------------------------------------------------
    print("--- finding what is stored about an event")
    found = store_c.lookup("C2", KEY)
    check("an event id leads to its entries through the keyed reference", found["found"] is True and found["record_ref"] == second_export.record_ref and "decision" in [item["kind"] for item in found["entries"]])
    check("an unknown event id finds nothing", store_c.lookup("never-seen", KEY)["found"] is False)
    check("the lookup answer does not contain the event id", "C2" not in json.dumps({key: value for key, value in found.items() if key != "entries"}))

    # -----------------------------------------------------------------------------------------
    print("--- the working tables are checked against the log")
    store_s = new_store(folder, "state.db")
    one = store_s.record_decision(export_for(url_event("S1", "https://micros0ft-login-state-one.xyz/a"), policy_mode="advisory"))
    two = store_s.record_decision(export_for(url_event("S2", "https://micros0ft-login-state-two.xyz/a")))
    check("untouched tables agree with the log", store_s.verify()["ok"] is True)
    conn = raw(store_s)
    conn.execute("UPDATE approvals SET status = 'approved' WHERE id = ?", (one["approval"]["id"],))
    conn.close()
    result = store_s.verify()
    check("an approval changed without the log is found", result["ok"] is False and result["chain_ok"] is True and result["state"]["mismatches"][0]["id"] == one["approval"]["id"])
    conn = raw(store_s)
    conn.execute("UPDATE approvals SET status = 'pending' WHERE id = ?", (one["approval"]["id"],))
    conn.execute("UPDATE actions SET status = 'released' WHERE id = ?", (two["action"]["id"],))
    conn.close()
    result = store_s.verify()
    check("an action changed without the log is found", result["state"]["mismatches"][0] == {"table": "actions", "id": two["action"]["id"], "table_says": "released", "log_says": "executed"})
    conn = raw(store_s)
    conn.execute("UPDATE actions SET status = 'executed' WHERE id = ?", (two["action"]["id"],))
    conn.execute("INSERT INTO actions VALUES ('ac_forged', 'ev_0', NULL, 'BLOCK', 0, 'executed', 'automatic', '2026-01-15T10:00:00Z', NULL, NULL, NULL, 1)")
    conn.close()
    check("an action row that the log never planned is found", store_s.verify()["state"]["mismatches"][0]["id"] == "ac_forged")

    # -----------------------------------------------------------------------------------------
    print("--- privacy of what is stored")
    hostile = [
        SecurityEvent(event_id="mail-0042", payload={
            "url": "https://bob:s3cretpw@Micros0ft-login.xyz:8443/Verify/Account?email=alice.smith@victim-corp.example&token=ABCD1234efgh#frag",
            "domain_age_days": 2, "subject": "Invoice INV-77231 is overdue"}),
        SecurityEvent(event_id="ip-77", payload={"url": "http://203.0.113.77/owa/auth?user=carol&sid=Z9Y8X7W6"}),
        SecurityEvent(event_id="LONGURL", payload={"url": "https://a.b.c.d.Example-Shop.CO.UK:8443/" + "x" * 150 + "?q=secretvalue", "domain_age_days": 400}),
    ]
    events = [to_event(row) for row in load_rows(str(DATA_DIR / "eval" / "sample_events.jsonl"))] + hostile
    store_p = new_store(folder, "privacy.db")
    for item in events:
        result = store_p.record_decision(export_for(item, policy_mode="advisory" if item.event_id.startswith("S0") else None))
        if result["approval"]:
            store_p.decide_approval(result["approval"]["id"], "reject" if result["approval"]["queue"] == "approval" else "benign", "ana", f"checked {item.payload.get('url', '')}")
    all_entries = store_p.entries(limit=200)
    check(f"the log has entries for {len(events)} events ({len(all_entries)} entries read)", len(all_entries) >= len(events))
    leaks = [item.event_id for item in events for entry in all_entries
             if find_leaks(item, {"subject": entry["subject"], "payload": entry["payload"]}, PRIVACY, allow_event_id=False)]
    check("no entry holds a host, a URL part, an e-mail address, an IP address or an event id", not leaks)
    check("the notes that contained the URLs were redacted before they were stored", all("://" not in json.dumps(entry["payload"]) for entry in all_entries))
    with store_p._read() as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    blob = b"".join(path.read_bytes() for path in sorted(store_p.path.parent.glob(store_p.path.name + "*")))
    text = blob.decode("latin-1")
    check("the database file itself holds none of the sensitive values of any event", verify_text(text, events, PRIVACY) == 0)
    check("positive control: the same check does find a host when one is present", verify_text(text + " login.malicious-example.test", events, PRIVACY) >= 1)
    check("the chain is intact after all of it", store_p.verify()["ok"] is True)

    # -----------------------------------------------------------------------------------------
    print("--- many writers at once")
    store_t = new_store(folder, "threads.db", FakeExecutor())
    problems: list[str] = []

    def worker(number: int) -> None:
        try:
            for index in range(5):
                store_t.record_decision(export_for(url_event(f"W{number}-{index}", f"https://micros0ft-login-thread-{number}-{index}.xyz/a")))
        except Exception as error:
            problems.append(repr(error))

    threads = [threading.Thread(target=worker, args=(number,)) for number in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    summary = store_t.verify()
    check("8 threads writing 5 decisions each raised no error", not problems)
    check("all 40 decisions are stored and the chain is intact", summary["ok"] is True and len(store_t.entries(kind="decision", limit=200)) == 40)
    check("the sequence is continuous", [item["seq"] for item in store_t.entries(limit=200)] == list(range(1, summary["entries"] + 1)))

    # -----------------------------------------------------------------------------------------
    print("--- restart, status and the command line")
    again = AuditStore(store_t.path, CONFIG, Clock(), FakeExecutor())
    check("a new process sees the same head", again.head() == store_t.head())
    status = store_t.status()
    check("the status counts entries, kinds, actions and the cache", status["entries"] == summary["entries"] and status["by_kind"]["decision"] == 40 and status["actions"]["executed"] == 40 and status["cache"]["targets"] == 40)
    check("the status shows the file name, not the folder", status["database"]["file"] == "threads.db" and "/" not in json.dumps(status["database"]))
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        code = audit.main(["verify", f"--db={store_t.path}"])
    check("the command line verify succeeds on a good database", code == 0 and "AUDIT OK" in printed.getvalue())
    with store_t._read() as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    bad = Path(folder) / "copy.db"
    bad.write_bytes(store_t.path.read_bytes())
    conn = sqlite3.connect(bad, isolation_level=None)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit_log SET subject = 'ev_tampered' WHERE seq = 10")
    conn.close()
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        code = audit.main(["verify", f"--db={bad}"])
    check("the command line verify fails on a tampered copy and names the entry", code == 1 and "AUDIT PROBLEM FOUND" in printed.getvalue() and '"seq": 10' in printed.getvalue())
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        audit.main(["status", f"--db={store_t.path}"])
        audit.main(["queue", f"--db={store_t.path}"])
        audit.main(["anchor", f"--db={store_t.path}"])
    check("status, queue and anchor print without error and the anchor file exists", '"entries"' in printed.getvalue() and store_t.anchor_path.exists())
    with contextlib.redirect_stdout(io.StringIO()):
        check("wrong arguments give a usage message and code 2", audit.main([]) == 2)
    check("the anchor file is named after its database", store_t.anchor_path.name == "threads.db.anchors.jsonl")
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        code = audit.main(["demo", f"--db={store_t.path}"])
    check("the demo command shows a detected tamper and an intact original", code == 0 and "tamper detected: yes" in printed.getvalue() and "original: AUDIT OK" in printed.getvalue())
    with environment(AUDIT_DB_FILE=str(Path(folder) / "from-env.db")):
        audit.reset_default_store()
        check("AUDIT_DB_FILE chooses the default database", audit.get_store().path.name == "from-env.db")
        audit.reset_default_store()

print()
print(f"Passed: {passed}   Failed: {failed}")
sys.exit(1 if failed else 0)
