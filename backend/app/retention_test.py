"""Offline tests for retention: the key ring, scheduled rotation, destruction of old keys, removal of expired rows,
the table check after removal, the endpoints, the schedule, and the claim that matters: after destruction, nobody can
confirm a guess against an old reference.

    docker compose exec -T api python -m app.retention_test
"""
import contextlib
import copy
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ["RETENTION_AUTORUN"] = "false"  # the container sets it to true; tests start the schedule themselves

from app import audit as audit_module, privacy, retention
from app.assurance import Client, isolated
from app.audit import AuditError, AuditStore, load_config as audit_config
from app.policy import analyze_governed, reset_state
from app.privacy import Keyring, get_key, get_keys, message_reference, pseudonym, read_keyring, reset_key_cache, write_keyring
from app.retention import RetentionError
from app.schemas import SecurityEvent

passed = failed = 0


def check(description: str, condition: bool, detail: str = "") -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}" + (f"   [{detail}]" if detail else ""))


def raises(function, *errors) -> bool:
    try:
        function()
    except errors or (Exception,):
        return True
    except Exception:
        return False
    return False


def status_of(function) -> int | None:
    try:
        function()
    except (RetentionError, AuditError) as error:
        return error.status
    return None


@contextlib.contextmanager
def environment(**values):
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


@contextlib.contextmanager
def config_changed(change):
    """Run with a changed retention.json (the file itself is never touched)."""
    original = retention.load_config
    def patched():
        config = copy.deepcopy(original())
        change(config)
        retention.validate_retention(config)
        return config
    retention.load_config = patched
    try:
        yield
    finally:
        retention.load_config = original


NOW = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)
PRIVACY_CONFIG = privacy.load_config()


class Clock:
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now

    def advance(self, **delta):
        self.now += timedelta(**delta)


class Executor:
    name = "fake"

    def __init__(self):
        self.ok = True

    def execute(self, action_id, record_ref, target_ref, action, reversible):
        return (True, "fake_ok") if self.ok else (False, "error:fake")


def new_store(folder: str, clock: Clock, name: str = "audit.db", executor=None) -> AuditStore:
    return AuditStore(Path(folder) / name, audit_config(), clock, executor or Executor())


def record(store: AuditStore, clock: Clock, event_id: str, url: str, mode: str | None = "advisory", age: int = 2) -> dict:
    reset_state()  # the policy's circuit breaker would otherwise trip after 20 automatic quarantines
    event = SecurityEvent(event_id=event_id, payload={"url": url, "domain_age_days": age})
    _, fused, governed = analyze_governed(event, "baseline_only", mode)
    export = privacy.export_event(event, fused, governed, None, PRIVACY_CONFIG, get_key(), clock())
    return {**store.record_decision(export), "export": export}


def rows(store: AuditStore, table: str) -> int:
    conn = sqlite3.connect(store.path)
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def sql(store: AuditStore, statement: str, args: tuple = ()) -> None:
    conn = sqlite3.connect(store.path, isolation_level=None)
    conn.execute(statement, args)
    conn.close()


def key_hexes(path: Path) -> list[str]:
    ring = read_keyring(path)
    return [ring.current["key"], *[item["key"] for item in ring.retired]]


def everything_in(folder: str) -> bytes:
    data = b""
    for file in Path(folder).rglob("*"):
        if file.is_file():
            data += file.read_bytes()
    return data


def start_ring(folder: str, clock: Clock) -> Path:
    """A key file in the ring format, whose current key starts at the test clock's time."""
    path = Path(folder) / "privacy.key"
    write_keyring(path, Keyring(current={"key": os.urandom(32).hex(), "created": retention.stamp(clock())}))
    reset_key_cache()
    return path


BASE = retention.load_config()

# ---------------------------------------------------------------------------------------------
print("--- configuration")
check("the shipped retention.json is valid", retention.validate_retention(BASE) is None)
check("a key is replaced after 30 days and destroyed 7 days later", BASE["key"] == {"rotate_days": 30, "destroy_after_days": 7})


def broken(mutate) -> bool:
    config = copy.deepcopy(BASE)
    mutate(config)
    return raises(lambda: retention.validate_retention(config), ValueError)


check("rotate_days of 0 is refused", broken(lambda c: c["key"].__setitem__("rotate_days", 0)))
check("rotate_days as text is refused", broken(lambda c: c["key"].__setitem__("rotate_days", "30")))
check("rotate_days as true is refused", broken(lambda c: c["key"].__setitem__("rotate_days", True)))
check("rotate_days with a fraction is refused", broken(lambda c: c["key"].__setitem__("rotate_days", 1.5)))
check("a negative grace period is refused", broken(lambda c: c["key"].__setitem__("destroy_after_days", -1)))
check("a grace period of 0 is allowed (destroy at once)", not broken(lambda c: c["key"].__setitem__("destroy_after_days", 0)))
for table in retention.TABLES:
    check(f"{table}_days of 0 is refused", broken(lambda c, t=table: c["tables"].__setitem__(f"{t}_days", 0)))
check("a missing table limit is refused", broken(lambda c: c["tables"].pop("verdicts_days")))
check("a schedule interval of 0 is refused", broken(lambda c: c["schedule"].__setitem__("run_every_minutes", 0)))
check("a missing key section is refused", broken(lambda c: c.pop("key")))

# ---------------------------------------------------------------------------------------------
print("--- the key file")
with tempfile.TemporaryDirectory() as folder:
    path = Path(folder) / "privacy.key"
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        first = get_key()
        check("a key file is still created on first use, as one bare key", first.source == "file" and len(path.read_text().strip()) == 64)
        ring = read_keyring(path)
        modified = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime(retention.STAMP)
        check("a bare key reads as a ring with one current key, dated by the file", ring.legacy is True and ring.current["created"] == modified and ring.retired == [])
        check("the bare key is the current key", get_key().key_id == retention.key_id_of(ring.current))

        fresh = Keyring(current={"key": "a" * 64, "created": "2026-01-01T00:00:00Z"},
                        retired=[{"key": "b" * 64, "created": "2025-12-01T00:00:00Z", "retired": "2026-01-01T00:00:00Z"}],
                        destroyed=[{"id": "deadbeef", "created": "2025-11-01T00:00:00Z", "retired": "2025-12-01T00:00:00Z", "destroyed": "2025-12-08T00:00:00Z"}])
        write_keyring(path, fresh)
        back = read_keyring(path)
        check("a ring survives writing and reading", back.current == fresh.current and back.retired == fresh.retired and back.destroyed == fresh.destroyed and back.legacy is False)
        check("the key file is readable only by its owner", stat.S_IMODE(path.stat().st_mode) == 0o600)
        check("no temporary file is left behind", not (Path(folder) / "privacy.key.tmp").exists())
        reset_key_cache()
        check("the current key of the ring is the key in use", get_key().key == bytes.fromhex("a" * 64))
        check("a ring is a file key", get_key().source == "file")
        check("retired keys are returned after the current one", [item.key for item in get_keys()] == [bytes.fromhex("a" * 64), bytes.fromhex("b" * 64)])

        write_keyring(path, Keyring(current={"key": "c" * 64, "created": "2026-02-01T00:00:00Z"}, retired=[fresh.current | {"retired": "2026-02-01T00:00:00Z"}]))
        check("a key file changed by another process is picked up without a restart", get_key().key == bytes.fromhex("c" * 64))

        before = path.read_text()
        for label, content in (("text that is not a key", "this is not a key"),
                               ("a ring of another version", json.dumps({**fresh.as_json(), "version": 2})),
                               ("a ring with an extra field", json.dumps({**fresh.as_json(), "current": {**fresh.current, "extra": "x"}})),
                               ("a ring with a bad key", json.dumps({**fresh.as_json(), "current": {"key": "zz" * 32, "created": "2026-01-01T00:00:00Z"}})),
                               ("a ring with a bad date", json.dumps({**fresh.as_json(), "current": {"key": "a" * 64, "created": "yesterday"}})),
                               ("a ring that is a list", "[1, 2, 3]")):
            path.write_text(content)
            reset_key_cache()
            check(f"{label} is an error, not a silent new key", raises(get_key, ValueError) and path.read_text() == content)
        path.write_text(before)

        link = Path(folder) / "old-copy"
        write_keyring(path, fresh)
        os.link(path, link)  # a second name for the same bytes, to see whether they are wiped
        write_keyring(path, Keyring(current=fresh.current), scrub=True)
        check("with scrub the old bytes are overwritten with zeros", set(link.read_bytes()) == {0} and len(link.read_bytes()) > 100)
        check("and the new file holds the new ring", read_keyring(path).retired == [])
        link.unlink()
        write_keyring(path, fresh)
        os.link(path, link)
        write_keyring(path, Keyring(current=fresh.current), scrub=False)
        check("without scrub the old bytes are left alone (control)", b"b" * 64 in link.read_bytes())

    with environment(PRIVACY_KEY="e" * 40, PRIVACY_KEY_FILE=str(path)):
        check("a key from the environment is the only key", len(get_keys()) == 1 and get_key().source == "env")
        clock = Clock()
        store = new_store(folder, clock)
        check("a key from the environment cannot be rotated by the program", status_of(lambda: retention.rotate(store)) == 409)
        check("nor destroyed", status_of(lambda: retention.destroy(store, "abcdef01")) == 409)
        before = store.head()["seq"]
        result = retention.run(store)
        check("a pass with an environment key says so and writes no key entry", result["rotated"] is None and result["notes"] and store.head()["seq"] == before)
        check("the status of an environment key says rotation is not possible", retention.status(store)["rotation_possible"] is False)
        check("and it holds no key either", "e" * 40 not in json.dumps(retention.status(store)) and not re.search(r"[0-9a-f]{64}", json.dumps(retention.status(store))))

# ---------------------------------------------------------------------------------------------
print("--- rotation, grace period, destruction")
with tempfile.TemporaryDirectory() as folder:
    clock = Clock()
    path = start_ring(folder, clock)
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        store = new_store(folder, clock)
        k0 = get_key()
        old_hex = k0.key.hex()
        first = record(store, clock, "E1", "https://micros0ft-login-rotation.xyz/a")
        old_ref, old_target = first["export"].record_ref, first["export"].target.ref
        check("a first record is made under the first key", first["export"].key_id == k0.key_id and old_ref == pseudonym("event", "E1", k0))
        check("the lookup finds it", store.lookup("E1")["found"] is True and store.lookup("E1")["keys_tried"] == 1)

        clock.advance(days=29)
        entries = store.head()["seq"]
        result = retention.run(store)
        check("after 29 days nothing is due", result["rotated"] is None and result["destroyed"] == [] and store.head()["seq"] == entries)
        check("the key is the same", get_key().key_id == k0.key_id)
        status = retention.status(store)
        check("the status counts the days to the next rotation", status["current"]["key_id"] == k0.key_id and 0.9 < status["current"]["days_left"] < 1.1)

        dry = None
        clock.advance(days=1)
        dry = retention.run(store, dry_run=True)
        check("a dry run says a rotation is due and changes nothing", dry["rotated"] == {"would_rotate": True} and get_key().key_id == k0.key_id and store.head()["seq"] == entries)
        result = retention.run(store)
        k1 = get_key()
        check("after 30 days the key is rotated", result["rotated"]["from"] == k0.key_id and result["rotated"]["to"] == k1.key_id and k1.key_id != k0.key_id)
        check("the old key is retired, not destroyed", [retention.key_id_of(item) for item in read_keyring(path).retired] == [k0.key_id])
        check("the log says so, with ids and no key", store.latest("key_rotated")["payload"] == {"from": k0.key_id, "to": k1.key_id, "reason": "scheduled"})
        check("a second pass in the same moment rotates nothing more", retention.run(store)["rotated"] is None and retention.status(store)["current"]["key_id"] == k1.key_id)
        check("the same event id now gets another reference", pseudonym("event", "E1", k1) != old_ref)

        second = record(store, clock, "E1", "https://micros0ft-login-rotation.xyz/a")
        check("new records use the new key", second["export"].key_id == k1.key_id and second["export"].record_ref != old_ref)
        check("the same domain has another target reference after the rotation", second["export"].target.ref != old_target)
        found = store.lookup("E1")
        check("a lookup tries both keys and finds both records", found["keys_tried"] == 2 and {e["subject"] for e in found["entries"] if e["kind"] == "decision"} == {old_ref, second["export"].record_ref})
        check("the chain and the tables are intact after a rotation", store.verify()["ok"] is True)

        clock.advance(days=6)
        result = retention.run(store)
        check("six days after retiring, the old key is still held", result["destroyed"] == [] and old_hex in path.read_text())
        clock.advance(days=1)
        dry = retention.run(store, dry_run=True)
        check("a dry run names the key that would be destroyed and wipes nothing", dry["destroyed"] == [k0.key_id] and old_hex in path.read_text())
        entries = store.head()["seq"]
        copy_of_file = Path(folder) / "same-bytes"
        os.link(path, copy_of_file)  # a second name for the file that still holds the old key
        result = retention.run(store)
        check("seven days after retiring, the old key is destroyed", result["destroyed"] == [k0.key_id])
        check("the file that held it was overwritten with zeros, not just replaced", set(copy_of_file.read_bytes()) == {0})
        copy_of_file.unlink()
        check("its bytes are gone from the key file", old_hex not in path.read_text() and read_keyring(path).retired == [])
        note = read_keyring(path).destroyed[0]
        check("only a note remains: id and dates", note["id"] == k0.key_id and set(note) == {"id", "created", "retired", "destroyed"})
        check("the log says so, without the key", store.latest("key_destroyed")["payload"]["key_id"] == k0.key_id and old_hex not in json.dumps(store.latest("key_destroyed")))
        check("the old key is nowhere in the data folder", old_hex.encode() not in everything_in(folder))
        check("the old records are still in the log", store.entries(subject=old_ref, limit=5) != [])

        found = store.lookup("E1")
        check("a lookup finds only the record under the key still held", found["keys_tried"] == 1 and {e["subject"] for e in found["entries"] if e["kind"] == "decision"} == {second["export"].record_ref})
        held = get_keys()
        guesses = {pseudonym("event", "E1", info) for info in held}
        check("with every key that exists, the old reference can no longer be reproduced", old_ref not in guesses)
        domain_guesses = {pseudonym("domain", "micros0ft-login-rotation.xyz", info) for info in held}
        check("and neither can the old target reference, even with the right domain", old_target not in domain_guesses)
        check("the chain still verifies after a destruction", store.verify()["ok"] is True and store.verify()["chain_ok"] is True)
        check("the log only grew", store.head()["seq"] > entries)

        k_now = get_key()
        check("the current key is never destroyed by a pass", retention.destroy(store) == [] and get_key().key_id == k_now.key_id)
        check("naming the current key is refused", status_of(lambda: retention.destroy(store, k_now.key_id)) == 404)
        check("naming a key that does not exist is refused", status_of(lambda: retention.destroy(store, "00000000")) == 404)

        clock.advance(days=30)
        retention.run(store)
        k2 = get_key()
        check("a later rotation retires the previous current key", [retention.key_id_of(i) for i in read_keyring(path).retired] == [k_now.key_id] and k2.key_id != k_now.key_id)
        gone = retention.destroy(store, k_now.key_id)
        check("a named retired key can be destroyed at once", gone == [k_now.key_id] and read_keyring(path).retired == [] and len(read_keyring(path).destroyed) == 2)
        check("the manual destruction is logged", store.latest("key_destroyed")["payload"]["key_id"] == k_now.key_id)

# ---------------------------------------------------------------------------------------------
print("--- a key file from before the key ring")
with tempfile.TemporaryDirectory() as folder:
    path = Path(folder) / "privacy.key"
    secret = os.urandom(32)
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(secret.hex() + "\n")
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        real = Clock()
        real.now = datetime.now(timezone.utc)
        store = new_store(folder, real)
        before = get_key()
        check("the old file is the current key", before.key == secret)
        check("a pass right after creation does nothing", retention.run(store)["rotated"] is None and path.read_text().strip() == secret.hex())
        real.advance(days=31)
        result = retention.run(store)
        ring = read_keyring(path)
        check("when the old key is older than the limit, the next pass rotates", result["rotated"] is not None and ring.legacy is False)
        check("the old key became a retired key, not lost", [item["key"] for item in ring.retired] == [secret.hex()] and ring.current["key"] != secret.hex())
        check("the file is a ring now and is private", stat.S_IMODE(path.stat().st_mode) == 0o600)

# ---------------------------------------------------------------------------------------------
print("--- passes with other settings")
with tempfile.TemporaryDirectory() as folder:
    clock = Clock()
    path = start_ring(folder, clock)
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        store = new_store(folder, clock)
        k0 = get_key()
        clock.advance(days=30)
        with config_changed(lambda c: c["key"].__setitem__("destroy_after_days", 0)):
            result = retention.run(store)
        check("with a grace period of 0 the old key is destroyed in the same pass", result["rotated"] is not None and result["destroyed"] == [k0.key_id] and read_keyring(path).retired == [])
        with config_changed(lambda c: c["key"].__setitem__("rotate_days", 90)):
            clock.advance(days=60)
            check("a longer period is honoured", retention.run(store)["rotated"] is None)
            clock.advance(days=31)
            check("until it is reached", retention.run(store)["rotated"] is not None)
        check("the status is JSON and holds no key", not re.search(r"[0-9a-f]{64}", json.dumps(retention.status(store))))
        check("the status says how long a reference can be confirmed at most", retention.status(store)["confirmable_days_at_most"] == 37)
        check("the status names the oldest key still held", retention.status(store)["confirmable_since"] == min([read_keyring(path).current["created"], *[i["created"] for i in read_keyring(path).retired]]))

# ---------------------------------------------------------------------------------------------
print("--- removing expired rows")
with tempfile.TemporaryDirectory() as folder:
    clock = Clock()
    path = start_ring(folder, clock)
    executor = Executor()
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        store = new_store(folder, clock, executor=executor)
        one = record(store, clock, "A1", "https://micros0ft-login-prune-a.xyz/a")                 # approval, later expired, with a merged event
        merged = record(store, clock, "A1b", "https://micros0ft-login-prune-a.xyz/b")
        two = record(store, clock, "A2", "https://micros0ft-login-prune-b.xyz/a")                 # approval, approved -> action executed
        three = record(store, clock, "A3", "https://micros0ft-login-prune-c.xyz/a")               # approval, later expired
        done = record(store, clock, "X1", "https://micros0ft-login-prune-d.xyz/a", mode=None)    # action executed by itself
        executor.ok = False
        record(store, clock, "X2", "https://micros0ft-login-prune-e.xyz/a", mode=None)           # action failed
        executor.ok = True
        store.decide_approval(two["approval"]["id"], "approve", "ana")
        store.submit_feedback(two["export"].record_ref, "benign", "ana")
        check("the set-up has two merged events, a decided approval and its action", merged["approval"]["merged"] is True and rows(store, "approval_merges") == 1 and rows(store, "approvals") == 3)
        check("and executed and failed actions, a record per decision, a cache row per domain, one feedback",
              rows(store, "actions") == 3 and rows(store, "records") == 6 and rows(store, "verdicts") == 5 and rows(store, "feedback") == 1,
              f"{rows(store, 'actions')} {rows(store, 'records')} {rows(store, 'verdicts')}")
        clock.advance(hours=84)
        late = record(store, clock, "A5", "https://micros0ft-login-prune-f.xyz/a")                # a pending approval that stays open
        clock.advance(hours=12)
        expired = store.expire_approvals()
        check("two of the open approvals expired after 72 hours and the late one is still open", expired["expired"] == 2 and store.get_approval(late["approval"]["id"])["status"] == "pending")
        logged = store.head()["seq"]
        start_rows = {name: rows(store, name) for name in ("approvals", "approval_merges", "actions", "feedback", "records", "verdicts")}

        clock.advance(days=1)
        check("a day in, nothing is old enough", store.prune_tables(retention.table_days(BASE))["deleted"] == {"approval_merges": 0, "approvals": 0, "actions": 0, "feedback": 0, "records": 0, "verdicts": 0})
        check("and no entry is written when nothing was removed", store.head()["seq"] == logged)

        clock.advance(days=27)
        dry = store.prune_tables(retention.table_days(BASE), dry_run=True)
        check("a dry run counts what would go and removes nothing", dry["dry_run"] is True and dry["deleted"]["approvals"] == 1 and rows(store, "approvals") == 4 and store.head()["seq"] == logged)
        result = store.prune_tables(retention.table_days(BASE))
        check("at 31 days the decided approval and the finished actions go", result["deleted"] == {"approval_merges": 0, "approvals": 1, "actions": 3, "feedback": 0, "records": 0, "verdicts": 0}, str(result["deleted"]))
        check("the dry run predicted exactly that", dry["deleted"] == result["deleted"])
        check("the open approvals and their merge stay", rows(store, "approvals") == 3 and rows(store, "approval_merges") == 1)
        check("records, cache and feedback stay (longer limits)", rows(store, "records") == 7 and rows(store, "verdicts") == 6 and rows(store, "feedback") == 1)
        entry = store.latest("retention_pruned")
        check("one entry says what was removed", store.head()["seq"] == logged + 1 and entry["payload"]["deleted"]["approvals"] == 1 and set(entry["payload"]) == {"cutoffs", "deleted"})
        check("the entry holds dates and counts only", not re.search(r"ap_[0-9a-f]{16}|ev_|dm_", json.dumps(entry["payload"])))
        check("the log was only added to", store.head()["seq"] == logged + 1)
        verdict = store.verify()
        check("the chain and the tables still agree after rows were removed", verdict["ok"] is True and verdict["state"]["ok"] is True, str(verdict["state"]))
        check("a second pass in the same moment removes nothing and writes nothing", sum(store.prune_tables(retention.table_days(BASE))["deleted"].values()) == 0 and store.head()["seq"] == logged + 1)

        planned = ("ac_planned000000001", "ev_" + "0" * 16, None, "ALERT", 1, "planned", "automatic", retention.stamp(NOW), None, None, None, 0)
        sql(store, "INSERT INTO actions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", planned)
        clock.advance(days=40)
        result = store.prune_tables(retention.table_days(BASE))
        check("at 71 days the expired approvals and the merge go, and the cache rows",
              result["deleted"]["approvals"] == 2 and result["deleted"]["approval_merges"] == 1 and result["deleted"]["verdicts"] == 6, str(result["deleted"]))
        check("an open approval is never removed, however old", rows(store, "approvals") == 1 and store.get_approval(late["approval"]["id"])["status"] == "pending")
        check("a planned action is never removed, however old", rows(store, "actions") == 1)
        sql(store, "DELETE FROM actions WHERE id = 'ac_planned000000001'")
        check("feedback and records are still inside their 90 days", rows(store, "feedback") == 1 and rows(store, "records") == 7)
        clock.advance(days=30)
        result = store.prune_tables(retention.table_days(BASE))
        check("at 101 days feedback and records go", result["deleted"]["feedback"] == 1 and result["deleted"]["records"] == 7, str(result["deleted"]))
        check("the log still holds every entry it ever held", store.entries(subject=two["export"].record_ref, limit=50) != [] and store.verify()["ok"] is True)
        check("feedback for a removed record is refused", status_of(lambda: store.submit_feedback(two["export"].record_ref, "benign", "ana")) == 404)
        check("a removed cache row is gone", status_of(lambda: store.cache_entry(two["export"].target.ref)) == 404)

# ---------------------------------------------------------------------------------------------
print("--- the cut-off is strict")
with tempfile.TemporaryDirectory() as folder:
    clock = Clock()
    path = start_ring(folder, clock)
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        store = new_store(folder, clock)
        item = record(store, clock, "B1", "https://micros0ft-login-boundary.xyz/a")
        store.decide_approval(item["approval"]["id"], "reject", "ana")
        clock.advance(days=30)
        check("a row exactly at its limit is kept", store.prune_tables(retention.table_days(BASE))["deleted"]["approvals"] == 0 and rows(store, "approvals") == 1)
        clock.advance(seconds=1)
        check("a second later it goes", store.prune_tables(retention.table_days(BASE))["deleted"]["approvals"] == 1 and rows(store, "approvals") == 0)
        check("and the tables agree with the log", store.verify()["ok"] is True)
        record(store, clock, "B2", "https://micros0ft-login-seen-again.xyz/a", mode=None)
        clock.advance(days=61)
        record(store, clock, "B2b", "https://micros0ft-login-seen-again.xyz/b", mode=None)
        cache = store.prune_tables(retention.table_days(BASE))["deleted"]["verdicts"]
        check("a cache row is kept while its target is still being seen, whatever its first sighting (the row of the target not seen goes)", cache == 1 and rows(store, "verdicts") == 1, str(cache))
        clock.advance(days=61)
        check("and it goes when the target was not seen for 60 days", store.prune_tables(retention.table_days(BASE))["deleted"]["verdicts"] == 1 and rows(store, "verdicts") == 0)


print("--- removing rows does not hide tampering")
with tempfile.TemporaryDirectory() as folder:
    clock = Clock()
    path = start_ring(folder, clock)
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        def prepared(name: str, finish: bool = True):
            made = new_store(folder, clock, name)
            old = record(made, clock, f"T-{name}", f"https://micros0ft-login-{name}.xyz/a")
            if finish:
                made.decide_approval(old["approval"]["id"], "reject", "ana")
            return made, old

        store, old = prepared("one.db")
        check("before any removal a missing decided approval is a mismatch", (sql(store, "DELETE FROM approvals WHERE id = ?", (old["approval"]["id"],)) or True) and store.verify()["state"]["ok"] is False)

        store, old = prepared("two.db")
        clock.advance(days=40)
        retention.run(store)
        fresh = record(store, clock, "T-new", "https://micros0ft-login-newer.xyz/a")
        store.decide_approval(fresh["approval"]["id"], "reject", "ana")
        check("after a removal the tables still agree", store.verify()["ok"] is True)
        sql(store, "DELETE FROM approvals WHERE id = ?", (fresh["approval"]["id"],))
        verdict = store.verify()
        check("a decided approval newer than the cut-off that goes missing is still caught", verdict["state"]["ok"] is False and verdict["state"]["mismatches"][0]["id"] == fresh["approval"]["id"])

        store, old = prepared("three.db", finish=False)
        finished = record(store, clock, "T-three-done", "https://micros0ft-login-three-done.xyz/a")
        store.decide_approval(finished["approval"]["id"], "reject", "ana")
        clock.advance(days=40)
        check("a removal is on record", store.prune_tables(retention.table_days(BASE))["deleted"]["approvals"] == 1 and store.latest("retention_pruned") is not None)
        check("an open approval is not covered by that cut-off", store.verify()["ok"] is True)
        sql(store, "DELETE FROM approvals WHERE id = ?", (old["approval"]["id"],))
        check("so deleting an old open approval by hand is caught", store.verify()["state"]["ok"] is False)

        store = new_store(folder, clock, "actions.db")
        record(store, clock, "T-act-1", "https://micros0ft-login-act-one.xyz/a", mode=None)
        action_id = store.list_actions(None, 5)[0]["id"]
        sql(store, "DELETE FROM actions WHERE id = ?", (action_id,))
        check("before any removal a missing action row is a mismatch", store.verify()["state"]["ok"] is False and store.verify()["state"]["mismatches"][0]["table"] == "actions")

        store = new_store(folder, clock, "actions2.db")
        record(store, clock, "T-act-2", "https://micros0ft-login-act-two.xyz/a", mode=None)
        clock.advance(days=40)
        store.prune_tables(retention.table_days(BASE))
        check("removed action rows are accepted once the removal is on record", store.list_actions(None, 5) == [] and store.verify()["ok"] is True)
        newer = record(store, clock, "T-act", "https://micros0ft-login-act-new.xyz/a", mode=None)
        sql(store, "DELETE FROM actions WHERE id = ?", (store.list_actions(None, 5)[0]["id"],))
        check("an action newer than the cut-off that goes missing is caught", store.verify()["state"]["ok"] is False)

        store, old = prepared("four.db")
        clock.advance(days=40)
        check("without a recorded removal, deleting an old decided approval by hand is caught", (sql(store, "DELETE FROM approvals WHERE id = ?", (old["approval"]["id"],)) or True) and store.verify()["state"]["ok"] is False)

        store, old = prepared("five.db")
        clock.advance(days=40)
        retention.run(store)
        conn = sqlite3.connect(store.path, isolation_level=None)
        check("the log refuses to change the entry that records a removal", raises(lambda: conn.execute("UPDATE audit_log SET payload = '{}' WHERE kind = 'retention_pruned'"), sqlite3.DatabaseError))
        check("or to delete it", raises(lambda: conn.execute("DELETE FROM audit_log WHERE kind = 'retention_pruned'"), sqlite3.DatabaseError))
        conn.close()
        check("only the program's own kinds are accepted as system entries", status_of(lambda: store.record_system("decision", {"x": 1})) == 422)
        check("and the guard on payloads still applies to them", status_of(lambda: store.record_system("key_rotated", {"url": "https://example.com/"})) == 422)

# ---------------------------------------------------------------------------------------------
print("--- the endpoints")
with tempfile.TemporaryDirectory() as folder, isolated(Path(folder)):
    os.environ["EVAL_DIR"] = str(Path(folder) / "ev")
    from app.main import app
    path = Path(folder) / "privacy.key"
    with Client(app) as api:
        token = (Path(folder) / "api.token").read_text().strip()
        auth = {"X-Audit-Token": token}
        status = api.get("/retention/status")
        body = status.json()
        check("the status is open like the other status endpoints", status.status_code == 200 and body["rotation_possible"] is True and body["key_source"] == "file")
        check("the status holds no key", not re.search(r"[0-9a-f]{64}", status.text))
        check("the status gives the limits", body["rotate_days"] == 30 and body["destroy_after_days"] == 7 and body["tables_days"]["approvals"] == 30)
        check("the schedule is off in tests (RETENTION_AUTORUN is not set)", body["scheduler"]["running"] is False)
        for method, route, payload in (("post", "/retention/run", {}), ("post", "/retention/rotate", None), ("post", "/retention/destroy", {"key_id": "abcdef01"})):
            reply = getattr(api, method)(route, json=payload)
            check(f"{route} without the token is refused", reply.status_code == 403)
            reply = getattr(api, method)(route, json=payload, headers={"X-Audit-Token": "wrong"})
            check(f"{route} with a wrong token is refused", reply.status_code == 403)

        made = api.post("/analyze/audited", json={"event_id": "ENDPOINT-1", "payload": {"url": "https://micros0ft-login-endpoint.xyz/a", "domain_age_days": 2}}, params={"policy_mode": "advisory"})
        check("a record is made under the first key", made.status_code == 200)
        first_key = body["current"]["key_id"]
        dry = api.post("/retention/run", json={"dry_run": True}, headers=auth)
        check("a dry run is accepted and reports a dry run", dry.status_code == 200 and dry.json()["dry_run"] is True and dry.json()["rotated"] is None)
        check("a dry run with an unknown field is refused", api.post("/retention/run", json={"dry_run": True, "oops": 1}, headers=auth).status_code == 422)
        check("a run right after the key was made rotates nothing", api.post("/retention/run", json={}, headers=auth).json()["rotated"] is None)

        ring = read_keyring(path)
        write_keyring(path, Keyring(current={**ring.current, "created": retention.stamp(datetime.now(timezone.utc) - timedelta(days=40))}))
        ran = api.post("/retention/run", headers=auth)
        check("a run with a key older than 30 days rotates it", ran.status_code == 200 and ran.json()["rotated"]["from"] == first_key)
        second_key = ran.json()["rotated"]["to"]
        status = api.get("/retention/status").json()
        check("the status shows the new key and the retired one with its destruction date", status["current"]["key_id"] == second_key and [item["key_id"] for item in status["retired"]] == [first_key] and 6.5 < status["retired"][0]["days_left"] < 7.1)
        check("the status names the last rotation", status["last_rotation"]["from"] == first_key and status["last_rotation"]["to"] == second_key)

        api.post("/analyze/audited", json={"event_id": "ENDPOINT-1", "payload": {"url": "https://micros0ft-login-endpoint.xyz/a", "domain_age_days": 2}}, params={"policy_mode": "advisory"})
        found = api.post("/audit/lookup", json={"event_id": "ENDPOINT-1"}).json()
        check("the lookup finds the record from before and from after the rotation", found["keys_tried"] == 2 and len({e["subject"] for e in found["entries"] if e["kind"] == "decision"}) == 2)
        check("the lookup answer does not hold the event id", "ENDPOINT-1" not in json.dumps({k: v for k, v in found.items() if k != "entries"}))

        rotated = api.post("/retention/rotate", headers=auth)
        check("a manual rotation works and is logged as manual", rotated.status_code == 200 and rotated.json()["reason"] == "manual" and rotated.json()["from"] == second_key)
        check("a key already destroyed or never held is refused as 404", api.post("/retention/destroy", json={"key_id": "00000000"}, headers=auth).status_code == 404)
        check("a key id that is not 8 hex characters is refused as 422", api.post("/retention/destroy", json={"key_id": "ZZZZZZZZ"}, headers=auth).status_code == 422)
        check("the current key cannot be destroyed", api.post("/retention/destroy", json={"key_id": rotated.json()["to"]}, headers=auth).status_code == 404)
        gone = api.post("/retention/destroy", json={"key_id": first_key}, headers=auth)
        check("a retired key can be destroyed", gone.status_code == 200 and gone.json() == {"destroyed": [first_key]})
        found = api.post("/audit/lookup", json={"event_id": "ENDPOINT-1"}).json()
        check("after that the record under that key cannot be found any more", found["keys_tried"] == 2 and len({e["subject"] for e in found["entries"] if e["kind"] == "decision"}) == 1)
        check("the destroyed key is nowhere in the data folder", everything_in(folder).find(ring.current["key"].encode()) == -1)
        verify = api.get("/audit/verify").json()
        check("the audit check passes after rotations and a destruction", verify["ok"] is True and verify["chain_ok"] is True)
        overview = api.get("/dashboard/api/overview").json()
        check("the dashboard overview carries the retention state", overview["layers"]["retention"]["current"]["key_id"] == rotated.json()["to"] and not re.search(r"[0-9a-f]{64}", json.dumps(overview["layers"]["retention"])))

        mail = {"text": "Please check https://micros0ft-login-mail.xyz/a now", "message_id": "<retention-1@example.test>"}
        before = api.post("/ingest/email", json=mail)
        plain = before.json()["message_ref"]
        stored = [e for e in api.get("/audit/entries", params={"kind": "mail_verdict", "limit": 50}).json() if e["kind"] == "mail_verdict"]
        check("the mail answer still carries the plain reference for the caller", before.status_code == 200 and re.fullmatch(r"[0-9a-f]{16}", plain) is not None)
        check("the log stores a keyed reference instead", stored and stored[-1]["subject"] == message_reference(plain) and stored[-1]["subject"] != plain and stored[-1]["payload"]["message_ref"] == stored[-1]["subject"])
        check("the plain hash of the message id is not in the log", plain not in everything_in(folder).decode("latin-1"))
        api.post("/retention/rotate", headers=auth)
        api.post("/ingest/email", json=mail)
        stored = [e for e in api.get("/audit/entries", params={"kind": "mail_verdict", "limit": 50}).json() if e["kind"] == "mail_verdict"]
        check("the same message gets another stored reference after a rotation", len(stored) == 2 and stored[0]["subject"] != stored[1]["subject"])
        outcome = api.post("/ingest/outcome", json={"message_ref": plain, "verdict": "REVIEW", "action": "flag", "done": True}, headers=auth)
        logged = api.get("/audit/entries", params={"kind": "mailbox_action", "limit": 5}).json()
        check("a mailbox outcome is stored under the keyed reference as well", outcome.status_code == 200 and logged[-1]["subject"] == message_reference(plain))
        check("a mail reference is 16 hex characters", re.fullmatch(r"[0-9a-f]{16}", message_reference(plain)) is not None)
        check("it depends on the key", message_reference(plain, privacy.make_key(b"a" * 32, "test")) != message_reference(plain, privacy.make_key(b"b" * 32, "test")))

# ---------------------------------------------------------------------------------------------
retention.stop_scheduler()
print("--- the schedule")
with tempfile.TemporaryDirectory() as folder, isolated(Path(folder)):
    with environment(RETENTION_AUTORUN=None):
        check("the schedule does not start unless it is switched on", retention.start_scheduler() is False and retention.scheduler_state()["running"] is False)
    ring_path = Path(folder) / "privacy.key"
    write_keyring(ring_path, Keyring(current={"key": os.urandom(32).hex(), "created": retention.stamp(datetime.now(timezone.utc) - timedelta(days=45))}))
    reset_key_cache()
    audit_module.reset_default_store()
    quick = lambda c: c["schedule"].update(first_run_after_seconds=0, run_every_minutes=1)
    with environment(RETENTION_AUTORUN="true"), config_changed(quick):
        check("it starts when RETENTION_AUTORUN is true", retention.start_scheduler() is True)
        check("starting twice keeps one thread", retention.start_scheduler() is True and sum(1 for t in threading.enumerate() if t.name == "retention") == 1)
        deadline = time.time() + 15
        while time.time() < deadline and not retention._schedule["last"]:
            time.sleep(0.1)
        last = retention._schedule["last"]
        check("the first pass ran and rotated the old key", last is not None and last["ok"] is True and last["rotated"] is True, str(last))
        check("the status shows the schedule and its last result", retention.status()["scheduler"]["running"] is True and retention.status()["scheduler"]["last_run"]["ok"] is True)
        retention.stop_scheduler()
        check("it stops", retention.scheduler_state()["running"] is False and not any(t.name == "retention" for t in threading.enumerate()))

        original = retention.run
        def failing(*args, **kwargs):
            raise RuntimeError("https://secret.example/ detail that must not be logged")
        retention.run = failing
        records = []
        handler = type("H", (retention.logging.Handler,), {"emit": lambda self, r: records.append(r.getMessage())})()
        retention.log.addHandler(handler)
        try:
            retention.start_scheduler()
            deadline = time.time() + 15
            while time.time() < deadline and not retention._schedule["last"]:
                time.sleep(0.1)
            check("a failing pass is recorded with its error type", retention._schedule["last"]["ok"] is False and retention._schedule["last"]["error"] == "RuntimeError")
            check("the schedule keeps running after a failed pass", retention.scheduler_state()["running"] is True)
            check("the log line holds the type and never the message", records and all("secret.example" not in line for line in records) and "RuntimeError" in records[0])
        finally:
            retention.run = original
            retention.log.removeHandler(handler)
            retention.stop_scheduler()

# ---------------------------------------------------------------------------------------------
print("--- where the key file lives")
MOUNTS = """36 1 0:30 / / rw,relatime - overlay overlay rw,lowerdir=x
40 36 0:35 / /proc rw - proc proc rw
41 36 8:1 /home/me/project/backend/app/data /code/app/data rw,relatime - ext4 /dev/sda1 rw
42 36 0:50 / /code/app/scratch rw - tmpfs tmpfs rw
43 36 8:1 /x /with\\040space rw - ext4 /dev/sda1 rw"""
check("a key file inside a bind-mounted folder is on a mounted folder", retention.on_mounted_folder("/code/app/data/privacy.key", MOUNTS) is True)
check("a key file in the container's own layer is not", retention.on_mounted_folder("/code/app/other/privacy.key", MOUNTS) is False)
check("a folder that is only memory (tmpfs) does not count", retention.on_mounted_folder("/code/app/scratch/privacy.key", MOUNTS) is False)
check("a folder with a space in its name is read correctly", retention.on_mounted_folder("/with space/privacy.key", MOUNTS) is True)
check("a folder whose name only starts the same does not count", retention.on_mounted_folder("/code/app/data2/privacy.key", MOUNTS) is False)
check("the root mount alone does not count", retention.on_mounted_folder("/anything", "36 1 8:1 / / rw - ext4 /dev/sda1 rw") is False)
check("when the mount table cannot be read the answer is unknown", retention.on_mounted_folder("/x", None if not os.path.exists("/proc/self/mountinfo") else "") in (None, False))
with tempfile.TemporaryDirectory() as folder:
    clock = Clock()
    path = start_ring(folder, clock)
    with environment(PRIVACY_KEY=None, PRIVACY_KEY_FILE=str(path)):
        store = new_store(folder, clock)
        check("the status carries the answer for the key file", retention.status(store)["key_file_on_mounted_folder"] in (True, False))
    with environment(PRIVACY_KEY="e" * 40, PRIVACY_KEY_FILE=str(path)):
        check("and none for a key from the environment", retention.status(new_store(folder, clock, "env.db"))["key_file_on_mounted_folder"] is None)

# ---------------------------------------------------------------------------------------------
print("--- the command line")
with tempfile.TemporaryDirectory() as folder, isolated(Path(folder)):
    import io
    def cli(*words) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = retention.main(list(words))
        return code, out.getvalue()
    code, text = cli("status")
    check("status prints JSON", code == 0 and json.loads(text)["rotate_days"] == 30)
    code, text = cli("run", "--dry-run")
    check("run --dry-run prints a dry run", code == 0 and json.loads(text)["dry_run"] is True)
    code, text = cli("rotate")
    rotated = json.loads(text)
    check("rotate rotates", code == 0 and rotated["reason"] == "manual")
    code, text = cli("destroy", "00000000")
    check("destroy of an unknown key says so and exits 1", code == 1 and text.startswith("error:"))
    code, text = cli("destroy", rotated["from"])
    check("destroy of a retired key works", code == 0 and json.loads(text) == {"destroyed": [rotated["from"]]})
    check("unknown words print the usage and exit 2", cli("nonsense")[0] == 2 and "usage:" in cli("nonsense")[1] and "demo" in cli("nonsense")[1])
    real_key = (Path(folder) / "privacy.key").read_bytes()
    real_env = os.environ.get("PRIVACY_KEY_FILE")
    code, text = cli("demo")
    check("the demonstration passes and shows the audit check", code == 0 and "demonstration passed" in text and "AUDIT OK" in text)
    check("it shows the record found before and not after the destruction", "2 record(s) found with 2 key(s) tried" in text and text.count("1 record(s) found with 1 key(s) tried") == 2)
    check("it shows that the old reference cannot be reproduced", "reproduces the old reference: False" in text)
    check("it touched neither the real key file nor the settings", (Path(folder) / "privacy.key").read_bytes() == real_key and os.environ.get("PRIVACY_KEY_FILE") == real_env)
    check("and the key in use is still the real one", get_key().key.hex() == read_keyring(Path(folder) / "privacy.key").current["key"])

print(f"\nPassed: {passed}   Failed: {failed}")
sys.exit(1 if failed else 0)
