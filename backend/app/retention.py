"""Retention: how long a reference stays meaningful, and how long the working tables are kept.

The audit log is append-only and hash-chained, so its entries are never deleted or edited: that would break the check
that proves nobody changed the history. What can expire is the meaning of the references inside it. A reference is a
keyed hash (HMAC-SHA256). With the key, a guessed domain or event id can be hashed and compared; without it, nobody can
confirm anything. So the key is replaced on a schedule, and a replaced key is destroyed after a short grace period.

  rotate    every `rotate_days` a new key starts. The old key is kept (retired) so recent records can still be found.
  destroy   `destroy_after_days` after retirement the old key is wiped from the key file. Records written under it can
            no longer be confirmed by anyone, including us. The log stays valid.
  prune     rows of the working tables (approvals, actions, feedback, records, verdicts) older than their limit are
            removed. One log entry says what was removed.

The longest a reference can be confirmed is therefore rotate_days + destroy_after_days (30 + 7 = 37 days by default).

Command line (inside the api container):
    python -m app.retention status
    python -m app.retention run [--dry-run]
    python -m app.retention rotate
    python -m app.retention destroy <key_id>
    python -m app.retention demo        (a key's whole life in a throw-away folder; touches nothing real)
"""
import json
import logging
import os
import secrets
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from app import privacy
from app.audit import AuditError, check_token, get_store, load_config as load_audit_config
from app.security_modules.utils import load_data

STAMP = "%Y-%m-%dT%H:%M:%SZ"
TABLES = ("approvals", "actions", "feedback", "records", "verdicts")
log = logging.getLogger("retention")


class RetentionError(Exception):
    """An error with an HTTP status. The message never contains a key."""

    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.message, self.status = message, status


# ---------------------------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------------------------

def whole(value, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def validate_retention(config: dict) -> None:
    key = config.get("key", {})
    if not whole(key.get("rotate_days"), 1):
        raise ValueError("retention.json: key.rotate_days must be a whole number of at least 1")
    if not whole(key.get("destroy_after_days"), 0):
        raise ValueError("retention.json: key.destroy_after_days must be a whole number of at least 0")
    for table in TABLES:
        if not whole(config.get("tables", {}).get(f"{table}_days"), 1):
            raise ValueError(f"retention.json: tables.{table}_days must be a whole number of at least 1")
    schedule = config.get("schedule", {})
    if not whole(schedule.get("run_every_minutes"), 1) or not whole(schedule.get("first_run_after_seconds"), 0):
        raise ValueError("retention.json: schedule.run_every_minutes must be at least 1 and first_run_after_seconds at least 0")


def load_config() -> dict:
    config = load_data("retention.json")
    validate_retention(config)
    return config


def table_days(config: dict) -> dict:
    return {table: config["tables"][f"{table}_days"] for table in TABLES}


# ---------------------------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------------------------

_lock = threading.RLock()


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(STAMP)


def parse(text: str) -> datetime:
    return datetime.strptime(text, STAMP).replace(tzinfo=timezone.utc)


def key_id_of(item: dict) -> str:
    return privacy.make_key(bytes.fromhex(item["key"]), "file").key_id


PSEUDO_FILESYSTEMS = {"tmpfs", "overlay", "proc", "sysfs", "devtmpfs", "devpts", "mqueue", "cgroup", "cgroup2"}


def on_mounted_folder(path, mountinfo: str | None = None) -> bool | None:
    """Is this file on a folder mounted from outside the container (a volume or a bind mount)? Only then does it survive the
    container being replaced by 'docker compose up --build'. None when it cannot be told (no /proc/self/mountinfo)."""
    try:
        text = mountinfo if mountinfo is not None else Path("/proc/self/mountinfo").read_text()
    except OSError:
        return None
    target = str(Path(path).resolve())
    for line in text.splitlines():
        before, _, after = line.partition(" - ")
        fields, rest = before.split(), after.split()
        if len(fields) < 5 or not rest or rest[0] in PSEUDO_FILESYSTEMS:
            continue
        point = fields[4].replace("\\040", " ")
        if point != "/" and (target == point or target.startswith(point.rstrip("/") + "/")):
            return True
    return False


def require_file_key() -> None:
    source = privacy.get_key().source
    if source != "file":
        raise RetentionError(f"the key comes from {'the environment (PRIVACY_KEY)' if source == 'env' else 'nowhere permanent'}, "
                             "so it cannot be rotated by the program. Use a key file, or change PRIVACY_KEY yourself", 409)


def rotate(store, reason: str = "manual") -> dict:
    """Start a new key. The old key is retired, not destroyed: records written under it can still be found until it is destroyed."""
    with _lock:
        require_file_key()
        now = store.clock()
        path = privacy.key_path()
        ring = privacy.read_keyring(path)
        old_id = key_id_of(ring.current)
        secret = secrets.token_bytes(32)
        fresh = privacy.Keyring(
            current={"key": secret.hex(), "created": stamp(now)},
            retired=[*ring.retired, {**ring.current, "retired": stamp(now)}],
            destroyed=list(ring.destroyed))
        privacy.write_keyring(path, fresh)
        privacy.reset_key_cache()
        new_id = privacy.make_key(secret, "file").key_id
        store.record_system("key_rotated", {"from": old_id, "to": new_id, "reason": reason})
        from app.apisec import collect  # the API windows are keyed with the old key: they can no longer be matched
        collect.reset_windows()
        return {"from": old_id, "to": new_id, "reason": reason}


def destroy(store, key_id: str | None = None, dry_run: bool = False) -> list[str]:
    """Wipe retired keys from the key file: the ones past their grace period, or the one named. The current key is never destroyed."""
    with _lock:
        require_file_key()
        now, config = store.clock(), load_config()
        path = privacy.key_path()
        ring = privacy.read_keyring(path)
        grace = timedelta(days=config["key"]["destroy_after_days"])
        keep, gone = [], []
        for item in ring.retired:
            due = key_id_of(item) == key_id if key_id else now >= parse(item["retired"]) + grace
            (gone if due else keep).append(item)
        if key_id and not gone:
            raise RetentionError("that is not a retired key (the current key is never destroyed; rotate first)", 404)
        ids = [key_id_of(item) for item in gone]
        if not gone or dry_run:
            return ids
        notes = [{"id": key_id_of(item), "created": item["created"], "retired": item["retired"], "destroyed": stamp(now)} for item in gone]
        privacy.write_keyring(path, privacy.Keyring(current=ring.current, retired=keep, destroyed=[*ring.destroyed, *notes][-100:]), scrub=True)
        privacy.reset_key_cache()
        for note in notes:
            store.record_system("key_destroyed", {"key_id": note["id"], "created": note["created"], "retired": note["retired"]})
        return ids


def rotation_due(store) -> bool:
    ring = privacy.read_keyring(privacy.key_path())
    return store.clock() >= parse(ring.current["created"]) + timedelta(days=load_config()["key"]["rotate_days"])


# ---------------------------------------------------------------------------------------------
# One pass
# ---------------------------------------------------------------------------------------------

def run(store=None, dry_run: bool = False) -> dict:
    """Rotate if due, destroy what is past its grace period, remove expired rows. Safe to call as often as you like."""
    with _lock:
        store = store or get_store()
        config = load_config()
        result = {"at": stamp(store.clock()), "dry_run": dry_run, "rotated": None, "destroyed": [], "notes": [], "pruned": None}
        if privacy.get_key().source == "file":
            if rotation_due(store):
                result["rotated"] = {"would_rotate": True} if dry_run else rotate(store, "scheduled")
            result["destroyed"] = destroy(store, None, dry_run)
        else:
            result["notes"].append("the key does not come from a key file, so it was not rotated")
        result["pruned"] = store.prune_tables(table_days(config), dry_run)
        if not dry_run:
            from app.apisec import collect
            result["api_window_keys_expired"] = collect.expire_windows()
        return result


# ---------------------------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------------------------

def days_between(later: datetime, earlier: datetime) -> float:
    return round((later - earlier).total_seconds() / 86400, 1)


def status(store=None) -> dict:
    """What the dashboard and the command line show. It holds key ids and dates, never key material."""
    store = store or get_store()
    config, now = load_config(), store.clock()
    info = privacy.get_key()
    pruned = store.latest("retention_pruned")
    rotated = store.latest("key_rotated")
    out = {
        "rotate_days": config["key"]["rotate_days"], "destroy_after_days": config["key"]["destroy_after_days"],
        "confirmable_days_at_most": config["key"]["rotate_days"] + config["key"]["destroy_after_days"],
        "tables_days": table_days(config), "key_source": info.source,
        "rotation_possible": info.source == "file", "scheduler": scheduler_state(config),
        "key_file_on_mounted_folder": on_mounted_folder(privacy.key_path()) if info.source == "file" else None,
        "last_prune": {"ts": pruned["ts"], "deleted": pruned["payload"].get("deleted")} if pruned else None,
        "last_rotation": {"ts": rotated["ts"], "from": rotated["payload"].get("from"), "to": rotated["payload"].get("to")} if rotated else None,
    }
    if info.source != "file":
        return {**out, "current": {"key_id": info.key_id}, "retired": [], "destroyed": [], "confirmable_since": None}
    ring = privacy.read_keyring(privacy.key_path())
    created = parse(ring.current["created"])
    rotates = created + timedelta(days=config["key"]["rotate_days"])
    grace = timedelta(days=config["key"]["destroy_after_days"])
    out["current"] = {"key_id": info.key_id, "created": ring.current["created"], "age_days": days_between(now, created),
                      "rotates_on": stamp(rotates), "days_left": days_between(rotates, now), "from_old_file": ring.legacy}
    out["retired"] = [{"key_id": key_id_of(item), "created": item["created"], "retired": item["retired"],
                       "destroy_on": stamp(parse(item["retired"]) + grace), "days_left": days_between(parse(item["retired"]) + grace, now)}
                      for item in ring.retired]
    out["destroyed"] = [{key: item[key] for key in ("id", "created", "retired", "destroyed")} for item in ring.destroyed[-20:]]
    out["confirmable_since"] = min([ring.current["created"], *[item["created"] for item in ring.retired]])
    return out


# ---------------------------------------------------------------------------------------------
# The schedule
# ---------------------------------------------------------------------------------------------

_schedule: dict = {"thread": None, "stop": None, "last": None}


def scheduler_state(config: dict | None = None) -> dict:
    config = config or load_config()
    thread = _schedule["thread"]
    return {"running": bool(thread and thread.is_alive()), "every_minutes": config["schedule"]["run_every_minutes"], "last_run": _schedule["last"]}


def _loop(stop: threading.Event) -> None:
    config = load_config()
    if stop.wait(config["schedule"]["first_run_after_seconds"]):
        return
    while True:
        try:
            result = run()
            _schedule["last"] = {"at": result["at"], "ok": True, "rotated": bool(result["rotated"]), "destroyed": len(result["destroyed"]),
                                 "deleted": sum((result["pruned"] or {}).get("deleted", {}).values())}
        except Exception as error:  # the schedule must outlive one bad pass; the type is logged, never the message
            log.warning("retention run failed: %s", type(error).__name__)
            _schedule["last"] = {"at": stamp(datetime.now(timezone.utc)), "ok": False, "error": type(error).__name__}
        if stop.wait(load_config()["schedule"]["run_every_minutes"] * 60):
            return


def start_scheduler() -> bool:
    """Start the background pass when RETENTION_AUTORUN is true. Off by default, so tests and one-off tools never change anything on their own."""
    if os.getenv("RETENTION_AUTORUN", "false").strip().lower() not in ("1", "true", "yes", "on"):
        return False
    with _lock:
        if _schedule["thread"] and _schedule["thread"].is_alive():
            return True
        stop = threading.Event()
        thread = threading.Thread(target=_loop, args=(stop,), name="retention", daemon=True)
        _schedule.update(thread=thread, stop=stop)
        thread.start()
        return True


def stop_scheduler() -> None:
    with _lock:
        if _schedule["stop"]:
            _schedule["stop"].set()
        thread = _schedule["thread"]
    if thread:
        thread.join(timeout=5)
    _schedule.update(thread=None, stop=None, last=None)


# ---------------------------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------------------------

router = APIRouter()


def require_audit_token(request: Request) -> None:
    check_token(request.headers.get(load_audit_config()["auth"]["header"]))


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dry_run: bool = False


class DestroyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key_id: str = Field(pattern=r"^[0-9a-f]{8}$")


def guarded(call):
    try:
        return call()
    except RetentionError as error:
        raise HTTPException(status_code=error.status, detail=error.message)
    except AuditError as error:
        raise HTTPException(status_code=error.status, detail=error.message)


@router.get("/retention/status")
def retention_status():
    return guarded(status)


@router.post("/retention/run", dependencies=[Depends(require_audit_token)])
def retention_run(request: RunRequest | None = None):
    return guarded(lambda: run(dry_run=bool(request and request.dry_run)))


@router.post("/retention/rotate", dependencies=[Depends(require_audit_token)])
def retention_rotate():
    return guarded(lambda: rotate(get_store(), "manual"))


@router.post("/retention/destroy", dependencies=[Depends(require_audit_token)])
def retention_destroy(request: DestroyRequest):
    return guarded(lambda: {"destroyed": destroy(get_store(), request.key_id)})


# ---------------------------------------------------------------------------------------------
# Demonstration
# ---------------------------------------------------------------------------------------------

def demo() -> int:
    """The whole life of a key in a throw-away folder, with the clock moved forward. Nothing real is read or changed."""
    import tempfile
    from datetime import timedelta
    from pathlib import Path

    from app.audit import AuditStore, load_config as audit_config
    from app.policy import analyze_governed, reset_state
    from app.schemas import SecurityEvent

    saved = {name: os.environ.get(name) for name in ("PRIVACY_KEY", "PRIVACY_KEY_FILE")}
    with tempfile.TemporaryDirectory() as folder:
        os.environ.pop("PRIVACY_KEY", None)
        os.environ["PRIVACY_KEY_FILE"] = str(Path(folder) / "privacy.key")
        privacy.reset_key_cache()
        try:
            now = [datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)]

            class Executor:
                name = "demo"

                def execute(self, *args):
                    return True, "demo_ok"

            store = AuditStore(Path(folder) / "audit.db", audit_config(), lambda: now[0], Executor())
            settings = load_config()["key"]
            privacy.write_keyring(privacy.key_path(), privacy.Keyring(current={"key": secrets.token_hex(32), "created": stamp(now[0])}))
            privacy.reset_key_cache()

            def record() -> str:
                reset_state()
                event = SecurityEvent(event_id="DEMO-1", payload={"url": "https://micros0ft-login-demo.xyz/a", "domain_age_days": 2})
                _, fused, governed = analyze_governed(event, "baseline_only", "advisory")
                export = privacy.export_event(event, fused, governed, None, privacy.load_config(), privacy.get_key(), now[0])
                store.record_decision(export)
                return export.record_ref

            def found(label: str) -> list:
                result = store.lookup("DEMO-1")
                refs = sorted({entry["subject"] for entry in result["entries"] if entry["kind"] == "decision"})
                print(f"    lookup of the event id: {len(refs)} record(s) found with {result['keys_tried']} key(s) tried  {label}")
                return refs

            print(f"settings: a new key every {settings['rotate_days']} days, an old key destroyed {settings['destroy_after_days']} days after that")
            first_key = privacy.get_key().key_id
            print(f"day 0   key {first_key} is the only key. One event is recorded.")
            ref_one = record()
            found("")
            now[0] += timedelta(days=settings["rotate_days"])
            result = run(store)
            second_key = privacy.get_key().key_id
            print(f"day {settings['rotate_days']}  a pass ran: rotated {result['rotated']['from']} -> {result['rotated']['to']}. The same event is recorded again.")
            ref_two = record()
            print(f"    the same event id now has another reference: {ref_one != ref_two}")
            both = found("(both are still found: the old key is held for a grace period)")
            now[0] += timedelta(days=settings["destroy_after_days"])
            result = run(store)
            print(f"day {settings['rotate_days'] + settings['destroy_after_days']}  a pass ran: destroyed key(s) {result['destroyed']}.")
            left = found("(the record under the destroyed key can no longer be found)")
            guesses = {pseudonym_of(info) for info in privacy.get_keys()}
            reproducible = ref_one in guesses
            print(f"    someone holding every remaining key, hashing the right event id, reproduces the old reference: {reproducible}")
            verdict = store.verify()
            print(f"    the audit check: {'AUDIT OK' if verdict['ok'] else 'AUDIT PROBLEM FOUND'} ({verdict['entries']} entries, none removed)")
            print(f"    key file now: current {second_key}, retired {len(privacy.read_keyring(privacy.key_path()).retired)}, destroyed {len(privacy.read_keyring(privacy.key_path()).destroyed)} (only a note of {first_key} remains)")
            good = len(both) == 2 and len(left) == 1 and not reproducible and verdict["ok"] and first_key != second_key
            print(f"demonstration {'passed' if good else 'FAILED'}")
            return 0 if good else 1
        finally:
            for name, value in saved.items():
                os.environ.pop(name, None) if value is None else os.environ.__setitem__(name, value)
            privacy.reset_key_cache()


def pseudonym_of(info) -> str:
    return privacy.pseudonym("event", "DEMO-1", info)


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    words = [item for item in argv if not item.startswith("--")]
    flags = {item for item in argv if item.startswith("--")}
    try:
        if words == ["status"]:
            print(json.dumps(status(), indent=2))
            return 0
        if words == ["run"]:
            print(json.dumps(run(dry_run="--dry-run" in flags), indent=2))
            return 0
        if words == ["demo"]:
            return demo()
        if words == ["rotate"]:
            print(json.dumps(rotate(get_store(), "manual"), indent=2))
            return 0
        if len(words) == 2 and words[0] == "destroy":
            print(json.dumps({"destroyed": destroy(get_store(), words[1])}, indent=2))
            return 0
    except (RetentionError, AuditError, ValueError) as error:
        print(f"error: {getattr(error, 'message', None) or error}")
        return 1
    print("usage: python -m app.retention status | run [--dry-run] | rotate | destroy <key_id> | demo")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
