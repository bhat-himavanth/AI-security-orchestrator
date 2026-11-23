"""Audit database: a tamper-evident record of what the system decided and what happened next.

What it stores: only pseudonymous export records (Phase 10) and references to them. Never a URL, host,
domain, e-mail address or event id. Every payload is checked before it is written.

Parts:
  * audit_log   an append-only, hash-chained log. Each entry holds the hash of the one before it, so changing,
                deleting or inserting an old entry breaks the chain from that point on. Database triggers refuse
                UPDATE and DELETE, and anchors (kept in a separate file) catch a log that was cut short.
  * approvals   the queue of decisions that wait for a person (approval) or a verdict (analyst_review).
  * actions     what the policy allowed to happen: planned, executed, failed or released. The executor is
                pluggable: "simulated" (default, no outside effect) or "webhook" (calls a URL you configure).
  * verdicts    a small memory per target reference: how often it was seen, what was decided, and what an
                analyst said. It only annotates new decisions, it never changes them.
  * feedback    analyst verdicts (phishing or benign) on a record.

The tables other than audit_log are working state. They can be checked against the log (verify -> state).

Command line (inside the api container):
    python -m app.audit status | verify | anchor | queue | demo
Add --db=<file> to work on another database file (for example a copy).
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Literal

from pydantic import BaseModel, Field

from app.intel.paths import DATA_DIR
from app.privacy import EMAIL_RE, IPV4_RE, PrivacyExport, get_key, get_keys, pseudonym, redact_text
from app.security_modules.utils import load_data

AUDIT_VERSION = "1.0"
HIDDEN_CHARS = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
GENESIS_HASH = "0" * 64
MAX_LIMIT = 200
ANALYST_PATTERN = r"^[a-z0-9_.\-]{1,32}$"
RECORD_PATTERN = r"^ev_[0-9a-f]{12,32}$"
TARGET_PATTERN = r"^(dm|ip|cl)_[0-9a-f]{12,32}$"
APPROVAL_STATUS = {"approve": "approved", "reject": "rejected", "phishing": "resolved", "malicious": "resolved", "benign": "resolved"}
API_TARGET_PREFIX = "cl_"  # an API client (Phase 25): its grey cases are answered malicious or benign, not phishing
ACTION_STATUS = {"action_planned": "planned", "action_executed": "executed", "action_failed": "failed", "action_released": "released"}
APPROVAL_KINDS = {"approval_requested": "pending", "approval_expired": "expired"}
TERMINAL_APPROVALS = {"approved", "rejected", "resolved", "expired"}
TERMINAL_ACTIONS = {"executed", "released", "failed"}
SYSTEM_KINDS = {"key_rotated", "key_destroyed", "retention_pruned", "routing_changed"}  # written by the program itself, never by a caller
ADVICE_KEYS = {"record_ref", "asked_by", "for_action", "status", "verdict", "suggested_action", "reason", "checks", "confidence", "cited_signals",
               "failures", "model", "prompt_version", "latency_ms", "prompt_tokens", "output_tokens"}  # Phase 28c: what one piece of AI advice may hold


class AuditError(Exception):
    """An error with an HTTP status. The message never contains event data."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


# ---------------------------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------------------------

def load_config() -> dict:
    config = load_data("audit.json")
    validate_audit(config)
    return config


def validate_audit(config: dict) -> None:
    for key in ("version", "approvals", "cache", "executor", "actions", "payload", "auth"):
        if key not in config:
            raise ValueError(f"audit.json: missing '{key}'")
    ttl = config["approvals"].get("ttl_hours")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 1:
        raise ValueError("audit.json: approvals.ttl_hours must be a whole number of at least 1")
    decisions = config["approvals"].get("decisions", {})
    if set(decisions) - {"analyst_review_api"} != {"approval", "analyst_review"} or any(not value or set(value) - set(APPROVAL_STATUS) for value in decisions.values()):
        raise ValueError("audit.json: approvals.decisions needs 'approval' and 'analyst_review' (and may have 'analyst_review_api'), each with known decisions")
    cache = config["cache"]
    if cache.get("mode") != "annotate":
        raise ValueError("audit.json: cache.mode must be 'annotate' (the cache never changes a decision)")
    for name in ("ttl_days", "analyst_ttl_days"):
        if not isinstance(cache.get(name), int) or isinstance(cache.get(name), bool) or cache[name] < 1:
            raise ValueError(f"audit.json: cache.{name} must be a whole number of at least 1")
    executor = config["executor"]
    if executor.get("type") not in ("simulated", "webhook"):
        raise ValueError("audit.json: executor.type must be 'simulated' or 'webhook'")
    if executor["type"] == "webhook" and not str(executor.get("url", "")).startswith(("http://", "https://")):
        raise ValueError("audit.json: a webhook executor needs an http(s) url")
    allowed = {"ALERT", "QUARANTINE", "BLOCK"}
    if not config["actions"].get("execute") or set(config["actions"]["execute"]) - allowed:
        raise ValueError(f"audit.json: actions.execute may only contain {sorted(allowed)}")
    for name in ("max_string_length", "note_max_length"):
        if not isinstance(config["payload"].get(name), int) or config["payload"][name] < 20:
            raise ValueError(f"audit.json: payload.{name} must be at least 20")
    if not re.fullmatch(r"[A-Za-z0-9\-]{3,40}", str(config["auth"].get("header", ""))):
        raise ValueError("audit.json: auth.header must be a plain header name")


# ---------------------------------------------------------------------------------------------
# The token for the endpoints that change things
# ---------------------------------------------------------------------------------------------

_token_lock = threading.Lock()
_token_cache: dict[str, str] = {}


def reset_token_cache() -> None:
    with _token_lock:
        _token_cache.clear()


def token_path() -> Path:
    return Path(os.getenv("AUDIT_TOKEN_FILE") or DATA_DIR / "audit" / "api.token")


def api_token() -> str:
    """AUDIT_API_TOKEN if set, otherwise a token file created on first use (mode 600)."""
    with _token_lock:
        if "token" in _token_cache:
            return _token_cache["token"]
        value = os.getenv("AUDIT_API_TOKEN")
        if value:
            if len(value) < 16:
                raise ValueError("AUDIT_API_TOKEN must be at least 16 characters")
        else:
            path = token_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    value = secrets.token_hex(24)
                    handle.write(value + "\n")
            except FileExistsError:
                value = path.read_text(encoding="utf-8").strip()
                if len(value) < 16:
                    raise ValueError(f"{path.name} is not a valid token. Fix or delete it.")
        _token_cache["token"] = value
        return value


def analyst_auth_off() -> bool:
    """ANALYST_AUTH=off lets the analyst actions (approve, reject, feedback, release, retry) run without the token.
    The default is 'token'. Administrative endpoints (retention, anchoring, ingest, sandbox, expiry) always need the token."""
    return os.getenv("ANALYST_AUTH", "token").strip().lower() == "off"


def check_token(given: str | None) -> None:
    if not given or not hmac.compare_digest(given.encode("utf-8"), api_token().encode("utf-8")):
        raise AuditError(403, "a valid audit token is required for this action")


# ---------------------------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------------------------

class DecideRequest(BaseModel):
    decision: Literal["approve", "reject", "phishing", "malicious", "benign"]
    analyst: str = Field(pattern=ANALYST_PATTERN)
    note: str | None = None


class FeedbackRequest(BaseModel):
    record_ref: str = Field(pattern=RECORD_PATTERN)
    verdict: Literal["phishing", "malicious", "benign"]
    analyst: str = Field(pattern=ANALYST_PATTERN)
    note: str | None = None


class ReleaseRequest(BaseModel):
    analyst: str = Field(pattern=ANALYST_PATTERN)
    note: str | None = None


class LookupRequest(BaseModel):
    event_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")


# ---------------------------------------------------------------------------------------------
# Executors: what carries an action out
# ---------------------------------------------------------------------------------------------

class SimulatedExecutor:
    """Does nothing outside this system. It lets the whole flow be tested without a mail system."""

    name = "simulated"

    def execute(self, action_id: str, record_ref: str, target_ref: str | None, action: str, reversible: bool) -> tuple[bool, str]:
        return True, "simulated"


class WebhookExecutor:
    """Posts the action to a URL (for example an n8n webhook that talks to the mail system). The URL is never logged."""

    name = "webhook"

    def __init__(self, url: str, timeout: float = 10):
        self.url, self.timeout = url, timeout

    def execute(self, action_id: str, record_ref: str, target_ref: str | None, action: str, reversible: bool) -> tuple[bool, str]:
        body = json.dumps({"action_ref": action_id, "record_ref": record_ref, "target_ref": target_ref,
                           "action": action, "reversible": reversible}).encode("utf-8")
        request = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return (200 <= response.status < 300), f"http_{response.status}"
        except urllib.error.HTTPError as error:
            return False, f"error:http_{error.code}"
        except TimeoutError:
            return False, "error:timeout"
        except Exception:
            return False, "error:connection"


def make_executor(config: dict):
    settings = config["executor"]
    if settings["type"] == "webhook":
        return WebhookExecutor(settings["url"], settings.get("timeout_seconds", 10))
    return SimulatedExecutor()


# ---------------------------------------------------------------------------------------------
# The store
# ---------------------------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL,
    payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_subject ON audit_log(subject);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TABLE IF NOT EXISTS records (
    seq INTEGER PRIMARY KEY, record_ref TEXT NOT NULL, target_ref TEXT, final_action TEXT NOT NULL,
    execution TEXT NOT NULL, queue TEXT NOT NULL, ts TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS records_ref ON records(record_ref);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY, created_ts TEXT NOT NULL, record_ref TEXT NOT NULL, target_ref TEXT, queue TEXT NOT NULL,
    proposed_action TEXT NOT NULL, status TEXT NOT NULL, decided_ts TEXT, decided_by TEXT, decision TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS approval_merges (
    id INTEGER PRIMARY KEY AUTOINCREMENT, approval_id TEXT NOT NULL, record_ref TEXT NOT NULL, ts TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS merges_approval ON approval_merges(approval_id);
CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY, record_ref TEXT NOT NULL, target_ref TEXT, action TEXT NOT NULL, reversible INTEGER NOT NULL,
    status TEXT NOT NULL, source TEXT NOT NULL, created_ts TEXT NOT NULL, done_ts TEXT, executor TEXT, detail TEXT,
    attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS verdicts (
    target_ref TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, hits INTEGER NOT NULL,
    last_final_action TEXT NOT NULL, last_risk REAL NOT NULL, analyst_verdict TEXT, analyst_ts TEXT);
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT, record_ref TEXT NOT NULL, target_ref TEXT, verdict TEXT NOT NULL,
    analyst TEXT NOT NULL, ts TEXT NOT NULL, note TEXT);
"""


def canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def entry_hash(prev: str, seq: int, ts: str, kind: str, subject: str, payload_text: str) -> str:
    return hashlib.sha256(f"{prev}\n{seq}\n{ts}\n{kind}\n{subject}\n{payload_text}".encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(stamp: str) -> datetime:
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class AuditStore:
    def __init__(self, path: str | Path | None = None, config: dict | None = None,
                 clock: Callable[[], datetime] = _utc_now, executor=None):
        self.config = config or load_config()
        self.path = Path(path or os.getenv("AUDIT_DB_FILE") or DATA_DIR / "audit" / "audit.db")
        self.clock = clock
        self.executor = executor or make_executor(self.config)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    # -- plumbing ---------------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    @contextmanager
    def _tx(self):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    @contextmanager
    def _read(self):
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    def _init(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(SCHEMA)
        finally:
            conn.close()
        with self._tx() as conn:
            if conn.execute("SELECT 1 FROM audit_log LIMIT 1").fetchone() is None:
                self._append(conn, "system", "system", {"event": "genesis", "audit_version": AUDIT_VERSION})

    def _now(self) -> str:
        return _stamp(self.clock())

    def _guard(self, payload: Any, where: str = "audit payload") -> None:
        """Nothing that looks like a URL, an e-mail address, an IP address or free text may be written."""
        limit = self.config["payload"]["max_string_length"]
        if isinstance(payload, str):
            if "://" in payload or EMAIL_RE.search(payload) or IPV4_RE.search(payload) or len(payload) > limit:
                raise AuditError(422, f"{where} may not hold URLs, e-mail addresses, IP addresses or long text")
        elif isinstance(payload, dict):
            for key, value in payload.items():
                self._guard(str(key), where)
                self._guard(value, where)
        elif isinstance(payload, (list, tuple)):
            for value in payload:
                self._guard(value, where)

    def _note(self, note: str | None) -> str:
        """A note is plain, single-line text: addresses redacted, markup, control and hidden characters removed."""
        text = redact_text(" ".join(HIDDEN_CHARS.sub(" ", note or "").replace("<", "").replace(">", "").split()))
        if len(text) > self.config["payload"]["note_max_length"]:
            raise AuditError(422, f"a note may have at most {self.config['payload']['note_max_length']} characters")
        return text

    def _append(self, conn: sqlite3.Connection, kind: str, subject: str, payload: dict) -> tuple[int, str]:
        self._guard(payload)
        row = conn.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (row["seq"] + 1, row["hash"]) if row else (1, GENESIS_HASH)
        ts, text = self._now(), canonical(payload)
        digest = entry_hash(prev, seq, ts, kind, subject, text)
        conn.execute("INSERT INTO audit_log (seq, ts, kind, subject, payload, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                     (seq, ts, kind, subject, text, prev, digest))
        return seq, digest

    # -- the cache (annotation only) -------------------------------------------------------

    def _history(self, conn: sqlite3.Connection, target_ref: str | None) -> dict:
        empty = {"seen_before": False, "repeat_count": 0, "last_final_action": None, "analyst_verdict": None}
        if target_ref is None:
            return empty
        row = conn.execute("SELECT * FROM verdicts WHERE target_ref = ?", (target_ref,)).fetchone()
        if row is None:
            return empty
        now, cache = self.clock(), self.config["cache"]
        fresh = now - _parse(row["last_seen"]) <= timedelta(days=cache["ttl_days"])
        analyst = row["analyst_verdict"] if row["analyst_ts"] and now - _parse(row["analyst_ts"]) <= timedelta(days=cache["analyst_ttl_days"]) else None
        return {"seen_before": fresh, "repeat_count": row["hits"] if fresh else 0,
                "last_final_action": row["last_final_action"] if fresh else None, "analyst_verdict": analyst}

    def cache_entry(self, target_ref: str) -> dict:
        if not re.fullmatch(TARGET_PATTERN, target_ref):
            raise AuditError(422, "not a target reference")
        with self._read() as conn:
            history = self._history(conn, target_ref)
            row = conn.execute("SELECT first_seen, last_seen, hits FROM verdicts WHERE target_ref = ?", (target_ref,)).fetchone()
        if row is None:
            raise AuditError(404, "no cache entry for this target")
        return {"target_ref": target_ref, "first_seen": row["first_seen"][:10], "last_seen": row["last_seen"][:10], "hits": row["hits"], **history}

    # -- recording a decision ---------------------------------------------------------------

    def record_decision(self, export: PrivacyExport) -> dict:
        """Store one export record, queue what must wait for a person, plan and run what may run on its own."""
        data = export.model_dump(mode="json")
        target = data["target"]["ref"]
        action_id = None
        approval = None
        with self._tx() as conn:
            history = self._history(conn, target)
            seq, digest = self._append(conn, "decision", export.record_ref, {"export": data, "history": history})
            conn.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?)",
                         (seq, export.record_ref, target, export.final_action.value, export.execution, export.queue, self._now()))
            if target:
                now = self._now()
                conn.execute(
                    "INSERT INTO verdicts (target_ref, first_seen, last_seen, hits, last_final_action, last_risk) VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(target_ref) DO UPDATE SET last_seen=excluded.last_seen, hits=hits+1, "
                    "last_final_action=excluded.last_final_action, last_risk=excluded.last_risk",
                    (target, now, now, 1, export.final_action.value, export.combined_risk))
            if export.queue in ("approval", "analyst_review"):
                approval = self._queue_approval(conn, export.record_ref, target, export.queue, export.final_action.value)
            elif export.execution == "automatic" and export.final_action.value in self.config["actions"]["execute"]:
                action_id = self._new_action(conn, export.record_ref, target, export.final_action.value, "automatic")
        action = self._run_action(action_id) if action_id else None
        return {"audit": {"seq": seq, "hash": digest}, "history": history, "approval": approval, "action": action}

    def record_mail(self, payload: dict) -> dict:
        """One entry per analysed message: its verdict and which signals and rules gave it. The guard keeps addresses, links and text out."""
        with self._tx() as conn:
            seq, digest = self._append(conn, "mail_verdict", payload["message_ref"], payload)
        return {"seq": seq, "hash": digest}

    def record_api_batch(self, payload: dict) -> dict:
        """One entry per batch of API requests: how many requests and clients, and how they were decided. No address, path or token."""
        with self._tx() as conn:
            seq, digest = self._append(conn, "api_batch", payload["batch_ref"], payload)
        return {"seq": seq, "hash": digest}

    def record_advice(self, record_ref: str, payload: dict) -> dict:
        """AI advice on a waiting item (Phase 28c): what the model suggested and why, never a decision. Checked text only (advice.py)."""
        if set(payload) - ADVICE_KEYS or payload.get("record_ref") != record_ref:
            raise AuditError(422, "not an advice entry")
        with self._tx() as conn:
            seq, digest = self._append(conn, "ai_advice", record_ref, payload)
        return {"seq": seq, "hash": digest}

    def record_mailbox_action(self, message_ref: str, verdict: str, action: str, done: bool) -> dict:
        """What the mailbox poller did to a message (a move or a flag), so that the log shows it."""
        with self._tx() as conn:
            seq, digest = self._append(conn, "mailbox_action", message_ref, {"verdict": verdict, "action": action, "done": done})
        return {"seq": seq, "hash": digest}

    def _queue_approval(self, conn, record_ref: str, target: str | None, queue: str, proposed: str) -> dict:
        """One open item per target, queue and proposed action: later events for the same target join it instead of adding another."""
        if target and self.config.get("dedup", {}).get("enabled", True):
            row = conn.execute("SELECT id FROM approvals WHERE status = 'pending' AND target_ref = ? AND queue = ? AND proposed_action = ? "
                               "ORDER BY created_ts, id LIMIT 1", (target, queue, proposed)).fetchone()
            if row:
                conn.execute("INSERT INTO approval_merges (approval_id, record_ref, ts) VALUES (?,?,?)", (row["id"], record_ref, self._now()))
                self._append(conn, "approval_merged", record_ref, {"approval_id": row["id"], "queue": queue, "proposed_action": proposed})
                joined = conn.execute("SELECT COUNT(*) AS n FROM approval_merges WHERE approval_id = ?", (row["id"],)).fetchone()["n"]
                return {"id": row["id"], "queue": queue, "proposed_action": proposed, "status": "pending", "merged": True, "merged_events": joined}
        return {**self._new_approval(conn, record_ref, target, queue, proposed), "merged": False, "merged_events": 0}

    def _new_approval(self, conn, record_ref: str, target: str | None, queue: str, proposed: str) -> dict:
        approval_id = "ap_" + secrets.token_hex(8)
        conn.execute("INSERT INTO approvals (id, created_ts, record_ref, target_ref, queue, proposed_action, status) VALUES (?,?,?,?,?,?,'pending')",
                     (approval_id, self._now(), record_ref, target, queue, proposed))
        self._append(conn, "approval_requested", record_ref, {"approval_id": approval_id, "queue": queue, "proposed_action": proposed})
        return {"id": approval_id, "queue": queue, "proposed_action": proposed, "status": "pending"}

    def _new_action(self, conn, record_ref: str, target: str | None, action: str, source: str) -> str:
        action_id = "ac_" + secrets.token_hex(8)
        reversible = action != "BLOCK"
        conn.execute("INSERT INTO actions (id, record_ref, target_ref, action, reversible, status, source, created_ts) VALUES (?,?,?,?,?,'planned',?,?)",
                     (action_id, record_ref, target, action, int(reversible), source, self._now()))
        self._append(conn, "action_planned", record_ref, {"action_id": action_id, "action": action, "source": source, "reversible": reversible})
        return action_id

    # -- running an action (outside the database lock) --------------------------------------

    def _run_action(self, action_id: str, release: str | None = None, note: str = "") -> dict:
        with self._read() as conn:
            row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
        if row is None:
            raise AuditError(404, "unknown action")
        verb = "RELEASE" if release else row["action"]
        try:
            ok, detail = self.executor.execute(action_id, row["record_ref"], row["target_ref"], verb, bool(row["reversible"]))
        except Exception:
            ok, detail = False, "error:executor"
        with self._tx() as conn:
            if release:
                kind, status = ("action_released", "released") if ok else ("action_failed", row["status"])
                payload = {"action_id": action_id, "analyst": release, "detail": detail, "note": note} if ok else {"action_id": action_id, "executor": self.executor.name, "detail": detail}
            else:
                kind, status = ("action_executed", "executed") if ok else ("action_failed", "failed")
                payload = {"action_id": action_id, "executor": self.executor.name, "detail": detail}
            conn.execute("UPDATE actions SET status=?, done_ts=?, executor=?, detail=?, attempts=attempts+1 WHERE id=?",
                         (status, self._now(), self.executor.name, detail, action_id))
            self._append(conn, kind, row["record_ref"], payload)
        return self.get_action(action_id)

    def get_action(self, action_id: str) -> dict:
        with self._read() as conn:
            row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
        if row is None:
            raise AuditError(404, "unknown action")
        return {**dict(row), "reversible": bool(row["reversible"])}

    def list_actions(self, status: str | None = None, limit: int = 50) -> list[dict]:
        query, args = "SELECT * FROM actions", []
        if status:
            query, args = query + " WHERE status = ?", [status]
        with self._read() as conn:
            rows = conn.execute(query + " ORDER BY created_ts DESC, id LIMIT ?", (*args, min(max(limit, 1), MAX_LIMIT))).fetchall()
        return [{**dict(row), "reversible": bool(row["reversible"])} for row in rows]

    def retry_action(self, action_id: str) -> dict:
        action = self.get_action(action_id)
        if action["status"] not in ("planned", "failed"):
            raise AuditError(409, f"an action that is {action['status']} cannot be retried")
        return self._run_action(action_id)

    def release_action(self, action_id: str, analyst: str, note: str | None = None) -> dict:
        action = self.get_action(action_id)
        if not action["reversible"]:
            raise AuditError(409, "this action cannot be undone")
        if action["status"] != "executed":
            raise AuditError(409, f"only an executed action can be released, this one is {action['status']}")
        return self._run_action(action_id, release=analyst, note=self._note(note))

    # -- approvals --------------------------------------------------------------------------

    def get_approval(self, approval_id: str) -> dict:
        with self._read() as conn:
            row = conn.execute("SELECT a.*, (SELECT COUNT(*) FROM approval_merges m WHERE m.approval_id = a.id) AS merged_events "
                               "FROM approvals a WHERE a.id = ?", (approval_id,)).fetchone()
        if row is None:
            raise AuditError(404, "unknown approval")
        return dict(row)

    def list_approvals(self, status: str | None = "pending", queue: str | None = None, limit: int = 50) -> list[dict]:
        clauses, args = [], []
        if status:
            clauses.append("a.status = ?")
            args.append(status)
        if queue:
            clauses.append("a.queue = ?")
            args.append(queue)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._read() as conn:
            rows = conn.execute("SELECT a.*, (SELECT COUNT(*) FROM approval_merges m WHERE m.approval_id = a.id) AS merged_events "
                                f"FROM approvals a{where} ORDER BY a.created_ts, a.id LIMIT ?", (*args, min(max(limit, 1), MAX_LIMIT))).fetchall()
        return [dict(row) for row in rows]

    def decide_approval(self, approval_id: str, decision: str, analyst: str, note: str | None = None) -> dict:
        note_text = self._note(note)
        action_id = None
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row is None:
                raise AuditError(404, "unknown approval")
            if row["status"] != "pending":
                raise AuditError(409, f"this approval is already {row['status']}")
            allowed = self._decisions(row["queue"], row["target_ref"])
            if decision not in allowed:
                raise AuditError(422, f"for the {row['queue']} queue the decision must be one of {allowed}")
            conn.execute("UPDATE approvals SET status=?, decided_ts=?, decided_by=?, decision=?, note=? WHERE id=?",
                         (APPROVAL_STATUS[decision], self._now(), analyst, decision, note_text, approval_id))
            self._append(conn, "approval_decided", row["record_ref"],
                         {"approval_id": approval_id, "queue": row["queue"], "decision": decision, "analyst": analyst, "note": note_text})
            if row["queue"] == "analyst_review":
                self._store_feedback(conn, row["record_ref"], row["target_ref"], decision, analyst, note_text, "approval")
            elif decision == "approve" and row["proposed_action"] in self.config["actions"]["execute"]:
                action_id = self._new_action(conn, row["record_ref"], row["target_ref"], row["proposed_action"], "approval")
        action = self._run_action(action_id) if action_id else None
        return {"approval": self.get_approval(approval_id), "action": action}

    def expire_approvals(self) -> dict:
        limit = self.clock() - timedelta(hours=self.config["approvals"]["ttl_hours"])
        expired = []
        with self._tx() as conn:
            for row in conn.execute("SELECT id, record_ref, created_ts FROM approvals WHERE status = 'pending'").fetchall():
                if _parse(row["created_ts"]) <= limit:
                    conn.execute("UPDATE approvals SET status='expired', decided_ts=? WHERE id=?", (self._now(), row["id"]))
                    self._append(conn, "approval_expired", row["record_ref"], {"approval_id": row["id"]})
                    expired.append(row["id"])
        return {"expired": len(expired), "ids": expired}

    # -- feedback ---------------------------------------------------------------------------

    def _store_feedback(self, conn, record_ref: str, target: str | None, verdict: str, analyst: str, note: str, via: str) -> None:
        now = self._now()
        conn.execute("INSERT INTO feedback (record_ref, target_ref, verdict, analyst, ts, note) VALUES (?,?,?,?,?,?)",
                     (record_ref, target, verdict, analyst, now, note))
        if target:
            conn.execute("UPDATE verdicts SET analyst_verdict=?, analyst_ts=? WHERE target_ref=?", (verdict, now, target))
        self._append(conn, "feedback", record_ref, {"target_ref": target, "verdict": verdict, "analyst": analyst, "note": note, "via": via})

    def _decisions(self, queue: str, target_ref: str | None) -> list[str]:
        """The answers a queue takes. Grey cases of an API client are malicious or benign; those of a link phishing or benign."""
        if queue == "analyst_review" and (target_ref or "").startswith(API_TARGET_PREFIX):
            return self.config["approvals"]["decisions"].get("analyst_review_api", ["malicious", "benign"])
        return self.config["approvals"]["decisions"][queue]

    def submit_feedback(self, record_ref: str, verdict: str, analyst: str, note: str | None = None) -> dict:
        note_text = self._note(note)
        with self._tx() as conn:
            row = conn.execute("SELECT target_ref FROM records WHERE record_ref = ? ORDER BY seq DESC LIMIT 1", (record_ref,)).fetchone()
            if row is None:
                raise AuditError(404, "no stored record has this reference")
            allowed = self._decisions("analyst_review", row["target_ref"])
            if verdict not in allowed:
                raise AuditError(422, f"for this record the verdict must be one of {allowed}")
            self._store_feedback(conn, record_ref, row["target_ref"], verdict, analyst, note_text, "feedback")
            target = row["target_ref"]
        return {"record_ref": record_ref, "target_ref": target, "verdict": verdict, "analyst": analyst}

    # -- reading ----------------------------------------------------------------------------

    def entries(self, kind: str | None = None, subject: str | None = None, after_seq: int = 0, limit: int = 50) -> list[dict]:
        clauses, args = ["seq > ?"], [after_seq]
        for column, value in (("kind", kind), ("subject", subject)):
            if value:
                clauses.append(f"{column} = ?")
                args.append(value)
        with self._read() as conn:
            rows = conn.execute(f"SELECT * FROM audit_log WHERE {' AND '.join(clauses)} ORDER BY seq LIMIT ?",
                                (*args, min(max(limit, 1), MAX_LIMIT))).fetchall()
        return [{"seq": row["seq"], "ts": row["ts"], "kind": row["kind"], "subject": row["subject"],
                 "payload": json.loads(row["payload"]), "hash": row["hash"]} for row in rows]

    def head(self) -> dict:
        with self._read() as conn:
            row = conn.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return {"seq": row["seq"], "hash": row["hash"]}

    def lookup(self, event_id: str, key_info=None) -> dict:
        """Everything stored about an event id, found through its keyed reference.
        Every key still held is tried (the current one and the retired ones). Records written under a destroyed key cannot be found by anyone."""
        keys = [key_info] if key_info else get_keys()
        refs = list(dict.fromkeys(pseudonym("event", event_id, info) for info in keys))
        found = sorted((entry for ref in refs for entry in self.entries(subject=ref, limit=MAX_LIMIT)), key=lambda entry: entry["seq"])[:MAX_LIMIT]
        return {"record_ref": refs[0], "found": bool(found), "entries": found, "keys_tried": len(refs)}

    def latest(self, kind: str) -> dict | None:
        with self._read() as conn:
            row = conn.execute("SELECT * FROM audit_log WHERE kind = ? ORDER BY seq DESC LIMIT 1", (kind,)).fetchone()
        return None if row is None else {"seq": row["seq"], "ts": row["ts"], "kind": row["kind"], "subject": row["subject"],
                                         "payload": json.loads(row["payload"]), "hash": row["hash"]}

    # -- retention --------------------------------------------------------------------------

    def record_system(self, kind: str, payload: dict) -> dict:
        """An entry the program writes about its own keys and clean-up (see retention.py). Only these kinds are allowed."""
        if kind not in SYSTEM_KINDS:
            raise AuditError(422, "not a system entry")
        with self._tx() as conn:
            seq, digest = self._append(conn, kind, "system", payload)
        return {"seq": seq, "hash": digest}

    def prune_tables(self, days: dict, dry_run: bool = False) -> dict:
        """Remove rows from the working tables that are older than their limit. Only finished items go: an open approval
        and a planned action stay. The hash-chained log is not touched, except for one new entry that says what was removed
        (nothing is written when nothing was removed). The cut-off is strict (older than), so a row is never removed in
        the same second its log entry was written."""
        now = self.clock()
        cutoffs = {name: _stamp(now - timedelta(days=days[name])) for name in ("approvals", "actions", "feedback", "records", "verdicts")}
        rules = {
            "approvals": ("approvals", "status != 'pending' AND COALESCE(decided_ts, created_ts) < ?"),
            "actions": ("actions", "status IN ('executed', 'released', 'failed') AND COALESCE(done_ts, created_ts) < ?"),
            "feedback": ("feedback", "ts < ?"),
            "records": ("records", "ts < ?"),
            "verdicts": ("verdicts", "last_seen < ?"),
        }
        merge_rule = f"approval_id IN (SELECT id FROM approvals WHERE {rules['approvals'][1]})"
        deleted: dict[str, int] = {}
        if dry_run:
            with self._read() as conn:
                deleted["approval_merges"] = conn.execute(f"SELECT COUNT(*) FROM approval_merges WHERE {merge_rule}", (cutoffs["approvals"],)).fetchone()[0]
                for name, (table, where) in rules.items():
                    deleted[name] = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", (cutoffs[name],)).fetchone()[0]
            return {"dry_run": True, "cutoffs": cutoffs, "deleted": deleted}
        with self._tx() as conn:
            deleted["approval_merges"] = conn.execute(f"DELETE FROM approval_merges WHERE {merge_rule}", (cutoffs["approvals"],)).rowcount
            for name, (table, where) in rules.items():
                deleted[name] = conn.execute(f"DELETE FROM {table} WHERE {where}", (cutoffs[name],)).rowcount
            if sum(deleted.values()):
                self._append(conn, "retention_pruned", "system", {"cutoffs": cutoffs, "deleted": deleted})
        return {"dry_run": False, "cutoffs": cutoffs, "deleted": deleted}

    def status(self) -> dict:
        with self._read() as conn:
            by_kind = {row["kind"]: row["n"] for row in conn.execute("SELECT kind, COUNT(*) AS n FROM audit_log GROUP BY kind")}
            approvals = {row["status"]: row["n"] for row in conn.execute("SELECT status, COUNT(*) AS n FROM approvals GROUP BY status")}
            actions = {row["status"]: row["n"] for row in conn.execute("SELECT status, COUNT(*) AS n FROM actions GROUP BY status")}
            targets = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(analyst_verdict IS NOT NULL), 0) AS a FROM verdicts").fetchone()
            merged = conn.execute("SELECT COUNT(*) AS n FROM approval_merges").fetchone()["n"]
        return {
            "audit_version": AUDIT_VERSION, "entries": sum(by_kind.values()), "head": self.head(), "by_kind": by_kind,
            "approvals": approvals, "merged_events": merged, "actions": actions, "cache": {"targets": targets["n"], "analyst_verdicts": targets["a"]},
            "executor": self.executor.name, "anchors": len(self._anchors()),
            "database": {"file": self.path.name, "bytes": self.path.stat().st_size},
        }

    # -- tamper evidence --------------------------------------------------------------------

    @property
    def anchor_path(self) -> Path:
        return self.path.with_name(self.path.name + ".anchors.jsonl")

    def _anchors(self) -> list[dict]:
        if not self.anchor_path.exists():
            return []
        return [json.loads(line) for line in self.anchor_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def anchor(self) -> dict:
        """Write the current head to a separate file. A later check against it catches a log that was cut short."""
        head = {**self.head(), "ts": self._now()}
        with open(self.anchor_path, "a", encoding="utf-8") as handle:
            handle.write(canonical(head) + "\n")
        return head

    def verify(self) -> dict:
        broken = None
        count, prev, seen = 0, GENESIS_HASH, {}
        with self._read() as conn:
            for row in conn.execute("SELECT * FROM audit_log ORDER BY seq"):
                count += 1
                reason = None
                if row["seq"] != count:
                    reason = "sequence is not continuous"
                elif row["prev_hash"] != prev:
                    reason = "link to the previous entry is broken"
                elif row["hash"] != entry_hash(row["prev_hash"], row["seq"], row["ts"], row["kind"], row["subject"], row["payload"]):
                    reason = "entry content does not match its hash"
                if reason:
                    broken = {"seq": row["seq"], "reason": reason}
                    break
                prev = row["hash"]
                seen[row["seq"]] = row["hash"]
        anchors = self._anchors()
        anchor_problem = None
        for item in anchors:
            if broken is None and seen.get(item["seq"]) != item["hash"]:
                anchor_problem = {"seq": item["seq"], "reason": "the log no longer matches an earlier anchor"}
                break
        state = self.check_state()
        chain_ok = broken is None
        return {
            "ok": chain_ok and anchor_problem is None and state["ok"], "entries": count,
            "head": self.head() if chain_ok else None, "chain_ok": chain_ok, "first_break": broken,
            "anchors": {"checked": len(anchors), "ok": anchor_problem is None, "problem": anchor_problem}, "state": state,
        }

    def _log_events(self) -> list[tuple[str, str, dict]]:
        found = []
        with self._read() as conn:
            for row in conn.execute("SELECT ts, kind, payload FROM audit_log ORDER BY seq"):
                try:
                    payload = json.loads(row["payload"])
                except ValueError:
                    continue  # the chain check reports a damaged entry
                if isinstance(payload, dict):
                    found.append((row["ts"], row["kind"], payload))
        return found

    def _log_payloads(self) -> list[tuple[str, dict]]:
        return [(kind, payload) for _, kind, payload in self._log_events()]

    def check_state(self) -> dict:
        """Compare the working tables with what the log says happened.
        A finished item whose row the retention rule removed is not a mismatch: the log says it finished before the newest cut-off it recorded."""
        approval_status: dict[str, str] = {}
        action_status: dict[str, str] = {}
        approval_last: dict[str, str] = {}
        action_last: dict[str, str] = {}
        removed_before = {"approvals": "", "actions": ""}
        for ts, kind, payload in self._log_events():
            approval_id, action_id = payload.get("approval_id"), payload.get("action_id")
            if kind in APPROVAL_KINDS and approval_id:
                approval_status[approval_id], approval_last[approval_id] = APPROVAL_KINDS[kind], ts
            elif kind == "approval_decided" and approval_id and payload.get("decision") in APPROVAL_STATUS:
                approval_status[approval_id], approval_last[approval_id] = APPROVAL_STATUS[payload["decision"]], ts
            elif kind in ACTION_STATUS and action_id:
                if kind == "action_failed" and action_status.get(action_id) == "executed":
                    continue  # a failed release leaves the action executed
                action_status[action_id], action_last[action_id] = ACTION_STATUS[kind], ts
            elif kind == "retention_pruned" and isinstance(payload.get("cutoffs"), dict):
                for name in removed_before:
                    removed_before[name] = max(removed_before[name], str(payload["cutoffs"].get(name, "")))
        mismatches = []
        with self._read() as conn:
            for row in conn.execute("SELECT id, status FROM approvals"):
                if approval_status.get(row["id"]) != row["status"]:
                    mismatches.append({"table": "approvals", "id": row["id"], "table_says": row["status"], "log_says": approval_status.get(row["id"])})
            for row in conn.execute("SELECT id, status FROM actions"):
                if action_status.get(row["id"]) != row["status"]:
                    mismatches.append({"table": "actions", "id": row["id"], "table_says": row["status"], "log_says": action_status.get(row["id"])})
            known = {row["id"] for row in conn.execute("SELECT id FROM approvals")}
            known_actions = {row["id"] for row in conn.execute("SELECT id FROM actions")}
        mismatches += [{"table": "approvals", "id": key, "table_says": None, "log_says": value} for key, value in approval_status.items()
                       if key not in known and not (value in TERMINAL_APPROVALS and approval_last[key] <= removed_before["approvals"])]
        mismatches += [{"table": "actions", "id": key, "table_says": None, "log_says": value} for key, value in action_status.items()
                       if key not in known_actions and not (value in TERMINAL_ACTIONS and action_last[key] <= removed_before["actions"])]
        return {"ok": not mismatches, "mismatches": mismatches[:20]}


# ---------------------------------------------------------------------------------------------
# The default store (one per process)
# ---------------------------------------------------------------------------------------------

_store_lock = threading.Lock()
_store: dict[str, AuditStore] = {}


def get_store() -> AuditStore:
    with _store_lock:
        if "default" not in _store:
            _store["default"] = AuditStore()
        return _store["default"]


def reset_default_store() -> None:
    with _store_lock:
        _store.clear()


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------

def tamper_demo(store: AuditStore) -> int:
    """Change one entry in a COPY of the database and show that the check finds it. The original is not touched."""
    head = store.head()["seq"]
    if head < 3:
        print("the log is too short for the demonstration: record a few decisions first")
        return 2
    with store._read() as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    target = head // 2 + 1
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / "copy.db"
        shutil.copyfile(store.path, copy)
        conn = sqlite3.connect(copy, isolation_level=None)
        conn.execute("DROP TRIGGER audit_no_update")  # what someone with access to the file could do
        conn.execute("UPDATE audit_log SET payload = ? WHERE seq = ?", ('{"edited":true}', target))
        conn.close()
        found = AuditStore(copy, store.config, store.clock, store.executor).verify()
    original = store.verify()
    where = found["first_break"]
    print(f"changed entry {target} in a copy (the original is untouched)")
    print(f"copy:     {'AUDIT OK' if found['ok'] else 'AUDIT PROBLEM FOUND'}" + (f" (entry {where['seq']}: {where['reason']})" if where else ""))
    print(f"original: {'AUDIT OK' if original['ok'] else 'AUDIT PROBLEM FOUND'}")
    detected = not found["ok"] and where is not None and where["seq"] == target
    print(f"tamper detected: {'yes' if detected else 'NO'}")
    return 0 if detected and original["ok"] else 1


def main(argv: list[str]) -> int:
    flags = {item.split("=", 1)[0]: item.split("=", 1)[1] for item in argv if item.startswith("--") and "=" in item}
    words = [item for item in argv if not item.startswith("--")]
    store = AuditStore(flags.get("--db"))
    if words == ["status"]:
        print(json.dumps(store.status(), indent=2))
        return 0
    if words == ["verify"]:
        result = store.verify()
        print(json.dumps(result, indent=2))
        print("AUDIT OK" if result["ok"] else "AUDIT PROBLEM FOUND")
        return 0 if result["ok"] else 1
    if words == ["anchor"]:
        print(json.dumps(store.anchor(), indent=2))
        return 0
    if words == ["demo"]:
        return tamper_demo(store)
    if words == ["queue"]:
        for item in store.list_approvals("pending"):
            print(f"{item['id']}  {item['queue']:<15} proposed {item['proposed_action']:<10} since {item['created_ts']}  record {item['record_ref']}")
        return 0
    print("usage: python -m app.audit status | verify | anchor | queue | demo   [--db=<file>]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
