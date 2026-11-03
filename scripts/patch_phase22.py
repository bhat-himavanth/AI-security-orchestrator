"""Phase 22: retention. Edits the existing files; safe to run twice. Run it from the repository root.

  privacy.py      the key file can hold a key ring (current key, retired keys, notes of destroyed keys); a key changed by
                  another process is picked up; message_reference() makes the stored mail reference a keyed hash
  audit.py        lookup searches every key still held; prune_tables(); record_system(); latest(); the table check accepts
                  rows removed by the retention rule
  main.py         mounts the retention endpoints, starts the schedule, stores mail references as keyed hashes; version 0.22.0
  dashboard.py    the Layers view gets the retention state
  docker-compose.override.yml  turns the schedule on for the api container
  .gitignore      also ignores the temporary key file
  backend/.dockerignore  keeps the key, the log and the exports out of the image
"""
import re
from pathlib import Path

APP = Path("backend/app")


def edit(path: Path, old: str, new: str, marker: str) -> None:
    text = path.read_text()
    if marker in text:
        print(f"already patched: {path.name}: {marker}")
        return
    assert text.count(old) == 1, f"{path.name}: text not found exactly once: {old[:70]!r}"
    path.write_text(text.replace(old, new, 1))
    print(f"patched: {path.name}: {marker}")


# ---------------------------------------------------------------------------------------------
# privacy.py
# ---------------------------------------------------------------------------------------------

PRIVACY = APP / "privacy.py"
edit(PRIVACY, "from dataclasses import dataclass\n", "from dataclasses import dataclass, field\n", "dataclass, field")

KEYS_BLOCK = '''_key_lock = threading.Lock()
_key_cache: dict[str, Any] = {}

STAMP = "%Y-%m-%dT%H:%M:%SZ"
HEX_KEY = re.compile(r"[0-9a-f]{64}")
KEY_ID_RE = re.compile(r"[0-9a-f]{8}")
STAMP_RE = re.compile(r"\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z")
KEYRING_VERSION = 1


@dataclass
class Keyring:
    """The keys of one installation: the current one, the retired ones still held (so recent records can be found)
    and a note for each destroyed one (its id and dates, never the key)."""
    current: dict                                   # {"key": 64 hex, "created": stamp}
    retired: list = field(default_factory=list)     # {"key", "created", "retired"}
    destroyed: list = field(default_factory=list)   # {"id", "created", "retired", "destroyed"}
    legacy: bool = False                            # the file held one bare key (the format before Phase 22)

    def as_json(self) -> dict:
        return {"version": KEYRING_VERSION, "current": self.current, "retired": self.retired, "destroyed": self.destroyed}


def _check_item(item: Any, fields: dict) -> dict:
    if not isinstance(item, dict) or set(item) != set(fields):
        raise ValueError("unexpected fields")
    for name, pattern in fields.items():
        if not isinstance(item[name], str) or not pattern.fullmatch(item[name]):
            raise ValueError(f"bad {name}")
    return dict(item)


def parse_keyring(data: Any) -> Keyring:
    if not isinstance(data, dict) or data.get("version") != KEYRING_VERSION:
        raise ValueError("not a key ring")
    retired, destroyed = data.get("retired", []), data.get("destroyed", [])
    if not isinstance(retired, list) or not isinstance(destroyed, list):
        raise ValueError("not a key ring")
    return Keyring(
        current=_check_item(data.get("current"), {"key": HEX_KEY, "created": STAMP_RE}),
        retired=[_check_item(item, {"key": HEX_KEY, "created": STAMP_RE, "retired": STAMP_RE}) for item in retired],
        destroyed=[_check_item(item, {"id": KEY_ID_RE, "created": STAMP_RE, "retired": STAMP_RE, "destroyed": STAMP_RE}) for item in destroyed])


def read_keyring(path: Path) -> Keyring:
    """Read the key file: a key ring, or a single bare key from before Phase 22. Anything else is an error, never a new key."""
    text = path.read_text(encoding="utf-8").strip()
    if HEX_KEY.fullmatch(text):
        modified = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime(STAMP)
        return Keyring(current={"key": text, "created": modified}, legacy=True)
    try:
        return parse_keyring(json.loads(text))
    except ValueError:  # a JSON error is a ValueError too
        raise ValueError(f"{path.name} is not a valid key (expected 64 hex characters). Fix or delete it.") from None


def _overwrite(path: Path) -> None:
    size = path.stat().st_size
    with open(path, "r+b") as handle:
        handle.write(b"\\x00" * size)
        handle.flush()
        os.fsync(handle.fileno())


def write_keyring(path: Path, ring: Keyring, scrub: bool = False) -> None:
    """Replace the key file in one step, so a crash leaves the old file or the new one, never half of each.
    With scrub the old file is overwritten with zeros first. That is best effort: a copy somewhere else
    (a backup, a disk snapshot, an environment variable) is out of reach of this function."""
    temp = path.with_name(path.name + ".tmp")
    descriptor = os.open(temp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(ring.as_json(), indent=2) + "\\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temp, 0o600)
    if scrub and path.exists():
        _overwrite(path)
    os.replace(temp, path)


def reset_key_cache() -> None:
    with _key_lock:
        _key_cache.clear()


def _key_path() -> Path:
    return Path(os.getenv("PRIVACY_KEY_FILE") or DATA_DIR / KEY_FILE_NAME)


def key_path() -> Path:
    return _key_path()


def _stamp_of(path: Path):
    try:
        info = path.stat()
        return (info.st_mtime_ns, info.st_size)
    except OSError:
        return None


def get_key(config: dict | None = None) -> KeyInfo:
    """The pseudonymisation key: PRIVACY_KEY if set, else the current key of the key file (created once), else a throwaway key.

    A broken key is an error, never a silent new key: a silent change would break every earlier link.
    A key file changed by another process (a rotation from the command line) is read again, so no process keeps hashing with a retired key.
    """
    with _key_lock:
        cached = _key_cache.get("key")
        if cached is not None and (cached.source != "file" or _stamp_of(_key_path()) == _key_cache.get("stamp")):
            return cached
        minimum = (config or load_config())["key"]["min_env_length"]
        env_value = os.getenv("PRIVACY_KEY")
        if env_value:
            if len(env_value) < minimum:
                raise ValueError(f"PRIVACY_KEY must be at least {minimum} characters")
            info = make_key(env_value.encode("utf-8"), "env")
        else:
            info = _file_key(_key_path())
        _key_cache["key"] = info
        _key_cache["stamp"] = _stamp_of(_key_path()) if info.source == "file" else None
        return info


def get_keys(config: dict | None = None) -> list[KeyInfo]:
    """The current key first, then the retired keys that have not been destroyed. A lookup tries each of them."""
    current = get_key(config)
    if current.source != "file":
        return [current]
    return [current] + [make_key(bytes.fromhex(item["key"]), "file") for item in read_keyring(_key_path()).retired]


def _file_key(path: Path) -> KeyInfo:
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return make_key(bytes.fromhex(read_keyring(path).current["key"]), "file")
    except OSError:
        return make_key(os.urandom(32), "ephemeral")  # read-only disk: works, but links are lost at restart
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        secret = os.urandom(32)
        handle.write(secret.hex() + "\\n")
    return make_key(secret, "file")


def message_reference(plain_ref: str, info: KeyInfo | None = None) -> str:
    """The stored form of a mail message reference: 16 hex characters of a keyed hash.
    The plain reference is an unkeyed hash of the Message-ID. It is passed on to the caller but never stored, because
    anyone can check a guess against an unkeyed hash, and it would never expire."""
    info = info or get_key()
    return hmac.new(info.key, f"message\\x1f{plain_ref}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]


'''

text = PRIVACY.read_text()
if "class Keyring" in text:
    print("already patched: privacy.py: key ring")
else:
    start, end = text.index("_key_lock = threading.Lock()"), text.index("def pseudonym(")
    PRIVACY.write_text(text[:start] + KEYS_BLOCK + text[end:])
    print("patched: privacy.py: key ring")

# ---------------------------------------------------------------------------------------------
# audit.py
# ---------------------------------------------------------------------------------------------

AUDIT = APP / "audit.py"
edit(AUDIT, "from app.privacy import EMAIL_RE, IPV4_RE, PrivacyExport, get_key, pseudonym, redact_text\n",
     "from app.privacy import EMAIL_RE, IPV4_RE, PrivacyExport, get_key, get_keys, pseudonym, redact_text\n", "get_keys, pseudonym")
edit(AUDIT, 'APPROVAL_KINDS = {"approval_requested": "pending", "approval_expired": "expired"}\n',
     'APPROVAL_KINDS = {"approval_requested": "pending", "approval_expired": "expired"}\n'
     'TERMINAL_APPROVALS = {"approved", "rejected", "resolved", "expired"}\n'
     'TERMINAL_ACTIONS = {"executed", "released", "failed"}\n'
     'SYSTEM_KINDS = {"key_rotated", "key_destroyed", "retention_pruned"}  # written by the program itself, never by a caller\n', "SYSTEM_KINDS")

OLD_LOOKUP = '''    def lookup(self, event_id: str, key_info=None) -> dict:
        """Everything stored about an event id, found through its keyed reference."""
        record_ref = pseudonym("event", event_id, key_info or get_key())
        found = self.entries(subject=record_ref, limit=MAX_LIMIT)
        return {"record_ref": record_ref, "found": bool(found), "entries": found}
'''
NEW_LOOKUP = '''    def lookup(self, event_id: str, key_info=None) -> dict:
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
'''
edit(AUDIT, OLD_LOOKUP, NEW_LOOKUP, "def prune_tables")

CHECK_START = "    def _log_payloads(self)"
CHECK_END = '        return {"ok": not mismatches, "mismatches": mismatches[:20]}\n'
NEW_CHECK = '''    def _log_events(self) -> list[tuple[str, str, dict]]:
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
'''
text = AUDIT.read_text()
if "def _log_events" in text:
    print("already patched: audit.py: check_state")
else:
    start = text.index(CHECK_START)
    end = text.index(CHECK_END, start) + len(CHECK_END)
    AUDIT.write_text(text[:start] + NEW_CHECK + text[end:])
    print("patched: audit.py: check_state")

# ---------------------------------------------------------------------------------------------
# main.py
# ---------------------------------------------------------------------------------------------

MAIN = APP / "main.py"
edit(MAIN, "from app.privacy import reset_stats as privacy_reset_stats\n",
     "from app.privacy import message_reference\nfrom app.privacy import reset_stats as privacy_reset_stats\n"
     "from app.retention import router as retention_router, start_scheduler as start_retention_schedule\n", "from app.retention import router")
edit(MAIN, 'version="0.21.0")\napp.include_router(dashboard_router)\n',
     'version="0.22.0")\napp.include_router(dashboard_router)\napp.include_router(retention_router)\n\n\n'
     '@app.on_event("startup")\ndef start_retention() -> None:\n'
     '    """Key rotation and clean-up run on a schedule only when RETENTION_AUTORUN is true (the compose override sets it)."""\n'
     '    start_retention_schedule()\n\n', "def start_retention")
edit(MAIN, '        "message_ref": answer["message_ref"], "verdict": answer["verdict"],',
     '        "message_ref": message_reference(answer["message_ref"]), "verdict": answer["verdict"],', "message_reference(answer")
edit(MAIN, "get_store().record_mailbox_action(outcome.message_ref, ", "get_store().record_mailbox_action(message_reference(outcome.message_ref), ", "message_reference(outcome")

# ---------------------------------------------------------------------------------------------
# dashboard.py, compose override, .gitignore
# ---------------------------------------------------------------------------------------------

DASH = APP / "dashboard.py"
edit(DASH, "from app import adaptive, ai, attack, experiment, finaleval, policy, privacy, sandbox, textclf\n",
     "from app import adaptive, ai, attack, experiment, finaleval, policy, privacy, retention, sandbox, textclf\n", "privacy, retention")
edit(DASH, '        "policy_modes": safely(lambda: policy.policy_summary().get("modes"), None),\n    }',
     '        "policy_modes": safely(lambda: policy.policy_summary().get("modes"), None),\n        "retention": safely(retention.status, {}),\n    }', '"retention": safely')

COMPOSE = Path("docker-compose.override.yml")
edit(COMPOSE, "      - SANDBOX_URL=http://sandbox:8090\n",
     "      - SANDBOX_URL=http://sandbox:8090\n      # Phase 22: rotate the privacy key and remove expired rows on a schedule (see backend/app/data/retention.json)\n"
     "      - RETENTION_AUTORUN=${RETENTION_AUTORUN:-true}\n", "RETENTION_AUTORUN")
GIT = Path(".gitignore")
edit(GIT, "backend/app/data/privacy.key\n", "backend/app/data/privacy.key*\n", "privacy.key*")

# ---------------------------------------------------------------------------------------------
# dashboard.html: the Retention card in the Layers view
# ---------------------------------------------------------------------------------------------

HTML = APP / "web" / "dashboard.html"
OLD_CARD_END = """Findings in those scans", fmt(pr.stats.scan_findings)]]) : null)));
}"""
NEW_CARD_END = """Findings in those scans", fmt(pr.stats.scan_findings)]]) : null),
    retentionCard(L.retention || {})));
}

function retentionCard(rt) {
  if (!rt.current) return card("Retention", "How long references stay meaningful", h("div", { class: "empty" }, "No retention state available."));
  const run = rt.scheduler || {}, cur = rt.current, old = rt.retired || [];
  const rows = [
    ["Schedule", dot(run.running ? "ok" : "warn", run.running ? `running, every ${run.every_minutes} min` : "not running (RETENTION_AUTORUN is not true)")],
    ["Current key", cur.created ? `${cur.key_id}, ${cur.age_days} days old` : cur.key_id],
    ["Next rotation", !rt.rotation_possible ? "not possible (the key comes from PRIVACY_KEY)" : `${when(cur.rotates_on)} (in ${cur.days_left} days)`],
    ["Retired, waiting to be destroyed", old.length ? old.map(k => `${k.key_id}: destroyed in ${Math.max(0, k.days_left)} days`).join("; ") : "none"],
    ["Keys destroyed so far", fmt((rt.destroyed || []).length)],
    ["Key file on a mounted folder", rt.key_file_on_mounted_folder === null || rt.key_file_on_mounted_folder === undefined ? "unknown" : dot(rt.key_file_on_mounted_folder ? "ok" : "warn", rt.key_file_on_mounted_folder ? "yes (survives a rebuild)" : "no: a rebuild would bring back the key in the image")],
    ["A reference can be confirmed for", `${rt.confirmable_days_at_most} days at most`],
    ["Last rotation", rt.last_rotation ? when(rt.last_rotation.ts) : "never"],
    ["Last clean-up", rt.last_prune ? when(rt.last_prune.ts) : "nothing was old enough yet"],
    ["Working tables kept (days)", Object.entries(rt.tables_days || {}).map(([name, days]) => `${name} ${days}`).join(", ")]];
  return card("Retention", "Keys are replaced on a schedule and old keys are destroyed", kv(rows));
}"""
edit(HTML, OLD_CARD_END, NEW_CARD_END, "function retentionCard")

DTEST = APP / "dashboard_test.py"
OLD_T = '        check("privacy block does not carry key material", "secret" not in json.dumps(data["layers"]["privacy"]).lower() and "key_id" in json.dumps(data["layers"]["privacy"]))\n'
NEW_T = OLD_T + (
    '        retention = data["layers"].get("retention", {})\n'
    '        check("layers carry the retention state: current key, limits, schedule", retention.get("current", {}).get("key_id") == data["layers"]["privacy"]["key"]["key_id"] and retention.get("rotate_days") == 30 and "scheduler" in retention)\n'
    '        check("the retention state carries no key material", not re.search(r"[0-9a-f]{64}", json.dumps(retention)))\n')
edit(DTEST, OLD_T, NEW_T, "layers carry the retention state")

# ---------------------------------------------------------------------------------------------
# mailsignals_test.py: the stored reference is now the keyed form
# ---------------------------------------------------------------------------------------------

MAILTEST = APP / "mailsignals_test.py"
edit(MAILTEST, "from app.mailsignals import Facts, MailboxOutcome\n", "from app.mailsignals import Facts, MailboxOutcome\nfrom app.privacy import message_reference\n", "import message_reference")
edit(MAILTEST, '    check("The entry is filed under the message", logged[0]["subject"] == answers["phish_login"]["message_ref"])\n',
     '    check("The entry is filed under the keyed form of the message reference, not under the plain hash",\n'
     '          logged[0]["subject"] == message_reference(answers["phish_login"]["message_ref"]) != answers["phish_login"]["message_ref"])\n', "keyed form of the message reference")

# ---------------------------------------------------------------------------------------------
# aggregator_test.py: tolerate routers that the framework wraps (newer FastAPI versions)
# ---------------------------------------------------------------------------------------------

edit(APP / "aggregator_test.py", 'any(route.path == "/analyze/learned" for route in main.app.routes)',
     'any(getattr(route, "path", None) == "/analyze/learned" for route in main.app.routes)', 'getattr(route, "path"')

# ---------------------------------------------------------------------------------------------
# assurance.py: throw-away test setups must not start the retention schedule (the container sets RETENTION_AUTORUN=true)
# ---------------------------------------------------------------------------------------------

edit(APP / "assurance.py", '"SANDBOX_URL", "SANDBOX_TEST_ALLOW"]', '"SANDBOX_URL", "SANDBOX_TEST_ALLOW", "RETENTION_AUTORUN"]', '"RETENTION_AUTORUN"]')

# ---------------------------------------------------------------------------------------------
# backend/.dockerignore: keep the key, the log and the exports out of the image
# ---------------------------------------------------------------------------------------------

IGNORE = Path("backend/.dockerignore")
WANTED = ["app/data/privacy.key*", "app/data/audit/", "app/data/exports/"]
HEADER = "# Phase 22: the privacy key, the audit log and the exports belong on a mounted folder, never inside an image layer\n"
lines = IGNORE.read_text().splitlines() if IGNORE.exists() else []
missing = [item for item in WANTED if item not in lines]
if missing:
    body = IGNORE.read_text() if IGNORE.exists() else ""
    if body and not body.endswith("\n"):
        body += "\n"
    IGNORE.write_text(body + (HEADER if HEADER.strip() not in body else "") + "".join(item + "\n" for item in missing))
    print(f"patched: .dockerignore: {', '.join(missing)}")
else:
    print("already patched: .dockerignore")

for name in ("backend/app/retention.py", "backend/app/data/retention.json", "backend/app/retention_test.py", "scripts/validate_phase22.sh"):
    print(("ok      " if Path(name).exists() else "MISSING ") + name)
