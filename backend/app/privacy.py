"""Privacy layer: makes the privacy boundary explicit, enforced and testable.

Four things live here:

  1. Zones. Every part of the pipeline has a written rule for what it may hold (data/privacy.json).
     A leak scanner checks any object against the original event and a zone's rule.
  2. Pseudonymous export. The only record meant to be stored or shared. It has no URL, host, domain,
     event id or free text. Identifiers become keyed hashes (HMAC-SHA256) and everything else is a
     fixed vocabulary or a coarse bucket. The record model rejects anything else.
  3. Fail closed. An export is scanned before it is returned. If the scan finds anything, nothing is returned.
  4. Log redaction. URLs, e-mail addresses and IPv4 addresses are removed from log lines and tracebacks.

Command line (inside the api container):
    python -m app.privacy status
    python -m app.privacy export <events.jsonl> <out.jsonl> [--mode=baseline_only] [--policy=semi_auto]
"""
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import threading
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import parse_qsl, unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.ai import build_input
from app.decision import Action
from app.fusion import FusedEvidence, fuse
from app.intel.paths import DATA_DIR
from app.policy import GovernedOutcome
from app.runner import run_modules
from app.schemas import Direction, SecurityEvent, Severity
from app.security_modules.utils import load_data, parse_url

EXPORT_VERSION = "1.0"
KEY_FILE_NAME = "privacy.key"
MAX_FINDINGS = 50

URL_RE = re.compile(r"(?<![%\w])[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>\\]+")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")

STATS = {"exports": 0, "blocked": 0, "scans": 0, "scan_findings": 0}
_stats_lock = threading.Lock()


class PrivacyError(Exception):
    """Raised when a privacy check fails. It never carries the leaked value, only where it was found."""

    def __init__(self, message: str, findings: list[dict] | None = None):
        super().__init__(message)
        self.findings = findings or []


# ---------------------------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------------------------

def load_config() -> dict:
    config = load_data("privacy.json")
    validate_privacy(config)
    return config


def validate_privacy(config: dict) -> None:
    for key in ("version", "profile", "hash", "key", "time_granularity", "age_buckets", "sensitive", "zones"):
        if key not in config:
            raise ValueError(f"privacy.json: missing '{key}'")
    length = config["hash"].get("length_hex")
    if not isinstance(length, int) or isinstance(length, bool) or not 12 <= length <= 32:
        raise ValueError("privacy.json: hash.length_hex must be an integer from 12 to 32")
    if config["time_granularity"] != "day":
        raise ValueError("privacy.json: time_granularity must be 'day'")
    if not re.fullmatch(r"[a-z0-9_]{1,32}", str(config["profile"])):
        raise ValueError("privacy.json: profile must be a short lowercase word")

    buckets = config["age_buckets"]
    if not buckets or "below" in buckets[-1] or any("below" not in item for item in buckets[:-1]):
        raise ValueError("privacy.json: age_buckets need 'below' on every entry except the last, which has none")
    limits = [item["below"] for item in buckets[:-1]]
    if any(not isinstance(item, int) or isinstance(item, bool) or item <= 0 for item in limits) or limits != sorted(set(limits)):
        raise ValueError("privacy.json: age_buckets limits must be positive and strictly increasing")
    ids = [item.get("id", "") for item in buckets]
    if len(set(ids)) != len(ids) or any(not re.fullmatch(r"[a-z0-9_]{1,16}", str(item)) for item in ids) or "unknown" in ids:
        raise ValueError("privacy.json: age bucket ids must be unique lowercase words and may not be 'unknown'")

    minimum = config["sensitive"].get("min_value_length")
    if not isinstance(minimum, int) or isinstance(minimum, bool) or minimum < 3:
        raise ValueError("privacy.json: sensitive.min_value_length must be at least 3")

    if not config["zones"]:
        raise ValueError("privacy.json: no zones")
    for name, zone in config["zones"].items():
        if not zone.get("holds") or not isinstance(zone.get("scannable"), bool):
            raise ValueError(f"privacy.json: zone '{name}' needs 'holds' and 'scannable'")
        if zone["scannable"]:
            allow = zone.get("allow")
            if not isinstance(allow, list) or not set(allow) <= {"event_id"}:
                raise ValueError(f"privacy.json: zone '{name}': 'allow' must be a list containing only 'event_id'")


# ---------------------------------------------------------------------------------------------
# Keys and pseudonyms
# ---------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyInfo:
    key: bytes
    source: str   # "env", "file" or "ephemeral"
    key_id: str   # a short fingerprint, so exports say which key made them (it does not reveal the key)


def make_key(key: bytes, source: str) -> KeyInfo:
    return KeyInfo(key=key, source=source, key_id=hashlib.sha256(b"key-id\x00" + key).hexdigest()[:8])


_key_lock = threading.Lock()
_key_cache: dict[str, Any] = {}

STAMP = "%Y-%m-%dT%H:%M:%SZ"
HEX_KEY = re.compile(r"[0-9a-f]{64}")
KEY_ID_RE = re.compile(r"[0-9a-f]{8}")
STAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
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
        handle.write(b"\x00" * size)
        handle.flush()
        os.fsync(handle.fileno())


def write_keyring(path: Path, ring: Keyring, scrub: bool = False) -> None:
    """Replace the key file in one step, so a crash leaves the old file or the new one, never half of each.
    With scrub the old file is overwritten with zeros first. That is best effort: a copy somewhere else
    (a backup, a disk snapshot, an environment variable) is out of reach of this function."""
    temp = path.with_name(path.name + ".tmp")
    descriptor = os.open(temp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(ring.as_json(), indent=2) + "\n")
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
        handle.write(secret.hex() + "\n")
    return make_key(secret, "file")


def message_reference(plain_ref: str, info: KeyInfo | None = None) -> str:
    """The stored form of a mail message reference: 16 hex characters of a keyed hash.
    The plain reference is an unkeyed hash of the Message-ID. It is passed on to the caller but never stored, because
    anyone can check a guess against an unkeyed hash, and it would never expire."""
    info = info or get_key()
    return hmac.new(info.key, f"message\x1f{plain_ref}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def pseudonym(kind: str, value: str, info: KeyInfo, config: dict | None = None) -> str:
    """A keyed hash of one identifier. The same value gives the same reference under the same key."""
    length = (config or load_config())["hash"]["length_hex"]
    prefix = {"event": "ev", "domain": "dm", "ip": "ip", "client": "cl", "account": "au", "token": "tk", "object": "ob"}[kind]
    digest = hmac.new(info.key, f"{kind}\x1f{value}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}_{digest[:length]}"


# ---------------------------------------------------------------------------------------------
# The export record (the only record meant to be stored or shared)
# ---------------------------------------------------------------------------------------------

Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.]{1,64}$")]
Ref = Annotated[str, StringConstraints(pattern=r"^(ev|dm|ip|cl)_[0-9a-f]{12,32}$")]
Suffix = Annotated[str, StringConstraints(pattern=r"^[a-z0-9.\-]{1,24}$")]
KeyId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{8}$")]
Day = Annotated[str, StringConstraints(pattern=r"^\d{4}-\d{2}-\d{2}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ExportTarget(Strict):
    kind: Literal["domain", "ip", "client", "unknown"]  # "client": the sender of API requests (Phase 25)
    ref: Ref | None
    suffix: Suffix | None
    age_bucket: Slug
    has_userinfo: bool
    brand: Slug | None
    technique: Slug | None

    @model_validator(mode="after")
    def _ref_matches_kind(self):
        expected = {"domain": "dm_", "ip": "ip_", "client": "cl_"}.get(self.kind)
        if expected is None and self.ref is not None:
            raise ValueError("an unknown target has no reference")
        if expected is not None and (self.ref is None or not self.ref.startswith(expected)):
            raise ValueError(f"a {self.kind} target needs a reference starting with {expected}")
        return self


class ExportSignal(Strict):
    signal: Slug
    direction: Direction
    severity: Severity
    confidence: float


class PrivacyExport(Strict):
    export_version: str = EXPORT_VERSION
    profile: Slug
    key_id: KeyId
    record_ref: Ref
    day: Day
    target: ExportTarget
    combined_risk: float
    data_uncertainty: float
    signals: list[ExportSignal]
    correlations: list[Slug]
    baseline_rules: list[Slug]
    route: Slug
    recommended_action: Action
    final_action: Action
    decided_by: Slug
    degraded: bool
    execution: Slug
    queue: Slug
    policy_mode: Slug
    policy_rules: list[Slug]
    label: Literal["phishing", "benign"] | None = None

    @model_validator(mode="after")
    def _record_ref_is_an_event_reference(self):
        if not self.record_ref.startswith("ev_"):
            raise ValueError("record_ref must be an event reference")
        return self


class ScanRequest(BaseModel):
    event: SecurityEvent
    data: Any
    zone: str


class RedactRequest(BaseModel):
    text: str = Field(max_length=2000)


def age_bucket(age: Any, config: dict) -> str:
    if not isinstance(age, int) or isinstance(age, bool) or age < 0:
        return "unknown"
    for bucket in config["age_buckets"]:
        if "below" not in bucket or age < bucket["below"]:
            return bucket["id"]
    return config["age_buckets"][-1]["id"]


def _slug(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")[:64]
    return text or None


def _target(event: SecurityEvent, fused: FusedEvidence, info: KeyInfo, config: dict) -> ExportTarget:
    if fused.domain == "api":  # an API client: its address or token id becomes a keyed hash, nothing else is kept
        client = event.payload.get("client")
        if not isinstance(client, str) or not client.strip():
            return ExportTarget(kind="unknown", ref=None, suffix=None, age_bucket="unknown", has_userinfo=False, brand=None, technique=None)
        return ExportTarget(kind="client", ref=pseudonym("client", client.strip(), info, config), suffix=None,
                            age_bucket="unknown", has_userinfo=False, brand=None, technique=None)
    url = event.payload.get("url")
    parsed = parse_url(url) if isinstance(url, str) and url.strip() else None
    brand = fused.features.get("impersonated_brand")
    common = {
        "age_bucket": age_bucket(fused.features.get("domain_age_days"), config),
        "brand": _slug(brand.split(".")[0]) if isinstance(brand, str) else None,  # "microsoft.com" -> "microsoft"
        "technique": _slug(fused.features.get("impersonation_technique")),
    }
    if parsed is None or not parsed.host:
        return ExportTarget(kind="unknown", ref=None, suffix=None, has_userinfo=False, **common)
    if parsed.is_ip:
        return ExportTarget(kind="ip", ref=pseudonym("ip", parsed.host, info, config), suffix=None,
                            has_userinfo=parsed.has_userinfo, **common)
    suffix = parsed.public_suffix if parsed.public_suffix != parsed.registered_domain else None
    return ExportTarget(kind="domain", ref=pseudonym("domain", parsed.registered_domain, info, config),
                        suffix=suffix, has_userinfo=parsed.has_userinfo, **common)


def build_export(
    event: SecurityEvent, fused: FusedEvidence, governed: GovernedOutcome, label: str | None = None,
    config: dict | None = None, key: KeyInfo | None = None, now: datetime | None = None,
) -> PrivacyExport:
    """Build the pseudonymous record for one event. Validation of the record model is the first safety net."""
    config = config or load_config()
    info = key or get_key(config)
    outcome, policy = governed.outcome, governed.policy
    return PrivacyExport(
        profile=config["profile"],
        key_id=info.key_id,
        record_ref=pseudonym("event", event.event_id, info, config),
        day=(now or datetime.now(timezone.utc)).strftime("%Y-%m-%d"),
        target=_target(event, fused, info, config),
        combined_risk=round(fused.scores.combined_risk, 3),
        data_uncertainty=round(fused.scores.data_uncertainty, 3),
        signals=[
            ExportSignal(signal=item.signal, direction=item.direction, severity=item.severity, confidence=round(item.confidence, 2))
            for item in fused.evidence
        ],
        correlations=[item.id for item in fused.correlations],
        baseline_rules=outcome.baseline.rules_fired,
        route=outcome.route.route_id,
        recommended_action=policy.recommended_action,
        final_action=policy.final_action,
        decided_by=policy.decided_by,
        degraded=policy.degraded,
        execution=policy.execution,
        queue=policy.queue,
        policy_mode=policy.policy_mode.value,
        policy_rules=policy.rules_fired,
        label=label,
    )


def export_event(event: SecurityEvent, fused: FusedEvidence, governed: GovernedOutcome, label: str | None = None,
                 config: dict | None = None, key: KeyInfo | None = None, now: datetime | None = None) -> PrivacyExport:
    """Build the record, then scan it against the original event. Anything found means nothing is returned."""
    config = config or load_config()
    record = build_export(event, fused, governed, label, config, key, now)
    findings = find_leaks(event, record.model_dump(mode="json"), config, allow_event_id=False)
    with _stats_lock:
        if findings:
            STATS["blocked"] += 1
        else:
            STATS["exports"] += 1
    if findings:
        raise PrivacyError("export blocked by the privacy check", findings)
    return record


# ---------------------------------------------------------------------------------------------
# Leak scanner
# ---------------------------------------------------------------------------------------------

def _strings(value: Any, path: str = "$"):
    """Every string in a nested structure, with its path. Dictionary keys are checked too."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield f"{path}.<key>", str(key)
            yield from _strings(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _strings(item, f"{path}[{index}]")


def _values(value: Any):
    """Every string value in a nested structure (keys are not values)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _values(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _values(item)


def _url_parts(url: str) -> list[tuple[str, str]]:
    found = [("url", url)]
    parsed = parse_url(url)
    if parsed and parsed.host:
        found += [("host", parsed.host), ("domain", parsed.registered_domain)]
    try:
        parts = urlsplit(url)
        found += [("userinfo", parts.username or ""), ("userinfo", parts.password or ""), ("path", parts.path),
                  ("query", parts.query), ("fragment", parts.fragment)]
        found += [("query", value) for _, value in parse_qsl(parts.query, keep_blank_values=True)]
    except ValueError:
        pass
    return found


def sensitive_values(event: SecurityEvent, config: dict | None = None) -> list[tuple[str, str]]:
    """The values from this event that must not appear where they do not belong, as (kind, lowercase value)."""
    minimum = (config or load_config())["sensitive"]["min_value_length"]
    found: list[tuple[str, str]] = []
    for text in _values(event.payload):
        found.append(("payload", text))
        if "://" in text:
            found += _url_parts(text)
    unique: dict[tuple[str, str], None] = {}
    for kind, value in found:
        if len(value) >= minimum:
            unique[(kind, value.lower())] = None
    return list(unique)


def find_leaks(event: SecurityEvent, data: Any, config: dict | None = None, allow_event_id: bool = False) -> list[dict]:
    """Where in `data` do values from `event` appear? Returns [{path, kind}], never the values themselves."""
    config = config or load_config()
    sensitive = sensitive_values(event, config)
    event_pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(event.event_id)}(?![A-Za-z0-9])")
    findings: dict[tuple[str, str], None] = {}
    for path, text in _strings(data):
        variants = {text.lower(), unquote(text).lower()}
        for kind, value in sensitive:
            if any(value in variant for variant in variants):
                findings[(path, kind)] = None
        if not allow_event_id and event_pattern.search(text):
            findings[(path, "event_id")] = None
        if "://" in text:
            findings[(path, "url_scheme")] = None
        if EMAIL_RE.search(text):
            findings[(path, "email")] = None
        if IPV4_RE.search(text):
            findings[(path, "ip_address")] = None
    return [{"path": path, "kind": kind} for path, kind in list(findings)[:MAX_FINDINGS]]


def scan_zone(event: SecurityEvent, data: Any, zone: str, config: dict | None = None) -> dict:
    config = config or load_config()
    rule = config["zones"].get(zone)
    if rule is None:
        raise ValueError(f"unknown zone '{zone}'. Known zones: {', '.join(config['zones'])}")
    if not rule["scannable"]:
        raise ValueError(f"zone '{zone}' holds raw data on purpose and cannot be scanned")
    findings = find_leaks(event, data, config, allow_event_id="event_id" in rule["allow"])
    with _stats_lock:
        STATS["scans"] += 1
        STATS["scan_findings"] += len(findings)
    return {"zone": zone, "clean": not findings, "findings": findings}


def ai_view(event: SecurityEvent, config: dict | None = None) -> dict:
    """What the local model would be shown for this event, and a scan of it. No model is called."""
    view, _ = build_input(fuse(event.event_id, run_modules(event)))
    return {"view": view, "scan": scan_zone(event, view, "ai_view", config)}


def verify_text(text: str, events: list[SecurityEvent], config: dict | None = None) -> int:
    """An independent check on written output: how many sensitive values from these events appear in the raw text?"""
    config = config or load_config()
    lowered = text.lower()
    leaks = 0
    for event in events:
        for _, value in sensitive_values(event, config):
            leaks += value in lowered
        leaks += bool(re.search(rf"(?<![A-Za-z0-9]){re.escape(event.event_id)}(?![A-Za-z0-9])", text))
    return leaks


# ---------------------------------------------------------------------------------------------
# Log redaction
# ---------------------------------------------------------------------------------------------

def redact_text(text: str) -> str:
    text = URL_RE.sub("[url]", text)
    text = EMAIL_RE.sub("[email]", text)
    return IPV4_RE.sub("[ip]", text)


def _redact_args(args: Any) -> Any:
    if isinstance(args, tuple):
        return tuple(redact_text(item) if isinstance(item, str) else item for item in args)
    if isinstance(args, dict):
        return {key: redact_text(item) if isinstance(item, str) else item for key, item in args.items()}
    return args


_redaction_installed = False


def redaction_installed() -> bool:
    return _redaction_installed


def install_log_redaction() -> None:
    """Redact every log record at creation, for all loggers. Safe to call more than once."""
    global _redaction_installed
    if _redaction_installed:
        return
    previous = logging.getLogRecordFactory()

    def factory(*args, **kwargs):
        record = previous(*args, **kwargs)
        try:
            record.msg = redact_text(record.msg) if isinstance(record.msg, str) else record.msg
            record.args = _redact_args(record.args)
            final = record.getMessage()  # the finished line: a URL can also be assembled from pieces such as "%s://%s"
            clean = redact_text(final)
            if clean != final:
                record.msg, record.args = clean, None
            if record.exc_info and record.exc_info[0] is not None:
                record.exc_text = redact_text("".join(traceback.format_exception(*record.exc_info)).rstrip())
                record.exc_info = None
        except Exception:  # logging must never break the application
            pass
        return record

    logging.setLogRecordFactory(factory)
    _redaction_installed = True


# ---------------------------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------------------------

def reset_stats() -> None:
    with _stats_lock:
        for name in STATS:
            STATS[name] = 0


def privacy_summary() -> dict:
    config = load_config()
    info = get_key(config)
    with _stats_lock:
        stats = dict(STATS)
    return {
        "privacy_version": config["version"],
        "export_version": EXPORT_VERSION,
        "profile": config["profile"],
        "hash": {"algorithm": "hmac-sha256", "length_hex": config["hash"]["length_hex"]},
        "key": {"source": info.source, "key_id": info.key_id},
        "time_granularity": config["time_granularity"],
        "age_buckets": [item["id"] for item in config["age_buckets"]],
        "zones": {
            name: {"holds": zone["holds"], "scannable": zone["scannable"], "allow": zone.get("allow", [])}
            for name, zone in config["zones"].items()
        },
        "redaction": {"installed": redaction_installed(), "removes": ["urls", "email addresses", "ipv4 addresses"]},
        "stats": stats,
    }


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------

def export_file(source: str, destination: str, mode: str | None, policy_mode: str | None) -> int:
    from app.evaluate import load_rows, to_event
    from app.policy import analyze_governed

    rows = load_rows(source)
    events = [to_event(row) for row in rows]
    records, targets = [], set()
    for row, event in zip(rows, events):
        _, fused, governed = analyze_governed(event, mode or "baseline_only", policy_mode)
        record = export_event(event, fused, governed, label=row["label"])
        records.append(record.model_dump_json())
        targets.add(record.target.ref)
    text = "\n".join(records) + "\n"
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    Path(destination).write_text(text, encoding="utf-8")
    leaks = verify_text(text, events)
    info = get_key()
    print(f"wrote {len(records)} records to {destination}")
    print(f"distinct targets: {len(targets)}")
    print(f"leaks found by the independent re-check of the written file: {leaks}")
    print(f"key: {info.key_id} ({info.source})")
    return 1 if leaks else 0


def main(argv: list[str]) -> int:
    flags = {item.split("=", 1)[0]: item.split("=", 1)[1] for item in argv if item.startswith("--") and "=" in item}
    words = [item for item in argv if not item.startswith("--")]
    if words == ["status"]:
        print(json.dumps(privacy_summary(), indent=2))
        return 0
    if len(words) == 3 and words[0] == "export":
        return export_file(words[1], words[2], flags.get("--mode"), flags.get("--policy"))
    print("usage: python -m app.privacy status\n"
          "       python -m app.privacy export <events.jsonl> <out.jsonl> [--mode=baseline_only] [--policy=semi_auto]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
