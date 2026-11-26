"""AI advice for an item waiting for a person (Phase 28c): the AI prepares, the analyst decides.

When an analyst asks (the "Ask the AI" button in the console, or POST /advice/{record_ref}), the local model reads the stored
record of the event behind a waiting item and answers three things: is it an attack, what would it do, and what should the
analyst check. The answer is shown next to the item and written to the audit log. It never changes the decision, never
approves or rejects, and costs nothing while nobody looks.

Since Phase 29 it is also made automatically: a background sweep asks the model about every item that enters the analyst's
queues, newest first, within an hourly budget (data/advice.json), so the analyst finds the AI's view already there. Clear
events never reach a queue, so the model is asked only about what a person must look at. The sweep runs only where
AUTO_ADVICE=on (the compose override sets it).

What the model sees is built from the privacy export already stored for the event (Phase 10): signal names, severities,
scores, rule and correlation ids, and for a link the brand, the imitation technique, the domain's age class and ending. No
address, link, host, path, token or message text exists in that record, so none can reach the prompt.

The answer is checked like the deciding AI's (Phase 7): a schema, known evidence ids only, an action that fits the verdict,
and text without addresses, links, markup or hidden characters. A broken answer is retried once; after that the item shows
that no advice could be made, and the analyst decides without it, as before.
"""
import json
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone

from app import ai
from app.ai import UNSAFE_REASON, AiError
from app.audit import get_store
from app.security_modules.utils import load_data
from app.signals import API_SIGNALS, SIGNALS

PROMPT_VERSION = "advice-v1"
ACTIONS = ["ALERT", "REVIEW", "QUARANTINE"]
VERDICTS = ["attack", "benign", "unsure"]
MAX_CHECKS = 3
MAX_TEXT = 300
LINK_HINTS = ("brand", "technique", "suffix", "age_bucket", "has_userinfo")

SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": VERDICTS},
        "suggested_action": {"type": "string", "enum": ACTIONS},
        "reason": {"type": "string"},
        "checks": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number"},
        "cited_evidence": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "suggested_action", "reason", "checks", "confidence", "cited_evidence"],
    "additionalProperties": False,
}


class AdviceError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def view_of(export: dict) -> tuple[dict, dict[str, str]]:
    """What the model sees of one stored event, and short id -> signal name. Known names and numbers only."""
    target = export.get("target") or {}
    api = target.get("kind") == "client"
    known = API_SIGNALS if api else SIGNALS
    ids, signals = {}, []
    for item in export.get("signals", []):
        if item.get("signal") not in known or item.get("direction") == "neutral":
            continue
        short = f"e{len(ids) + 1}"
        ids[short] = item["signal"]
        signals.append({"id": short, "signal": item["signal"], "direction": item.get("direction"), "severity": item.get("severity"),
                        "confidence": item.get("confidence")})
    view = {
        "kind": "api client" if api else "link",
        "decision_waiting": export.get("final_action"),
        "decided_by": export.get("decided_by"),
        "combined_risk": export.get("combined_risk"),
        "data_uncertainty": export.get("data_uncertainty"),
        "rules_fired": [name for name in export.get("baseline_rules", []) if isinstance(name, str) and name.replace("_", "").isalnum()],
        "correlations": [name for name in export.get("correlations", []) if isinstance(name, str) and name.replace("_", "").isalnum()],
        "signals": signals,
    }
    if not api:
        view["link"] = {key: target.get(key) for key in LINK_HINTS}
    return view, ids


def check_answer(data: dict, ids: dict[str, str]) -> dict:
    """The guards. Raises AiError with the failure code."""
    if not isinstance(data, dict) or set(data) != set(SCHEMA["required"]):
        raise AiError("invalid_schema")
    if data["verdict"] not in VERDICTS or data["suggested_action"] not in ACTIONS:
        raise AiError("guard_value")
    if data["verdict"] == "benign" and data["suggested_action"] == "QUARANTINE":
        raise AiError("guard_inconsistent")
    if not isinstance(data["confidence"], (int, float)) or isinstance(data["confidence"], bool) or not 0 <= data["confidence"] <= 1:
        raise AiError("guard_confidence")
    checks = data["checks"]
    if not isinstance(checks, list) or len(checks) > MAX_CHECKS or not all(isinstance(text, str) for text in checks):
        raise AiError("guard_checks")
    for text in [data["reason"], *checks]:
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT or "://" in text or UNSAFE_REASON.search(text):
            raise AiError("guard_unsafe_text")
    if not isinstance(data["cited_evidence"], list) or any(cited not in ids for cited in data["cited_evidence"]):
        raise AiError("guard_unknown_evidence")
    return {"verdict": data["verdict"], "suggested_action": data["suggested_action"], "reason": data["reason"].strip(),
            "checks": [text.strip() for text in checks], "confidence": round(float(data["confidence"]), 2),
            "cited_signals": sorted({ids[cited] for cited in data["cited_evidence"]})}


def ask(export: dict, client=None, config: dict | None = None) -> dict:
    """Ask the model about one stored event. Returns the advice, or the failure codes when no usable answer came."""
    view, ids = view_of(export)
    return ask_view(view, ids, client, config)


def ask_view(view: dict, ids: dict[str, str], client=None, config: dict | None = None) -> dict:
    """Ask the model about a view already built (an event's, or a whole mail message's in Phase 29c), with the same checks."""
    config = {**ai.settings(), **(config or {})}
    messages = [{"role": "system", "content": ai.load_prompt(PROMPT_VERSION)},
                {"role": "user", "content": "EVIDENCE:\n" + json.dumps(view, separators=(",", ":"))}]
    client = client or ai.ollama_chat
    failures, started, usage = [], time.perf_counter(), {}
    for _ in range(2):
        try:
            content, usage = client(config, messages, SCHEMA)
            text = content.strip().strip("`").removeprefix("json").strip()
            try:
                data = json.loads(text)
            except ValueError:
                raise AiError("invalid_json") from None
            answer = check_answer(data, ids)
            return {"status": "ok", **answer, "failures": failures, "model": config["model"], "prompt_version": PROMPT_VERSION,
                    "latency_ms": round((time.perf_counter() - started) * 1000), "prompt_tokens": usage.get("prompt_tokens"),
                    "output_tokens": usage.get("output_tokens")}
        except AiError as error:
            failures.append(str(error))
            if not str(error).startswith(ai.RETRYABLE):
                break
    return {"status": "failed", "failures": failures, "model": config["model"], "prompt_version": PROMPT_VERSION,
            "latency_ms": round((time.perf_counter() - started) * 1000)}


def stored(record_ref: str) -> dict | None:
    """The newest advice already made for this record, or None."""
    found = get_store().entries("ai_advice", record_ref, 0, 1000)
    return found[-1]["payload"] if found else None


def advise(record_ref: str, analyst: str, refresh: bool = False, client=None) -> dict:
    """The advice for the item behind record_ref: the stored one, or a new one when there is none (or refresh)."""
    store = get_store()
    if not refresh and (old := stored(record_ref)) and old.get("status") == "ok":
        return {**old, "cached": True}
    entries = store.entries("decision", record_ref, 0, 1)
    if not entries:
        raise AdviceError(404, "no stored decision for this record")
    export = entries[0]["payload"].get("export") or {}
    answer = ask(export, client)
    payload = {"record_ref": record_ref, "asked_by": analyst, "for_action": export.get("final_action"), **answer}
    store.record_advice(record_ref, payload)
    return {**payload, "cached": False}


def latest_for(record_refs: list[str]) -> dict[str, dict]:
    """record_ref -> its newest advice, for the items on one console page."""
    found = {}
    for ref in record_refs:
        if ref and (old := stored(ref)):
            found[ref] = old
    return found


# ---------- automatic advice (Phase 29) ----------

AUTO_ANALYST = "auto"
_auto = {"thread": None, "stop": None, "made": deque(), "last": None, "lock": threading.Lock()}


def settings() -> dict:
    return load_data("advice.json")


def auto_on() -> bool:
    return os.getenv("AUTO_ADVICE", "off").strip().lower() in ("1", "true", "yes", "on")


def _waiting(config: dict) -> list[dict]:
    """The items waiting in the configured queues, newest first: the analyst looks at what just arrived."""
    store = get_store()
    items = [item for queue in config["queues"] for item in store.list_approvals("pending", queue, 200)]
    return sorted(items, key=lambda item: (item["created_ts"], item["id"]), reverse=True)


def _needs_advice(record_ref: str, retry_after: float, now: float) -> bool:
    old = stored(record_ref)
    if old is None:
        return True
    if old.get("status") == "ok":
        return False
    found = get_store().entries("ai_advice", record_ref, 0, 1000)
    asked = found[-1].get("ts") if found else None
    try:
        when = datetime.fromisoformat(asked).timestamp() if isinstance(asked, str) else float(asked)
    except (TypeError, ValueError):
        return True
    return now - when >= retry_after


def sweep(client=None, now: float | None = None, config: dict | None = None) -> dict:
    """One pass: advice for the newest waiting items that have none, within the per-sweep and hourly limits."""
    config = config or settings()["auto"]
    now = time.time() if now is None else now
    made = _auto["made"]
    while made and now - made[0] > 3600:
        made.popleft()
    room = min(config["per_sweep"], config["max_per_hour"] - len(made))
    done, failed, skipped = [], [], 0
    if room > 0:
        for item in _waiting(config):
            if len(done) + len(failed) >= room:
                break
            ref = item.get("record_ref")
            if not ref or not ref.startswith("ev_"):
                skipped += 1
                continue
            if not _needs_advice(ref, config["retry_failed_after_minutes"] * 60, now):
                continue
            try:
                answer = advise(ref, AUTO_ANALYST, refresh=True, client=client)
            except AdviceError:
                skipped += 1
                continue
            made.append(now)
            (done if answer["status"] == "ok" else failed).append(ref)
            if answer["status"] != "ok" and not (answer.get("failures") or [""])[-1].startswith(ai.RETRYABLE):
                break  # the model cannot be reached (unreachable, timeout, not found): stop this pass, try again on the next one
    _auto["last"] = {"at": datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"), "made": len(done), "failed": len(failed),
                     "skipped": skipped, "budget_left_this_hour": max(config["max_per_hour"] - len(made), 0)}
    return {**_auto["last"], "refs": done, "failed_refs": failed}


def _loop(stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            sweep()
        except Exception:
            pass  # a failed pass is tried again on the next one; the analyst can still ask by hand
        stop.wait(settings()["auto"]["interval_seconds"])


def start_auto() -> bool:
    """Start the background sweep when AUTO_ADVICE is on. Off by default, so tests and one-off tools never ask the model on their own."""
    if not auto_on():
        return False
    with _auto["lock"]:
        if _auto["thread"] and _auto["thread"].is_alive():
            return True
        stop = threading.Event()
        thread = threading.Thread(target=_loop, args=(stop,), name="auto-advice", daemon=True)
        _auto.update(thread=thread, stop=stop)
        thread.start()
        return True


def stop_auto() -> None:
    with _auto["lock"]:
        if _auto["stop"]:
            _auto["stop"].set()
        thread = _auto["thread"]
    if thread:
        thread.join(timeout=5)
    _auto.update(thread=None, stop=None)


def auto_status() -> dict:
    config = settings()["auto"]
    return {"automatic": auto_on(), "running": bool(_auto["thread"] and _auto["thread"].is_alive()), "queues": config["queues"],
            "max_per_hour": config["max_per_hour"], "last_sweep": _auto["last"]}
