"""AI advice for an item waiting for a person (Phase 28c): the AI prepares, the analyst decides.

When an analyst asks (the "Ask the AI" button in the console, or POST /advice/{record_ref}), the local model reads the stored
record of the event behind a waiting item and answers three things: is it an attack, what would it do, and what should the
analyst check. The answer is shown next to the item and written to the audit log. It never changes the decision, never
approves or rejects, and is only made when someone asks, so it costs nothing while nobody looks.

What the model sees is built from the privacy export already stored for the event (Phase 10): signal names, severities,
scores, rule and correlation ids, and for a link the brand, the imitation technique, the domain's age class and ending. No
address, link, host, path, token or message text exists in that record, so none can reach the prompt.

The answer is checked like the deciding AI's (Phase 7): a schema, known evidence ids only, an action that fits the verdict,
and text without addresses, links, markup or hidden characters. A broken answer is retried once; after that the item shows
that no advice could be made, and the analyst decides without it, as before.
"""
import json
import time

from app import ai
from app.ai import UNSAFE_REASON, AiError
from app.audit import get_store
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
    config = {**ai.settings(), **(config or {})}
    view, ids = view_of(export)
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
