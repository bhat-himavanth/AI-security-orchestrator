"""Local AI reasoning: ask a small Ollama model for the same Decision the baseline rules produce.

The model never sees raw content. It receives only a compact view of the fused evidence in which every
string comes from a fixed vocabulary (signal names, enums) and every other value is a number. Its answer is
forced into a JSON schema, validated, checked against safety guards, and replaced by the baseline decision
if anything is wrong. The result is still only a recommendation: the policy engine (Phase 9) acts.
"""
import http.client
import json
import os
import re
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.decision import LINK_ATTACK_TYPES, Action, AttackType, Decision, RiskLevel, decide_baseline
from app.fusion import FusedEvidence
from app.intel.paths import DATA_DIR
from app.security_modules.registry import REGISTRY
from app.security_modules.utils import load_data
from app.signals import SIGNALS

REPUTATIONS = {"known_malicious", "suspicious", "known_safe", "popular", "unknown", "unavailable"}
TECHNIQUES = {"brand name in unrelated domain", "character substitution", "similar spelling"}
# A reason is shown to people and written to logs. It may not carry an address, markup, a link, or hidden characters.
UNSAFE_REASON = re.compile(
    r"[\x00-\x1f\x7f<>`]|\]\(|[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
    r"|[\w.+-]+@[\w-]+\.[\w.-]+|\b(?:\d{1,3}\.){3}\d{1,3}\b"
)
MAX_CONTRIBUTORS = 3  # how many top contributing signals the model sees
RETRYABLE = ("invalid_", "guard_", "empty_")  # only problems with the answer are retried, never connection problems

STATS = {"calls": 0, "ok": 0, "fallbacks": 0, "retries": 0, "total_ms": 0.0, "prompt_tokens": 0, "output_tokens": 0}
_stats_lock = threading.Lock()


class AiError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class AiVerdict(BaseModel):
    """What the model must answer. Anything else is rejected."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1)
    risk: RiskLevel
    attack_type: AttackType
    recommended_action: Action
    confidence: float = Field(ge=0.0, le=1.0)
    requires_more_analysis: bool
    cited_evidence: list[str]


class AiMeta(BaseModel):
    status: str  # "ok" or "fallback"
    model: str
    prompt_version: str
    attempts: int
    latency_ms: float
    prompt_tokens: int | None
    output_tokens: int | None
    failures: list[str]


class AiOutcome(BaseModel):
    decision: Decision
    baseline: Decision
    ai: AiMeta
    agrees: bool


VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "reason": {"type": "string"},
        "risk": {"type": "string", "enum": [item.value for item in RiskLevel]},
        "attack_type": {"type": "string", "enum": LINK_ATTACK_TYPES},
        "recommended_action": {"type": "string", "enum": [item.value for item in Action]},
        "confidence": {"type": "number"},
        "requires_more_analysis": {"type": "boolean"},
        "cited_evidence": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["reason", "risk", "attack_type", "recommended_action", "confidence", "requires_more_analysis", "cited_evidence"],
    "additionalProperties": False,
}


def settings() -> dict:
    config = load_data("ai.json")
    config["base_url"] = (os.getenv("OLLAMA_URL") or config["base_url"]).rstrip("/")
    config["model"] = os.getenv("OLLAMA_MODEL") or config["model"]
    return config


def load_prompt(version: str) -> str:
    return (DATA_DIR / "prompts" / f"{version}.txt").read_text(encoding="utf-8").strip()


def _number(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return round(float(value), 3)


def build_input(fused: FusedEvidence) -> tuple[dict, dict[str, str]]:
    """Return (what the model sees, short id -> real evidence id).

    Only fixed vocabularies and numbers go in. Event ids, domains and any other free text stay out, so
    nothing an attacker controls can reach the prompt. API clients have their own view (app/apisec/reasoning.py).
    """
    if fused.domain == "api":
        from app.apisec import reasoning
        return reasoning.build_input(fused)
    features = fused.features
    reputation = features.get("reputation")
    technique = features.get("impersonation_technique")
    age = features.get("domain_age_days")
    visible_features = {
        "reputation": reputation if reputation in REPUTATIONS else "unavailable",
        "domain_age_days": age if isinstance(age, int) and not isinstance(age, bool) else None,
        "suspicious_tld": features.get("suspicious_tld") is True,
        "impersonates_known_brand": features.get("impersonated_brand") is not None,
        "impersonation_technique": technique if technique in TECHNIQUES else None,
        "impersonation_similarity": _number(features.get("impersonation_similarity")),
        "threat_feeds_stale": features.get("threat_feeds_stale") is True,
        "url_risk": _number(features.get("url_risk")),
        "domain_risk": _number(features.get("domain_risk")),
        "impersonation_risk": _number(features.get("impersonation_risk")),
        "reputation_risk": _number(features.get("reputation_risk")),
        "correlation_risk": _number(features.get("correlation_risk")),
    }
    known_rules = {rule["id"] for rule in load_data("correlation.json")["rules"]}

    ids: dict[str, str] = {}
    signals = []
    for ref in fused.evidence:
        if ref.signal not in SIGNALS or not ref.evidence_id:
            continue
        short = f"e{len(ids) + 1}"
        ids[short] = ref.evidence_id
        signals.append({
            "id": short, "signal": ref.signal, "direction": ref.direction.value,
            "severity": ref.severity.value, "confidence": round(ref.confidence, 2),
        })

    visible = {
        "scores": {
            "combined_risk": _number(fused.scores.combined_risk),
            "data_uncertainty": _number(fused.scores.data_uncertainty),
        },
        "features": visible_features,
        "signals": signals,
        "conflicts": [
            {"benign": item.benign, "risk": item.risk}
            for item in fused.conflicts if item.benign in SIGNALS and item.risk in SIGNALS
        ],
        "correlations": [item.id for item in fused.correlations if item.id in known_rules],
        "top_contributors": [
            {"signal": item.signal, "delta": _number(item.delta)}
            for item in fused.contributions if item.signal in SIGNALS
        ][:MAX_CONTRIBUTORS],
        "missing_checks": [name for name in fused.coverage.missing if name in REGISTRY],
        "failed_checks": [name for name in fused.coverage.failed if name in REGISTRY],
    }
    return visible, ids


def _request(config: dict, path: str, body: dict | None = None, timeout: float | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = Request(
        config["base_url"] + path, data=data,
        headers={"Content-Type": "application/json"}, method="POST" if body is not None else "GET",
    )
    try:
        with urlopen(request, timeout=timeout or config["timeout_seconds"]) as response:
            return json.load(response)
    except HTTPError as error:
        raise AiError("model_not_found" if error.code == 404 else f"http_{error.code}") from None
    except TimeoutError:
        raise AiError("timeout") from None
    except URLError as error:
        raise AiError("timeout" if isinstance(error.reason, TimeoutError) else "unreachable") from None
    except (OSError, ValueError, http.client.HTTPException):
        raise AiError("bad_response") from None


def ollama_chat(config: dict, messages: list[dict], schema: dict) -> tuple[str, dict]:
    payload = _request(config, "/api/chat", {
        "model": config["model"],
        "messages": messages,
        "stream": False,
        "format": schema,
        "keep_alive": config["keep_alive"],
        "options": config["options"],
    })
    message = payload.get("message") if isinstance(payload, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str) or not content.strip():
        raise AiError("empty_response")
    return content, {"prompt_tokens": payload.get("prompt_eval_count"), "output_tokens": payload.get("eval_count")}


def parse_verdict(content: str) -> AiVerdict:
    text = content.strip()
    if text.startswith("```"):  # tolerate a code fence around the JSON
        text = text.strip("`").removeprefix("json").strip()
    try:
        data = json.loads(text)
    except ValueError:
        raise AiError("invalid_json") from None
    try:
        return AiVerdict(**data)
    except (ValidationError, TypeError):
        raise AiError("invalid_schema") from None


def check_guards(verdict: AiVerdict, fused: FusedEvidence, ids: dict[str, str], config: dict) -> None:
    """Safety checks the model cannot talk its way around."""
    if fused.domain == "api":
        from app.apisec import reasoning
        return reasoning.check_guards(verdict, fused, ids, config)
    if any(cited not in ids for cited in verdict.cited_evidence):
        raise AiError("guard_unknown_evidence")
    if verdict.recommended_action.value not in config["consistency"][verdict.risk.value]:
        raise AiError("guard_inconsistent")
    if fused.features.get("reputation") == "known_malicious" and verdict.recommended_action != Action.BLOCK:
        raise AiError("guard_known_malicious")
    if "://" in verdict.reason or UNSAFE_REASON.search(verdict.reason):
        raise AiError("guard_unsafe_reason")


def verdict_to_decision(content: str, fused: FusedEvidence, ids: dict[str, str], config: dict) -> Decision:
    verdict = parse_verdict(content)
    check_guards(verdict, fused, ids, config)
    cited = list(dict.fromkeys(verdict.cited_evidence))[: config["max_cited"]]
    return Decision(
        decided_by="local_ai",
        event_id=fused.event_id,
        risk=verdict.risk,
        confidence=round(verdict.confidence, 2),
        attack_type=verdict.attack_type,
        reason=verdict.reason.strip()[: config["max_reason_chars"]],
        requires_more_analysis=verdict.requires_more_analysis,
        recommended_action=verdict.recommended_action,
        rules_fired=[],
        supporting_evidence=[ids[item] for item in cited],
    )


def fallback_decision(baseline: Decision, code: str) -> Decision:
    reason = f"AI unavailable ({code}); baseline rules used. {baseline.reason}"
    return baseline.model_copy(update={"decided_by": "baseline_fallback", "reason": reason[:300]})


def _add(total: int | None, extra) -> int | None:
    if isinstance(extra, int) and not isinstance(extra, bool):
        return (total or 0) + extra
    return total


def decide_ai(fused: FusedEvidence, client=ollama_chat, config: dict | None = None) -> AiOutcome:
    config = {**settings(), **(config or {})}
    schema = VERDICT_SCHEMA
    if fused.domain == "api":  # its own prompt and answer schema; the rest of the loop is shared
        from app.apisec import reasoning
        config["prompt_version"], schema = config["api_prompt_version"], reasoning.VERDICT_SCHEMA
    baseline = decide_baseline(fused)
    visible, ids = build_input(fused)
    messages = [
        {"role": "system", "content": load_prompt(config["prompt_version"])},
        {"role": "user", "content": "EVIDENCE:\n" + json.dumps(visible, separators=(",", ":"))},
    ]

    started = time.perf_counter()
    failures: list[str] = []
    prompt_tokens = output_tokens = None
    decision = None

    for _ in range(config["attempts"]):
        try:
            content, usage = client(config, messages, schema)
            prompt_tokens = _add(prompt_tokens, usage.get("prompt_tokens"))
            output_tokens = _add(output_tokens, usage.get("output_tokens"))
            decision = verdict_to_decision(content, fused, ids, config)
            break
        except AiError as error:
            failures.append(error.code)
            if not error.code.startswith(RETRYABLE):
                break

    latency_ms = round((time.perf_counter() - started) * 1000, 1)
    meta = AiMeta(
        status="ok" if decision else "fallback",
        model=config["model"],
        prompt_version=config["prompt_version"],
        attempts=len(failures) + (1 if decision else 0),
        latency_ms=latency_ms,
        prompt_tokens=prompt_tokens,
        output_tokens=output_tokens,
        failures=failures,
    )
    decision = decision or fallback_decision(baseline, failures[-1])

    with _stats_lock:
        STATS["calls"] += 1
        STATS["ok" if meta.status == "ok" else "fallbacks"] += 1
        STATS["retries"] += max(meta.attempts - 1, 0)
        STATS["total_ms"] += latency_ms
        STATS["prompt_tokens"] += prompt_tokens or 0
        STATS["output_tokens"] += output_tokens or 0

    return AiOutcome(decision=decision, baseline=baseline, ai=meta, agrees=decision.recommended_action == baseline.recommended_action)


def ai_status() -> dict:
    config = settings()
    info = {
        "model": config["model"], "base_url": config["base_url"], "prompt_version": config["prompt_version"],
        "api_prompt_version": config.get("api_prompt_version"), "options": config["options"], "keep_alive": config["keep_alive"],
        "reachable": False, "model_present": False, "installed": [], "loaded": [], "stats": dict(STATS),
    }
    try:
        installed = [item.get("name") for item in _request(config, "/api/tags", timeout=5).get("models", [])]
        info.update(reachable=True, installed=installed)
        info["model_present"] = config["model"] in installed or f"{config['model']}:latest" in installed
        info["loaded"] = [item.get("name") for item in _request(config, "/api/ps", timeout=5).get("models", [])]
    except AiError as error:
        info["error"] = error.code
    return info


def unload_model() -> None:
    """Ask Ollama to drop the model from memory right away."""
    config = settings()
    _request(config, "/api/generate", {"model": config["model"], "keep_alive": 0}, timeout=15)
