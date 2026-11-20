"""What the local model sees of an API client, what it may answer, and the guards on that answer (Phase 27).

The link AI (app/ai.py) calls these functions when the fused evidence is an API event. The rules stay the same as for
links: the model sees signal names, fixed names and numbers only, never an address, path, body, token or response. Its
answer is forced into a schema that leaves out ALLOW and BLOCK, so it can only choose between an alert, a person and a
rate limit. A wrong or unsafe answer is replaced by the baseline decision.
"""
from app.ai import UNSAFE_REASON, AiError
from app.decision import Action, AttackType, RiskLevel
from app.fusion import FusedEvidence
from app.schemas import SEVERITY_RANK, Severity
from app.security_modules.registry import API_REGISTRY
from app.security_modules.utils import load_data
from app.signals import API_SIGNALS

MAX_CONTRIBUTORS = 3
ACTIONS = [Action.ALERT.value, Action.REVIEW.value, Action.QUARANTINE.value]
ATTACK_TYPES = [AttackType.NONE.value, AttackType.API_ATTACK.value, AttackType.UNKNOWN.value]
FEATURES = ("request_risk", "behaviour_risk", "auth_risk", "response_risk", "correlation_risk")

VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "reason": {"type": "string"},
        "risk": {"type": "string", "enum": [item.value for item in RiskLevel]},
        "attack_type": {"type": "string", "enum": ATTACK_TYPES},
        "recommended_action": {"type": "string", "enum": ACTIONS},
        "confidence": {"type": "number"},
        "requires_more_analysis": {"type": "boolean"},
        "cited_evidence": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["reason", "risk", "attack_type", "recommended_action", "confidence", "requires_more_analysis", "cited_evidence"],
    "additionalProperties": False,
}


def _number(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return round(float(value), 3)


def build_input(fused: FusedEvidence) -> tuple[dict, dict[str, str]]:
    """Return (what the model sees, short id -> real evidence id) for an API client."""
    config = load_data("apisec.json")
    known_correlations = {rule["id"] for rule in load_data("api_correlation.json")["rules"]}
    ids: dict[str, str] = {}
    signals = []
    for ref in fused.evidence:
        if ref.signal not in API_SIGNALS or not ref.evidence_id or ref.direction.value == "neutral":
            continue
        short = f"e{len(ids) + 1}"
        ids[short] = ref.evidence_id
        signals.append({
            "id": short, "signal": ref.signal, "direction": ref.direction.value, "severity": ref.severity.value,
            "confidence": round(ref.confidence, 2),
        })
    owasp = []
    for signal in fused.risk_signals:
        for item in config["tags"].get(signal, {}).get("owasp", []):
            if item in config["owasp_names"] and item not in owasp:
                owasp.append(item)
    requests = fused.features.get("requests")
    visible = {
        "scores": {"combined_risk": _number(fused.scores.combined_risk), "data_uncertainty": _number(fused.scores.data_uncertainty)},
        "features": {
            **{name: _number(fused.features.get(name)) for name in FEATURES},
            "requests_in_window": requests if isinstance(requests, int) and not isinstance(requests, bool) else None,
            "allowlisted": fused.features.get("allowlisted") is True,
            "known_bad_source": fused.features.get("known_bad_source") is True,
        },
        "signals": signals,
        "owasp": owasp,
        "correlations": [item.id for item in fused.correlations if item.id in known_correlations],
        "top_contributors": [
            {"signal": item.signal, "delta": _number(item.delta)} for item in fused.contributions if item.signal in API_SIGNALS
        ][:MAX_CONTRIBUTORS],
        "missing_checks": [name for name in fused.coverage.missing if name in API_REGISTRY],
        "failed_checks": [name for name in fused.coverage.failed if name in API_REGISTRY],
    }
    return visible, ids


def check_guards(verdict, fused: FusedEvidence, ids: dict[str, str], config: dict) -> None:
    """The safety checks for an API answer. The schema already leaves out ALLOW and BLOCK; a client that ignores the
    schema (or a model that is not Ollama) is caught here."""
    if any(cited not in ids for cited in verdict.cited_evidence):
        raise AiError("guard_unknown_evidence")
    if verdict.recommended_action.value not in ACTIONS:
        raise AiError("guard_api_action")
    if verdict.attack_type.value not in ATTACK_TYPES:
        raise AiError("guard_api_attack_type")
    if verdict.recommended_action.value not in config["consistency"][verdict.risk.value]:
        raise AiError("guard_inconsistent")
    if fused.features.get("known_bad_source") is True:
        raise AiError("guard_known_malicious")  # a blocklisted client is blocked by the rules, never by a model
    if SEVERITY_RANK[fused.max_severity] >= SEVERITY_RANK[Severity.CRITICAL] and verdict.recommended_action != Action.QUARANTINE:
        raise AiError("guard_critical_lowered")
    if "://" in verdict.reason or UNSAFE_REASON.search(verdict.reason):
        raise AiError("guard_unsafe_reason")
