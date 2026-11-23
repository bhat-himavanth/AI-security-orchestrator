"""Baseline decision engine: ordered, readable rules that turn a fused evidence object into a recommendation.

The rules live in data/rules.json. The first rule whose conditions all hold decides.
This is a recommendation only: the policy engine (Phase 9) turns it into a final action.
The same Decision shape will be produced by the AI in Phase 7, so the two can be compared directly.
"""
import operator
from contextlib import contextmanager
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.fusion import FusedEvidence
from app.schemas import SEVERITY_RANK, Direction
from app.security_modules.utils import load_data

DECISION_VERSION = "1.0"
MAX_SUPPORTING = 5


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Action(str, Enum):
    ALLOW = "ALLOW"
    ALERT = "ALERT"
    REVIEW = "REVIEW"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"


class AttackType(str, Enum):
    NONE = "NONE"
    PHISHING = "PHISHING"
    KNOWN_THREAT = "KNOWN_THREAT"
    UNKNOWN = "UNKNOWN"
    API_ATTACK = "API_ATTACK"  # Phase 25: set by the API rules only; the link AI is never offered it


LINK_ATTACK_TYPES = [item.value for item in AttackType if item != AttackType.API_ATTACK]
RULE_FILES = {"url": "rules.json", "api": "api_rules.json"}
_rules_override: dict[str, dict] = {}  # domain -> rules, for an experiment in this process only (evaluate.py --alert-cutoff)


@contextmanager
def rules_override(domain: str, rules: dict):
    """Use these rules for one domain inside the block, instead of the rule file. Live traffic never calls this."""
    validate_rules(rules)
    _rules_override[domain] = rules
    try:
        yield
    finally:
        _rules_override.pop(domain, None)


class Decision(BaseModel):
    decision_version: str = DECISION_VERSION
    decided_by: str
    event_id: str
    risk: RiskLevel
    confidence: float = Field(ge=0.0, le=1.0)
    attack_type: AttackType
    reason: str
    requires_more_analysis: bool
    recommended_action: Action
    rules_fired: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)

    @field_validator("reason")
    @classmethod
    def reason_is_short_and_safe(cls, value):
        if "://" in value or len(value) > 300:
            raise ValueError("reason may not hold URLs or long text")
        return value


OPERATORS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
    "in": lambda value, expected: value in expected,
    "contains": lambda value, expected: expected in value,
}


def lookup(data: dict, path: str) -> Any:
    """Read a dotted path such as 'scores.combined_risk'. Returns None when it does not exist."""
    value = data
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return None
        value = value[key]
    return value


def holds(value: Any, test: str, expected: Any) -> bool:
    try:
        return bool(OPERATORS[test](value, expected))
    except TypeError:  # a missing value never satisfies a comparison
        return False


def matches(conditions: dict, data: dict) -> bool:
    return all(
        holds(lookup(data, path), test, expected)
        for path, tests in conditions.items()
        for test, expected in tests.items()
    )


def validate_rules(rules: dict) -> None:
    """Fail loudly on a broken rule file instead of deciding wrongly."""
    listed = rules["rules"]
    if not listed or listed[-1]["when"] != {}:
        raise ValueError("the last rule must have an empty 'when' so every event gets a decision")
    seen = set()
    for rule in listed:
        if rule["id"] in seen:
            raise ValueError(f"duplicate rule id '{rule['id']}'")
        seen.add(rule["id"])
        for tests in rule["when"].values():
            for name in tests:
                if name not in OPERATORS:
                    raise ValueError(f"rule '{rule['id']}': unknown operator '{name}'")
        RiskLevel(rule["risk"])
        Action(rule["action"])
        AttackType(rule["attack_type"])
        if not 0.0 <= rule["confidence"] <= 1.0:
            raise ValueError(f"rule '{rule['id']}': confidence must be between 0 and 1")
        if rule.get("more_analysis", False) not in (True, False, "if_uncertain"):
            raise ValueError(f"rule '{rule['id']}': more_analysis must be true, false or 'if_uncertain'")


def decide_baseline(fused: FusedEvidence, rules: dict | None = None) -> Decision:
    rules = rules or _rules_override.get(fused.domain) or load_data(RULE_FILES[fused.domain])
    validate_rules(rules)

    data = fused.model_dump(mode="json")
    rule = next(candidate for candidate in rules["rules"] if matches(candidate["when"], data))

    uncertainty = fused.scores.data_uncertainty
    confidence = rule["confidence"]
    if rule.get("penalize", True):
        confidence *= 1 - rules["uncertainty_penalty"] * uncertainty

    more_analysis = rule.get("more_analysis", False)
    if more_analysis == "if_uncertain":
        more_analysis = uncertainty >= rules["escalation_uncertainty"]

    risky = [ref for ref in fused.evidence if ref.direction == Direction.RISK]
    risky.sort(key=lambda ref: (-SEVERITY_RANK[ref.severity], -ref.confidence, ref.evidence_id or ""))

    top_signals = ", ".join(fused.risk_signals[:3]) or "none"
    reason = (
        f"{rule['why']} Combined risk {fused.scores.combined_risk:.2f}, "
        f"data uncertainty {uncertainty:.2f}; top risk signals: {top_signals}."
    )

    return Decision(
        decided_by="baseline_rules",
        event_id=fused.event_id,
        risk=RiskLevel(rule["risk"]),
        confidence=round(confidence, 2),
        attack_type=AttackType(rule["attack_type"]),
        reason=reason,
        requires_more_analysis=bool(more_analysis),
        recommended_action=Action(rule["action"]),
        rules_fired=[rule["id"]],
        supporting_evidence=[ref.evidence_id for ref in risky[:MAX_SUPPORTING] if ref.evidence_id],
    )
