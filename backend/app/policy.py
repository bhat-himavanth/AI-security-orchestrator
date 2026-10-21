"""Policy engine: turns a recommendation into a decision about what may actually happen.

The rules and the AI only recommend. This policy checks every recommendation against explicit,
readable rules (data/policy.json) and decides two separate things:

  final_action  what is decided (the recommendation, possibly limited or softened by a rule)
  execution     "automatic" or "pending_approval" (may it run without a person?)

Principles (all enforced in code and tested):
  * The AI alone may never BLOCK. BLOCK needs rule-based certainty; otherwise it becomes QUARANTINE.
  * A disruptive action with low confidence goes to a person first (REVIEW).
  * An unsure ALLOW is never silent (ALERT).
  * Hard-to-undo actions need approval unless the rules are certain (mode semi_auto).
  * A circuit breaker stops runaway automatic quarantines: after too many in a window, the rest wait for approval.

Executing the actions and storing the approval queue come later (audit database, Phase 11).
"""
import threading
import time
from collections import deque
from enum import Enum

from pydantic import BaseModel, Field, field_validator

from app.adaptive import AdaptiveOutcome, Route, analyze_adaptive, decide_adaptive
from app.decision import OPERATORS, Action, Decision, matches
from app.fusion import FusedEvidence
from app.schemas import ModuleResult, SecurityEvent
from app.security_modules.utils import load_data

POLICY_VERSION = "1.0"
QUEUES = ("analyst_review", "approval")
RULE_KEYS = {"id", "when", "unless", "set_action", "queue", "require_approval", "note", "why"}
EFFECT_KEYS = {"set_action", "queue", "require_approval", "note"}


class PolicyMode(str, Enum):
    ADVISORY = "advisory"    # nothing disruptive runs without approval
    SEMI_AUTO = "semi_auto"  # reversible actions run; hard-to-undo ones need certainty or approval
    AUTO = "auto"            # everything runs, the AI-cannot-block rule and the circuit breaker still apply


class PolicyDecision(BaseModel):
    policy_version: str = POLICY_VERSION
    event_id: str
    policy_mode: PolicyMode
    recommended_action: Action
    final_action: Action
    changed: bool
    execution: str  # "automatic" or "pending_approval"
    queue: str      # "none", "analyst_review" or "approval"
    reversible: bool
    disruptive: bool
    decided_by: str
    degraded: bool
    rules_fired: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    reason: str

    @field_validator("reason")
    @classmethod
    def reason_is_short_and_safe(cls, value):
        if "://" in value or len(value) > 300:
            raise ValueError("reason may not hold URLs or long text")
        return value


class PolicyRequest(BaseModel):
    decision: Decision
    baseline: Decision | None = None
    route: Route | None = None


class GovernedOutcome(BaseModel):
    policy: PolicyDecision
    outcome: AdaptiveOutcome


_lock = threading.Lock()
_breaker: deque[float] = deque()


def _empty_stats() -> dict:
    return {"evaluated": 0, "changed": 0, "pending_approval": 0, "breaker_tripped": 0,
            "by_final_action": {}, "by_rule": {}}


STATS = _empty_stats()


def reset_state() -> None:
    """Clear the counters and the circuit breaker."""
    with _lock:
        STATS.clear()
        STATS.update(_empty_stats())
        _breaker.clear()


def stats_report() -> dict:
    with _lock:
        report = {**STATS, "by_final_action": dict(STATS["by_final_action"]), "by_rule": dict(STATS["by_rule"])}
        report["breaker_in_window"] = len(_breaker)
    report["breaker_limit"] = load_data("policy.json")["circuit_breaker"]["max_disruptive_per_window"]
    report["pending_approval_rate"] = round(report["pending_approval"] / report["evaluated"], 3) if report["evaluated"] else None
    return report


def validate_policy(config: dict) -> None:
    """Fail loudly on a broken policy file instead of governing wrongly."""
    PolicyMode(config["mode"])
    actions = {action.value for action in Action}
    if set(config["actions"]) != actions:
        raise ValueError("the policy must describe every action: " + ", ".join(sorted(actions)))
    for name, facts in config["actions"].items():
        if set(facts) != {"reversible", "disruptive"} or not all(isinstance(v, bool) for v in facts.values()):
            raise ValueError(f"action '{name}' needs boolean 'reversible' and 'disruptive'")
    if set(config["modes"]) != {mode.value for mode in PolicyMode}:
        raise ValueError("the policy must define every mode")
    for name, mode in config["modes"].items():
        for key in ("automatic", "automatic_if_certain"):
            unknown = set(mode.get(key, [])) - actions
            if unknown:
                raise ValueError(f"mode '{name}': unknown actions {sorted(unknown)}")
    limit = config["circuit_breaker"]
    for key in ("max_disruptive_per_window", "window_seconds"):
        if not isinstance(limit[key], (int, float)) or limit[key] <= 0:
            raise ValueError(f"circuit_breaker.{key} must be a positive number")
    _check_conditions(config["certain_when"], "certain_when")
    seen = set()
    for rule in config["rules"]:
        name = rule.get("id", "?")
        if name in seen:
            raise ValueError(f"duplicate policy rule id '{name}'")
        seen.add(name)
        if set(rule) - RULE_KEYS or "why" not in rule or "when" not in rule:
            raise ValueError(f"policy rule '{name}' has missing or unknown keys")
        if not set(rule) & EFFECT_KEYS:
            raise ValueError(f"policy rule '{name}' does nothing")
        _check_conditions(rule["when"], name)
        _check_conditions(rule.get("unless", {}), name)
        if "set_action" in rule:
            Action(rule["set_action"])
        if rule.get("queue", "analyst_review") not in QUEUES:
            raise ValueError(f"policy rule '{name}': queue must be one of {QUEUES}")


def _check_conditions(conditions: dict, where: str) -> None:
    for tests in conditions.values():
        for name in tests:
            if name not in OPERATORS:
                raise ValueError(f"{where}: unknown operator '{name}'")


def _breaker_allows(config: dict, now: float) -> bool:
    limit = config["circuit_breaker"]
    with _lock:
        while _breaker and now - _breaker[0] >= limit["window_seconds"]:
            _breaker.popleft()
        if len(_breaker) >= limit["max_disruptive_per_window"]:
            return False
        _breaker.append(now)
        return True


def evaluate_policy(
    decision: Decision,
    baseline: Decision | None = None,
    route: Route | None = None,
    policy_mode=None,
    config: dict | None = None,
    clock=time.monotonic,
) -> PolicyDecision:
    config = config or load_data("policy.json")
    validate_policy(config)
    mode = PolicyMode(policy_mode or config["mode"])
    baseline = baseline or decision

    recommended = decision.recommended_action
    state = {"action": recommended.value, "approval": False, "queue": None, "notes": [], "fired": [], "why": []}
    decision_data = decision.model_dump(mode="json")
    baseline_data = baseline.model_dump(mode="json")
    route_data = route.model_dump(mode="json") if route else {}

    def context() -> dict:
        return {"decision": {**decision_data, "recommended_action": state["action"]}, "baseline": baseline_data, "route": route_data}

    for rule in config["rules"]:
        if not matches(rule["when"], context()) or (rule.get("unless") and matches(rule["unless"], context())):
            continue
        state["fired"].append(rule["id"])
        state["why"].append(rule["why"])
        if "set_action" in rule:
            state["action"] = rule["set_action"]
        if "queue" in rule:
            state["queue"] = rule["queue"]
        if rule.get("require_approval"):
            state["approval"] = True
        if "note" in rule:
            state["notes"].append(rule["note"])

    final = Action(state["action"])
    facts = config["actions"][final.value]
    certain = matches(config["certain_when"], context())
    allowed = config["modes"][mode.value]
    automatic = final.value in allowed["automatic"] or (certain and final.value in allowed.get("automatic_if_certain", []))
    approval = state["approval"] or not automatic

    tripped = False
    if facts["disruptive"] and not approval and not _breaker_allows(config, clock()):
        approval, tripped = True, True
        state["fired"].append("circuit_breaker")
        state["why"].append(config["circuit_breaker"]["why"])

    if approval:
        queue = "analyst_review" if state["queue"] == "analyst_review" else "approval"
    else:
        queue = state["queue"] or ("analyst_review" if final == Action.REVIEW else "none")

    execution = "pending_approval" if approval else "automatic"
    summary = f"Recommended {recommended.value}, final {final.value}, {'needs approval' if approval else 'runs automatically'}."
    reason = " ".join([summary, *state["why"]])[:300]

    result = PolicyDecision(
        event_id=decision.event_id, policy_mode=mode, recommended_action=recommended, final_action=final,
        changed=final != recommended, execution=execution, queue=queue,
        reversible=facts["reversible"], disruptive=facts["disruptive"], decided_by=decision.decided_by,
        degraded=decision.decided_by == "baseline_fallback", rules_fired=state["fired"], notes=state["notes"], reason=reason,
    )
    with _lock:
        STATS["evaluated"] += 1
        STATS["changed"] += result.changed
        STATS["pending_approval"] += approval
        STATS["breaker_tripped"] += tripped
        STATS["by_final_action"][final.value] = STATS["by_final_action"].get(final.value, 0) + 1
        for rule_id in state["fired"]:
            STATS["by_rule"][rule_id] = STATS["by_rule"].get(rule_id, 0) + 1
    return result


def govern(outcome: AdaptiveOutcome, policy_mode=None, config: dict | None = None, clock=time.monotonic) -> GovernedOutcome:
    policy = evaluate_policy(outcome.decision, outcome.baseline, outcome.route, policy_mode, config, clock)
    return GovernedOutcome(policy=policy, outcome=outcome)


def decide_governed(fused: FusedEvidence, mode=None, policy_mode=None, ai_client=None) -> GovernedOutcome:
    """Route a fused event (Phase 8), then apply the policy."""
    return govern(decide_adaptive(fused, mode, ai_client=ai_client), policy_mode)


def analyze_governed(event: SecurityEvent, mode=None, policy_mode=None, ai_client=None) -> tuple[list[ModuleResult], FusedEvidence, GovernedOutcome]:
    results, fused, outcome = analyze_adaptive(event, mode, ai_client=ai_client)
    return results, fused, govern(outcome, policy_mode)


def policy_summary() -> dict:
    config = load_data("policy.json")
    return {
        "policy_version": config["version"], "mode": config["mode"], "modes": list(config["modes"]),
        "rules": [rule["id"] for rule in config["rules"]], "circuit_breaker": config["circuit_breaker"],
        "actions": config["actions"],
    }

