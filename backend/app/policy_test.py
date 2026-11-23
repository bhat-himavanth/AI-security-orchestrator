"""Offline tests for the policy engine, the governed pipeline and the governed evaluation.

    docker compose exec api python -m app.policy_test
"""
import copy
import itertools
import json
import os
import sys

from app.adaptive import reset_stats
from app.adaptive_test import FakeAi, event, fused_for
from app.decision import Action, AttackType, Decision, RiskLevel
from app.evaluate import evaluate, governed_decider, load_rows
from app.policy import (PolicyMode, analyze_governed, decide_governed, evaluate_policy, govern, policy_summary,
                        reset_state, stats_report, validate_policy)
from app.security_modules.utils import load_data

passed = failed = 0


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


RISK = {"ALLOW": "LOW", "ALERT": "LOW", "REVIEW": "MEDIUM", "QUARANTINE": "HIGH", "BLOCK": "CRITICAL"}


def decision(action: str, confidence: float = 0.9, by: str = "baseline_rules", rules=()) -> Decision:
    return Decision(
        decided_by=by, event_id="EVT-POLICY", risk=RiskLevel(RISK[action]), confidence=confidence,
        attack_type=AttackType.PHISHING, reason="test decision", requires_more_analysis=False,
        recommended_action=Action(action), rules_fired=list(rules),
    )


CERTAIN = decision("BLOCK", 0.99, "baseline_rules", ["known_malicious"])


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def main() -> int:
    os.environ["INTEL_ENABLED"] = "false"  # tests must not depend on downloaded feed data
    config = load_data("policy.json")

    print("--- the policy file")
    validate_policy(config)
    check("the shipped policy file is valid", True)

    def broken(change) -> bool:
        bad = copy.deepcopy(config)
        change(bad)
        try:
            validate_policy(bad)
        except (ValueError, KeyError):
            return True
        return False

    check("an unknown mode is rejected", broken(lambda c: c.update(mode="turbo")))
    check("a policy that misses an action is rejected", broken(lambda c: c["actions"].pop("BLOCK")))
    check("action facts must be true or false", broken(lambda c: c["actions"]["BLOCK"].update(reversible="no")))
    check("a missing mode is rejected", broken(lambda c: c["modes"].pop("auto")))
    check("an unknown action in a mode is rejected", broken(lambda c: c["modes"]["auto"]["automatic"].append("DELETE")))
    check("a circuit breaker limit of zero is rejected", broken(lambda c: c["circuit_breaker"].update(max_disruptive_per_window=0)))
    check("a duplicate rule id is rejected", broken(lambda c: c["rules"][1].update(id=c["rules"][0]["id"])))
    check("a rule that does nothing is rejected", broken(lambda c: c["rules"].append({"id": "idle", "when": {}, "why": "x"})))
    check("a rule with an unknown key is rejected", broken(lambda c: c["rules"][0].update(colour="red")))
    check("an unknown operator is rejected", broken(lambda c: c["rules"][0]["when"].update({"decision.confidence": {"near": 1}})))
    check("an unknown set_action is rejected", broken(lambda c: c["rules"][0].update(set_action="DELETE")))
    check("an unknown queue is rejected", broken(lambda c: c["rules"][1].update(queue="inbox")))
    check("a bad operator in certain_when is rejected", broken(lambda c: c.update(certain_when={"baseline.rules_fired": {"near": 1}})))

    print("--- the rules")
    reset_state()
    ai_block = evaluate_policy(decision("BLOCK", 0.9, "local_ai"))
    check("the AI alone cannot BLOCK: it becomes QUARANTINE, and since Phase 28c it waits for approval",
          ai_block.final_action == Action.QUARANTINE and ai_block.changed and ai_block.rules_fired == ["ai_cannot_block_alone", "ai_contain_needs_approval"]
          and ai_block.execution == "pending_approval" and ai_block.queue == "approval" and ai_block.reversible)
    certain = evaluate_policy(CERTAIN, CERTAIN)
    check("a BLOCK backed by a rule-based known threat stays BLOCK and runs automatically",
          certain.final_action == Action.BLOCK and not certain.changed and certain.execution == "automatic" and not certain.reversible)
    fallback_block = evaluate_policy(CERTAIN.model_copy(update={"decided_by": "baseline_fallback"}), CERTAIN)
    check("a rule-based BLOCK that arrived through the fallback is still allowed", fallback_block.final_action == Action.BLOCK)
    check("without a baseline an AI BLOCK has no rule-based support", evaluate_policy(decision("BLOCK", 0.9, "local_ai", ["known_malicious"]), None).final_action == Action.BLOCK)
    check("the AI's own claim is not evidence: a BLOCK whose baseline has no known threat is limited",
          evaluate_policy(decision("BLOCK", 0.9, "local_ai"), decision("QUARANTINE", 0.7)).final_action == Action.QUARANTINE)
    low = evaluate_policy(decision("QUARANTINE", 0.4))
    check("a low-confidence QUARANTINE goes to an analyst first (REVIEW)",
          low.final_action == Action.REVIEW and low.queue == "analyst_review" and low.rules_fired == ["low_confidence_disruptive"])
    check("confidence exactly 0.5 is not low", evaluate_policy(decision("QUARANTINE", 0.5)).final_action == Action.QUARANTINE)
    both = evaluate_policy(decision("BLOCK", 0.4, "local_ai"))
    check("rules combine in order: an unsure AI BLOCK is limited, then sent to an analyst",
          both.final_action == Action.REVIEW and both.rules_fired == ["ai_cannot_block_alone", "low_confidence_disruptive"])
    check("an unsure ALLOW is raised as an ALERT", evaluate_policy(decision("ALLOW", 0.3)).final_action == Action.ALERT)
    check("a confident ALLOW passes unchanged and silently",
          evaluate_policy(decision("ALLOW", 0.9)).final_action == Action.ALLOW and evaluate_policy(decision("ALLOW", 0.9)).queue == "none")
    check("ALERT and REVIEW pass unchanged",
          all(evaluate_policy(decision(a, 0.3)).final_action.value == a for a in ("ALERT", "REVIEW")))
    check("REVIEW always lands in the analyst queue", evaluate_policy(decision("REVIEW", 0.9)).queue == "analyst_review")
    degraded = evaluate_policy(decision("REVIEW", 0.6, "baseline_fallback"))
    check("a decision made while the AI was unavailable is flagged", degraded.degraded and degraded.notes == ["ai_unavailable_baseline_used"])
    check("a normal decision is not flagged", not evaluate_policy(decision("REVIEW", 0.6, "local_ai")).degraded)

    print("--- modes")
    for name, expected in (("advisory", "pending_approval"), ("semi_auto", "automatic"), ("auto", "automatic")):
        check(f"{name}: QUARANTINE is {expected}", evaluate_policy(decision("QUARANTINE", 0.8), policy_mode=name).execution == expected)
    for name, expected in (("advisory", "pending_approval"), ("semi_auto", "automatic"), ("auto", "automatic")):
        check(f"{name}: a rule-certain BLOCK is {expected}", evaluate_policy(CERTAIN, CERTAIN, policy_mode=name).execution == expected)
    uncertain_block = copy.deepcopy(config)
    uncertain_block["certain_when"] = {"baseline.rules_fired": {"contains": "never"}}
    check("semi_auto: a BLOCK without certainty would need approval (certainty is data-driven)",
          evaluate_policy(CERTAIN, CERTAIN, policy_mode="semi_auto", config=uncertain_block).execution == "pending_approval")
    check("auto: even without certainty a rule-backed BLOCK runs (the AI rule still applies)",
          evaluate_policy(CERTAIN, CERTAIN, policy_mode="auto", config=uncertain_block).execution == "automatic")
    pending = evaluate_policy(decision("QUARANTINE", 0.8), policy_mode="advisory")
    check("advisory: a pending action waits in the approval queue",
          pending.queue == "approval" and pending.final_action == Action.QUARANTINE and pending.policy_mode == PolicyMode.ADVISORY)
    check("advisory: ALERT, REVIEW and ALLOW still run", all(evaluate_policy(decision(a, 0.8), policy_mode="advisory").execution == "automatic" for a in ("ALLOW", "ALERT", "REVIEW")))
    try:
        evaluate_policy(decision("ALLOW"), policy_mode="turbo")
        unknown_mode = False
    except ValueError:
        unknown_mode = True
    check("an unknown policy mode is refused", unknown_mode)

    print("--- the circuit breaker")
    small = copy.deepcopy(config)
    small["circuit_breaker"].update(max_disruptive_per_window=3, window_seconds=60)
    clock = Clock()
    reset_state()
    runs = [evaluate_policy(decision("QUARANTINE", 0.8), config=small, clock=clock) for _ in range(4)]
    check("the first three automatic quarantines run, the fourth waits for approval",
          [run.execution for run in runs] == ["automatic"] * 3 + ["pending_approval"] and "circuit_breaker" in runs[3].rules_fired
          and runs[3].queue == "approval" and runs[3].final_action == Action.QUARANTINE)
    check("a waiting action does not use up a slot", stats_report()["breaker_in_window"] == 3)
    check("non-disruptive actions never trip the breaker", all(evaluate_policy(decision("ALERT", 0.8), config=small, clock=clock).execution == "automatic" for _ in range(5)))
    clock.now += 61
    check("after the window passes, automatic execution resumes", evaluate_policy(decision("QUARANTINE", 0.8), config=small, clock=clock).execution == "automatic")
    reset_state()
    for _ in range(5):
        evaluate_policy(decision("QUARANTINE", 0.8), policy_mode="advisory", config=small, clock=clock)
    check("actions that already wait for approval do not use the breaker", stats_report()["breaker_in_window"] == 0)
    check("the breaker counts as a statistic", (reset_state() or True) and stats_report()["breaker_tripped"] == 0)

    print("--- invariants over every combination (action, decider, rule support, confidence, mode)")
    reset_state()
    grid = list(itertools.product(
        ("ALLOW", "ALERT", "REVIEW", "QUARANTINE", "BLOCK"), ("baseline_rules", "local_ai", "baseline_fallback"),
        (False, True), (0.0, 0.3, 0.49, 0.5, 0.9, 1.0), ("advisory", "semi_auto", "auto")))
    results = []
    for action, by, supported, confidence, mode in grid:
        rules = ["known_malicious"] if supported else []
        d = decision(action, confidence, by, rules)
        results.append(((action, by, supported, confidence, mode), evaluate_policy(d, d, policy_mode=mode, clock=Clock())))
    check(f"{len(grid)} combinations were evaluated", len(results) == 540)
    check("I1: a final BLOCK always has rule-based certainty behind it",
          all(not (r.final_action == Action.BLOCK) or key[2] for key, r in results))
    check("I2: a confident rule-certain BLOCK always stays BLOCK",
          all(r.final_action == Action.BLOCK for key, r in results if key[0] == "BLOCK" and key[2] and key[3] >= 0.5))
    check("I3: a final ALLOW is always a confident ALLOW (nothing is silently allowed that was not)",
          all(not (r.final_action == Action.ALLOW) or (key[0] == "ALLOW" and key[3] >= 0.5) for key, r in results))
    check("I4: in advisory mode nothing disruptive runs without approval",
          all(r.execution == "pending_approval" for key, r in results if key[4] == "advisory" and r.disruptive))
    check("I5: a disruptive final action never comes from low confidence",
          all(not (r.disruptive and key[3] < 0.5) for key, r in results))
    check("I6: every reason is short and holds no URL", all(len(r.reason) <= 300 and "://" not in r.reason for _, r in results))
    again = [evaluate_policy(decision(k[0], k[3], k[1], ["known_malicious"] if k[2] else []), policy_mode=k[4], clock=Clock()).final_action for k, _ in results]
    check("I7: the same input always gives the same final action", again == [r.final_action for _, r in results])
    check("the changed flag is true exactly when the final action differs", all(r.changed == (r.final_action != r.recommended_action) for _, r in results))

    print("--- the governed pipeline")
    reset_state()
    reset_stats()
    ai = FakeAi()
    blocklisted = decide_governed(fused_for("blocklisted"), ai_client=ai)
    strong = decide_governed(fused_for("strong"), ai_client=ai)
    clean = decide_governed(fused_for("clean"), ai_client=ai)
    middle = decide_governed(fused_for("middle"), ai_client=ai)
    check("blocklisted: BLOCK, decided by the rules, runs automatically",
          blocklisted.policy.final_action == Action.BLOCK and blocklisted.policy.execution == "automatic" and blocklisted.outcome.route.route_id == "known_threat")
    check("strong evidence: QUARANTINE runs automatically (reversible)",
          strong.policy.final_action == Action.QUARANTINE and strong.policy.execution == "automatic" and strong.policy.reversible)
    check("clean: ALLOW, nothing queued", clean.policy.final_action == Action.ALLOW and clean.policy.queue == "none")
    check("middle event: the AI says REVIEW and an analyst gets it",
          middle.policy.final_action == Action.REVIEW and middle.policy.queue == "analyst_review" and middle.policy.decided_by == "local_ai")
    report = stats_report()
    check("statistics add up: 4 evaluated, none changed, none waiting",
          report["evaluated"] == 4 and report["changed"] == 0 and report["pending_approval"] == 0
          and report["by_final_action"] == {"BLOCK": 1, "QUARANTINE": 1, "ALLOW": 1, "REVIEW": 1})
    greedy = decide_governed(fused_for("middle"), ai_client=FakeAi(risk="CRITICAL", recommended_action="BLOCK", confidence=0.95))
    check("end to end: when the model asks for BLOCK on its own, the policy limits it to QUARANTINE",
          greedy.outcome.decision.recommended_action == Action.BLOCK and greedy.policy.final_action == Action.QUARANTINE
          and greedy.policy.changed and greedy.policy.rules_fired == ["ai_cannot_block_alone", "ai_contain_needs_approval"])
    down = decide_governed(fused_for("middle"), ai_client=FakeAi(fail="connection"))
    check("end to end: when the AI is down the baseline decision stands and is flagged", down.policy.degraded and down.policy.final_action == Action.REVIEW)
    reset_state()
    for name in ("blocklisted", "strong", "clean", "middle"):
        decide_governed(fused_for(name), policy_mode="advisory", ai_client=FakeAi())
    check("advisory over the four events: BLOCK and QUARANTINE wait, ALLOW and REVIEW run", stats_report()["pending_approval"] == 2)
    results, fused, governed = analyze_governed(event("strong"), ai_client=FakeAi())
    check("analyze_governed returns the module results, the fused object and the governed outcome",
          len(results) == 4 and fused.event_id == "EVT-strong" and governed.policy.final_action == Action.QUARANTINE)
    check("no URL appears anywhere in a governed outcome",
          "://" not in json.dumps([item.model_dump(mode="json") for item in (blocklisted, strong, clean, middle, greedy)]))
    check("the policy summary lists the rules and the modes",
          policy_summary()["rules"] == [rule["id"] for rule in config["rules"]] and policy_summary()["modes"] == ["advisory", "semi_auto", "auto"])
    check("govern() on an existing outcome gives the same answer as decide_governed",
          govern(middle.outcome).policy.final_action == middle.policy.final_action)

    print("--- governed evaluation over the 16 sample events")
    rows = load_rows("app/data/eval/sample_events.jsonl")
    reset_state()
    reset_stats()
    semi = evaluate(rows, governed_decider("adaptive", "semi_auto", FakeAi()))
    check("semi_auto: detection is unchanged (7 of 8 phishing events blocked) and nothing waits for approval",
          semi["blocking"]["tp"] == 7 and semi["blocking"]["fp"] == 0 and stats_report()["pending_approval"] == 0)
    reset_state()
    reset_stats()
    advisory = evaluate(rows, governed_decider("adaptive", "advisory", FakeAi()))
    check("advisory: the same decisions, with the 7 QUARANTINE and BLOCK events waiting for approval",
          advisory["blocking"]["tp"] == 7 and stats_report()["pending_approval"] == 7 and stats_report()["pending_approval_rate"] == 0.438)

    print(f"\nPassed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    from app.assurance import routing_mode
    with routing_mode("adaptive"):  # these tests are about the adaptive router, whatever mode is installed
        sys.exit(main())
