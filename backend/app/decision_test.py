"""Offline tests for the baseline decision engine and the evaluation harness.

    docker compose exec api python -m app.decision_test
"""
import copy
import os
import sys

from pydantic import ValidationError

from app.decision import Action, AttackType, Decision, RiskLevel, decide_baseline, holds, lookup, validate_rules
from app.evaluate import baseline_decider, confusion, evaluate, load_rows
from app.fusion import Coverage, EvidenceRef, FusedEvidence, Scores, fuse
from app.runner import run_modules
from app.schemas import Direction, SecurityEvent, Severity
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


def fused_stub(combined=0.0, uncertainty=0.0, reputation="unknown", evidence=None, risk_signals=None) -> FusedEvidence:
    return FusedEvidence(
        method="noisy_or", event_id="EVT-D",
        scores=Scores(combined_risk=combined, data_uncertainty=uncertainty),
        features={"reputation": reputation}, max_severity=Severity.INFO,
        risk_signals=risk_signals or [], benign_signals=[], gap_signals=[], conflicts=[],
        coverage=Coverage(expected=[], ok=[], failed=[], missing=[]), modules=[], evidence=evidence or [],
    )


def ref(number, signal, severity, confidence, direction=Direction.RISK) -> EvidenceRef:
    return EvidenceRef(evidence_id=f"EVT-D/m/{number}", module="m", signal=signal, finding=signal,
                       direction=direction, severity=severity, confidence=confidence)


def pipeline(url, age=None, event_id="EVT-P"):
    payload = {"url": url} if age is None else {"url": url, "domain_age_days": age}
    event = SecurityEvent(event_id=event_id, payload=payload)
    return decide_baseline(fuse(event_id, run_modules(event)))


def main() -> int:
    os.environ["INTEL_ENABLED"] = "false"  # tests must not depend on downloaded feed data
    rules = load_data("rules.json")

    print("--- rule file")
    validate_rules(rules)
    check("the shipped rule file is valid", True)

    print("--- decisions")
    d = decide_baseline(fused_stub(reputation="known_malicious", combined=0.2, uncertainty=0.4))
    check("a known-malicious reputation blocks, and its confidence is not reduced by uncertainty",
          d.recommended_action == Action.BLOCK and d.risk == RiskLevel.CRITICAL and d.confidence == 0.99
          and d.attack_type == AttackType.KNOWN_THREAT and not d.requires_more_analysis)
    d = decide_baseline(fused_stub(reputation="suspicious"))
    check("a host that serves known malware is quarantined", d.recommended_action == Action.QUARANTINE and d.risk == RiskLevel.HIGH)
    d = decide_baseline(fused_stub(combined=0.9))
    check("strong evidence with no uncertainty: quarantine, confidence 0.85, no extra analysis",
          d.recommended_action == Action.QUARANTINE and d.confidence == 0.85 and not d.requires_more_analysis
          and d.attack_type == AttackType.PHISHING)
    d = decide_baseline(fused_stub(combined=0.9, uncertainty=0.3))
    check("strong evidence with uncertainty: lower confidence and a request for more analysis",
          d.recommended_action == Action.QUARANTINE and d.confidence == 0.72 and d.requires_more_analysis)
    d = decide_baseline(fused_stub(combined=0.7))
    check("moderate evidence goes to review", d.recommended_action == Action.REVIEW and d.risk == RiskLevel.MEDIUM)
    d = decide_baseline(fused_stub(combined=0.4))
    check("weak evidence raises an alert", d.recommended_action == Action.ALERT and d.risk == RiskLevel.LOW)
    d = decide_baseline(fused_stub(combined=0.0, uncertainty=0.6))
    check("too little information is allowed, marked unknown, and flagged for more analysis",
          d.recommended_action == Action.ALLOW and d.attack_type == AttackType.UNKNOWN
          and d.requires_more_analysis and d.confidence == 0.21)
    d = decide_baseline(fused_stub())
    check("no risk found is allowed with confidence 0.9",
          d.recommended_action == Action.ALLOW and d.attack_type == AttackType.NONE and d.confidence == 0.9
          and not d.requires_more_analysis)

    print("--- boundaries and order")
    action = lambda combined: decide_baseline(fused_stub(combined=combined)).recommended_action
    check("0.85 is strong and 0.849 is moderate", action(0.85) == Action.QUARANTINE and action(0.849) == Action.REVIEW)
    check("0.6 is moderate and 0.599 is weak", action(0.6) == Action.REVIEW and action(0.599) == Action.ALERT)
    check("0.3 is weak and 0.299 is no risk", action(0.3) == Action.ALERT and action(0.299) == Action.ALLOW)
    check("the first matching rule wins", decide_baseline(fused_stub(reputation="known_malicious", combined=0.95)).rules_fired == ["known_malicious"])
    check("rules_fired names exactly the rule that decided", decide_baseline(fused_stub(combined=0.7)).rules_fired == ["moderate_evidence"])

    print("--- explanation")
    evidence = [
        ref(1, "url.not_https", Severity.MEDIUM, 0.6),
        ref(2, "brand.impersonation", Severity.HIGH, 0.95),
        ref(3, "domain.age_recent", Severity.HIGH, 0.91),
        ref(4, "domain.age_established", Severity.INFO, 0.8, Direction.BENIGN),
        ref(5, "url.credential_word", Severity.LOW, 0.5),
        ref(6, "url.punycode", Severity.MEDIUM, 0.7),
        ref(7, "url.long", Severity.MEDIUM, 0.6),
    ]
    d = decide_baseline(fused_stub(combined=0.9, evidence=evidence, risk_signals=["brand.impersonation", "domain.age_recent", "url.punycode", "url.long"]))
    check("supporting evidence lists the strongest risk items first and at most five",
          d.supporting_evidence[:2] == ["EVT-D/m/2", "EVT-D/m/3"] and len(d.supporting_evidence) == 5)
    check("benign evidence is never listed as support", "EVT-D/m/4" not in d.supporting_evidence)
    check("the reason names the top signals and the scores", "brand.impersonation" in d.reason and "0.90" in d.reason)
    check("the reason holds no URL and stays short", "://" not in d.reason and len(d.reason) <= 300)
    check("the same input gives the same decision", decide_baseline(fused_stub(combined=0.9)) == decide_baseline(fused_stub(combined=0.9)))

    print("--- rule engine")
    check("lookup reads dotted paths and returns None for a missing one", lookup({"a": {"b": 3}}, "a.b") == 3 and lookup({"a": 1}, "a.b") is None)
    check("comparison operators work", holds(5, "gte", 5) and holds(4, "lt", 5) and holds("x", "ne", "y") and holds("a", "in", ["a", "b"]) and holds(["a"], "contains", "a"))
    check("a missing value never satisfies a comparison", not holds(None, "gte", 0.5) and not holds(None, "contains", "a"))
    broken = copy.deepcopy(rules)
    broken["rules"][0]["when"] = {"scores.combined_risk": {"bigger": 1}}
    bad_cases = {
        "an unknown operator": broken,
        "a file without a catch-all last rule": {**rules, "rules": rules["rules"][:-1]},
        "a duplicate rule id": {**rules, "rules": [rules["rules"][0]] + rules["rules"]},
        "an invalid action": {**rules, "rules": [{**rules["rules"][0], "action": "DESTROY"}] + rules["rules"][1:]},
    }
    for name, candidate in bad_cases.items():
        try:
            validate_rules(candidate)
            check(f"{name} is rejected", False)
        except (ValueError, KeyError):
            check(f"{name} is rejected", True)
    strict = copy.deepcopy(rules)
    strict["rules"][3]["when"] = {"scores.combined_risk": {"gte": 0.5}}
    check("changing a threshold in the rule data changes the decision",
          decide_baseline(fused_stub(combined=0.55)).recommended_action == Action.ALERT
          and decide_baseline(fused_stub(combined=0.55), rules=strict).recommended_action == Action.REVIEW)

    print("--- decision model")
    base = dict(decided_by="x", event_id="E", risk=RiskLevel.LOW, confidence=0.5, attack_type=AttackType.NONE,
                reason="ok", requires_more_analysis=False, recommended_action=Action.ALLOW)

    def rejected(**changes) -> bool:
        try:
            Decision(**{**base, **changes})
        except ValidationError:
            return True
        return False

    check("a valid decision is accepted", not rejected())
    check("a reason with a URL is rejected", rejected(reason="see https://evil.example"))
    check("confidence above 1 is rejected", rejected(confidence=1.2))
    check("an unknown action is rejected", rejected(recommended_action="DESTROY"))

    print("--- real pipeline (static mode)")
    check("uncertain scenario: quarantine and ask for more analysis",
          (lambda x: x.recommended_action == Action.QUARANTINE and x.requires_more_analysis)(pipeline("https://micros0ft-login.xyz", 2)))
    check("obviously bad scenario: block", pipeline("https://login.malicious-example.test/verify").recommended_action == Action.BLOCK)
    check("middle scenario: review", pipeline("https://completely-new-company-login.example", 3).recommended_action == Action.REVIEW)
    check("clean scenario: allow", pipeline("https://www.wikipedia.org", 8000).recommended_action == Action.ALLOW)
    check("an event without a URL is allowed but flagged for more analysis",
          (lambda x: x.recommended_action == Action.ALLOW and x.requires_more_analysis)(pipeline("")))

    print("--- evaluation harness")
    result = confusion([True, True, False, False], [True, False, True, False])
    check("metrics on a hand-made example", (result["tp"], result["fp"], result["tn"], result["fn"]) == (1, 1, 1, 1)
          and result["accuracy"] == 0.5 and result["precision"] == 0.5 and result["recall"] == 0.5 and result["f1"] == 0.5)
    empty = confusion([False, False], [False, False])
    check("a rate that cannot be computed is None, not an error", empty["precision"] is None and empty["recall"] is None and empty["f1"] is None)
    rows = load_rows("app/data/eval/sample_events.jsonl")
    report = evaluate(rows, baseline_decider)
    check("the sample file has 16 labeled events", report["events"] == 16 and report["phishing"] == 8)
    check("sample, QUARANTINE or BLOCK counts", (report["blocking"]["tp"], report["blocking"]["fp"], report["blocking"]["tn"], report["blocking"]["fn"]) == (7, 0, 8, 1))
    check("sample, anything-but-ALLOW counts", (report["any_alert"]["tp"], report["any_alert"]["fp"], report["any_alert"]["tn"], report["any_alert"]["fn"]) == (8, 0, 8, 0))
    check("the missed phishing event is named", report["missed"] == ["S02"] and report["false_alarms"] == [])
    check("any decider can be evaluated: a decider that allows everything catches nothing",
          evaluate(rows, lambda event: Decision(**{**base, "event_id": event.event_id}))["blocking"]["recall"] == 0.0)

    print(f"\nPassed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
