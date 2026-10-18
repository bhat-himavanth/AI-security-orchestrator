"""Offline tests for evidence fusion.

    docker compose exec api python -m app.fusion_test
"""
import json
import os
import random
import sys

from pydantic import ValidationError

from app.fusion import FuseRequest, fuse, validate_correlation
from app.runner import run_modules
from app.schemas import Direction, Evidence, ModuleResult, SecurityEvent, Severity
from app.signals import SIGNALS

passed = failed = 0


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def analyze(url, age=None, event_id="EVT-F"):
    payload = {"url": url} if age is None else {"url": url, "domain_age_days": age}
    return event_id, run_modules(SecurityEvent(event_id=event_id, payload=payload))


def make_item(event_id, module, signal, severity, confidence, data=None):
    definition = SIGNALS[signal]
    return Evidence(
        event_id=event_id, module=module, signal=signal, finding=definition.title,
        direction=definition.direction, severity=severity, confidence=confidence,
        evidence=data or {}, explanation="test", evidence_id=f"{event_id}/{module}/1",
    )


def result(module, items, status="ok"):
    return ModuleResult(module=module, status=status, duration_ms=0.1, evidence=items)


def main() -> int:
    os.environ["INTEL_ENABLED"] = "false"  # tests must not depend on downloaded feed data
    print("--- scores")
    event_id, results = analyze("https://micros0ft-login.xyz", 2)
    fused = fuse(event_id, results)
    url_risk = 0.15 * 0.5
    domain_risk = 1 - (1 - 0.35 * 0.6) * (1 - 0.7 * 0.91)
    brand_risk = 0.7 * 0.95
    modules_only = 1 - (1 - url_risk) * (1 - domain_risk) * (1 - brand_risk)
    expected = 1 - (1 - modules_only) * (1 - 0.5)  # plus the strongest correlation rule (0.5)
    check("combined risk follows the noisy-OR formula, including the correlation term",
          abs(fused.scores.combined_risk - expected) < 0.002)
    check("module scores are exposed as named features",
          abs(fused.features["domain_risk"] - domain_risk) < 0.002 and abs(fused.features["impersonation_risk"] - brand_risk) < 0.002)
    maximum = fuse(event_id, results, config={**json.load(open("app/data/fusion.json")), "method": "max"})
    check("the 'max' method keeps the largest module score", abs(maximum.scores.combined_risk - brand_risk) < 0.002 and maximum.method == "max")

    print("--- features for the uncertain scenario")
    check("reputation, age, TLD and impersonation are extracted",
          fused.features["reputation"] == "unknown" and fused.features["domain_age_days"] == 2
          and fused.features["suspicious_tld"] is True and fused.features["impersonated_brand"] == "microsoft.com"
          and fused.features["impersonation_technique"] == "character substitution")
    check("risk signals are ordered strongest first", fused.risk_signals[0] == "brand.impersonation")
    check("an unknown reputation is a gap that raises uncertainty",
          "rep.unknown" in fused.gap_signals and fused.scores.data_uncertainty >= 0.3)
    check("every module is covered", fused.coverage.missing == [] and fused.coverage.failed == [])

    print("--- other scenarios")
    bad = fuse(*analyze("https://login.malicious-example.test/verify"))
    check("a blocklisted domain gives a very high score and known_malicious",
          bad.scores.combined_risk >= 0.9 and bad.features["reputation"] == "known_malicious" and bad.max_severity == Severity.CRITICAL)
    uncertain = fuse(*analyze("https://completely-new-company-login.example", 3))
    check("a new unknown domain lands in the middle with real uncertainty",
          0.5 <= uncertain.scores.combined_risk <= 0.8 and uncertain.scores.data_uncertainty >= 0.25)
    clean = fuse(*analyze("https://www.wikipedia.org", 8000))
    check("a well-known old domain has no risk and low uncertainty",
          clean.scores.combined_risk <= 0.05 and clean.risk_signals == [] and clean.scores.data_uncertainty <= 0.25)
    no_url = fuse(*analyze(""))
    check("an event without a URL is uncertain, counted once", no_url.gap_signals == ["event.no_url"] and 0.6 <= no_url.scores.data_uncertainty <= 0.65)

    print("--- coverage and failures")
    partial = fuse(event_id, [r for r in results if r.module != "reputation"])
    check("a missing cheap module is reported and raises uncertainty",
          partial.coverage.missing == ["reputation"] and partial.features["reputation"] == "unavailable"
          and partial.scores.data_uncertainty >= 0.3)
    broken = [r if r.module != "domain_analyzer" else result("domain_analyzer", [], status="error") for r in results]
    failed_run = fuse(event_id, broken)
    check("a failed module is reported and raises uncertainty",
          failed_run.coverage.failed == ["domain_analyzer"] and failed_run.scores.data_uncertainty >= 0.3)

    print("--- conflicts")
    conflict = fuse("EVT-X", [
        result("typosquatting", [make_item("EVT-X", "typosquatting", "brand.official_domain", Severity.INFO, 0.9)]),
        result("reputation", [make_item("EVT-X", "reputation", "rep.malicious_url", Severity.CRITICAL, 0.99, {"reputation": "known_malicious"})]),
    ])
    check("strong benign evidence next to critical risk is a conflict",
          [(c.benign, c.risk) for c in conflict.conflicts] == [("brand.official_domain", "rep.malicious_url")])
    check("a conflict adds uncertainty", conflict.scores.data_uncertainty >= 0.2)
    weak = fuse("EVT-Y", [
        result("typosquatting", [make_item("EVT-Y", "typosquatting", "brand.official_domain", Severity.INFO, 0.5)]),
        result("reputation", [make_item("EVT-Y", "reputation", "rep.malicious_url", Severity.CRITICAL, 0.99)]),
    ])
    check("weak benign evidence is not a conflict", weak.conflicts == [])

    print("--- correlation rules (6b)")
    rules = json.load(open("app/data/correlation.json"))
    check("rules fire when risk signals appear together",
          {c.id for c in fused.correlations} == {"new_domain_impersonation", "impersonation_credential_lure", "new_domain_credential_lure"})
    check("overlapping rules count once: only the strongest is used", fused.features["correlation_risk"] == 0.5)
    lone = fuse("EVT-L", [result("typosquatting", [make_item("EVT-L", "typosquatting", "brand.impersonation", Severity.HIGH, 0.9)])])
    check("a rule needs every requirement group, one signal alone does not fire it", lone.correlations == [])
    check("a clean event fires no rule", clean.correlations == [] and clean.features["correlation_risk"] == 0.0)
    off = fuse(event_id, results, correlation={**rules, "enabled": False})
    check("'enabled': false switches correlation off and restores the module-only score",
          off.correlations == [] and abs(off.scores.combined_risk - modules_only) < 0.002)

    def rejected_rules(**changes) -> bool:
        broken = {"enabled": True, "rules": [{**rules["rules"][0], **changes}]}
        try:
            validate_correlation(broken)
        except ValueError:
            return True
        return False

    check("a rule with an unknown signal is rejected", rejected_rules(require=[["brand.invented"]]))
    check("a rule built on a benign signal is rejected", rejected_rules(require=[["brand.official_domain"]]))
    check("an empty requirement group is rejected", rejected_rules(require=[["brand.impersonation"], []]))
    check("a risk of 0 or less is rejected", rejected_rules(risk=0))
    twice = {"enabled": True, "rules": [rules["rules"][0], rules["rules"][0]]}
    try:
        validate_correlation(twice)
        duplicate_rejected = False
    except ValueError:
        duplicate_rejected = True
    check("a duplicate rule id is rejected", duplicate_rejected)
    check("a min_severity for a signal the rule does not use is rejected", rejected_rules(min_severity={"url.long": "HIGH"}))
    check("an unknown severity name in min_severity is rejected", rejected_rules(min_severity={"brand.impersonation": "HUGE"}))

    def brand_and_new_domain(brand_severity: Severity):
        return fuse("EVT-W", [
            result("typosquatting", [make_item("EVT-W", "typosquatting", "brand.impersonation", brand_severity, 0.95)]),
            result("domain_analyzer", [make_item("EVT-W", "domain_analyzer", "domain.age_recent", Severity.HIGH, 0.91)]),
        ])

    check("a weak (MEDIUM) brand match does not trigger the brand rules", brand_and_new_domain(Severity.MEDIUM).correlations == [])
    check("a strong (HIGH) brand match triggers new_domain_impersonation",
          [c.id for c in brand_and_new_domain(Severity.HIGH).correlations] == ["new_domain_impersonation"])

    print("--- drop-one contributions (6b)")
    names = [c.signal for c in fused.contributions]
    deltas = [c.delta for c in fused.contributions]
    check("every risk signal has a contribution, strongest first",
          set(names) == set(fused.risk_signals) and deltas == sorted(deltas, reverse=True))
    check("contributions are never negative and never exceed the combined risk",
          all(0 <= d <= fused.scores.combined_risk for d in deltas))
    single = fuse("EVT-S", [result("url_analyzer", [make_item("EVT-S", "url_analyzer", "url.not_https", Severity.MEDIUM, 0.6)])])
    check("the only risk signal explains the whole score",
          [c.signal for c in single.contributions] == ["url.not_https"] and single.contributions[0].delta == single.scores.combined_risk)
    check("the strongest contributor in the uncertain scenario is the brand look-alike", fused.contributions[0].signal == "brand.impersonation")

    print("--- repeated signals (6b)")
    doubled = fuse("EVT-D", [result("url_analyzer", [
        make_item("EVT-D", "url_analyzer", "url.long", Severity.MEDIUM, 0.6),
        make_item("EVT-D", "url_analyzer", "url.long", Severity.MEDIUM, 0.9),
    ])])
    check("the same signal reported twice by one module counts once, at its stronger value",
          abs(doubled.scores.combined_risk - 0.35 * 0.9) < 0.002 and doubled.risk_signals == ["url.long"])
    check("both pieces of evidence are still listed", len(doubled.evidence) == 2)
    shared = [signal for signal in SIGNALS.values() if signal.module == "any"]
    check("signals shared by several modules can never be risk signals, so modules cannot double count risk",
          all(signal.direction != Direction.RISK for signal in shared))
    check("the fused object reports version 1.1", fused.fusion_version == "1.1")

    print("--- determinism and privacy")
    shuffled = list(results)
    random.Random(1).shuffle(shuffled)
    check("the order of module results does not change the output", fuse(event_id, shuffled) == fused)
    check("the same input gives the same output", fuse(event_id, results) == fuse(event_id, results))
    check("the fused object holds no URL", "://" not in fused.model_dump_json())
    check("every evidence item is referenced by id", len(fused.evidence) == sum(len(r.evidence) for r in results)
          and all(ref.evidence_id for ref in fused.evidence))

    print("--- request validation")
    def rejected(**fields) -> bool:
        try:
            FuseRequest(**fields)
        except ValidationError:
            return True
        return False

    check("a valid request is accepted", not rejected(event_id=event_id, module_results=results))
    check("results from a different event are rejected", rejected(event_id="OTHER", module_results=results))
    check("the same module twice is rejected", rejected(event_id=event_id, module_results=[results[0], results[0]]))
    check("an unsafe event id is rejected", rejected(event_id="bad id!", module_results=[]))
    bad_item = results[0].model_dump(mode="json")
    bad_item["evidence"][0]["signal"] = "url.invented"
    check("evidence that breaks the Phase 4 schema is rejected", rejected(event_id=event_id, module_results=[bad_item]))

    print(f"\nPassed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
