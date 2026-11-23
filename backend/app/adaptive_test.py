"""Offline tests for adaptive routing, the parallel runner and the routed evaluation.

    docker compose exec api python -m app.adaptive_test
"""
import copy
import json
import os
import sys
import time

from app import adaptive
from app.adaptive import Mode, analyze_adaptive, decide_adaptive, reset_stats, stats_report, validate_routing
from app.ai import AiError
from app.decision import Action, decide_baseline
from app.evaluate import adaptive_decider, evaluate, load_rows
from app.fusion import Conflict, FusedEvidence, fuse
from app.runner import run_modules
from app.schemas import SecurityEvent
from app.security_modules.base import SecurityModule
from app.security_modules.registry import REGISTRY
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


EVENTS = {
    "blocklisted": {"url": "https://login.malicious-example.test/verify"},
    "strong": {"url": "https://micros0ft-login.xyz", "domain_age_days": 2},
    "middle": {"url": "https://completely-new-company-login.example", "domain_age_days": 3},
    "clean": {"url": "https://www.wikipedia.org", "domain_age_days": 8000},
}


def event(name: str) -> SecurityEvent:
    return SecurityEvent(event_id=f"EVT-{name}", payload=EVENTS[name])


def fused_for(name: str) -> FusedEvidence:
    return fuse(f"EVT-{name}", run_modules(event(name)))


class FakeAi:
    """Stands in for Ollama: counts calls and answers with a fixed verdict (or fails)."""

    def __init__(self, fail: str | None = None, **verdict):
        self.calls = 0
        self.fail = fail
        self.verdict = {"reason": "Mixed evidence, a person should look.", "risk": "MEDIUM", "attack_type": "PHISHING",
                        "recommended_action": "REVIEW", "confidence": 0.7, "requires_more_analysis": False,
                        "cited_evidence": [], **verdict}

    def __call__(self, config, messages, schema):
        self.calls += 1
        if self.fail:
            raise AiError(self.fail)
        return json.dumps(self.verdict), {"prompt_tokens": 600, "output_tokens": 90}


class SlowModule(SecurityModule):
    cost = "deep"
    description = "test module that takes a while"

    def __init__(self, name: str, seconds: float, fail: bool = False):
        self.name, self.seconds, self.fail = name, seconds, fail

    def analyze(self, event):
        time.sleep(self.seconds)
        if self.fail:
            raise RuntimeError("module crashed")
        return [self.no_target(event)]


def main() -> int:
    os.environ["INTEL_ENABLED"] = "false"  # tests must not depend on downloaded feed data
    config = adaptive.load_data("routing.json")  # the routing file as the router reads it (pinned to adaptive when run as a test)

    print("--- the routing file")
    validate_routing(config)
    check("the shipped routing file is valid and ends with a catch-all that goes to the AI",
          config["rules"][-1]["when"] == {} and config["rules"][-1]["path"] == "ai")

    def broken(change) -> bool:
        bad = copy.deepcopy(config)
        change(bad)
        try:
            validate_routing(bad)
        except (ValueError, KeyError):
            return True
        return False

    check("an unknown mode is rejected", broken(lambda c: c.update(mode="turbo")))
    check("a file without a catch-all rule is rejected", broken(lambda c: c["rules"].pop()))
    check("a catch-all that does not go to the AI is rejected", broken(lambda c: c["rules"][-1].update(path="rules")))
    check("a duplicate rule id is rejected", broken(lambda c: c["rules"][1].update(id=c["rules"][0]["id"])))
    check("an unknown path is rejected", broken(lambda c: c["rules"][0].update(path="cloud")))
    check("an unknown operator is rejected", broken(lambda c: c["rules"][0]["when"].update({"baseline.risk": {"near": 1}})))
    check("a queue timeout of zero is rejected", broken(lambda c: c.update(ai_queue_timeout_seconds=0)))

    print("--- routing decisions")
    reset_stats()
    ai = FakeAi()
    blocklisted = decide_adaptive(fused_for("blocklisted"), ai_client=ai)
    check("a blocklisted target is decided by the rules, with no AI call",
          blocklisted.route.route_id == "known_threat" and blocklisted.route.path == "rules" and not blocklisted.route.ai_called
          and blocklisted.decision.recommended_action == Action.BLOCK and ai.calls == 0 and blocklisted.ai is None)
    strong = decide_adaptive(fused_for("strong"), ai_client=ai)
    check("strong agreeing evidence is decided by the rules (QUARANTINE), with no AI call",
          strong.route.route_id == "strong_risk" and strong.decision.recommended_action == Action.QUARANTINE
          and strong.decision.decided_by == "baseline_rules" and ai.calls == 0)
    clean = decide_adaptive(fused_for("clean"), ai_client=ai)
    check("a clearly clean event is allowed by the rules, with no AI call",
          clean.route.route_id == "clearly_clean" and clean.decision.recommended_action == Action.ALLOW and ai.calls == 0)
    middle = decide_adaptive(fused_for("middle"), ai_client=ai)
    check("a middle event goes to the AI exactly once and the AI decision is used",
          middle.route.route_id == "needs_second_opinion" and middle.route.ai_called and ai.calls == 1
          and middle.decision.decided_by == "local_ai" and middle.ai.status == "ok")
    check("the outcome keeps the baseline decision next to the final one",
          middle.baseline.decided_by == "baseline_rules" and middle.baseline.recommended_action == Action.REVIEW)
    check("every stage is timed, in order",
          [stage.name for stage in middle.route.stages] == ["baseline_rules", "local_ai"]
          and all(stage.ms >= 0 for stage in middle.route.stages))
    check("no URL appears anywhere in a routed outcome",
          "://" not in json.dumps([item.model_dump(mode="json") for item in (blocklisted, strong, clean, middle)]))

    conflicted = fused_for("strong").model_copy(update={"conflicts": [Conflict(benign="reputation.popular", risk="brand.impersonation")]})
    check("strong risk with a conflicting benign signal is not decisive and goes to the AI",
          decide_adaptive(conflicted, ai_client=FakeAi()).route.path == "ai")
    uncertain = fused_for("clean").model_copy(update={"scores": fused_for("clean").scores.model_copy(update={"data_uncertainty": 0.7})})
    check("an ALLOW with too little information goes to the AI", decide_adaptive(uncertain, ai_client=FakeAi()).route.path == "ai")

    print("--- modes")
    reset_stats()
    ai = FakeAi()
    only = decide_adaptive(fused_for("middle"), mode="baseline_only", ai_client=ai)
    check("baseline_only never calls the AI", only.route.path == "rules" and ai.calls == 0 and only.decision.decided_by == "baseline_rules")
    always = decide_adaptive(fused_for("clean"), mode="ai_always", ai_client=ai)
    check("ai_always sends even a clean event to the AI", always.route.path == "ai" and ai.calls == 1)
    check("the mode is recorded in the route", only.route.mode == Mode.BASELINE_ONLY and always.route.mode == Mode.AI_ALWAYS)
    check("only adaptive routing counts as avoided AI calls", stats_report()["ai_avoided"] == 0)

    print("--- AI failure and AI busy")
    down = decide_adaptive(fused_for("middle"), ai_client=FakeAi(fail="connection"))
    check("when the AI fails the baseline decision is used and flagged",
          down.decision.decided_by == "baseline_fallback" and down.route.ai_called and down.ai.status == "fallback"
          and down.decision.recommended_action == down.baseline.recommended_action)
    check("the AI slot is free again after a failure", adaptive._slot.acquire(blocking=False) and (adaptive._slot.release() or True))

    quick = {**config, "ai_queue_timeout_seconds": 0.05}
    ai = FakeAi()
    adaptive._slot.acquire()
    try:
        busy = decide_adaptive(fused_for("middle"), config=quick, ai_client=ai)
    finally:
        adaptive._slot.release()
    check("when another AI call is running the event is not queued for ever: baseline used, flagged busy",
          busy.route.ai_busy and not busy.route.ai_called and ai.calls == 0
          and busy.decision.decided_by == "baseline_fallback" and "ai_busy" in busy.decision.reason)

    print("--- the deep stage")
    ai = FakeAi()
    asked = []

    def deepen_to_strong():
        asked.append(1)
        return fused_for("strong"), ["fake_deep"]

    deepened = decide_adaptive(fused_for("middle"), ai_client=ai, deepen=deepen_to_strong)
    check("deep evidence that makes the rules decisive removes the need for the AI",
          asked == [1] and deepened.route.deep_modules == ["fake_deep"] and deepened.route.route_id == "strong_risk"
          and not deepened.route.ai_called and ai.calls == 0)
    asked.clear()
    decide_adaptive(fused_for("clean"), ai_client=FakeAi(), deepen=deepen_to_strong)
    decide_adaptive(fused_for("strong"), ai_client=FakeAi(), deepen=deepen_to_strong)
    check("deep modules are not run when the rules are already decisive", asked == [])
    nothing = decide_adaptive(fused_for("middle"), ai_client=FakeAi(), deepen=lambda: None)
    check("when no deep module exists the stage says so and the AI is still used",
          nothing.route.stages[1].name == "deep_modules" and nothing.route.stages[1].note == "none registered" and nothing.route.ai_called)

    print("--- the full pipeline from an event, with a registered deep module")
    results, fused, outcome = analyze_adaptive(event("clean"), ai_client=FakeAi())
    check("analyze_adaptive returns the module results, the fused object and the outcome; the first stage is the cheap modules",
          len(results) == 4 and fused.event_id == "EVT-clean" and outcome.route.stages[0].name == "cheap_modules")
    reset_stats()
    REGISTRY["deep_fake"] = SlowModule("deep_fake", 0.0)
    try:
        ai = FakeAi()
        results, fused, outcome = analyze_adaptive(event("middle"), ai_client=ai)
        check("a registered deep module runs for a middle event and its evidence is fused",
              outcome.route.deep_modules == ["deep_fake"] and "deep_fake" in [m.module for m in results]
              and "deep_fake" in [m.module for m in fused.modules])
        ai = FakeAi()
        analyze_adaptive(event("clean"), ai_client=ai)
        analyze_adaptive(event("strong"), ai_client=ai)
        check("the deep module is skipped for decisive events", stats_report()["deep_runs"] == 1)
    finally:
        del REGISTRY["deep_fake"]

    print("--- parallel module runs")
    REGISTRY["slow_a"], REGISTRY["slow_b"], REGISTRY["slow_c"] = SlowModule("slow_a", 0.3), SlowModule("slow_b", 0.3, fail=True), SlowModule("slow_c", 0.3)
    try:
        started = time.perf_counter()
        parallel = run_modules(event("clean"), ["slow_a", "slow_b", "slow_c"], parallel=True)
        parallel_seconds = time.perf_counter() - started
        started = time.perf_counter()
        sequential = run_modules(event("clean"), ["slow_a", "slow_b", "slow_c"])
        sequential_seconds = time.perf_counter() - started
    finally:
        for name in ("slow_a", "slow_b", "slow_c"):
            del REGISTRY[name]
    check("three 0.3 s modules finish in well under their sum when run in parallel",
          parallel_seconds < 0.7 and sequential_seconds >= 0.85)
    check("parallel results keep the requested order and the evidence ids",
          [r.module for r in parallel] == ["slow_a", "slow_b", "slow_c"] and parallel[0].evidence[0].evidence_id == "EVT-clean/slow_a/1")
    check("one crashing module does not stop the others, in either mode",
          [r.status for r in parallel] == ["ok", "error", "ok"] == [r.status for r in sequential])

    print("--- statistics")
    reset_stats()
    ai = FakeAi()
    for name in EVENTS:
        decide_adaptive(fused_for(name), ai_client=ai)
    report = stats_report()
    check("the counts add up: 4 events, 1 AI call, 3 avoided",
          report["events"] == 4 and report["ai_calls"] == 1 and report["ai_avoided"] == 3 and report["ai_avoided_rate"] == 0.75)
    check("every route is counted by name",
          report["by_route"] == {"known_threat": 1, "strong_risk": 1, "clearly_clean": 1, "needs_second_opinion": 1})
    check("the saved model time is the avoided calls times the mean model latency",
          report["estimated_ai_ms_saved"] == round(3 * report["mean_ai_ms_used"]))
    reset_stats()
    check("reset clears the counters", stats_report()["events"] == 0 and stats_report()["ai_avoided_rate"] is None)

    print("--- routed evaluation over the 16 sample events")
    rows = load_rows("app/data/eval/sample_events.jsonl")
    reset_stats()
    ai = FakeAi()
    routed = evaluate(rows, adaptive_decider("adaptive", ai))
    check("only the uncertain sample event reaches the AI (1 of 16)", ai.calls == 1 and stats_report()["ai_avoided"] == 15)
    check("detection stays at the baseline level (7 of 8 phishing events blocked)", routed["blocking"]["tp"] == 7 and routed["blocking"]["fp"] == 0)
    reset_stats()
    ai = FakeAi()
    evaluate(rows, adaptive_decider("ai_always", ai))
    check("ai_always routes all 16 events to the AI", stats_report()["ai_calls"] == 16 and stats_report()["ai_avoided"] == 0)

    print(f"\nPassed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    from app.assurance import routing_mode
    with routing_mode("adaptive"):  # these tests are about the adaptive router, whatever mode is installed
        sys.exit(main())
