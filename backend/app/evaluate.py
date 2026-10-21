"""Evaluate a decider over labeled events and report detection and cost metrics.

    docker compose exec api python -m app.evaluate app/data/eval/sample_events.jsonl --static
    add --ai to evaluate the local AI instead of the baseline rules (slow: one model call per event)
    add --adaptive (or --mode=adaptive|baseline_only|ai_always) to evaluate the routed pipeline
    add --governed (or --policy=advisory|semi_auto|auto) to apply the policy engine on top and count approvals
    add --json for machine-readable output

--static ignores downloaded feed data, so the numbers are reproducible (the static baseline).
Each line of the input file is JSON: {"event_id": ..., "url": ..., "domain_age_days": ..., "label": "phishing" | "benign"}.
"""
import json
import os
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from app.adaptive import analyze_adaptive, reset_stats, stats_report
from app.ai import STATS, decide_ai
from app.decision import Action, Decision, decide_baseline
from app.fusion import fuse
from app.policy import analyze_governed
from app.policy import reset_state as reset_policy
from app.policy import stats_report as policy_stats
from app.runner import run_modules
from app.schemas import SecurityEvent

BLOCKING = {Action.QUARANTINE, Action.BLOCK}


def baseline_decider(event: SecurityEvent) -> Decision:
    return decide_baseline(fuse(event.event_id, run_modules(event)))


def ai_decider(event: SecurityEvent) -> Decision:
    return decide_ai(fuse(event.event_id, run_modules(event))).decision


def adaptive_decider(mode: str = "adaptive", ai_client=None) -> Callable[[SecurityEvent], Decision]:
    def decide(event: SecurityEvent) -> Decision:
        return analyze_adaptive(event, mode, ai_client=ai_client)[2].decision

    return decide


def governed_decider(mode: str = "adaptive", policy_mode=None, ai_client=None) -> Callable[[SecurityEvent], Decision]:
    """The decision after the policy: its action is the final action, which may differ from the recommendation."""
    def decide(event: SecurityEvent) -> Decision:
        governed = analyze_governed(event, mode, policy_mode, ai_client)[2]
        return governed.outcome.decision.model_copy(update={"recommended_action": governed.policy.final_action})

    return decide


def load_rows(path: str) -> list[dict]:
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        row = json.loads(line)
        if row.get("label") not in ("phishing", "benign"):
            raise ValueError(f"line {number}: label must be 'phishing' or 'benign'")
        rows.append(row)
    return rows


def to_event(row: dict) -> SecurityEvent:
    payload = {"url": row["url"]}
    if "domain_age_days" in row:
        payload["domain_age_days"] = row["domain_age_days"]
    return SecurityEvent(event_id=row["event_id"], payload=payload)


def confusion(truth: list[bool], predicted: list[bool]) -> dict:
    """Counts and rates for one yes/no question. A rate that cannot be computed is None."""
    tp = sum(t and p for t, p in zip(truth, predicted))
    fp = sum((not t) and p for t, p in zip(truth, predicted))
    tn = sum((not t) and (not p) for t, p in zip(truth, predicted))
    fn = sum(t and (not p) for t, p in zip(truth, predicted))

    def ratio(top: int, bottom: int):
        return round(top / bottom, 3) if bottom else None

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 3) if precision and recall else None
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": ratio(tp + tn, tp + fp + tn + fn),
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
    }


def evaluate(rows: list[dict], decider: Callable[[SecurityEvent], Decision] = baseline_decider) -> dict:
    if not rows:
        raise ValueError("no events to evaluate")

    truth, decisions, milliseconds = [], [], []
    for row in rows:
        started = time.perf_counter()
        decisions.append(decider(to_event(row)))
        milliseconds.append((time.perf_counter() - started) * 1000)
        truth.append(row["label"] == "phishing")

    blocked = [decision.recommended_action in BLOCKING for decision in decisions]
    return {
        "events": len(rows),
        "phishing": sum(truth),
        "blocking": confusion(truth, blocked),
        "any_alert": confusion(truth, [decision.recommended_action != Action.ALLOW for decision in decisions]),
        "actions": dict(sorted(Counter(decision.recommended_action.value for decision in decisions).items())),
        "escalation_rate": round(sum(decision.requires_more_analysis for decision in decisions) / len(rows), 3),
        "fallbacks": sum(decision.decided_by == "baseline_fallback" for decision in decisions),
        "mean_ms": round(sum(milliseconds) / len(milliseconds), 2),
        "missed": [row["event_id"] for row, t, b in zip(rows, truth, blocked) if t and not b],
        "false_alarms": [row["event_id"] for row, t, b in zip(rows, truth, blocked) if b and not t],
    }


def print_report(result: dict) -> None:
    print(f"Events: {result['events']}  (phishing: {result['phishing']}, benign: {result['events'] - result['phishing']})")
    print(f"Actions: {result['actions']}")
    print(f"Escalation rate (requires more analysis): {result['escalation_rate']}   Mean time per event: {result['mean_ms']} ms")
    if result["fallbacks"] or result.get("ai"):
        print(f"Events where the AI failed and the baseline was used instead: {result['fallbacks']}")
    print()
    columns = ["tp", "fp", "tn", "fn", "accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate"]
    print(f"{'positive means':<28}" + "".join(f"{name[:9]:>10}" for name in columns))
    for label, key in (("QUARANTINE or BLOCK", "blocking"), ("anything but ALLOW", "any_alert")):
        print(f"{label:<28}" + "".join(f"{str(result[key][name]):>10}" for name in columns))
    print(f"\nPhishing not blocked: {', '.join(result['missed']) or 'none'}")
    print(f"Benign blocked:       {', '.join(result['false_alarms']) or 'none'}")
    if result.get("ai"):
        ai = result["ai"]
        print(f"\nAI: {ai['calls']} calls, {ai['ok']} answered, {ai['fallbacks']} fell back, {ai['retries']} retries; "
              f"mean {ai['mean_latency_ms']} ms per call; tokens in/out: {ai['prompt_tokens']}/{ai['output_tokens']}")
    if result.get("adaptive"):
        routed = result["adaptive"]
        print(f"Routing: {routed['by_route']}; the AI was called for {routed['ai_calls']} of {routed['events']} events "
              f"and avoided for {routed['ai_avoided']} (about {routed['estimated_ai_ms_saved']} ms of model time saved)")
    if result.get("policy"):
        governed = result["policy"]
        print(f"Policy: {governed['evaluated']} evaluated, {governed['changed']} changed, "
              f"{governed['pending_approval']} waiting for approval ({governed['pending_approval_rate']}); rules fired: {governed['by_rule']}")


def main() -> int:
    arguments = [argument for argument in sys.argv[1:] if not argument.startswith("--")]
    if len(arguments) != 1:
        print("usage: python -m app.evaluate <events.jsonl> [--static] [--ai] [--json]")
        return 2
    if "--static" in sys.argv:
        os.environ["INTEL_ENABLED"] = "false"

    use_ai = "--ai" in sys.argv
    mode = next((argument.split("=", 1)[1] for argument in sys.argv[1:] if argument.startswith("--mode=")), None)
    policy_mode = next((argument.split("=", 1)[1] for argument in sys.argv[1:] if argument.startswith("--policy=")), None)
    use_governed = "--governed" in sys.argv or policy_mode is not None
    use_adaptive = use_governed or mode is not None or "--adaptive" in sys.argv
    if use_adaptive:
        reset_stats()
        reset_policy()
        decider = governed_decider(mode or "adaptive", policy_mode) if use_governed else adaptive_decider(mode or "adaptive")
    else:
        decider = ai_decider if use_ai else baseline_decider
    result = evaluate(load_rows(arguments[0]), decider)
    if use_ai or use_adaptive:
        calls = max(STATS["calls"], 1)
        result["ai"] = {
            "calls": STATS["calls"], "ok": STATS["ok"], "fallbacks": STATS["fallbacks"], "retries": STATS["retries"],
            "mean_latency_ms": round(STATS["total_ms"] / calls, 1),
            "prompt_tokens": STATS["prompt_tokens"], "output_tokens": STATS["output_tokens"],
        }
    if use_adaptive:
        result["adaptive"] = stats_report()
    if use_governed:
        result["policy"] = policy_stats()
    print(json.dumps(result, indent=2)) if "--json" in sys.argv else print_report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
