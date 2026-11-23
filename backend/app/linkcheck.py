"""Measure the local AI on links the router sends to it (Phase 28c), the link twin of app/apisec/aicheck.py.

Phase 20 tested the deciding AI on synthetic links only, and found it harmful there (recall 60 % -> 33 %). This runs the
test it left open: real links from a labelled dataset (PhiUSIIL, built in Phase 16), the test split only.

  python -m app.linkcheck DATASET --cases 20        DATASET: a name from python -m app.dataset (for example the PhiUSIIL one)

Every test link goes through the modules and the rules (as app.experiment does); the router decides who would go to the
AI. A fixed random sample of those, half phishing and half benign, is then shown to the real model, and each answer is
judged as in the API check: phishing kept (REVIEW or higher) or lowered (ALLOW, ALERT); benign settled (ALLOW, ALERT),
sent to a person (REVIEW) or contained (QUARANTINE, BLOCK). That judges the model's own answer: could it be trusted?

Each answer is then also put through the policy (semi_auto), to show what would really happen with the Phase 28c rules:
an AI containment waits for approval and an AI "harmless" on an item the rules sent to a person still goes to one. So
the summary has an "after_policy" part: phishing raised above the rules' action, and benign links sent for approval.

The result (labels, actions, signal names, times; no link) goes to data/eval/apisec/ai-links-DATASET.json, where the
final report reads it (question 3).
"""
import argparse
import json
import random
import sys
import tempfile
import time
from pathlib import Path

from app import ai
from app import dataset as datasets
from app.adaptive import decide_adaptive
from app.apisec import aicheck, evaluate
from app.assurance import isolated
from app.fusion import fuse
from app.policy import evaluate_policy
from app.runner import run_modules
from app.schemas import SecurityEvent
from app.security_modules.registry import REGISTRY

SEED = 28
RANK = {"ALLOW": 0, "ALERT": 1, "REVIEW": 2, "QUARANTINE": 3, "BLOCK": 4}


def no_ai(config, messages, schema):
    raise ai.AiError("not_called_while_sampling")


def gather(rows: list[dict], cases: int) -> dict:
    """Run every link with the rules and keep a fixed random sample of those the router sends to the AI, per label."""
    want = {True: cases - cases // 2, False: cases // 2}
    chosen, seen, draw = {True: [], False: []}, {True: 0, False: 0}, random.Random(SEED)
    names = list(REGISTRY)
    for row in rows:
        payload = {"url": row["url"]}
        if "domain_age_days" in row:
            payload["domain_age_days"] = row["domain_age_days"]
        fused = fuse(row["event_id"], run_modules(SecurityEvent(event_id=row["event_id"], payload=payload), names))
        outcome = decide_adaptive(fused, "adaptive", ai_client=no_ai)
        if outcome.route.path != "ai":
            continue
        phishing = row["label"] == "phishing"
        seen[phishing] += 1
        aicheck.reservoir(chosen[phishing], seen[phishing], want[phishing], (fused, row.get("kind") or row["label"], outcome.route), draw)
    return {"chosen": chosen, "seen": seen, "judged": len(rows)}


def ask(found: dict, client=None, progress=print) -> list[tuple]:
    """Ask the deciding AI about each chosen link (outside the isolated block, which points OLLAMA_URL at nothing)."""
    asked, total = [], sum(len(items) for items in found["chosen"].values())
    for phishing, items in found["chosen"].items():
        for fused, kind, route in items:
            outcome = ai.decide_ai(fused, client=client or ai.ollama_chat)
            asked.append((phishing, kind, route, fused, outcome))
            progress(f"  {len(asked)}/{total}  {'phishing' if phishing else 'benign':<8} {kind[:22]:<22} rules {outcome.baseline.recommended_action.value:<10} "
                     f"AI {outcome.decision.recommended_action.value:<10} {outcome.ai.status:<8} {outcome.ai.latency_ms / 1000:.1f} s")
    return asked


def govern(asked: list[tuple]) -> list[dict]:
    """One row per answer: the model's own action, judged, and what the policy makes of it (inside an isolated block)."""
    rows = []
    for phishing, kind, route, fused, outcome in asked:
        action = outcome.decision.recommended_action.value
        policy = evaluate_policy(outcome.decision, outcome.baseline, route, "semi_auto")
        final, rules = policy.final_action.value, outcome.baseline.recommended_action.value
        rows.append({
            "attack": phishing, "kind": kind, "rules": rules, "ai": action, "status": outcome.ai.status, "failures": outcome.ai.failures,
            "latency_ms": outcome.ai.latency_ms, "prompt_tokens": outcome.ai.prompt_tokens, "output_tokens": outcome.ai.output_tokens,
            "result": aicheck.judge_answer(phishing, action) if outcome.ai.status == "ok" else "fallback",
            "final": final, "queue": policy.queue, "policy_rules": policy.rules_fired, "signals": fused.risk_signals[:6],
        })
    return rows


def after_policy(rows: list[dict]) -> dict:
    """What the policy makes of the answers: the actions that would really be taken."""
    def count(attack, result):
        return sum(1 for row in rows if row["attack"] == attack and aicheck.judge_answer(attack, row["final"]) == result)

    return {
        "attack": {"kept": count(True, "kept"), "lowered": count(True, "lowered")},
        "benign": {"settled": count(False, "settled"), "to_person": count(False, "to_person"), "contained": count(False, "contained")},
        "phishing_raised_above_rules": sum(1 for row in rows if row["attack"] and RANK[row["final"]] > RANK[row["rules"]]),
        "benign_sent_for_approval": sum(1 for row in rows if not row["attack"] and row["queue"] == "approval"),
        "phishing_lowered_by_ai_but_kept_by_policy": sum(1 for row in rows if row["attack"] and row["result"] == "lowered" and RANK[row["final"]] >= RANK["REVIEW"]),
    }


def run(name: str, cases: int, split: str = "test", limit: int | None = None, client=None) -> dict:
    rows = [row for row in datasets.read_dataset(name) if split == "all" or row["split"] == split]
    if limit:
        rows = rows[:limit]
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="linkai-") as folder, isolated(Path(folder)):
        print(f"{name}: {len(rows):,} {split} links through the modules and the rules ...")
        found = gather(rows, cases)
    # asked outside the isolated block, which points OLLAMA_URL at nothing (as in aicheck.py)
    print(f"  routed to the AI: {found['seen'][True]:,} phishing, {found['seen'][False]:,} benign; asking the model about "
          f"{len(found['chosen'][True])} + {len(found['chosen'][False])}")
    asked = ask(found, client)
    with tempfile.TemporaryDirectory(prefix="linkai-") as folder, isolated(Path(folder)):
        answers = govern(asked)
    settings = ai.settings()
    report = {"dataset": f"links:{name}", "use_case": "links", "split": split, "judged": found["judged"], "model": settings["model"],
              "prompt_version": settings["prompt_version"], "seconds": round(time.time() - started, 1),
              "routed": {"attack": found["seen"][True], "benign": found["seen"][False]}, "summary": {**aicheck.summarize(answers), "after_policy": after_policy(answers)}, "cases": answers}
    evaluate.results_dir().mkdir(parents=True, exist_ok=True)
    out = evaluate.results_dir() / f"ai-links-{name}.json"
    out.write_text(json.dumps(report, indent=1) + "\n")
    aicheck.show(report)
    after = report["summary"]["after_policy"]
    print(f"  after the policy (semi_auto): phishing kept {after['attack']['kept']}, lowered {after['attack']['lowered']} "
          f"(raised above the rules {after['phishing_raised_above_rules']}, AI lowered but policy kept {after['phishing_lowered_by_ai_but_kept_by_policy']}); "
          f"benign settled {after['benign']['settled']}, to a person {after['benign']['to_person']}, sent for approval {after['benign_sent_for_approval']}")
    print(f"  saved {out}")
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", help="a built link dataset (python -m app.dataset)")
    parser.add_argument("--cases", type=int, default=20, help="how many routed links to ask the model about (half phishing)")
    parser.add_argument("--split", default="test", choices=["test", "train", "all"])
    parser.add_argument("--limit", type=int, help="read only the first N links of the split")
    args = parser.parse_args(argv)
    if args.cases < 2:
        parser.error("--cases must be at least 2")
    run(args.dataset, args.cases, args.split, args.limit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
