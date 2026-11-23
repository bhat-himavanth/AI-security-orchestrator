"""Measure the local AI on API clients the router sends to it (Phase 27).

The evaluation (evaluate.py) never calls the model: it counts how many clients would go to the AI. This tool takes a
small, balanced sample of those clients from a labelled dataset (half attacks, half benign), asks the real model about
each one and compares its answer with the label and with the rules.

  python -m app.apisec.aicheck atrdf --cases 40
  python -m app.apisec.aicheck csic --cases 20 --inventory app/data/eval/apisec/csic-inventory.json --label learned

An answer is judged by what it does to the analyst's work:
  attack  QUARANTINE or REVIEW keep the client contained or in front of a person (right); ALERT lets it go on (wrong)
  benign  ALERT settles it without a person (right); REVIEW still costs a person's time; QUARANTINE wrongly limits it
A fallback (no answer, or an answer refused by a guard) leaves the rules' REVIEW in place.

The run uses a throw-away audit database and key and stores nothing; the saved result holds labels, actions, signal
names and timings only. With about 20 to 30 seconds per answer on a CPU, 40 cases take 15 to 20 minutes.
"""
import argparse
import json
import random
import statistics
import sys
import tempfile
import time
from pathlib import Path

from app import ai
from app.apisec import evaluate
from app.assurance import isolated

SEED = 27


def gather(name: str, source: str, cases: int, limit: int | None, skip: int, inventory_data: dict | None) -> dict:
    """Run the dataset with the rules and draw, per label, a fixed random sample of the clients the router sends to the AI.

    Reservoir sampling with a fixed seed: every routed decision has the same chance, wherever it is in the file, and the
    same run picks the same ones again. On client-level data a client judged in several batches is one decision per batch."""
    want = {True: cases - cases // 2, False: cases // 2}
    chosen: dict[bool, list] = {True: [], False: []}
    seen = {True: 0, False: 0}
    draw = random.Random(SEED)

    def keep(item, label):
        attack = label[0]
        if item["governed"].outcome.route.path != "ai":
            return
        seen[attack] += 1
        reservoir(chosen[attack], seen[attack], want[attack], (item["fused"], label[1]), draw)

    evaluate.judge(name, source, limit, inventory_data=inventory_data, skip=skip, keep=keep)
    return {"chosen": chosen, "seen": seen}


def reservoir(pool: list, seen: int, want: int, item, draw: random.Random) -> None:
    """Keep a uniform random sample of `want` items from a stream; `seen` counts the items so far, this one included."""
    if len(pool) < want:
        pool.append(item)
        return
    slot = draw.randrange(seen)
    if slot < want:
        pool[slot] = item


def judge_answer(attack: bool, action: str) -> str:
    """API actions (ALERT, REVIEW, QUARANTINE) and, for links (Phase 28c), ALLOW and BLOCK as well."""
    if attack:
        return "kept" if action in ("REVIEW", "QUARANTINE", "BLOCK") else "lowered"
    return {"ALLOW": "settled", "ALERT": "settled", "REVIEW": "to_person", "QUARANTINE": "contained", "BLOCK": "contained"}.get(action, "other")


def ask(found: dict, client=None, progress=print) -> list[dict]:
    rows = []
    total = sum(len(items) for items in found["chosen"].values())
    for attack, items in found["chosen"].items():
        for fused, kind in items:
            outcome = ai.decide_ai(fused, client=client or ai.ollama_chat)
            action = outcome.decision.recommended_action.value
            rows.append({
                "attack": attack, "kind": kind, "rules": outcome.baseline.recommended_action.value, "ai": action,
                "status": outcome.ai.status, "failures": outcome.ai.failures, "latency_ms": outcome.ai.latency_ms,
                "prompt_tokens": outcome.ai.prompt_tokens, "output_tokens": outcome.ai.output_tokens,
                "result": judge_answer(attack, action) if outcome.ai.status == "ok" else "fallback",
                "signals": fused.risk_signals[:6],
            })
            progress(f"  {len(rows)}/{total}  {'attack' if attack else 'benign'}  {kind[:24]:<24} rules {rows[-1]['rules']:<10} "
                     f"AI {action:<10} {outcome.ai.status:<8} {outcome.ai.latency_ms / 1000:.1f} s")
    return rows


def summarize(rows: list[dict]) -> dict:
    def mean(values):
        values = [value for value in values if value]
        return round(statistics.mean(values)) if values else None

    def count(attack, result):
        return sum(1 for row in rows if row["attack"] == attack and row["result"] == result)

    answered = [row for row in rows if row["status"] == "ok"]
    latencies = [row["latency_ms"] for row in rows]
    attacks, benign = sum(row["attack"] for row in rows), sum(not row["attack"] for row in rows)
    failures: dict[str, int] = {}
    for row in rows:
        for code in row["failures"]:
            failures[code] = failures.get(code, 0) + 1
    return {
        "cases": len(rows), "attack_cases": attacks, "benign_cases": benign,
        "answered": len(answered), "fallbacks": len(rows) - len(answered), "failure_codes": failures,
        "attack": {"kept": count(True, "kept"), "lowered": count(True, "lowered"), "fallback": count(True, "fallback")},
        "benign": {"settled": count(False, "settled"), "to_person": count(False, "to_person"), "contained": count(False, "contained"),
                   "fallback": count(False, "fallback")},
        "persons_saved": sum(1 for row in answered if row["ai"] in ("ALERT", "ALLOW")),
        "agrees_with_rules": sum(1 for row in answered if row["ai"] == row["rules"]),
        "latency_s": {"mean": round(statistics.mean(latencies) / 1000, 1) if latencies else None,
                      "median": round(statistics.median(latencies) / 1000, 1) if latencies else None,
                      "max": round(max(latencies) / 1000, 1) if latencies else None},
        "tokens_mean": {"prompt": mean(row["prompt_tokens"] for row in answered), "output": mean(row["output_tokens"] for row in answered)},
    }


def show(report: dict) -> None:
    s = report["summary"]
    print(f"\n{report['dataset']}: {s['cases']} cases sent to the AI ({s['attack_cases']} attack, {s['benign_cases']} benign), "
          f"chosen from {report['routed']['attack']:,} attack and {report['routed']['benign']:,} benign decisions routed to it")
    print(f"  answered {s['answered']}, fallbacks {s['fallbacks']} {s['failure_codes'] or ''}")
    print(f"  attacks: kept for a person or contained {s['attack']['kept']}, lowered to an alert {s['attack']['lowered']}, fallback {s['attack']['fallback']}")
    print(f"  benign:  settled as an alert {s['benign']['settled']}, still to a person {s['benign']['to_person']}, "
          f"wrongly contained {s['benign']['contained']}, fallback {s['benign']['fallback']}")
    print(f"  a person saved on {s['persons_saved']} of {s['cases']} cases; agrees with the rules on {s['agrees_with_rules']} of {s['answered']} answers")
    print(f"  time per case: mean {s['latency_s']['mean']} s, median {s['latency_s']['median']} s, max {s['latency_s']['max']} s; "
          f"tokens per answer: {s['tokens_mean']['prompt']} in, {s['tokens_mean']['output']} out")


def run(name: str, path: str | None, cases: int, label: str | None, inventory: str | None = None, limit: int | None = None,
        skip: int = 0, client=None) -> dict:
    source = Path(path) if path else evaluate.raw_dir() / evaluate.DEFAULT_PATHS[name]
    if not source.exists():
        raise SystemExit(f"{source} not found: download the dataset first (Phase 26 guide, part C) or give --path")
    inventory_data = json.loads(Path(inventory).read_text()) if inventory else None
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="apiai-") as folder, isolated(Path(folder)):
        print(f"{name}: finding the clients the router sends to the AI in {source} ...")
        found = gather(name, str(source), cases, limit, skip, inventory_data)
    # the model is asked outside the isolated block: isolation points OLLAMA_URL at nothing, so no test run reaches a model
    print(f"  decisions routed to the AI: {found['seen'][True]:,} attack, {found['seen'][False]:,} benign; asking the model about "
          f"{len(found['chosen'][True])} + {len(found['chosen'][False])}")
    rows = ask(found, client)
    settings = ai.settings()
    report = {"dataset": name, "source": source.name, "inventory": Path(inventory).name if inventory else None,
              "model": settings["model"], "prompt_version": settings["api_prompt_version"], "seconds": round(time.time() - started, 1),
              "routed": {"attack": found["seen"][True], "benign": found["seen"][False]}, "summary": summarize(rows), "cases": rows}
    evaluate.results_dir().mkdir(parents=True, exist_ok=True)
    out = evaluate.results_dir() / f"ai-{name}{'-' + label if label else ''}.json"
    out.write_text(json.dumps(report, indent=1) + "\n")
    show(report)
    print(f"  saved {out}")
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", choices=["atrdf", "csic", "srbh", "rba", "robots"])
    parser.add_argument("--cases", type=int, default=40, help="how many clients to ask the model about (half attack, half benign)")
    parser.add_argument("--path", help="file or folder (default: data/eval/raw/api/...)")
    parser.add_argument("--inventory", help="judge with this inventory file, as in evaluate.py")
    parser.add_argument("--limit", type=int, help="read only this many samples")
    parser.add_argument("--skip", type=int, default=0, help="leave out the first N samples")
    parser.add_argument("--label", help="added to the result file name")
    args = parser.parse_args(argv)
    if args.cases < 2:
        parser.error("--cases must be at least 2")
    run(args.dataset, args.path, args.cases, args.label, args.inventory, args.limit, args.skip)
    return 0


if __name__ == "__main__":
    sys.exit(main())
