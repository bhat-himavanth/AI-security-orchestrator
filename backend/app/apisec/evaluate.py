"""Evaluate the API module on public datasets (Phase 26).

Every sample goes through the same code as live traffic: probe, time windows, facts, the four API checkers, fusion, the
API rules and the policy (app/apisec/collect.py assess). Nothing is stored: the run uses a throw-away audit database,
key and its own time windows, so the live API and its log are never touched.

Two kinds of dataset:
  request level  (atrdf, csic, srbh)  every request is judged on its own, as its own client
  client level   (rba, robots, bacml) the requests are replayed in time order in batches of 500, the time windows carry
                                      over between batches, and each client is judged on everything it did

A sample (request or client) counts as raised when its final action is not ALLOW, and as acted on when the action is
REVIEW, QUARANTINE or BLOCK (a person or a containment, not only an alert). Both are reported.

The model is never called here: a client the router would send to the AI is decided by the rules and counted as
"routed to the AI" (Phase 27). How the model answers such clients is measured by app/apisec/aicheck.py.

  python -m app.apisec.evaluate run atrdf                 run on the default file in data/eval/raw/api/
  python -m app.apisec.evaluate run rba --limit 200000    the first 200,000 rows only
  python -m app.apisec.evaluate run csic --path /some/folder
  python -m app.apisec.evaluate run csic --inventory app/data/eval/apisec/csic-inventory.json --label learned
                                                          judge with an inventory learned from normal traffic (app/apisec/learn.py)
  python -m app.apisec.evaluate peek srbh                 show how the first rows are read, to check a reader
  python -m app.apisec.evaluate list                      the saved results
  python -m app.apisec.evaluate compare A.json B.json     two saved results side by side

Results are saved as JSON in data/eval/apisec/. They hold counts and signal names only, no request content.
"""
import argparse
import json
import sys
import tempfile
import time
from collections import Counter, defaultdict
from contextlib import nullcontext
from pathlib import Path

from app import stats
from app.apisec import collect, datasets
from app.apisec.records import ApiRecord
from app.apisec.windows import Windows
from app.ai import AiError
from app.assurance import isolated
from app.dataset import eval_dir
from app.decision import rules_override
from app.security_modules.utils import load_data

BATCH = 500
ACTED = {"REVIEW", "QUARANTINE", "BLOCK"}
RANK = {"ALLOW": 0, "ALERT": 1, "REVIEW": 2, "QUARANTINE": 3, "BLOCK": 4}

# Where each dataset is looked for under data/eval/raw/api/, and the inventory it is judged with. Only the RBA logins
# have a known API (one login endpoint); for the others the API is unknown, so the inventory checks stay silent.
DEFAULT_PATHS = {
    "atrdf": "atrdf", "csic": "csic_2010", "rba": "rba-dataset.zip", "robots": "public_v2.json",
    "srbh": "data_capec_multilabel.csv", "bacml": "enhanced_bac_results.csv",
}
INVENTORIES = {
    "rba": {"endpoints": [{"method": ["POST"], "path": "/login", "login": True, "fields": ["username", "password"]}]},
}


def no_ai(config, messages, schema):
    """Stands in for the model during an evaluation: the rules decide, and the route still shows who would have gone to the AI."""
    raise AiError("not_called_in_evaluation")


def raw_dir() -> Path:
    return eval_dir() / "raw" / "api"


def results_dir() -> Path:
    return eval_dir() / "apisec"


def judge(name: str, path: str, limit: int | None, progress=print, inventory_data: dict | None = None, skip: int = 0,
          window: int | None = None, keep=None) -> dict:
    """Run one dataset through the API module and return the per-sample outcomes, in memory.

    keep(result, label) is called for every client result of every batch (used by aicheck.py and score.py)."""
    level = datasets.LEVEL[name]
    config = load_data("apisec.json")
    if window:  # an experiment with another window length; the live setting is not changed
        config["window"]["seconds"] = window
    inventory = collect.load_inventory(inventory_data or INVENTORIES.get(name, {"endpoints": []}))
    store = Windows(config["window"]["seconds"], 10 ** 6, config["window"]["max_items_per_key"])
    outcome: dict[str, dict] = {}
    labels: dict[str, tuple[bool, str]] = {}
    skipped = Counter()
    batch: list[ApiRecord] = []
    started, seen = time.time(), 0

    def flush():
        if not batch:
            return
        # adaptive, so the route shows who would go to the AI whatever the live default (baseline_only since Phase 28b)
        results, _ = collect.assess(batch, mode="adaptive", config=config, inventory=inventory, store=store, ai_client=no_ai, ai_budget=10 ** 9)
        for item in results:
            policy, fused = item["governed"].policy, item["fused"]
            if keep:
                keep(item, labels[item["address"]])
            mine = outcome.setdefault(item["address"], {"action": "ALLOW", "risk": 0.0, "signals": set(), "to_ai": False})
            mine["to_ai"] = mine["to_ai"] or item["governed"].outcome.route.path == "ai"
            if RANK[policy.final_action.value] > RANK[mine["action"]]:
                mine["action"] = policy.final_action.value
            mine["risk"] = max(mine["risk"], fused.scores.combined_risk)
            mine["signals"].update(fused.risk_signals)
        batch.clear()

    for number, sample in enumerate(datasets.READERS[name](path, limit + skip if limit else None)):
        if number < skip:  # e.g. the rows used while developing the checks, to report only on the rest
            continue
        try:
            record = ApiRecord(**sample.record)
        except ValueError as error:  # a row the record limits refuse is counted, never silently dropped
            skipped[str(error).splitlines()[1].strip() if "\n" in str(error) else "invalid record"] += 1
            continue
        attack, kind = labels.get(sample.client, (False, "benign"))
        labels[sample.client] = (attack or sample.attack, kind if kind != "benign" else sample.kind)
        batch.append(record)
        seen += 1
        if len(batch) >= BATCH:
            flush()
        if seen % 50000 == 0:
            progress(f"  {seen:,} samples, {time.time() - started:,.0f} s")
    flush()
    return {"dataset": name, "level": level, "samples": seen, "skipped": dict(skipped), "seconds": round(time.time() - started, 1),
            "outcome": outcome, "labels": labels}


def measure(run: dict) -> dict:
    """Counts, rates with 95 % intervals, AUC, per-class recall and the signals behind hits and false alarms."""
    clients = sorted(run["outcome"])
    truth = [run["labels"][client][0] for client in clients]
    raised = [run["outcome"][client]["action"] != "ALLOW" for client in clients]
    acted = [run["outcome"][client]["action"] in ACTED for client in clients]
    risk = [run["outcome"][client]["risk"] for client in clients]

    def block(predicted):
        counts = stats.confusion(truth, predicted)
        counts["recall_ci"] = stats.wilson(counts["tp"], counts["tp"] + counts["fn"])
        counts["false_positive_rate_ci"] = stats.wilson(counts["fp"], counts["fp"] + counts["tn"])
        return counts

    per_kind = defaultdict(lambda: [0, 0, 0])  # judged, raised, acted
    tp_signals, fp_signals, actions, to_ai = Counter(), Counter(), Counter(), Counter()
    for client, is_attack, was_raised, was_acted in zip(clients, truth, raised, acted):
        kind = run["labels"][client][1]
        per_kind[kind][0] += 1
        per_kind[kind][1] += was_raised
        per_kind[kind][2] += was_acted
        actions[(("attack" if is_attack else "benign"), run["outcome"][client]["action"])] += 1
        to_ai["attack" if is_attack else "benign"] += run["outcome"][client].get("to_ai", False)
        if was_raised:
            (tp_signals if is_attack else fp_signals).update(run["outcome"][client]["signals"])
    return {
        "dataset": run["dataset"], "level": run["level"], "samples": run["samples"], "judged": len(clients),
        "attacks": sum(truth), "benign": len(truth) - sum(truth), "skipped": run["skipped"], "seconds": run["seconds"],
        "raised": block(raised), "acted": block(acted),
        "auc": stats.auc(risk, truth), "average_precision": stats.average_precision(risk, truth),
        "per_kind": {kind: {"judged": n, "raised": r, "raised_rate": stats.ratio(r, n), "raised_ci": stats.wilson(r, n),
                            "acted": a, "acted_rate": stats.ratio(a, n)} for kind, (n, r, a) in sorted(per_kind.items())},
        "actions": {f"{group}:{action}": count for (group, action), count in sorted(actions.items())},
        "routed_to_ai": {"attack": to_ai["attack"], "benign": to_ai["benign"]},
        "signals_on_hits": dict(tp_signals.most_common(12)),
        "signals_on_false_alarms": dict(fp_signals.most_common(12)),
    }


def show(report: dict) -> None:
    unit = "requests" if report["level"] == "request" else "clients"
    print(f"\n{report['dataset']}: {report['judged']:,} {unit} judged ({report['attacks']:,} attack, {report['benign']:,} benign) "
          f"from {report['samples']:,} samples in {report['seconds']:,} s")
    if report["skipped"]:
        print(f"  skipped (refused by the record limits): {report['skipped']}")
    for name in ("raised", "acted"):
        r = report[name]
        print(f"  {name:<7} precision {r['precision']}  recall {r['recall']} {r['recall_ci']}  "
              f"false alarms {r['false_positive_rate']} {r['false_positive_rate_ci']}  F1 {r['f1']}   (tp {r['tp']}, fp {r['fp']}, fn {r['fn']}, tn {r['tn']})")
    print(f"  AUC {report['auc']}   average precision {report['average_precision']}")
    if "routed_to_ai" in report:
        print(f"  routed to the AI (would reach a person otherwise): {report['routed_to_ai']['attack']:,} attack, {report['routed_to_ai']['benign']:,} benign")
    print(f"  {'class':<26} {'judged':>9} {'raised':>8} {'acted':>8}")
    for kind, row in report["per_kind"].items():
        print(f"  {kind[:26]:<26} {row['judged']:>9,} {row['raised_rate'] or 0:>8.3f} {row['acted_rate'] or 0:>8.3f}")
    print(f"  signals behind hits:         {', '.join(f'{k} {v}' for k, v in list(report['signals_on_hits'].items())[:6]) or '-'}")
    print(f"  signals behind false alarms: {', '.join(f'{k} {v}' for k, v in list(report['signals_on_false_alarms'].items())[:6]) or '-'}")


def alert_rules(cutoff: float) -> dict:
    """The API rules with the ALERT cut-off (rule api_weak) moved: the Phase 28b experiment."""
    rules = load_data("api_rules.json")
    weak = next(rule for rule in rules["rules"] if rule["id"] == "api_weak")
    weak["when"]["scores.combined_risk"]["gte"] = cutoff
    return rules


def alert_cutoff_now() -> float:
    return next(rule for rule in load_data("api_rules.json")["rules"] if rule["id"] == "api_weak")["when"]["scores.combined_risk"]["gte"]


def run_one(name: str, path: str | None, limit: int | None, label: str | None, inventory: str | None = None, skip: int = 0,
            window: int | None = None, alert_cutoff: float | None = None) -> dict:
    source = Path(path) if path else raw_dir() / DEFAULT_PATHS[name]
    if not source.exists():
        raise SystemExit(f"{source} not found: download the dataset first (guide, part B) or give --path")
    print(f"{name}: reading {source}" + (f", skipping the first {skip:,}" if skip else "") + (f" (then {limit:,})" if limit else "")
          + (f", inventory {inventory}" if inventory else ""))
    inventory_data = json.loads(Path(inventory).read_text()) if inventory else None
    override = rules_override("api", alert_rules(alert_cutoff)) if alert_cutoff is not None else nullcontext()
    with tempfile.TemporaryDirectory(prefix="apieval-") as folder, isolated(Path(folder)), override:
        report = measure(judge(name, str(source), limit, inventory_data=inventory_data, skip=skip, window=window))
    report["source"] = source.name
    report["limit"] = limit
    report["skip"] = skip
    report["window_seconds"] = window or load_data("apisec.json")["window"]["seconds"]
    report["inventory"] = Path(inventory).name if inventory else None
    report["alert_cutoff"] = alert_cutoff if alert_cutoff is not None else alert_cutoff_now()
    results_dir().mkdir(parents=True, exist_ok=True)
    out = results_dir() / f"{name}{'-' + label if label else ''}.json"
    out.write_text(json.dumps(report, indent=1) + "\n")
    show(report)
    print(f"  saved {out}")
    return report


def peek(name: str, path: str | None, count: int = 3) -> None:
    source = Path(path) if path else raw_dir() / DEFAULT_PATHS[name]
    for sample in datasets.READERS[name](str(source), count):
        print(json.dumps({"attack": sample.attack, "kind": sample.kind, "client": sample.client, "record": sample.record}, default=str)[:1500])


def compare(first: str, second: str) -> None:
    a, b = (json.loads(Path(file).read_text()) for file in (first, second))
    print(f"{'':<34}{Path(first).stem:>16}{Path(second).stem:>16}")
    for block in ("raised", "acted"):
        for key in ("precision", "recall", "false_positive_rate", "f1"):
            print(f"{block + ' ' + key:<34}{str(a[block][key]):>16}{str(b[block][key]):>16}")
    print(f"{'AUC':<34}{str(a['auc']):>16}{str(b['auc']):>16}")
    for kind in sorted(set(a["per_kind"]) | set(b["per_kind"])):
        left, right = a["per_kind"].get(kind, {}), b["per_kind"].get(kind, {})
        print(f"{'raised ' + kind[:26]:<34}{str(left.get('raised_rate')):>16}{str(right.get('raised_rate')):>16}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="evaluate one dataset, or all that are downloaded")
    run.add_argument("dataset", choices=[*datasets.READERS, "all"])
    run.add_argument("--path", help="file or folder (default: data/eval/raw/api/...)")
    run.add_argument("--limit", type=int, help="stop after this many samples")
    run.add_argument("--label", help="added to the result file name, e.g. before or after")
    run.add_argument("--inventory", help="judge with this inventory file instead of the dataset's default")
    run.add_argument("--skip", type=int, default=0, help="leave out the first N samples (the part used while developing)")
    run.add_argument("--window", type=int, help="time window in seconds for this run only (an experiment)")
    run.add_argument("--alert-cutoff", type=float, help="combined risk from which a client gets an ALERT, for this run only (an experiment; now 0.2)")
    look = sub.add_parser("peek", help="show how the first rows of a dataset are read")
    look.add_argument("dataset", choices=list(datasets.READERS))
    look.add_argument("--path")
    sub.add_parser("list", help="the saved results")
    both = sub.add_parser("compare", help="two saved results side by side")
    both.add_argument("first")
    both.add_argument("second")
    args = parser.parse_args(argv)

    if args.command == "run":
        names = list(datasets.READERS) if args.dataset == "all" else [args.dataset]
        for name in names:
            if args.dataset == "all" and not (Path(args.path) if args.path else raw_dir() / DEFAULT_PATHS[name]).exists():
                print(f"{name}: not downloaded, skipped")
                continue
            run_one(name, args.path, args.limit, args.label, args.inventory, args.skip, args.window, args.alert_cutoff)
    elif args.command == "peek":
        peek(args.dataset, args.path)
    elif args.command == "list":
        for file in sorted(results_dir().glob("*.json")) if results_dir().exists() else []:
            report = json.loads(file.read_text())
            if "judged" not in report:  # e.g. a learned inventory kept in the same folder
                continue
            print(f"{file.name:<28} {report['judged']:>9,} judged  recall {report['raised']['recall']}  false alarms {report['raised']['false_positive_rate']}  AUC {report['auc']}")
    else:
        compare(args.first, args.second)
    return 0


if __name__ == "__main__":
    sys.exit(main())
