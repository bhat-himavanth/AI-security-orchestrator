"""A learned score for API evidence (Phase 27): does a model trained on labelled requests combine the API signals
better than the hand-set weights?

    python -m app.apisec.score train                      train on ATRDF (the development data of Phase 26)
    python -m app.apisec.score train --add-srbh PATH      also the SR-BH 2020 development rows (the first 43,646)
    python -m app.apisec.score test csic                  judge the model on held-out data, next to the rules
    python -m app.apisec.score test csic --inventory app/data/eval/apisec/csic-inventory.json --label learned
    python -m app.apisec.score test srbh --skip 43646      SR-BH without its development rows
    python -m app.apisec.score show                       the weights of the trained model

The model is the logistic regression of the link aggregator (Phase 14, app/aggregator.py): the same fitting, the same
cross-validation for the regularisation and the same way of setting cut-offs for false-positive targets. Only the
features differ: the API signals of the fused evidence, the four module scores and a few counts. No path, address or
request content goes in, and the model file holds feature names and numbers only.

Three things are compared on the same held-out requests:
  rules        the final actions of the hand-set rules, as they are
  tuned rules  the same combined risk, with cut-offs tuned on the training data for the same false-alarm targets
  learned      the model, with cut-offs tuned the same way
The live pipeline does not use the model: it stays an experiment unless it beats the rules on held-out data.
Only request-level datasets (atrdf, csic, srbh) are used: there one request is one judged client.
"""
import argparse
import json
import random
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from app import aggregator as agg
from app import stats
from app.apisec import evaluate
from app.assurance import isolated
from app.fusion import FusedEvidence
from app.schemas import SEVERITY_RANK, Direction, Severity
from app.security_modules.registry import API_REGISTRY
from app.security_modules.utils import load_data
from app.signals import API_SIGNALS

MODEL_FORMAT = 1
REQUEST_LEVEL = ("atrdf", "csic", "srbh")
SRBH_DEVELOPMENT_ROWS = 43646  # the rows used while developing the Phase 26 checks


def settings() -> dict:
    found = load_data("api_scorer.json")
    targets = found["targets"]
    if set(targets) != {"ALERT", "REVIEW", "QUARANTINE"} or not 0 < targets["QUARANTINE"] <= targets["REVIEW"] <= targets["ALERT"] < 1:
        raise ValueError("targets must name ALERT, REVIEW and QUARANTINE with 0 < QUARANTINE <= REVIEW <= ALERT < 1")
    return found


def feature_names() -> list[str]:
    names = [f"signal:{name}" for name, signal in API_SIGNALS.items() if signal.direction != Direction.NEUTRAL]
    names += [f"module_risk:{name}" for name in API_REGISTRY]
    return names + ["correlation_risk", "risk_signal_count", "gap_signal_count", "max_risk_severity"]


def featurize(fused: FusedEvidence, count_cap: int = 6) -> dict[str, float]:
    """The non-zero features of one client, each between 0 and 1, from the fused evidence only."""
    values: dict[str, float] = {}
    counts, worst = Counter(), 0
    for item in fused.evidence:
        if item.direction == Direction.NEUTRAL or item.signal not in API_SIGNALS:
            continue
        values[f"signal:{item.signal}"] = 1.0
        counts[item.direction] += 1
        if item.direction == Direction.RISK:
            worst = max(worst, SEVERITY_RANK[item.severity])
    for summary in fused.modules:
        if summary.module in API_REGISTRY and summary.risk_score:
            values[f"module_risk:{summary.module}"] = summary.risk_score
    if fused.features.get("correlation_risk"):
        values["correlation_risk"] = float(fused.features["correlation_risk"])
    for name, direction in (("risk_signal_count", Direction.RISK), ("gap_signal_count", Direction.GAP)):
        if counts[direction]:
            values[name] = min(counts[direction], count_cap) / count_cap
    if worst:
        values["max_risk_severity"] = worst / SEVERITY_RANK[Severity.CRITICAL]
    return {name: round(value, 6) for name, value in values.items()}


def collect_rows(name: str, path: str | None, limit: int | None = None, skip: int = 0, inventory: str | None = None,
                 progress=print) -> list[dict]:
    """Run a request-level dataset through the API module (as evaluate.py does) and keep, per request, the features,
    the label, the combined risk and the rules' final action."""
    if name not in REQUEST_LEVEL:
        raise SystemExit(f"{name}: only request-level datasets ({', '.join(REQUEST_LEVEL)}) can train or test the score")
    source = Path(path) if path else evaluate.raw_dir() / evaluate.DEFAULT_PATHS[name]
    if not source.exists():
        raise SystemExit(f"{source} not found: download the dataset first (Phase 26 guide, part C) or give --path")
    inventory_data = json.loads(Path(inventory).read_text()) if inventory else None
    rows: list[dict] = []

    def keep(item, label):
        fused = item["fused"]
        rows.append({"group": item["address"], "attack": int(label[0]), "kind": label[1], "values": featurize(fused),
                     "risk": fused.scores.combined_risk, "rules": item["governed"].policy.final_action.value,
                     "known_bad": bool(fused.features.get("known_bad_source"))})

    progress(f"{name}: reading {source}" + (f", skipping the first {skip:,}" if skip else "") + (f" (then {limit:,})" if limit else ""))
    with tempfile.TemporaryDirectory(prefix="apiscore-") as folder, isolated(Path(folder)):
        evaluate.judge(name, str(source), limit, progress=progress, inventory_data=inventory_data, skip=skip, keep=keep)
    return rows


def balance(rows: list[dict], max_rows: int, seed: int) -> list[dict]:
    """At most max_rows rows, as evenly split between the classes as the data allows, drawn with a fixed seed."""
    draw = random.Random(seed)
    attacks = [row for row in rows if row["attack"]]
    benign = [row for row in rows if not row["attack"]]
    half = max_rows // 2
    take_attacks = min(len(attacks), max(half, max_rows - len(benign)))
    take_benign = min(len(benign), max_rows - take_attacks)
    return draw.sample(attacks, take_attacks) + draw.sample(benign, take_benign)


def rule_cutoffs(benign_risk: list[float], targets: dict) -> dict:
    """Cut-offs on the hand-set combined risk for the same false-alarm targets as the model (the tuned rules)."""
    return agg.ladder_thresholds(benign_risk, targets)


def train(sources: list[tuple[str, str | None, int | None, int]], name: str = "api-score", config: dict | None = None,
          progress=print) -> dict:
    """sources: (dataset, path, limit, skip) per training set. Saves the model and returns it."""
    config = config or settings()
    training = config["training"]
    rows = []
    for dataset, path, limit, skip in sources:
        found = collect_rows(dataset, path, limit, skip, progress=progress)
        progress(f"  {dataset}: {len(found):,} requests ({sum(r['attack'] for r in found):,} attack)")
        rows += [{**row, "group": f"{dataset}:{row['group']}", "source": dataset} for row in found]
    used = balance(rows, training["max_rows"], training["seed"])
    names = feature_names()
    index = {feature: k for k, feature in enumerate(names)}
    vectors = [agg.to_row(row["values"], index, len(names)) for row in used]
    labels = [row["attack"] for row in used]
    if min(sum(labels), len(labels) - sum(labels)) < training["min_rows_per_class"]:
        raise SystemExit("too few rows of one class to train")
    started = time.time()
    folds = agg.cross_validate(vectors, labels, [row["group"] for row in used], len(names), training)
    weights = agg.fit(vectors, labels, len(names), folds["l2"], training)
    benign_out_of_fold = [p for p, label in zip(folds["out_of_fold"], labels) if not label]
    model = {
        "format": MODEL_FORMAT, "name": name, "kind": "api_score",
        "trained": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": [{"dataset": d, "limit": limit, "skip": skip} for d, _, limit, skip in sources],
        "rows": {"available": len(rows), "used": len(used), "attack": sum(labels), "benign": len(labels) - sum(labels)},
        "l2": folds["l2"], "log_loss_by_l2": folds["log_loss_by_l2"],
        "out_of_fold_auc": stats.auc(folds["out_of_fold"], [bool(x) for x in labels]),
        "features": names, "weights": [round(w, 6) for w in weights],
        "targets": config["targets"],
        "thresholds": agg.ladder_thresholds(benign_out_of_fold, config["targets"]),
        "rule_thresholds": rule_cutoffs([row["risk"] for row in used if not row["attack"]], config["targets"]),
        "fit_seconds": round(time.time() - started, 1),
    }
    out = model_path(name)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(model, indent=1) + "\n")
    progress(f"trained {name}: {len(used):,} rows, l2 {model['l2']}, out-of-fold AUC {model['out_of_fold_auc']}; saved {out}")
    return model


def model_path(name: str) -> Path:
    return evaluate.results_dir() / "models" / f"{name}.json"


def load(name: str) -> agg.Model:
    file = model_path(name)
    if not file.exists():
        raise SystemExit(f"{file} not found: run 'python -m app.apisec.score train' first")
    data = json.loads(file.read_text())
    if data.get("kind") != "api_score" or data.get("format") != MODEL_FORMAT or len(data["weights"]) != len(data["features"]) + 1:
        raise SystemExit(f"{file} is not an API score model of format {MODEL_FORMAT}")
    return agg.Model(data)


def learned_action(model: agg.Model, row: dict) -> str:
    """The model's action; a blocklisted client keeps the rules' BLOCK whatever the score says."""
    action = model.action(model.probability(row["values"]))
    return "BLOCK" if row["known_bad"] else action


def block(truth: list[bool], predicted: list[bool]) -> dict:
    counts = stats.confusion(truth, predicted)
    counts["recall_ci"] = stats.wilson(counts["tp"], counts["tp"] + counts["fn"])
    counts["false_positive_rate_ci"] = stats.wilson(counts["fp"], counts["fp"] + counts["tn"])
    return counts


def test(model_name: str, dataset: str, path: str | None = None, limit: int | None = None, skip: int = 0,
         inventory: str | None = None, label: str | None = None, progress=print) -> dict:
    model = load(model_name)
    rows = collect_rows(dataset, path, limit, skip, inventory, progress)
    truth = [bool(row["attack"]) for row in rows]
    probability = [model.probability(row["values"]) for row in rows]
    actions = {
        "rules": [row["rules"] for row in rows],
        "tuned_rules": [model.rule_action(row["risk"]) for row in rows],
        "learned": [learned_action(model, row) for row in rows],
    }
    report = {"model": model_name, "dataset": dataset, "skip": skip, "limit": limit,
              "inventory": Path(inventory).name if inventory else None, "judged": len(rows), "attacks": sum(truth),
              "auc": {"rules_risk": stats.auc([row["risk"] for row in rows], truth), "learned": stats.auc(probability, truth)},
              "average_precision": {"rules_risk": stats.average_precision([row["risk"] for row in rows], truth),
                                    "learned": stats.average_precision(probability, truth)}}
    for method, chosen in actions.items():
        report[method] = {
            "raised": block(truth, [action != "ALLOW" for action in chosen]),
            "acted": block(truth, [action in evaluate.ACTED for action in chosen]),
            "actions": dict(Counter(f"{'attack' if t else 'benign'}:{a}" for t, a in zip(truth, chosen))),
        }
    per_kind: dict[str, list[int]] = {}
    for row, rule, learn in zip(rows, actions["rules"], actions["learned"]):
        entry = per_kind.setdefault(row["kind"], [0, 0, 0])
        entry[0] += 1
        entry[1] += rule != "ALLOW"
        entry[2] += learn != "ALLOW"
    report["per_kind"] = {kind: {"judged": n, "rules_raised": stats.ratio(r, n), "learned_raised": stats.ratio(l, n)}
                          for kind, (n, r, l) in sorted(per_kind.items())}
    out = evaluate.results_dir() / f"score-{dataset}{'-' + label if label else ''}.json"
    out.write_text(json.dumps(report, indent=1) + "\n")
    show_test(report)
    progress(f"  saved {out}")
    return report


def show_test(report: dict) -> None:
    print(f"\n{report['dataset']}: {report['judged']:,} requests ({report['attacks']:,} attack), model {report['model']}")
    print(f"  AUC: rules' combined risk {report['auc']['rules_risk']}, learned {report['auc']['learned']}")
    print(f"  {'':<12} {'raised: recall':>15} {'false alarms':>13} {'precision':>10}   {'acted: recall':>14} {'false alarms':>13}")
    for method in ("rules", "tuned_rules", "learned"):
        r, a = report[method]["raised"], report[method]["acted"]
        print(f"  {method:<12} {r['recall']!s:>15} {r['false_positive_rate']!s:>13} {r['precision']!s:>10}   {a['recall']!s:>14} {a['false_positive_rate']!s:>13}")


def show_model(name: str, top: int = 15) -> None:
    data = json.loads(model_path(name).read_text())
    print(f"{name}: trained {data['trained']} on {data['rows']['used']:,} rows ({data['rows']['attack']:,} attack) from "
          f"{', '.join(s['dataset'] for s in data['sources'])}; l2 {data['l2']}, out-of-fold AUC {data['out_of_fold_auc']}")
    print(f"  cut-offs on the probability: {data['thresholds']}   on the rules' risk: {data['rule_thresholds']}")
    pairs = sorted(zip(data["features"], data["weights"]), key=lambda item: -abs(item[1]))
    print("  strongest weights (log-odds of an attack per unit of the feature):")
    for feature, weight in pairs[:top]:
        print(f"    {weight:+8.3f}  {feature}")
    print(f"  intercept {data['weights'][-1]:+.3f}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    learn = sub.add_parser("train", help="train on ATRDF, optionally with the SR-BH development rows")
    learn.add_argument("--name", default="api-score")
    learn.add_argument("--atrdf", help="ATRDF folder (default: data/eval/raw/api/atrdf)")
    learn.add_argument("--add-srbh", metavar="PATH", help="also train on the first 43,646 rows of this SR-BH 2020 csv")
    judge = sub.add_parser("test", help="judge the model on a held-out dataset, next to the rules")
    judge.add_argument("dataset", choices=["csic", "srbh", "atrdf"])
    judge.add_argument("--name", default="api-score")
    judge.add_argument("--path")
    judge.add_argument("--limit", type=int)
    judge.add_argument("--skip", type=int, default=0)
    judge.add_argument("--inventory")
    judge.add_argument("--label")
    look = sub.add_parser("show", help="the weights of a trained model")
    look.add_argument("--name", default="api-score")
    args = parser.parse_args(argv)

    if args.command == "train":
        sources = [("atrdf", args.atrdf, None, 0)]
        if args.add_srbh:
            sources.append(("srbh", args.add_srbh, SRBH_DEVELOPMENT_ROWS, 0))
        train(sources, args.name)
    elif args.command == "test":
        test(args.name, args.dataset, args.path, args.limit, args.skip, args.inventory, args.label)
    else:
        show_model(args.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
