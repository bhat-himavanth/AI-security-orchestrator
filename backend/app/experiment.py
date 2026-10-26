"""Run the pipeline over a labelled dataset in different configurations, store every prediction, and analyse the runs.

    python -m app.experiment configs
    python -m app.experiment run DATASET CONFIG [--split test|train|all] [--limit N] [--repeat K] [--name NAME] [--stub-ai] [--force]
    python -m app.experiment runs
    python -m app.experiment report RUN [RUN ...] [--point blocked|flagged|any] [--reps N] [--json]
    python -m app.experiment show RUN [--point ...] [--reps N] [--json]
    python -m app.experiment compare RUN_A RUN_B [--point ...] [--reps N] [--json]

A run is stored in app/data/eval/runs/NAME/ (meta.json and predictions.jsonl), so a slow run with the model is done once and analysed many times.
The configs are in app/data/experiment.json. "Positive" means phishing; the operating point says which final actions count as a detection.
The circuit breaker of the policy is switched off inside evaluation runs (it would stop acting after 20 quarantines in an hour and distort the result).
No look-up of domain age over the network is made (ENABLE_RDAP_LOOKUP is off): an evaluation must not contact a third party for thousands of domains.
"""
import argparse
import copy
import hashlib
import json
import math
import os
import random
import sys
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app import dataset as datasets
from app import stats
from app.adaptive import Mode, decide_adaptive
from app.ai import STATS as AI_STATS
from app.ai import AiError, ai_status
from app.decision import Action
from app.fusion import fuse
from app.policy import PolicyMode, evaluate_policy
from app.runner import run_modules
from app.schemas import SecurityEvent
from app.security_modules.registry import REGISTRY
from app.security_modules.utils import load_data

CONFIG_KEYS = {"describe", "mode", "policy", "static", "correlation", "use_age", "drop_modules"}
DATA_FILES = ("heuristics.json", "fusion.json", "correlation.json", "rules.json", "routing.json", "policy.json", "ai.json")


# ---------- settings ----------

def settings() -> dict:
    found = load_data("experiment.json")
    validate_settings(found)
    return found


def validate_settings(found: dict) -> None:
    """Fail loudly on a broken settings file instead of running the wrong experiment."""
    actions = {action.value for action in Action}
    for name, listed in found["operating_points"].items():
        if not listed or not set(listed) <= actions:
            raise ValueError(f"operating point '{name}' must list known actions")
    if found["default_operating_point"] not in found["operating_points"]:
        raise ValueError("default_operating_point is not an operating point")
    for name, entry in found["configs"].items():
        unknown = set(entry) - CONFIG_KEYS
        if unknown:
            raise ValueError(f"config '{name}' has unknown keys {sorted(unknown)}")
        if entry.get("mode") not in {mode.value for mode in Mode}:
            raise ValueError(f"config '{name}': mode must be one of {[mode.value for mode in Mode]}")
        if entry.get("policy") is not None and entry["policy"] not in {mode.value for mode in PolicyMode}:
            raise ValueError(f"config '{name}': policy must be one of {[mode.value for mode in PolicyMode]}")
        for module in entry.get("drop_modules", []):
            if module not in REGISTRY:
                raise ValueError(f"config '{name}': unknown module '{module}'")
        for key in ("static", "correlation", "use_age"):
            if key in entry and not isinstance(entry[key], bool):
                raise ValueError(f"config '{name}': {key} must be true or false")
    if int(found["bootstrap"]["reps"]) < 0 or found["calibration_bins"] < 1:
        raise ValueError("bootstrap.reps and calibration_bins must be positive")


def needs_ai(entry: dict) -> bool:
    return entry["mode"] != Mode.BASELINE_ONLY.value


def runs_dir() -> Path:
    return datasets.eval_dir() / "runs"


def run_dir(name: str) -> Path:
    if not name or not all(ch.isalnum() or ch in "_.-" for ch in name):
        raise ValueError("a run name may only hold letters, digits, dot, dash and underscore")
    return runs_dir() / name


@contextmanager
def environment(**values):
    saved = {key: os.environ.get(key) for key in values}
    os.environ.update({key: value for key, value in values.items()})
    try:
        yield
    finally:
        for key, value in saved.items():
            os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)


class StubAi:
    """Stands in for the model: a fixed answer. A run with it tests the plumbing only; its metrics say nothing about the real model."""

    def __init__(self):
        self.calls = 0

    def __call__(self, config, messages, schema):
        self.calls += 1
        verdict = {"reason": "Stand-in answer for a plumbing test.", "risk": "MEDIUM", "attack_type": "PHISHING",
                   "recommended_action": "REVIEW", "confidence": 0.7, "requires_more_analysis": False, "cited_evidence": []}
        return json.dumps(verdict), {"prompt_tokens": 600, "output_tokens": 90}


# ---------- running ----------

def select_rows(rows: list[dict], split: str, limit: int | None, seed: int) -> list[dict]:
    if split not in ("train", "test", "all"):
        raise ValueError("split must be train, test or all")
    chosen = [row for row in rows if split == "all" or row["split"] == split]
    if limit:
        rng = random.Random(seed)
        picked = []
        for label, share in (("phishing", math.ceil(limit / 2)), ("benign", limit // 2)):
            group = [row for row in chosen if row["label"] == label]
            rng.shuffle(group)
            picked.extend(group[:share])
        chosen = sorted(picked, key=lambda row: row["event_id"])
    if not chosen:
        raise ValueError("no events selected (check the split and the limit)")
    return chosen


def predict(row: dict, entry: dict, names: list[str], correlation: dict, policy_config: dict | None, ai_client, repeat: int) -> dict:
    payload = {"url": row["url"]}
    if entry.get("use_age", True) and "domain_age_days" in row:
        payload["domain_age_days"] = row["domain_age_days"]
    event = SecurityEvent(event_id=row["event_id"], payload=payload)
    started = time.perf_counter()
    results = run_modules(event, names)
    fused = fuse(event.event_id, results, correlation=correlation)
    outcome = decide_adaptive(fused, entry["mode"], ai_client=ai_client)
    decision = outcome.decision
    if policy_config is not None:
        policy = evaluate_policy(decision, outcome.baseline, outcome.route, entry["policy"], policy_config)
        final, queue, execution, rules = policy.final_action.value, policy.queue, policy.execution, policy.rules_fired
    else:
        final = decision.recommended_action.value
        queue, execution, rules = ("analyst_review" if final == Action.REVIEW.value else "none"), "automatic", []
    return {
        "event_id": row["event_id"], "label": row["label"], "split": row["split"], "repeat": repeat,
        "kind": row.get("kind"), "domain": datasets.domain_of(row["url"]),
        "recommended": decision.recommended_action.value, "final": final,
        "risk": fused.scores.combined_risk, "uncertainty": fused.scores.data_uncertainty,
        "decided_by": decision.decided_by, "route": outcome.route.route_id, "path": outcome.route.path,
        "ai_called": outcome.route.ai_called, "ai_status": outcome.ai.status if outcome.ai else None,
        "queue": queue, "execution": execution, "policy_rules": rules, "baseline_rules": outcome.baseline.rules_fired,
        "ms": round((time.perf_counter() - started) * 1000, 3),
    }


def data_fingerprint() -> dict:
    """Short hashes of the settings files, so a stored run says which rules produced it."""
    return {name: hashlib.sha256((datasets.DATA_DIR / name).read_bytes()).hexdigest()[:12] for name in DATA_FILES if (datasets.DATA_DIR / name).exists()}


def execute(rows: list[dict], config_name: str, entry: dict, found: dict, stub_ai: bool = False, repeat: int = 1) -> tuple[list[dict], dict]:
    """Run every row through the configured pipeline. Returns the predictions and facts about the run."""
    names = [name for name in REGISTRY if name not in entry.get("drop_modules", [])]
    correlation = load_data("correlation.json")
    if entry.get("correlation") is False:
        correlation = {**correlation, "enabled": False}
    policy_config = None
    if entry.get("policy"):
        policy_config = copy.deepcopy(load_data("policy.json"))
        policy_config["circuit_breaker"]["max_disruptive_per_window"] = 10 ** 9
    uses_ai = needs_ai(entry)
    if uses_ai and not stub_ai:
        status = ai_status()
        if not (status["reachable"] and status["model_present"]):
            raise ValueError(f"the local model is not usable ({status.get('error') or 'model missing'}); start Ollama, or add --stub-ai to test the plumbing only")
    client = StubAi() if (uses_ai and stub_ai) else None
    repeat = repeat if uses_ai else 1
    before = dict(AI_STATS)
    started = time.perf_counter()
    environments = {"ENABLE_RDAP_LOOKUP": "false"}
    if entry.get("static"):
        environments["INTEL_ENABLED"] = "false"
    predictions = []
    with environment(**environments):
        for number in range(1, repeat + 1):
            for row in rows:
                predictions.append(predict(row, entry, names, correlation, policy_config, client, number))
    delta = {key: round(AI_STATS[key] - before[key], 1) for key in AI_STATS}
    facts = {"config": config_name, "entry": entry, "events": len(rows), "repeats": repeat, "stub_ai": bool(uses_ai and stub_ai),
             "seconds": round(time.perf_counter() - started, 2), "ai": delta, "data_hashes": data_fingerprint(),
             "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    return predictions, facts


def save_run(name: str, predictions: list[dict], meta: dict) -> Path:
    folder = run_dir(name)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "predictions.jsonl").write_text("".join(json.dumps(item, sort_keys=True) + "\n" for item in predictions), encoding="utf-8")
    (folder / "meta.json").write_text(json.dumps({**meta, "name": name}, indent=2, sort_keys=True), encoding="utf-8")
    return folder


def load_run(name: str) -> tuple[dict, list[dict]]:
    folder = run_dir(name)
    if not (folder / "predictions.jsonl").exists():
        raise ValueError(f"run '{name}' not found in {runs_dir()}. List the runs with 'runs'")
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (folder / "predictions.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    return meta, rows


# ---------- analysing ----------

def percentile(values: list[float], share: float):
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(share * len(ordered)))], 3)


def metrics(rows: list[dict], actions: list[str], found: dict, reps: int | None = None) -> dict:
    """Detection, ranking, calibration, cost and human workload for one set of predictions (one repeat)."""
    reps = found["bootstrap"]["reps"] if reps is None else reps
    seed = found["bootstrap"]["seed"]
    truth = [row["label"] == "phishing" for row in rows]
    flagged = [row["final"] in actions for row in rows]
    scores = [row["risk"] for row in rows]
    c = stats.confusion(truth, flagged)
    positives, negatives = c["tp"] + c["fn"], c["fp"] + c["tn"]

    def f1_of(indices):
        tp = sum(1 for i in indices if truth[i] and flagged[i])
        fp = sum(1 for i in indices if not truth[i] and flagged[i])
        fn = sum(1 for i in indices if truth[i] and not flagged[i])
        return 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else None

    def auc_of(indices):
        return stats.auc([scores[i] for i in indices], [truth[i] for i in indices])

    calibration = stats.calibration(scores, truth, found["calibration_bins"])
    slices: dict = {}
    for row, hit in zip(rows, flagged):
        if row.get("kind"):
            entry = slices.setdefault(f"{row['label']}/{row['kind']}", {"events": 0, "flagged": 0})
            entry["events"] += 1
            entry["flagged"] += int(hit)
    for entry in slices.values():
        entry["flagged_rate"] = stats.ratio(entry["flagged"], entry["events"])

    queued = [row for row in rows if row["queue"] in found["human_queues"]]
    domains = {row["domain"] for row in queued}
    ai_rows = [row for row in rows if row["ai_called"]]
    times = [row["ms"] for row in rows]
    return {
        "events": len(rows), "phishing": positives, "benign": negatives, "operating_point_actions": actions,
        "tp": c["tp"], "fp": c["fp"], "tn": c["tn"], "fn": c["fn"],
        "recall": c["recall"], "recall_ci": stats.wilson(c["tp"], positives),
        "false_positive_rate": c["false_positive_rate"], "false_positive_rate_ci": stats.wilson(c["fp"], negatives),
        "false_negative_rate": c["false_negative_rate"],
        "precision": c["precision"], "f1": c["f1"], "f1_ci": stats.bootstrap_ci(len(rows), f1_of, reps, seed) if reps else None,
        "accuracy": c["accuracy"],
        "auc": stats.auc(scores, truth), "auc_ci": stats.bootstrap_ci(len(rows), auc_of, reps, seed) if reps else None,
        "average_precision": stats.average_precision(scores, truth),
        "brier": stats.brier(scores, truth), "ece": calibration["ece"], "calibration": calibration["bins"],
        "final_actions": dict(sorted(Counter(row["final"] for row in rows).items())),
        "slices": dict(sorted(slices.items())),
        "cost": {
            "ai_calls": len(ai_rows), "ai_call_rate": stats.ratio(len(ai_rows), len(rows)),
            "ai_fallbacks": sum(row["ai_status"] == "fallback" for row in rows),
            "mean_ms": round(sum(times) / len(times), 3) if times else None, "median_ms": percentile(times, 0.5), "p95_ms": percentile(times, 0.95),
            "mean_ms_when_ai_called": round(sum(row["ms"] for row in ai_rows) / len(ai_rows), 1) if ai_rows else None,
        },
        "workload": {
            "events_in_human_queue": len(queued), "share_of_events": stats.ratio(len(queued), len(rows)),
            "unique_domains": len(domains), "joined_if_merged": len(queued) - len(domains),
            "detections_waiting_for_approval": sum(hit and row["execution"] == "pending_approval" for row, hit in zip(rows, flagged)),
            "phishing_in_queue": sum(row["label"] == "phishing" for row in queued),
            "benign_in_queue": sum(row["label"] == "benign" for row in queued),
        },
    }


def summarize_run(meta: dict, rows: list[dict], point: str, found: dict, reps: int | None = None) -> dict:
    actions = found["operating_points"][point]
    repeats = sorted({row["repeat"] for row in rows})
    per_repeat = [metrics([row for row in rows if row["repeat"] == number], actions, found, reps if number == repeats[0] else 0) for number in repeats]
    result = {"run": meta["name"], "config": meta["config"], "point": point, "stub_ai": meta.get("stub_ai", False), "metrics": per_repeat[0], "repeats": len(repeats)}
    if len(repeats) > 1:
        result["repeat_summary"] = {
            "recall": stats.summarize([m["recall"] for m in per_repeat if m["recall"] is not None]),
            "false_positive_rate": stats.summarize([m["false_positive_rate"] for m in per_repeat if m["false_positive_rate"] is not None]),
            "ai_calls": stats.summarize([m["cost"]["ai_calls"] for m in per_repeat]),
        }
    return result


def compare_runs(rows_a: list[dict], rows_b: list[dict], actions: list[str], found: dict, reps: int | None = None) -> dict:
    """Paired comparison on the events both runs saw (first repeat of each)."""
    reps = found["bootstrap"]["reps"] if reps is None else reps
    first_a = {row["event_id"]: row for row in rows_a if row["repeat"] == 1}
    first_b = {row["event_id"]: row for row in rows_b if row["repeat"] == 1}
    ids = sorted(first_a.keys() & first_b.keys())
    if not ids:
        raise ValueError("the two runs have no event in common")
    truth = [first_a[i]["label"] == "phishing" for i in ids]
    pred_a = [first_a[i]["final"] in actions for i in ids]
    pred_b = [first_b[i]["final"] in actions for i in ids]
    right_a = [p == t for p, t in zip(pred_a, truth)]
    right_b = [p == t for p, t in zip(pred_b, truth)]

    def mcnemar(selection):
        only_a = sum(1 for k in selection if right_a[k] and not right_b[k])
        only_b = sum(1 for k in selection if not right_a[k] and right_b[k])
        return stats.mcnemar_exact(only_a, only_b)

    everyone = list(range(len(ids)))
    phishing = [k for k in everyone if truth[k]]
    benign = [k for k in everyone if not truth[k]]

    def rate(indices, predictions, positive_truth):
        pool = [i for i in indices if truth[i] == positive_truth]
        return sum(predictions[i] for i in pool) / len(pool) if pool else None

    def difference(positive_truth):
        def statistic(indices):
            a, b = rate(indices, pred_a, positive_truth), rate(indices, pred_b, positive_truth)
            return None if a is None or b is None else a - b
        value = statistic(everyone)
        return {"value": None if value is None else round(value, 4),
                "ci": stats.bootstrap_ci(len(ids), statistic, reps, found["bootstrap"]["seed"]) if reps else None}

    return {
        "events": len(ids), "only_in_first": len(first_a.keys() - first_b.keys()), "only_in_second": len(first_b.keys() - first_a.keys()),
        "phishing": len(phishing), "benign": len(benign),
        "accuracy_first": stats.ratio(sum(right_a), len(ids)), "accuracy_second": stats.ratio(sum(right_b), len(ids)),
        "mcnemar_all": mcnemar(everyone), "mcnemar_phishing": mcnemar(phishing), "mcnemar_benign": mcnemar(benign),
        "recall_difference": difference(True), "false_positive_rate_difference": difference(False),
        "first_right_second_wrong": [ids[k] for k in everyone if right_a[k] and not right_b[k]][:5],
        "first_wrong_second_right": [ids[k] for k in everyone if not right_a[k] and right_b[k]][:5],
    }


# ---------- printing ----------

def pct(value) -> str:
    return "-" if value is None else f"{value * 100:.1f}%"


def pct_ci(value, interval) -> str:
    return pct(value) if not interval else f"{pct(value)} [{interval[0] * 100:.1f}-{interval[1] * 100:.1f}]"


def num(value, digits: int = 3) -> str:
    return "-" if value is None else f"{value:.{digits}f}"


def print_table(header: list[str], body: list[list[str]]) -> None:
    widths = [max(len(str(row[i])) for row in [header] + body) for i in range(len(header))]
    print("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(header)))
    print("  ".join("-" * widths[i] for i in range(len(header))))
    for row in body:
        print("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))


def run_warnings(meta: dict) -> list[str]:
    notes = []
    if meta.get("dataset_synthetic"):
        notes.append("SYNTHETIC dataset: it tests the tooling and shows how hard cases are treated. It is not evidence about real phishing.")
    if meta.get("stub_ai"):
        notes.append("STAND-IN AI: the model was replaced by a fixed answer. Only the plumbing is tested; ignore these detection numbers.")
    ai = meta.get("ai", {})
    if ai.get("calls") and ai.get("calls") == ai.get("fallbacks") and not meta.get("stub_ai"):
        notes.append("The model was called but every call fell back to the rules; these results equal the rules-only results.")
    return notes


def print_report(summaries: list[dict], metas: dict[str, dict]) -> None:
    seen = set()
    for summary in summaries:
        for note in run_warnings(metas[summary["run"]]):
            if note not in seen:
                print("WARNING: " + note)
                seen.add(note)
    header = ["run", "events", "recall (95% CI)", "false pos. rate (95% CI)", "precision", "F1", "AUC", "AP", "Brier", "ECE", "AI calls", "human queue", "mean ms"]
    body = []
    for s in summaries:
        m = s["metrics"]
        body.append([s["run"], str(m["events"]), pct_ci(m["recall"], m["recall_ci"]), pct_ci(m["false_positive_rate"], m["false_positive_rate_ci"]),
                     pct(m["precision"]), num(m["f1"]), num(m["auc"]), num(m["average_precision"]), num(m["brier"]), num(m["ece"]),
                     str(m["cost"]["ai_calls"]), pct(m["workload"]["share_of_events"]), num(m["cost"]["mean_ms"], 1)])
    print(f"Operating point '{summaries[0]['point']}': a detection is a final action in {summaries[0]['metrics']['operating_point_actions']}.")
    print_table(header, body)
    for s in summaries:
        if s.get("repeat_summary"):
            r = s["repeat_summary"]
            print(f"{s['run']}: {s['repeats']} repeats; recall mean {pct(r['recall']['mean'])} sd {pct(r['recall']['sd'])}; "
                  f"false positive rate mean {pct(r['false_positive_rate']['mean'])} sd {pct(r['false_positive_rate']['sd'])}")


def print_show(summary: dict, meta: dict, found: dict) -> None:
    for note in run_warnings(meta):
        print("WARNING: " + note)
    m = summary["metrics"]
    print(f"Run {summary['run']}  (config {summary['config']}, {m['events']} events: {m['phishing']} phishing, {m['benign']} benign)")
    print(f"Operating point '{summary['point']}': detection = final action in {m['operating_point_actions']}")
    print(f"  true positives {m['tp']}, false positives {m['fp']}, true negatives {m['tn']}, false negatives {m['fn']}")
    print(f"  recall {pct_ci(m['recall'], m['recall_ci'])}   false positive rate {pct_ci(m['false_positive_rate'], m['false_positive_rate_ci'])}   "
          f"false negative rate {pct(m['false_negative_rate'])}")
    print(f"  precision {pct(m['precision'])}   F1 {num(m['f1'])} {m['f1_ci'] or ''}   accuracy {pct(m['accuracy'])}")
    print(f"  AUC {num(m['auc'])} {m['auc_ci'] or ''}   average precision {num(m['average_precision'])}   Brier {num(m['brier'])}   ECE {num(m['ece'])}")
    print(f"  final actions: {m['final_actions']}")
    cost, work = m["cost"], m["workload"]
    print(f"  cost: AI called for {cost['ai_calls']} events ({pct(cost['ai_call_rate'])}), {cost['ai_fallbacks']} fell back; "
          f"mean {num(cost['mean_ms'], 1)} ms, median {num(cost['median_ms'], 1)} ms, 95th percentile {num(cost['p95_ms'], 1)} ms; "
          f"mean when the AI was called {num(cost['mean_ms_when_ai_called'], 1)} ms")
    print(f"  human workload: {work['events_in_human_queue']} events ({pct(work['share_of_events'])}) need a person: "
          f"{work['phishing_in_queue']} phishing, {work['benign_in_queue']} benign; {work['detections_waiting_for_approval']} detections wait for approval before they act; {work['unique_domains']} distinct domains "
          f"({work['joined_if_merged']} would join an open item if the queue merges per domain)")
    if m["slices"]:
        print("  by recipe (share flagged; for phishing this is the detection rate, for benign the false alarm rate):")
        for name, entry in m["slices"].items():
            print(f"    {name:<32} {entry['flagged']:>4} of {entry['events']:<4} {pct(entry['flagged_rate'])}")
    print("  calibration of the combined risk score (a hand-set noisy-OR, not a probability: read it as 'does a higher score mean more phishing'):")
    for item in m["calibration"]:
        print(f"    score {item['from']:.1f}-{item['to']:.1f}: {item['events']:>4} events, mean score {item['mean_score']:.2f}, really phishing {pct(item['phishing_share'])}")
    if summary.get("repeat_summary"):
        print(f"  repeats: {summary['repeat_summary']}")


def print_compare(result: dict, first: str, second: str, point: str) -> None:
    print(f"Comparison at operating point '{point}': FIRST = {first}, SECOND = {second}")
    print(f"  events in common: {result['events']} ({result['phishing']} phishing, {result['benign']} benign); only in first: {result['only_in_first']}, only in second: {result['only_in_second']}")
    print(f"  accuracy: first {pct(result['accuracy_first'])}, second {pct(result['accuracy_second'])}")
    for key, label in (("mcnemar_all", "all events"), ("mcnemar_phishing", "phishing only"), ("mcnemar_benign", "benign only")):
        t = result[key]
        print(f"  McNemar ({label}): first right/second wrong = {t['b']}, first wrong/second right = {t['c']}, p = {t['p_value']}")
    for key, label in (("recall_difference", "recall"), ("false_positive_rate_difference", "false positive rate")):
        d = result[key]
        interval = "not computed" if not d["ci"] else f"{d['ci'][0] * 100:+.1f} to {d['ci'][1] * 100:+.1f}"
        print(f"  {label}: first minus second = {'-' if d['value'] is None else format(d['value'] * 100, '+.1f')} percentage points, 95% interval {interval}")
    print(f"  examples, first right / second wrong: {result['first_right_second_wrong']}; first wrong / second right: {result['first_wrong_second_right']}")
    print("  p below 0.05 means the difference is unlikely to be chance on this dataset. With many comparisons some will pass by luck; "
          "an interval that includes 0 means the difference is not established.")


# ---------- command line ----------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.experiment", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("configs")
    commands.add_parser("runs")
    run = commands.add_parser("run")
    run.add_argument("dataset")
    run.add_argument("config")
    run.add_argument("--split", default="test")
    run.add_argument("--limit", type=int)
    run.add_argument("--repeat", type=int, default=1)
    run.add_argument("--seed", type=int, default=1)
    run.add_argument("--name")
    run.add_argument("--stub-ai", action="store_true")
    run.add_argument("--force", action="store_true")
    run.add_argument("--point")
    run.add_argument("--reps", type=int)
    for command, count in (("report", "+"), ("show", 1), ("compare", 2)):
        sub = commands.add_parser(command)
        sub.add_argument("runs", nargs=count)
        sub.add_argument("--point")
        sub.add_argument("--reps", type=int)
        sub.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        found = settings()
        point = getattr(args, "point", None) or found["default_operating_point"]
        if point not in found["operating_points"]:
            raise ValueError(f"operating point must be one of {list(found['operating_points'])}")
        if args.command == "configs":
            for name, entry in found["configs"].items():
                print(f"{name:<22} {'needs the model' if needs_ai(entry) else 'no model':<16} {entry['describe']}")
        elif args.command == "runs":
            for folder in sorted(runs_dir().iterdir()) if runs_dir().exists() else []:
                if (folder / "meta.json").exists():
                    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
                    print(f"{folder.name:<40} config {meta['config']:<20} {meta['events']} events x {meta['repeats']}{'  [stand-in AI]' if meta.get('stub_ai') else ''}{'  [synthetic]' if meta.get('dataset_synthetic') else ''}")
        elif args.command == "run":
            if args.config not in found["configs"]:
                raise ValueError(f"unknown config '{args.config}'; see 'configs'")
            entry = found["configs"][args.config]
            if args.repeat < 1:
                raise ValueError("--repeat must be at least 1")
            rows = select_rows(datasets.read_dataset(args.dataset), args.split, args.limit, args.seed)
            if needs_ai(entry) and not args.stub_ai and not args.force and len(rows) > found["slow_guard_events"]:
                raise ValueError(f"{len(rows)} events with the model would take very long on a CPU (tens of seconds per call). Use --limit N (a balanced sample), or --force")
            name = args.name or f"{args.dataset}.{args.config}.{args.split}" + (f".n{args.limit}" if args.limit else "") + (".stub" if args.stub_ai and needs_ai(entry) else "")
            predictions, facts = execute(rows, args.config, entry, found, args.stub_ai, args.repeat)
            facts.update(dataset=args.dataset, split=args.split, limit=args.limit, dataset_synthetic=bool(datasets.read_meta(args.dataset).get("synthetic")))
            folder = save_run(name, predictions, facts)
            print(f"Saved {len(predictions)} predictions ({facts['events']} events x {facts['repeats']}) in {facts['seconds']} s to {folder}")
            meta, saved = load_run(name)
            print_report([summarize_run(meta, saved, point, found, args.reps)], {name: meta})
        elif args.command == "report":
            metas, summaries = {}, []
            for name in args.runs:
                meta, saved = load_run(name)
                metas[name] = meta
                summaries.append(summarize_run(meta, saved, point, found, args.reps))
            print(json.dumps(summaries, indent=2)) if args.json else print_report(summaries, metas)
        elif args.command == "show":
            meta, saved = load_run(args.runs[0])
            summary = summarize_run(meta, saved, point, found, args.reps)
            print(json.dumps(summary, indent=2)) if args.json else print_show(summary, meta, found)
        else:
            (meta_a, rows_a), (meta_b, rows_b) = load_run(args.runs[0]), load_run(args.runs[1])
            result = compare_runs(rows_a, rows_b, found["operating_points"][point], found, args.reps)
            print(json.dumps(result, indent=2)) if args.json else print_compare(result, args.runs[0], args.runs[1], point)
    except (ValueError, OSError, AiError) as error:
        print(f"ERROR: {error}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
