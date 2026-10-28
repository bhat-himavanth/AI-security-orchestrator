"""Learned aggregator: learn how to combine the signals of the cheap modules from labelled examples.

    python -m app.aggregator features
    python -m app.aggregator train DATASET [--name NAME] [--live]
    python -m app.aggregator models
    python -m app.aggregator show NAME
    python -m app.aggregator evaluate NAME DATASET [--split test] [--other] [--allow-train] [--run RUN_NAME]   (three runs: rules, tuned rules, learned)
    python -m app.aggregator control DATASET [--seed N]
    python -m app.aggregator explain NAME --url URL [--age DAYS]

The hand-set rules (Phases 5 to 6b) turn signals into one risk number with fixed weights. This module replaces only that
combination step: a logistic regression over the signals, trained on the TRAIN split of a dataset (Phase 14) and judged on the
TEST split. The test split is never used for training, for choosing the regularisation or for choosing the thresholds.

Three things are compared on the same test events: the hand-set rules as they are, the SAME rule score with its cut-offs tuned on the
training split for the same false-positive targets, and the learned model. Only the last two differ in what they are asked to do equally
well: the hand-set cut-offs are conservative, so beating them proves little about combining the signals better.

The reputation module is left out of the features by default. In a dataset built from threat feeds a feed hit IS the label, and a
model would learn to look the answer up instead of judging the link. A known-malicious hit still keeps the rule decision.
Only the signals, never the URL, go into the model, and the model file holds numbers and feature names only.
"""
import argparse
import hashlib
import json
import math
import random
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from app import dataset as datasets
from app import experiment, stats
from app.decision import Action, decide_baseline
from app.fusion import FusedEvidence, fuse
from app.runner import run_modules
from app.schemas import Direction, SecurityEvent, Severity, SEVERITY_RANK
from app.security_modules.registry import REGISTRY
from app.security_modules.utils import load_data
from app.signals import SIGNALS

LADDER = [action.value for action in Action]  # ALLOW, ALERT, REVIEW, QUARANTINE, BLOCK
MODEL_FORMAT = 2


class AggregatorError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.message, self.status = message, status


# ---------- settings ----------

def settings() -> dict:
    found = load_data("aggregator.json")
    validate_settings(found)
    return found


def validate_settings(found: dict) -> None:
    """Fail loudly on a broken settings file instead of training the wrong model."""
    for name in found["exclude_modules"]:
        if name not in REGISTRY:
            raise ValueError(f"exclude_modules: unknown module '{name}'")
    if len(found["exclude_modules"]) >= len(REGISTRY):
        raise ValueError("exclude_modules leaves no module to learn from")
    training = found["training"]
    if training["folds"] < 2 or not training["l2_grid"] or min(training["l2_grid"]) <= 0:
        raise ValueError("training needs at least 2 folds and a list of positive l2 values")
    if training["max_iterations"] < 1 or training["tolerance"] <= 0 or training["max_rows"] < 2 * training["min_rows_per_class"]:
        raise ValueError("training.max_iterations, tolerance, max_rows and min_rows_per_class are not usable")
    targets = found["targets"]
    if set(targets) != {"ALERT", "REVIEW", "QUARANTINE"}:
        raise ValueError("targets must name ALERT, REVIEW and QUARANTINE")
    if not 0 < targets["QUARANTINE"] <= targets["REVIEW"] <= targets["ALERT"] < 1:
        raise ValueError("false-positive targets must satisfy 0 < QUARANTINE <= REVIEW <= ALERT < 1")
    for signal in found["keep_rule_action_for"]:
        if signal not in SIGNALS:
            raise ValueError(f"keep_rule_action_for: unknown signal '{signal}'")
    if found["features"]["age_cap_days"] < 1 or found["features"]["count_cap"] < 1:
        raise ValueError("features.age_cap_days and features.count_cap must be positive")


# ---------- the features ----------

def feature_names(config: dict) -> list[str]:
    left_out = set(config["exclude_modules"])
    names = [f"signal:{signal.id}" for signal in SIGNALS.values() if signal.direction != Direction.NEUTRAL and signal.module not in left_out]
    names += [f"module_risk:{module}" for module in REGISTRY if module not in left_out]
    names += ["correlation_risk", "domain_age", "domain_age_known", "impersonation_similarity",
              "risk_signal_count", "benign_signal_count", "gap_signal_count", "max_risk_severity"]
    return names


def featurize(fused: FusedEvidence, config: dict) -> dict[str, float]:
    """The non-zero features of one event, each between 0 and 1. Built from the fused evidence only: no URL, no host."""
    left_out = set(config["exclude_modules"])
    cap, age_cap = config["features"]["count_cap"], config["features"]["age_cap_days"]
    kept = [item for item in fused.evidence if item.module not in left_out]
    values: dict[str, float] = {}
    counts = Counter()
    worst = 0
    for item in kept:
        if item.direction == Direction.NEUTRAL:
            continue
        values[f"signal:{item.signal}"] = 1.0
        counts[item.direction] += 1
        if item.direction == Direction.RISK:
            worst = max(worst, SEVERITY_RANK[item.severity])
    for summary in fused.modules:
        if summary.module not in left_out and summary.risk_score:
            values[f"module_risk:{summary.module}"] = summary.risk_score
    age = fused.features.get("domain_age_days")
    if isinstance(age, (int, float)) and age >= 0:
        values["domain_age_known"] = 1.0
        values["domain_age"] = min(math.log1p(age), math.log1p(age_cap)) / math.log1p(age_cap)
    similarity = fused.features.get("impersonation_similarity")
    if isinstance(similarity, (int, float)) and similarity:
        values["impersonation_similarity"] = min(max(float(similarity), 0.0), 1.0)
    for name, direction in (("risk_signal_count", Direction.RISK), ("benign_signal_count", Direction.BENIGN), ("gap_signal_count", Direction.GAP)):
        if counts[direction]:
            values[name] = min(counts[direction], cap) / cap
    if fused.features.get("correlation_risk"):
        values["correlation_risk"] = float(fused.features["correlation_risk"])
    if worst:
        values["max_risk_severity"] = worst / SEVERITY_RANK[Severity.CRITICAL]
    return {name: round(value, 6) for name, value in values.items()}


# ---------- the model: a logistic regression ----------

def sigmoid(value: float) -> float:
    value = max(-30.0, min(30.0, value))
    return 1.0 / (1.0 + math.exp(-value))


def solve(matrix: list[list[float]], vector: list[float]) -> list[float]:
    """Solve matrix x = vector for a symmetric positive matrix (Gaussian elimination with the largest pivot)."""
    size = len(vector)
    table = [row[:] + [vector[i]] for i, row in enumerate(matrix)]
    for column in range(size):
        pivot = max(range(column, size), key=lambda r: abs(table[r][column]))
        if abs(table[pivot][column]) < 1e-12:
            table[pivot][column] = 1e-12
        table[column], table[pivot] = table[pivot], table[column]
        for r in range(column + 1, size):
            factor = table[r][column] / table[column][column]
            if factor:
                for c in range(column, size + 1):
                    table[r][c] -= factor * table[column][c]
    answer = [0.0] * size
    for r in range(size - 1, -1, -1):
        answer[r] = (table[r][size] - sum(table[r][c] * answer[c] for c in range(r + 1, size))) / table[r][r]
    return answer


def fit(rows: list[list[tuple[int, float]]], labels: list[int], size: int, l2: float, training: dict, start: list[float] | None = None) -> list[float]:
    """Newton's method for a ridge-regularised logistic regression. The last weight is the intercept, which is not penalised.

    A row is a list of (feature number, value) pairs and already ends with (size, 1.0) for the intercept."""
    weights = list(start) if start else [0.0] * (size + 1)
    if not start:
        share = min(max(sum(labels) / len(labels), 0.01), 0.99)
        weights[size] = math.log(share / (1.0 - share))
    penalty = [l2] * size + [1e-8]
    for _ in range(training["max_iterations"]):
        gradient = [penalty[i] * weights[i] for i in range(size + 1)]
        hessian = [[0.0] * (size + 1) for _ in range(size + 1)]
        for i in range(size + 1):
            hessian[i][i] = penalty[i]
        for row, label in zip(rows, labels):
            p = sigmoid(sum(weights[i] * v for i, v in row))
            spread = max(p * (1.0 - p), 1e-6)
            for i, a in row:
                gradient[i] += (p - label) * a
                for j, b in row:
                    hessian[i][j] += spread * a * b
        step = solve(hessian, gradient)
        weights = [w - s for w, s in zip(weights, step)]
        if max(abs(s) for s in step) < training["tolerance"]:
            break
    return weights


def predict_row(row: list[tuple[int, float]], weights: list[float]) -> float:
    return sigmoid(sum(weights[i] * v for i, v in row))


def log_loss(probabilities: list[float], labels: list[int]) -> float:
    total = 0.0
    for p, label in zip(probabilities, labels):
        p = min(max(p, 1e-9), 1 - 1e-9)
        total -= math.log(p) if label else math.log(1 - p)
    return total / len(labels)


def to_row(values: dict[str, float], index: dict[str, int], size: int) -> list[tuple[int, float]]:
    return sorted((index[name], value) for name, value in values.items() if name in index) + [(size, 1.0)]


def domain_fold(domain: str, folds: int, seed: int) -> int:
    return int(datasets.hash_key(seed, "fold:" + domain)[:8], 16) % folds


def cross_validate(rows, labels, domains, size, training) -> dict:
    """Folds are made by registered domain, so one domain is never on both sides of a fold. Returns the best l2 and the
    out-of-fold probabilities: predictions made by models that did not see the event."""
    folds = [domain_fold(domain, training["folds"], training["seed"]) for domain in domains]
    for fold in range(training["folds"]):
        held = [label for label, f in zip(labels, folds) if f == fold]
        if len(set(held)) < 2:
            raise AggregatorError(f"fold {fold} holds only one class ({len(held)} events). The training split is too small for {training['folds']} folds", 422)
    scores, best = {}, None
    for l2 in training["l2_grid"]:
        out_of_fold = [0.0] * len(rows)
        for fold in range(training["folds"]):
            inside = [k for k, f in enumerate(folds) if f != fold]
            weights = fit([rows[k] for k in inside], [labels[k] for k in inside], size, l2, training)
            for k, f in enumerate(folds):
                if f == fold:
                    out_of_fold[k] = predict_row(rows[k], weights)
        loss = log_loss(out_of_fold, labels)
        scores[str(l2)] = round(loss, 5)
        if best is None or loss < best[0]:
            best = (loss, l2, out_of_fold)
    return {"l2": best[1], "out_of_fold": best[2], "log_loss_by_l2": scores}


def threshold_for(benign_probabilities: list[float], target: float) -> float:
    """The lowest probability that still keeps the false-positive rate on benign events at or below the target."""
    ordered = sorted(benign_probabilities, reverse=True)
    allowed = math.floor(target * len(ordered))
    if allowed >= len(ordered):
        return 0.0
    return min(ordered[allowed] + 1e-6, 1.0)


def ladder_thresholds(benign_probabilities: list[float], targets: dict) -> dict:
    found = {name: threshold_for(benign_probabilities, targets[name]) for name in ("ALERT", "REVIEW", "QUARANTINE")}
    found["REVIEW"] = max(found["REVIEW"], found["ALERT"])
    found["QUARANTINE"] = max(found["QUARANTINE"], found["REVIEW"])
    return {name: round(value, 6) for name, value in found.items()}


class Model:
    """A trained aggregator: weights, thresholds and what it was trained on. Numbers and feature names only."""

    def __init__(self, data: dict):
        self.data = data
        self.names = data["features"]
        self.index = {name: k for k, name in enumerate(self.names)}
        self.weights = data["weights"]

    @property
    def size(self) -> int:
        return len(self.names)

    def probability(self, values: dict[str, float]) -> float:
        return predict_row(to_row(values, self.index, self.size), self.weights)

    def action(self, probability: float) -> str:
        for name in ("QUARANTINE", "REVIEW", "ALERT"):
            if probability >= self.data["thresholds"][name]:
                return name
        return "ALLOW"

    def rule_action(self, risk: float) -> str:
        """The action the hand-set combined risk gives with cut-offs tuned on the training split (same targets as the model)."""
        for name in ("QUARANTINE", "REVIEW", "ALERT"):
            if risk >= self.data["rule_thresholds"][name]:
                return name
        return "ALLOW"

    def contributions(self, values: dict[str, float], top: int) -> list[dict]:
        """Each feature's push on the log-odds of phishing (weight times value), the largest first."""
        parts = [(name, self.weights[self.index[name]] * value) for name, value in values.items() if name in self.index]
        parts.sort(key=lambda item: (-abs(item[1]), item[0]))
        return [{"feature": name, "push": round(push, 3)} for name, push in parts[:top] if abs(push) >= 0.0005]


def stronger(first: str, second: str) -> str:
    return first if LADDER.index(first) >= LADDER.index(second) else second


def keep_known_bad(action: str, rule_action: str, fused: FusedEvidence, config: dict) -> str:
    """A known-malicious hit keeps at least the action of the hand-set rules, whatever a score says."""
    if any(signal in fused.risk_signals for signal in config["keep_rule_action_for"]):
        return stronger(action, rule_action)
    return action


def final_action(model: Model, probability: float, rule_action: str, fused: FusedEvidence, config: dict) -> str:
    """The learned action, except that a known-malicious hit keeps at least the action of the rules."""
    return keep_known_bad(model.action(probability), rule_action, fused, config)


# ---------- models on disk ----------

def models_dir() -> Path:
    return datasets.eval_dir() / "models"


def model_path(name: str) -> Path:
    if not name or not all(ch.isalnum() or ch in "_.-" for ch in name):
        raise ValueError("a model name may only hold letters, digits, dot, dash and underscore")
    return models_dir() / f"{name}.json"


def save_model(name: str, data: dict) -> Path:
    path = model_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return path


def load_model(name: str) -> Model:
    try:
        path = model_path(name)
    except ValueError as error:
        raise AggregatorError(str(error), 422)
    if not path.exists():
        raise AggregatorError(f"model '{name}' not found in {path.parent}. Train one with 'train'", 404)
    data = json.loads(path.read_text(encoding="utf-8"))
    problem = model_problem(data)
    if problem:
        raise AggregatorError(f"model '{name}' is not usable: {problem}", 422)
    return Model(data)


def model_problem(data: dict) -> str | None:
    """A model file must match the features this code builds, or its weights would be applied to the wrong columns."""
    if data.get("format") != MODEL_FORMAT:
        return f"format {data.get('format')} is not {MODEL_FORMAT}"
    if len(data.get("weights", [])) != len(data.get("features", [])) + 1:
        return "the weights do not fit the feature list"
    config = settings()
    if data["features"] != feature_names({**config, "exclude_modules": data.get("excluded_modules", config["exclude_modules"])}):
        return "the feature list differs from the current signal catalog (retrain)"
    for key in ("thresholds", "rule_thresholds"):
        found = data.get(key, {})
        if set(found) != {"ALERT", "REVIEW", "QUARANTINE"} or not found["ALERT"] <= found["REVIEW"] <= found["QUARANTINE"]:
            return f"the {key.replace('_', ' ')} are missing or out of order"
    return None


def list_models() -> list[str]:
    folder = models_dir()
    return sorted(path.stem for path in folder.glob("*.json")) if folder.exists() else []


# ---------- computing features for a dataset ----------

def file_digest(name: str) -> str:
    return hashlib.sha256(datasets.dataset_path(name).read_bytes()).hexdigest()[:16]


def environment_for(static: bool):
    values = {"ENABLE_RDAP_LOOKUP": "false"}
    if static:
        values["INTEL_ENABLED"] = "false"
    return experiment.environment(**values)


def fuse_row(row: dict, names: list[str], correlation: dict, use_age: bool = True) -> FusedEvidence:
    payload = {"url": row["url"]}
    if use_age and "domain_age_days" in row:
        payload["domain_age_days"] = row["domain_age_days"]
    event = SecurityEvent(event_id=row["event_id"], payload=payload)
    return fuse(event.event_id, run_modules(event, names), correlation=correlation)


def training_rows(dataset: str, training: dict) -> list[dict]:
    rows = [row for row in datasets.read_dataset(dataset) if row["split"] == "train"]
    counts = Counter(row["label"] for row in rows)
    for label in ("phishing", "benign"):
        if counts[label] < training["min_rows_per_class"]:
            raise AggregatorError(f"the train split of '{dataset}' has {counts[label]} {label} events; at least {training['min_rows_per_class']} are needed", 422)
    if len(rows) > training["max_rows"]:
        rows = sorted(rows, key=lambda row: datasets.hash_key(training["seed"], row["event_id"]))[: training["max_rows"]]
    return rows


def prepare(rows: list[dict], static: bool, config: dict) -> tuple[list[dict], list[int], list[str], list[float]]:
    """The features, the labels, the registered domains and the hand-set combined risk of every row."""
    names, correlation = list(REGISTRY), load_data("correlation.json")
    values, labels, domains, risks = [], [], [], []
    with environment_for(static):
        for row in rows:
            fused = fuse_row(row, names, correlation)
            values.append(featurize(fused, config))
            labels.append(1 if row["label"] == "phishing" else 0)
            domains.append(datasets.domain_of(row["url"]))
            risks.append(fused.scores.combined_risk)
    return values, labels, domains, risks


def train(dataset: str, static: bool = True, shuffle_seed: int | None = None, config: dict | None = None) -> dict:
    """Train on the train split of a dataset. With shuffle_seed the labels are shuffled first: a control that must not learn anything."""
    config = config or settings()
    training = config["training"]
    rows = training_rows(dataset, training)
    values, labels, domains, risks = prepare(rows, static, config)
    if shuffle_seed is not None:
        random.Random(shuffle_seed).shuffle(labels)
    names = feature_names(config)
    index, size = {name: k for k, name in enumerate(names)}, len(names)
    matrix = [to_row(v, index, size) for v in values]
    started = time.perf_counter()
    cv = cross_validate(matrix, labels, domains, size, training)
    weights = fit(matrix, labels, size, cv["l2"], training)
    benign_oof = [p for p, label in zip(cv["out_of_fold"], labels) if not label]
    benign_risk = [risk for risk, label in zip(risks, labels) if not label]
    meta = datasets.read_meta(dataset)
    return {
        "format": MODEL_FORMAT, "features": names, "weights": [round(w, 6) for w in weights],
        "thresholds": ladder_thresholds(benign_oof, config["targets"]),
        "rule_thresholds": ladder_thresholds(benign_risk, config["targets"]),
        "excluded_modules": config["exclude_modules"], "static": static, "l2": cv["l2"], "targets": config["targets"],
        "training": {
            "dataset": dataset, "dataset_sha256": file_digest(dataset), "dataset_synthetic": bool(meta.get("synthetic")), "split": "train",
            "rows": len(rows), "phishing": sum(labels), "benign": len(labels) - sum(labels), "domains": len(set(domains)),
            "folds": training["folds"], "seed": training["seed"], "labels_shuffled": shuffle_seed is not None,
            "out_of_fold_auc": stats.auc(cv["out_of_fold"], [bool(label) for label in labels]),
            "out_of_fold_log_loss": round(log_loss(cv["out_of_fold"], labels), 5), "log_loss_by_l2": cv["log_loss_by_l2"],
            "seconds": round(time.perf_counter() - started, 2), "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
    }


# ---------- judging a model ----------

def learned_row(rule_row: dict, model: Model, fused: FusedEvidence, config: dict, started: float) -> dict:
    """The stored prediction of the learned aggregator, in the same shape as a run of the experiment tool."""
    values = featurize(fused, config)
    probability = model.probability(values)
    final = final_action(model, probability, rule_row["final"], fused, config)
    return {**rule_row, "recommended": final, "final": final, "risk": round(probability, 6), "decided_by": "aggregator",
            "route": "learned", "path": "learned", "ai_called": False, "ai_status": None,
            "queue": "analyst_review" if final == Action.REVIEW.value else "none", "execution": "automatic",
            "policy_rules": [], "baseline_rules": [], "ms": round((time.perf_counter() - started) * 1000, 3)}


def tuned_rules_row(rule_row: dict, model: Model, fused: FusedEvidence, config: dict) -> dict:
    """The hand-set combined risk, judged with cut-offs tuned on the training split. The score is unchanged; only the cut-offs are not hand-set."""
    final = keep_known_bad(model.rule_action(rule_row["risk"]), rule_row["final"], fused, config)
    return {**rule_row, "recommended": final, "final": final, "decided_by": "rules_tuned", "route": "rules_tuned", "path": "rules_tuned",
            "queue": "analyst_review" if final == Action.REVIEW.value else "none", "execution": "automatic",
            "policy_rules": [], "baseline_rules": []}


def evaluate(model_name: str, dataset: str, split: str = "test", other: bool = False, allow_train: bool = False, run: str | None = None) -> dict:
    model, config, found = load_model(model_name), settings(), experiment.settings()
    trained = model.data["training"]
    same = dataset == trained["dataset"]
    if same and file_digest(dataset) != trained["dataset_sha256"]:
        raise AggregatorError(f"dataset '{dataset}' has changed since '{model_name}' was trained. Retrain, or pass --other to evaluate on it anyway "
                              "(its test events may then have been seen in training)", 422)
    if not same and not other:
        raise AggregatorError(f"'{model_name}' was trained on '{trained['dataset']}'. To judge it on '{dataset}' pass --other (right for an outside test set)", 422)
    if same and split != "test" and not allow_train:
        raise AggregatorError("only the test split is an honest measure. Use --allow-train to see the (optimistic) result on training events", 422)
    rows = experiment.select_rows(datasets.read_dataset(dataset), split, None, 1)
    names, correlation, entry = list(REGISTRY), load_data("correlation.json"), found["configs"]["baseline_only"]
    static = model.data["static"]
    rules, tuned, learned = [], [], []
    started_all = time.perf_counter()
    with environment_for(static):
        for row in rows:
            rule_row = experiment.predict(row, entry, names, correlation, None, None, 1)
            started = time.perf_counter()
            fused = fuse_row(row, names, correlation)
            learned.append(learned_row(rule_row, model, fused, config, started))
            tuned.append(tuned_rules_row(rule_row, model, fused, config))
            rules.append(rule_row)
    base = run or f"{model_name}.{dataset}.{split}"
    facts = {"entry": entry, "events": len(rows), "repeats": 1, "stub_ai": False, "ai": {}, "seconds": round(time.perf_counter() - started_all, 2),
             "data_hashes": experiment.data_fingerprint(), "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "dataset": dataset, "split": split, "limit": None, "dataset_synthetic": bool(datasets.read_meta(dataset).get("synthetic")),
             "model": model_name, "static": static, "optimistic": bool(same and split != "test")}
    experiment.save_run(f"{base}.rules", rules, {**facts, "config": "baseline_only"})
    experiment.save_run(f"{base}.rules_tuned", tuned, {**facts, "config": "rules_tuned"})
    experiment.save_run(f"{base}.learned", learned, {**facts, "config": f"learned:{model_name}"})
    return {"rules_run": f"{base}.rules", "tuned_run": f"{base}.rules_tuned", "learned_run": f"{base}.learned", "events": len(rows), "facts": facts}


def control(dataset: str, seed: int = 1, repeats: int = 3) -> dict:
    """Train on shuffled labels, several times. Nothing real can be learned, so the out-of-fold AUC (against the shuffled labels) must sit
    near 0.5. The AUC on the true test labels is a random direction: it scatters on both sides of 0.5, and is shown only so that this is seen."""
    config = settings()
    rows = [row for row in datasets.read_dataset(dataset) if row["split"] == "test"]
    values, labels, _, _ = prepare(rows, True, config)
    truth = [bool(label) for label in labels]
    rounds = []
    for number in range(repeats):
        model = Model(train(dataset, static=True, shuffle_seed=seed + number, config=config))
        rounds.append({"seed": seed + number, "out_of_fold_auc": model.data["training"]["out_of_fold_auc"],
                       "test_auc": stats.auc([model.probability(v) for v in values], truth)})
    return {"test_events": len(rows), "rounds": rounds,
            "mean_out_of_fold_auc": round(sum(r["out_of_fold_auc"] for r in rounds) / len(rounds), 4)}


def score_event(event: SecurityEvent, model_name: str | None) -> dict:
    """The live endpoint: what the learned aggregator and the rules each say about one event. Advisory only: it decides nothing."""
    config = settings()
    name = model_name or config["default_model"]
    if not name:
        raise AggregatorError("no model named. Pass ?model=NAME or set default_model in aggregator.json", 422)
    model = load_model(name)
    fused = fuse(event.event_id, run_modules(event))
    rule_action = decide_baseline(fused).recommended_action.value
    values = featurize(fused, config)
    probability = model.probability(values)
    learned_action = final_action(model, probability, rule_action, fused, config)
    return {"event_id": event.event_id, "model": name, "model_static": model.data["static"],
            "rules": {"action": rule_action, "risk": fused.scores.combined_risk},
            "learned": {"action": learned_action, "probability": round(probability, 4),
                        "top_features": model.contributions(values, config["top_contributions"])},
            "agree": rule_action == learned_action,
            "note": "Advisory only: this endpoint decides nothing and stores nothing."}


# ---------- command line ----------

def print_model(name: str, data: dict) -> None:
    t = data["training"]
    print(f"Model {name}: {t['rows']} training events ({t['phishing']} phishing, {t['benign']} benign, {t['domains']} domains) from dataset '{t['dataset']}'")
    if t["dataset_synthetic"]:
        print("WARNING: trained on SYNTHETIC data. The model learned the recipe that made the links; its numbers are not evidence about real phishing.")
    if t["labels_shuffled"]:
        print("WARNING: labels were shuffled (control model).")
    print(f"  features {len(data['features'])}, feeds {'off (static)' if data['static'] else 'ON'}, left out modules {data['excluded_modules']}")
    print(f"  regularisation l2 {data['l2']} chosen by {t['folds']}-fold cross-validation by domain; log loss by l2 {t['log_loss_by_l2']}")
    print(f"  out-of-fold AUC {t['out_of_fold_auc']}  log loss {t['out_of_fold_log_loss']}  (made by models that did not see the event)")
    print(f"  thresholds (probability) {data['thresholds']} for false-positive targets {data['targets']} on the training events")
    print(f"  the hand-set combined risk, with cut-offs tuned for the same targets (the fair baseline): {data['rule_thresholds']}")
    order = sorted(zip(data["features"], data["weights"]), key=lambda item: -abs(item[1]))
    print("  strongest features (weight; positive = towards phishing):")
    for feature, weight in order[:10]:
        print(f"    {feature:<42} {weight:+.3f}")
    print(f"    intercept {data['weights'][-1]:+.3f}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.aggregator", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("features")
    commands.add_parser("models")
    sub = commands.add_parser("train")
    sub.add_argument("dataset")
    sub.add_argument("--name")
    sub.add_argument("--live", action="store_true")
    sub = commands.add_parser("show")
    sub.add_argument("name")
    sub = commands.add_parser("evaluate")
    sub.add_argument("name")
    sub.add_argument("dataset")
    sub.add_argument("--split", default="test")
    sub.add_argument("--other", action="store_true")
    sub.add_argument("--allow-train", action="store_true")
    sub.add_argument("--run")
    sub = commands.add_parser("control")
    sub.add_argument("dataset")
    sub.add_argument("--seed", type=int, default=1)
    sub.add_argument("--repeats", type=int, default=3)
    sub = commands.add_parser("explain")
    sub.add_argument("name")
    sub.add_argument("--url", required=True)
    sub.add_argument("--age", type=int)
    args = parser.parse_args(argv)
    try:
        config = settings()
        if args.command == "features":
            names = feature_names(config)
            print(f"{len(names)} features; left out modules: {config['exclude_modules']}")
            for name in names:
                print("  " + name)
        elif args.command == "models":
            for name in list_models():
                print(name)
        elif args.command == "train":
            name = args.name or f"{args.dataset}.logistic"
            data = train(args.dataset, static=not args.live)
            path = save_model(name, data)
            print(f"Saved {path.name} ({data['training']['seconds']} s)")
            print_model(name, data)
        elif args.command == "show":
            print_model(args.name, load_model(args.name).data)
        elif args.command == "evaluate":
            result = evaluate(args.name, args.dataset, args.split, args.other, args.allow_train, args.run)
            print(f"Saved {result['events']} events as three runs: {result['rules_run']} (hand-set rules), {result['tuned_run']} (the same rule score, cut-offs tuned on the training split) and {result['learned_run']} (learned)")
            if result["facts"]["optimistic"]:
                print("WARNING: these are training events. The result is optimistic and says nothing about unseen links.")
            print(f"Compare them with: python -m app.experiment report {result['rules_run']} {result['tuned_run']} {result['learned_run']}")
            print(f"The fair question (does learning to combine the signals help?) is answered by: python -m app.experiment compare {result['tuned_run']} {result['learned_run']}")
        elif args.command == "control":
            result = control(args.dataset, args.seed, args.repeats)
            print(f"Control: {len(result['rounds'])} models trained on shuffled labels")
            for item in result["rounds"]:
                print(f"  seed {item['seed']}: out-of-fold AUC {item['out_of_fold_auc']}   AUC on the {result['test_events']} true test labels {item['test_auc']}")
            print(f"  mean out-of-fold AUC {result['mean_out_of_fold_auc']}: it must be close to 0.5, otherwise something other than the signals leaks the label.")
            print("  The test AUCs are a random direction and scatter on both sides of 0.5; they are not a measure of anything.")
        else:
            event = SecurityEvent(event_id="explain-1", payload={"url": args.url, **({"domain_age_days": args.age} if args.age is not None else {})})
            answer = score_event(event, args.name)
            print(json.dumps({key: answer[key] for key in ("model", "rules", "learned", "agree")}, indent=2))
    except (ValueError, OSError, AggregatorError) as error:
        print(f"ERROR: {getattr(error, 'message', error)}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
