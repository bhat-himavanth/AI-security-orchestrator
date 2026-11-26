"""The learned meta-model for mail (Phase 29): one model that combines every layer into the verdict of a message.

    python -m app.mailmodel train RUN [--name NAME]     train on a stored mail run (Phase 20), judge it on held-out messages
    python -m app.mailmodel train RUN --test-run FRESH  train on all of RUN, judge on another run it never saw (Phase 29b)
    python -m app.mailmodel show NAME                   the model: its features, weights, thresholds and test result
    python -m app.mailmodel status                      who decides mail now (the rules or a model), and which model
    python -m app.mailmodel textcheck RUN               is the live text model the one RUN was collected with? (it must be)

Until now the mail rules (data/mailrules.json) combined the layers by hand: the verdict of a message was the strongest of
its links and of every mail rule that applied. Phase 16 learned how to combine the link signals, but stayed advisory and
never saw the other layers. This model sees them all, as the final evaluation of Phase 20 recorded them per message:

  layer 1 and 2   the action the rules gave each link (the feeds, the URL and domain checks)       link.max_*, link.count
  message         link text against target, SPF/DKIM/DMARC, sender, attachments                  one feature per signal
  layer 3         the text model's score, or that it could not score                             text.score, text.unscored

The sandbox (layer 4) cannot be replayed on stored mail, so it is not a feature. Its signals keep their rules: when the
sandbox finds something, the verdict is at least what the rules say. A link the rules BLOCK (a known-malicious hit) is
kept the same way, and a containment the rules proposed is never lowered below REVIEW. So the model can settle what the
rules over-flagged and raise what they missed; it can never undo a feed hit or a sandbox finding, or let a message the
rules would contain go by without a person. The held-out test applies exactly these limits.

How it is judged, so that the comparison is fair. The messages of the run are split once, by a hash of each message, into
a training part (70 %) and a test part (30 %) that is never used for training or for choosing anything. The model's
thresholds are set on the training part so that, on that part, it raises as many benign messages as the rules did at
each operating point: same false alarms, and the question is how much phishing each catches. A shuffled-label control
(the same model trained on shuffled labels must predict the test part no better than the base rate) checks that the result is
not an artefact of the pipeline.

It decides live only when data/mailmodel.json says "decider": "learned", which the final report sets (question 4, with
--apply) when the test result passes the rule written in data/mailmodel.json before the run. The file holds numbers and
feature names only, no message, address or link.
"""
import argparse
import json
import random
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from app import aggregator, finaleval, stats, textclf
from app import dataset as datasets
from app.aggregator import cross_validate, fit, predict_row, stronger, threshold_for
from app.ingest import load_config as ingest_config
from app.mailsignals import load_rules
from app.security_modules.utils import load_data
from app.intel.paths import DATA_DIR

KIND = "mail_meta"
FORMAT = 1
POINTS = {"ALERT": "alert_or_higher", "REVIEW": "review_or_higher", "QUARANTINE": "quarantine_or_higher"}
LINK_LEVELS = ["ALERT", "REVIEW", "QUARANTINE", "BLOCK"]


class MailModelError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.message, self.status = message, status


def settings() -> dict:
    return load_data("mailmodel.json")


# ---------- features ----------

def message_signals() -> list[str]:
    """Every message signal a stored run can hold: the offline families of the final evaluation."""
    families = finaleval.settings()["families"]
    return sorted({signal for family in families.values() if family.get("offline") for signal in family["signals"]})


def feature_names() -> list[str]:
    return [*(f"link.max_{level}" for level in LINK_LEVELS), "link.count", "link.none", *message_signals(), "text.score", "text.unscored"]


def features(link_actions: list[str], signals, text: dict | None, config: dict | None = None) -> dict[str, float]:
    """The features of one message, the same way for a stored record and for a live message."""
    config = config or settings()
    values: dict[str, float] = {}
    strongest = max((LINK_LEVELS.index(action) for action in link_actions if action in LINK_LEVELS), default=None)
    if strongest is not None:
        values[f"link.max_{LINK_LEVELS[strongest]}"] = 1.0
    cap = config["features"]["link_count_cap"]
    values["link.count"] = min(len(link_actions), cap) / cap
    if not link_actions:
        values["link.none"] = 1.0
    known = set(message_signals())
    for signal in signals:
        if signal in known:
            values[signal] = 1.0
    if text and text.get("scored") and isinstance(text.get("score"), (int, float)):
        values["text.score"] = float(text["score"])
    else:
        values["text.unscored"] = 1.0
    return values


def record_signals(record: dict) -> set[str]:
    return {signal for found in record["signals"].values() for signal in found}


def record_features(record: dict, config: dict) -> dict[str, float]:
    return features(record["link_actions"], record_signals(record), record.get("text"), config)


def govern(action: str, link_actions: list[str], signals, rules_verdict: str, config: dict) -> tuple[str, bool]:
    """What the rules keep, applied the same way in the held-out test and live:
    a link the rules BLOCK (a feed hit) or a sandbox finding keeps at least the rules' verdict, and a containment the rules
    proposed (QUARANTINE, BLOCK) is never lowered below REVIEW: the model may hand it to a person, not let it through."""
    keep = config["keep_rules_for"]
    if config.get("decide_from") == "REVIEW" and action in ("ALLOW", "ALERT"):
        # Phase 29c: below REVIEW the model only says "no person needed"; ALLOW against ALERT stays the rules' call
        action = rules_verdict if rules_verdict in ("ALLOW", "ALERT") else "ALERT"
    kept = any(found in keep["link_actions"] for found in link_actions) or any(signal.startswith(tuple(keep["signal_prefixes"])) for signal in signals)
    verdict = stronger(action, rules_verdict) if kept else action
    if rules_verdict in ("QUARANTINE", "BLOCK"):
        verdict = stronger(verdict, keep["containment_floor"])
    return verdict, kept


def in_training(record: dict, config: dict) -> bool:
    """The fixed split: a hash of the message decides, so the same message is always on the same side."""
    share = config["split"]["train_share"]
    return int(datasets.hash_key(config["split"]["seed"], "mail:" + record["digest"])[:8], 16) / 0xFFFFFFFF < share


# ---------- the model ----------

class MailModel:
    def __init__(self, data: dict):
        self.data = data
        self.names = data["features"]
        self.index = {name: k for k, name in enumerate(self.names)}

    @property
    def name(self) -> str:
        return self.data["name"]

    def probability(self, values: dict[str, float]) -> float:
        return predict_row(aggregator.to_row(values, self.index, len(self.names)), self.data["weights"])

    def action(self, probability: float) -> str:
        for level in ("QUARANTINE", "REVIEW", "ALERT"):
            if probability >= self.data["thresholds"][level]:
                return level
        return "ALLOW"


def model_problem(data: dict) -> str | None:
    if data.get("kind") != KIND or data.get("format") != FORMAT:
        return "not a mail meta-model of this version"
    if data.get("features") != [name for name in feature_names() if name not in data.get("dropped", [])]:
        return "its features differ from the current mail signals (train it again)"
    if len(data.get("weights", [])) != len(data["features"]) + 1:
        return "the weights do not fit the feature list"
    found = data.get("thresholds", {})
    if set(found) != set(POINTS) or not found["ALERT"] <= found["REVIEW"] <= found["QUARANTINE"]:
        return "the thresholds are missing or out of order"
    return None


def load_model(name: str) -> MailModel:
    try:
        path = aggregator.model_path(name)
    except ValueError as error:
        raise MailModelError(str(error))
    if not path.exists():
        raise MailModelError(f"model '{name}' not found in {path.parent}", 404)
    data = json.loads(path.read_text(encoding="utf-8"))
    problem = model_problem(data)
    if problem:
        raise MailModelError(f"model '{name}' cannot be used: {problem}")
    return MailModel(data)


def result_path(name: str) -> Path:
    return datasets.eval_dir() / f"mailmodel-{name}.json"


# ---------- training and the held-out test ----------

def rule_verdicts(meta: dict, records: list[dict]) -> list[str]:
    """What the mail rules decided for each record, with every layer the run holds (the 'full' configuration of Phase 20)."""
    config = finaleval.configurations(finaleval.families_present(meta))["full"]
    return finaleval.verdicts(records, config, ingest_config()["verdict_order"], load_rules())


def flagged(verdicts: list[str], point: str) -> list[bool]:
    actions = finaleval.settings()["operating_points"][point]
    return [verdict in actions for verdict in verdicts]


def matched_thresholds(benign_probabilities: list[float], rule_rates: dict[str, float]) -> dict[str, float]:
    """At each level, the lowest probability that raises no more benign messages than the rules raised at that level."""
    found = {level: threshold_for(benign_probabilities, rule_rates[level]) for level in ("ALERT", "REVIEW", "QUARANTINE")}
    found["REVIEW"] = max(found["REVIEW"], found["ALERT"])
    found["QUARANTINE"] = max(found["QUARANTINE"], found["REVIEW"])
    return {level: round(value, 6) for level, value in found.items()}


def compare(truth: list[bool], learned: list[bool], rules: list[bool]) -> dict:
    """The two side by side on the same messages, with the exact McNemar test on phishing (caught) and on benign (raised)."""
    caught = [(l, r) for t, l, r in zip(truth, learned, rules) if t]
    raised = [(l, r) for t, l, r in zip(truth, learned, rules) if not t]
    return {
        "learned": finaleval.rates(learned, truth), "rules": finaleval.rates(rules, truth),
        "phishing_test": stats.mcnemar_exact(sum(1 for l, r in caught if l and not r), sum(1 for l, r in caught if r and not l)),
        "benign_test": stats.mcnemar_exact(sum(1 for l, r in raised if not l and r), sum(1 for l, r in raised if l and not r)),
    }


def gate(result: dict, config: dict) -> dict:
    """The rule written before the run (data/mailmodel.json): may the model decide mail?"""
    rule, reasons, ok = config["gate"], [], True
    if result["test"]["phishing"] < rule["min_test_phishing"]:
        ok = False
        reasons.append(f"too few phishing messages in the test part ({result['test']['phishing']}, need {rule['min_test_phishing']})")
    if result["control"]["gain"] > rule["control_max_log_loss_gain"]:
        ok = False
        reasons.append(f"the shuffled-label control predicts better than chance (log loss {result['control']['test_log_loss']} "
                       f"against {result['control']['base_rate_log_loss']} for the base rate): the pipeline leaks the label")
    significant = False
    for point in rule["points"]:
        side = result["points"][point]
        learned, rules = side["learned"], side["rules"]
        if learned["recall"] < rules["recall"]:
            ok = False
            reasons.append(f"{point}: catches less phishing than the rules ({learned['recall']} against {rules['recall']})")
        if learned["false_positive_rate"] > rules["false_positive_rate"] + rule["max_false_alarm_rise"]:
            ok = False
            reasons.append(f"{point}: false alarms {learned['false_positive_rate']} against {rules['false_positive_rate']} (allowed +{rule['max_false_alarm_rise']})")
        if learned["recall"] > rules["recall"] and side["phishing_test"]["p_value"] < rule["significance"]:
            significant = True
    if not significant:
        ok = False
        reasons.append(f"no significant gain in caught phishing at {' or '.join(rule['points'])} (McNemar p < {rule['significance']})")
    if ok:
        reasons.append("catches more phishing than the rules at the same false alarms, with a significant difference")
    return {"decide": ok, "why": "; ".join(reasons)}


def matched_after_limits(benign: list[tuple[float, str, list[str], set[str]]], rule_counts: dict[str, int], config: dict) -> dict[str, float]:
    """Phase 29b: thresholds matched to the rules' false alarms on the verdicts as they are used, after the rules' limits.

    benign: (out-of-fold probability, rules' verdict, link actions, signals) of each benign training message. A message the
    limits already raise to a level (a feed hit, a sandbox finding, the containment floor) counts against that level's budget
    whatever the model says; the model may raise only as many more as the rules raised in total at that level."""
    order = finaleval.settings()["operating_points"]
    found = {}
    for level, point in POINTS.items():
        forced, free = 0, []
        for probability, rules_verdict, link_actions, signals in benign:
            if govern("ALLOW", link_actions, signals, rules_verdict, config)[0] in order[point]:
                forced += 1
            else:
                free.append(probability)
        budget = rule_counts[level] - forced
        ranked = sorted(free, reverse=True)
        if budget <= 0 or not ranked:
            found[level] = (ranked[0] if ranked else 1.0) + 1e-6
        elif budget >= len(ranked):
            found[level] = 0.0
        else:
            found[level] = ranked[budget] + 1e-6  # strictly above the first probability that would go over the budget
    found["REVIEW"] = max(found["REVIEW"], found["ALERT"])
    found["QUARANTINE"] = max(found["QUARANTINE"], found["REVIEW"])
    return {level: round(min(value, 1.0), 6) for level, value in found.items()}


def fit_on(records: list[dict], verdicts: list[str], config: dict, drop: tuple[str, ...] = ()) -> dict:
    """Train on these records: regularisation by cross-validation, weights, and thresholds matched to the rules' false alarms."""
    drop = (*config.get("features_drop", []), *drop)
    names = [feature for feature in feature_names() if feature not in drop]
    index = {feature: k for k, feature in enumerate(names)}
    rows = [aggregator.to_row(record_features(record, config), index, len(names)) for record in records]
    labels = [int(record["label"] == "phishing") for record in records]
    training = {**aggregator.settings()["training"], **config["training"]}
    chosen = cross_validate(rows, labels, [record["digest"] for record in records], len(names), training)
    weights = fit(rows, labels, len(names), chosen["l2"], training)
    benign = [k for k, label in enumerate(labels) if not label]
    rule_counts = {level: sum(verdicts[k] in finaleval.settings()["operating_points"][point] for k in benign) for level, point in POINTS.items()}
    if config.get("threshold_matching", "before_limits") == "after_limits":
        thresholds = matched_after_limits([(chosen["out_of_fold"][k], verdicts[k], records[k]["link_actions"], record_signals(records[k])) for k in benign],
                                          rule_counts, config)
    else:  # Phase 29: on the model's own verdicts, before the limits
        thresholds = matched_thresholds([chosen["out_of_fold"][k] for k in benign], {level: count / len(benign) for level, count in rule_counts.items()})
    return {"dropped": [name for name in feature_names() if name in drop], "names": names, "rows": rows, "labels": labels, "weights": weights, "l2": chosen["l2"], "thresholds": thresholds, "training": training,
            "rule_rates": {level: round(count / len(benign), 5) for level, count in rule_counts.items()},
            "benign_out_of_fold": [chosen["out_of_fold"][k] for k in benign], "rule_counts": rule_counts}


def judge(model: "MailModel", records: list[dict], verdicts: list[str], config: dict) -> dict:
    """The model's governed verdicts against the rules' on held-out records: three points, McNemar both ways, by source."""
    order = finaleval.settings()["operating_points"]
    truth = [record["label"] == "phishing" for record in records]
    probabilities = [model.probability(record_features(record, config)) for record in records]
    raw = [model.action(p) for p in probabilities]
    learned = [govern(action, record["link_actions"], record_signals(record), verdict, config)[0] for action, record, verdict in zip(raw, records, verdicts)]
    points = {point: compare(truth, [v in order[point] for v in learned], [v in order[point] for v in verdicts])
              for point in ("alert_or_higher", "review_or_higher", "quarantine_or_higher")}
    by_source = {}
    for point in ("alert_or_higher", "review_or_higher"):
        rules_table = finaleval.per_source(records, [v in order[point] for v in verdicts])
        learned_table = finaleval.per_source(records, [v in order[point] for v in learned])
        for source, row in rules_table.items():
            entry = by_source.setdefault(source, {"label": row["label"], "messages": row["messages"]})
            entry[point] = {"rules": row["rate"], "learned": learned_table[source]["rate"]}
    return {"truth": truth, "probabilities": probabilities, "points": points, "by_source": by_source,
            "limited_by_rules": sum(a != b for a, b in zip(raw, learned)),
            "auc": stats.auc(probabilities, truth)}


def load_runs(spec: str) -> tuple[dict, list[dict], list[str]]:
    """One run, or several joined with '+' (Phase 29c: train on every labelled run seen so far). They must share the text
    model and the feeds setting; a message in more than one is kept once."""
    metas, records, verdicts, seen = [], [], [], set()
    for name in spec.split("+"):
        meta, found = finaleval.load(name)
        if metas and ((meta.get("model") or {}).get("digest") != (metas[0].get("model") or {}).get("digest") or meta.get("feeds") != metas[0].get("feeds")):
            raise MailModelError(f"runs '{metas[0]['name']}' and '{name}' differ in text model or feeds: they cannot be joined")
        metas.append(meta)
        for record, verdict in zip(found, rule_verdicts(meta, found)):
            if record["digest"] not in seen:
                seen.add(record["digest"])
                records.append(record)
                verdicts.append(verdict)
    return {**metas[0], "name": spec}, records, verdicts


def train(run: str, name: str | None = None, config: dict | None = None, test_run: str | None = None) -> dict:
    """Train on a run. Without test_run: judge on its own held-out 30 % (Phase 29). With test_run: train on the whole run and
    judge on another run the model never saw, without any message the two share (Phase 29b, the cross-source test)."""
    config = config or settings()
    label = run.replace("+", "-and-")
    name = name or (f"meta-{label}-on-{test_run}" if test_run else f"meta-{label}")
    meta, records, verdicts = load_runs(run)
    if not meta.get("model"):
        raise MailModelError(f"run '{run}' was collected without a text model, so layer 3 is missing; collect one with --model")
    if test_run:
        test_meta, test_records = finaleval.load(test_run)
        if (test_meta.get("model") or {}).get("digest") != meta["model"]["digest"]:
            raise MailModelError(f"run '{test_run}' was not collected with the text model of '{run}' ({meta['model']['name']}, {meta['model']['digest']})")
        if test_meta.get("feeds") != meta.get("feeds"):
            raise MailModelError(f"run '{test_run}' has feeds {test_meta.get('feeds')}, run '{run}' has feeds {meta.get('feeds')}: collect both the same way")
        seen = {record["digest"] for record in records}
        kept = [k for k, record in enumerate(test_records) if record["digest"] not in seen]
        shared = len(test_records) - len(kept)
        test_verdicts_all = rule_verdicts(test_meta, test_records)
        train_records, train_verdicts = records, verdicts
        test_records, test_verdicts = [test_records[k] for k in kept], [test_verdicts_all[k] for k in kept]
        layer_meta = test_meta
    else:
        inside = [in_training(record, config) for record in records]
        train_records = [r for r, keep in zip(records, inside) if keep]
        train_verdicts = [v for v, keep in zip(verdicts, inside) if keep]
        test_records = [r for r, keep in zip(records, inside) if not keep]
        test_verdicts = [v for v, keep in zip(verdicts, inside) if not keep]
        shared, layer_meta = 0, meta
    for part, label in ((train_records, "training"), (test_records, "test")):
        phishing = sum(record["label"] == "phishing" for record in part)
        if min(phishing, len(part) - phishing) < config["training"]["min_per_class"]:
            raise MailModelError(f"the {label} part holds {phishing} phishing and {len(part) - phishing} benign messages; at least "
                                 f"{config['training']['min_per_class']} of each are needed")
    fitted = fit_on(train_records, train_verdicts, config)
    data = {"kind": KIND, "format": FORMAT, "name": name, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "features": fitted["names"], "dropped": fitted["dropped"], "decide_from": config.get("decide_from", "ALERT"), "weights": [round(w, 6) for w in fitted["weights"]], "thresholds": fitted["thresholds"], "l2": fitted["l2"],
            "threshold_matching": config.get("threshold_matching", "before_limits"), "rule_false_alarms_on_training": fitted["rule_rates"],
            "trained_on": {"run": run, "messages": len(train_records), "phishing": sum(fitted["labels"]), "text_model": meta["model"]["name"],
                           "text_model_digest": meta["model"]["digest"], "feeds": meta.get("feeds"), "run_hashes": meta.get("data_hashes")}}
    model = MailModel(data)
    judged = judge(model, test_records, test_verdicts, config)
    test_truth = judged["truth"]
    layers = {}
    for config_name, layer in finaleval.configurations(finaleval.families_present(layer_meta)).items():
        if config_name == "full" or config_name == "links_only" or config_name.endswith("_only"):
            found = finaleval.verdicts(test_records, layer, ingest_config()["verdict_order"], load_rules())
            layers[config_name] = finaleval.rates(flagged(found, "review_or_higher"), test_truth)
    shuffled = list(fitted["labels"])
    random.Random(config["training"]["seed"]).shuffle(shuffled)
    control_weights = fit(fitted["rows"], shuffled, len(fitted["names"]), fitted["l2"], fitted["training"])
    index = {feature: k for k, feature in enumerate(fitted["names"])}
    test_rows = [aggregator.to_row(record_features(record, config), index, len(fitted["names"])) for record in test_records]
    base_rate = min(max(sum(fitted["labels"]) / len(fitted["labels"]), 1e-6), 1 - 1e-6)
    control = {"test_log_loss": round(aggregator.log_loss([predict_row(row, control_weights) for row in test_rows], [int(t) for t in test_truth]), 4),
               "base_rate_log_loss": round(aggregator.log_loss([base_rate] * len(test_rows), [int(t) for t in test_truth]), 4)}
    control["gain"] = round(control["base_rate_log_loss"] - control["test_log_loss"], 4)
    robustness = None
    drop = tuple(config.get("robustness_drop", []))
    if drop:
        other = fit_on(train_records, train_verdicts, config, drop)
        other_model = MailModel({**data, "features": other["names"], "weights": other["weights"], "thresholds": other["thresholds"]})
        other_judged = judge(other_model, test_records, test_verdicts, config)
        robustness = {"without": list(drop), "auc": other_judged["auc"],
                      "points": {point: {"recall": side["learned"]["recall"], "false_positive_rate": side["learned"]["false_positive_rate"]}
                                 for point, side in other_judged["points"].items()}}
    weights_by_feature = sorted(((feature, round(w, 3)) for feature, w in zip(fitted["names"], fitted["weights"])), key=lambda item: -abs(item[1]))
    result = {"name": name, "run": run, "test_run": test_run, "created": data["created"], "threshold_matching": data["threshold_matching"],
              "test": {"messages": len(test_records), "phishing": sum(test_truth), "benign": len(test_records) - sum(test_truth),
                       "auc": judged["auc"], "shared_with_training_left_out": shared},
              "points": judged["points"], "layers_review_or_higher": layers, "control": control, "by_source": judged["by_source"],
              "robustness": robustness, "thresholds": fitted["thresholds"], "l2": fitted["l2"], "strongest_weights": weights_by_feature[:12],
              "limited_by_rules": judged["limited_by_rules"]}
    result["gate"] = gate(result, config)
    data["test"] = {"auc": result["test"]["auc"], "gate": result["gate"], "test_run": test_run}
    aggregator.save_model(name, data)
    result_path(name).parent.mkdir(parents=True, exist_ok=True)
    result_path(name).write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return result


# ---------- deciding live ----------

def live_decision(results: list[dict], signals, text: dict | None, rules_verdict: str) -> dict | None:
    """The model's verdict for a live message, or None when the rules decide (the setting, or no usable model)."""
    config = settings()
    if config.get("decider") != "learned" or not config.get("model"):
        return None
    try:
        model = load_model(config["model"])
    except MailModelError as error:
        return {"used": False, "reason": error.message}
    trained = model.data["trained_on"]
    live_text, problem = textclf.live_model()
    if live_text is None:
        return {"used": False, "reason": f"no live text model ({problem}); the meta-model was trained with {trained['text_model']}"}
    if live_text.digest() != trained["text_model_digest"]:
        return {"used": False, "reason": f"the live text model ({live_text.name}, {live_text.digest()}) is not the one the meta-model was trained with "
                                         f"({trained['text_model']}, {trained['text_model_digest']})"}
    link_actions = [item["recommended_action"] for item in results]
    probability = model.probability(features(link_actions, signals, text, config))
    verdict, kept = govern(model.action(probability), link_actions, signals, rules_verdict, {**config, "decide_from": model.data.get("decide_from", "ALERT")})
    return {"used": True, "verdict": verdict, "probability": round(probability, 4), "model": model.name, "rules_kept": kept}


def text_model_check(run: str) -> dict:
    """Whether the live text model is the one a stored run was collected with (the meta-model needs the same one live)."""
    meta, _ = finaleval.load(run)
    live_text, problem = textclf.live_model()
    trained = (meta.get("model") or {}).get("digest")
    return {"run": run, "run_text_model": (meta.get("model") or {}).get("name"), "run_digest": trained,
            "live_text_model": live_text.name if live_text else problem, "live_digest": live_text.digest() if live_text else None,
            "matches": bool(trained) and live_text is not None and live_text.digest() == trained}


def status() -> dict:
    config = settings()
    found = {"decider": config["decider"], "model": config["model"] or None, "usable": None, "test": None}
    if config["model"]:
        try:
            model = load_model(config["model"])
            found["usable"], found["test"] = True, model.data.get("test")
            live_text, _ = textclf.live_model()
            found["text_model"] = {"trained_with": model.data["trained_on"]["text_model_digest"], "live": live_text.digest() if live_text else None}
            found["text_model"]["matches"] = found["text_model"]["trained_with"] == found["text_model"]["live"]
        except MailModelError as error:
            found["usable"], found["problem"] = False, error.message
    return found


def set_decider(decider: str, model: str, data_dir: Path | None = None) -> bool:
    """Change "decider" and "model" in mailmodel.json as text, so the file keeps its layout. True when something changed."""
    path = (data_dir or DATA_DIR) / "mailmodel.json"
    old_text = path.read_text(encoding="utf-8")
    old = json.loads(old_text)
    if old["decider"] == decider and old["model"] == model:
        return False
    new_text = re.sub(r'^(  "decider": )"[a-z]+"', rf'\1"{decider}"', old_text, count=1, flags=re.M)
    new_text = re.sub(r'^(  "model": )"[A-Za-z0-9_.-]*"', rf'\1"{model}"', new_text, count=1, flags=re.M)
    new = json.loads(new_text)
    if new["decider"] != decider or new["model"] != model:
        raise MailModelError("could not set the decider in mailmodel.json")
    path.write_text(new_text, encoding="utf-8")
    return True


# ---------- printing ----------

def percent(value) -> str:
    return "n/a" if value is None else f"{value * 100:.1f} %"


def show(result: dict) -> None:
    test = result["test"]
    where = (f"tested on run {result['test_run']} ({test.get('shared_with_training_left_out', 0)} messages it shares with the training run left out)"
             if result.get("test_run") else "held-out test part")
    print(f"{result['name']}: trained on run {result['run']}; {where}: {test['messages']} messages "
          f"({test['phishing']} phishing, {test['benign']} benign); AUC {test['auc']}; thresholds matched {result.get('threshold_matching', 'before_limits').replace('_', ' ')}")
    print(f"  {'point':<22} {'':<8} {'recall':>8} {'95 % interval':>17} {'false alarms':>13} {'precision':>10}")
    for point, side in result["points"].items():
        for who in ("rules", "learned"):
            rates = side[who]
            low, high = rates["recall_ci"]
            print(f"  {point if who == 'rules' else '':<22} {who:<8} {percent(rates['recall']):>8} {percent(low):>8}-{percent(high):<8} "
                  f"{percent(rates['false_positive_rate']):>13} {percent(rates['precision']):>10}")
        print(f"  {'':<22} McNemar: phishing p = {side['phishing_test']['p_value']} (learned only {side['phishing_test']['b']}, rules only "
              f"{side['phishing_test']['c']}); benign p = {side['benign_test']['p_value']}")
    print("  each layer alone at review_or_higher (the rules combining it), on the same test part:")
    for name, rates in result["layers_review_or_higher"].items():
        print(f"    {name:<22} recall {percent(rates['recall']):>8}   false alarms {percent(rates['false_positive_rate']):>8}")
    if result.get("by_source"):
        print("  by source (share raised; for phishing that is recall, for benign the false alarms):")
        for source, row in sorted(result["by_source"].items(), key=lambda item: (item[1]["label"], item[0])):
            if "alert_or_higher" not in row:
                continue
            print(f"    {source:<24} {row['label']:<9} {row['messages']:>5}   alert_or_higher rules {percent(row['alert_or_higher']['rules']):>8} learned "
                  f"{percent(row['alert_or_higher']['learned']):>8}   review_or_higher rules {percent(row['review_or_higher']['rules']):>8} learned {percent(row['review_or_higher']['learned']):>8}")
    if result.get("robustness"):
        other = result["robustness"]
        print(f"  robustness: the same model without {', '.join(other['without'])}: AUC {other['auc']}; " + "; ".join(
            f"{point} recall {percent(row['recall'])} false alarms {percent(row['false_positive_rate'])}" for point, row in other["points"].items()))
    control = result["control"]
    print(f"  shuffled-label control: test log loss {control['test_log_loss']} against {control['base_rate_log_loss']} for the base rate "
          f"(gain {control['gain']}; should be about 0)")
    print(f"  thresholds (matched to the rules' false alarms on the training part): {result['thresholds']}; l2 {result['l2']}")
    print(f"  messages where the rules' limits (feed hit, sandbox, containment floor) changed the model's verdict: {result.get('limited_by_rules', 0)}")
    print("  strongest weights: " + ", ".join(f"{feature} {weight:+}" for feature, weight in result["strongest_weights"][:8]))
    print(f"  may it decide mail? {'YES' if result['gate']['decide'] else 'NO'}: {result['gate']['why']}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    trainer = commands.add_parser("train")
    trainer.add_argument("run", help="a stored mail run collected with a text model (python -m app.finaleval runs)")
    trainer.add_argument("--name")
    trainer.add_argument("--test-run", help="judge on this other run instead of a held-out part (Phase 29b, the cross-source test)")
    shower = commands.add_parser("show")
    shower.add_argument("name")
    commands.add_parser("status")
    texter = commands.add_parser("textcheck", help="is the live text model the one a run was collected with?")
    texter.add_argument("run")
    args = parser.parse_args(argv)
    try:
        if args.command == "train":
            result = train(args.run, args.name, test_run=args.test_run)
            show(result)
            print(f"  saved {aggregator.model_path(result['name'])} and {result_path(result['name'])}")
        elif args.command == "show":
            path = result_path(args.name)
            if not path.exists():
                raise MailModelError(f"no test result for '{args.name}' in {path.parent}", 404)
            show(json.loads(path.read_text(encoding="utf-8")))
        elif args.command == "textcheck":
            print(json.dumps(text_model_check(args.run), indent=2))
        else:
            print(json.dumps(status(), indent=2))
    except (MailModelError, ValueError) as error:
        print(f"error: {getattr(error, 'message', error)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
