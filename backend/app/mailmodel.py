"""The learned meta-model for mail (Phase 29): one model that combines every layer into the verdict of a message.

    python -m app.mailmodel train RUN [--name NAME]     train on a stored mail run (Phase 20), judge it on held-out messages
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
    if data.get("features") != feature_names():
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


def train(run: str, name: str | None = None, config: dict | None = None) -> dict:
    config = config or settings()
    name = name or f"meta-{run}"
    meta, records = finaleval.load(run)
    if not meta.get("model"):
        raise MailModelError(f"run '{run}' was collected without a text model, so layer 3 is missing; collect one with --model")
    truth = [record["label"] == "phishing" for record in records]
    verdicts = rule_verdicts(meta, records)
    names = feature_names()
    index = {feature: k for k, feature in enumerate(names)}
    rows = [aggregator.to_row(record_features(record, config), index, len(names)) for record in records]
    inside = [in_training(record, config) for record in records]
    train_k = [k for k, keep in enumerate(inside) if keep]
    test_k = [k for k, keep in enumerate(inside) if not keep]
    for part, label in ((train_k, "training"), (test_k, "test")):
        phishing = sum(truth[k] for k in part)
        if min(phishing, len(part) - phishing) < config["training"]["min_per_class"]:
            raise MailModelError(f"the {label} part holds {phishing} phishing and {len(part) - phishing} benign messages; at least "
                                 f"{config['training']['min_per_class']} of each are needed")
    training = {**aggregator.settings()["training"], **config["training"]}
    labels = [int(truth[k]) for k in train_k]
    chosen = cross_validate([rows[k] for k in train_k], labels, [records[k]["digest"] for k in train_k], len(names), training)
    weights = fit([rows[k] for k in train_k], labels, len(names), chosen["l2"], training)
    # thresholds from out-of-fold probabilities (made by models that did not see the message), matched to the rules' false alarms
    benign_oof = [p for p, label in zip(chosen["out_of_fold"], labels) if not label]
    rule_rates = {}
    for level, point in POINTS.items():
        raised = [flag for k, flag in enumerate(flagged(verdicts, point)) if inside[k] and not truth[k]]
        rule_rates[level] = sum(raised) / len(raised)
    thresholds = matched_thresholds(benign_oof, rule_rates)
    data = {"kind": KIND, "format": FORMAT, "name": name, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "features": names, "weights": [round(w, 6) for w in weights], "thresholds": thresholds, "l2": chosen["l2"],
            "rule_false_alarms_on_training": {level: round(rate, 5) for level, rate in rule_rates.items()},
            "trained_on": {"run": run, "messages": len(train_k), "phishing": sum(labels), "text_model": meta["model"]["name"], "text_model_digest": meta["model"]["digest"],
                           "feeds": meta.get("feeds"), "run_hashes": meta.get("data_hashes")}}
    model = MailModel(data)
    probabilities = {k: model.probability(record_features(records[k], config)) for k in test_k}
    learned_verdicts = {k: govern(model.action(probabilities[k]), records[k]["link_actions"], record_signals(records[k]), verdicts[k], config)[0] for k in test_k}
    governed = sum(learned_verdicts[k] != model.action(probabilities[k]) for k in test_k)  # messages where the rules' limits changed the model's verdict
    test_truth = [truth[k] for k in test_k]
    points = {}
    for point in ("alert_or_higher", "review_or_higher", "quarantine_or_higher"):
        actions = finaleval.settings()["operating_points"][point]
        points[point] = compare(test_truth, [learned_verdicts[k] in actions for k in test_k], [verdicts[k] in actions for k in test_k])
    layers = {}
    for config_name, layer in finaleval.configurations(finaleval.families_present(meta)).items():
        if config_name == "full" or config_name == "links_only" or config_name.endswith("_only"):
            found = finaleval.verdicts([records[k] for k in test_k], layer, ingest_config()["verdict_order"], load_rules())
            layers[config_name] = finaleval.rates(flagged(found, "review_or_higher"), test_truth)
    shuffled = list(labels)
    random.Random(config["training"]["seed"]).shuffle(shuffled)
    control_weights = fit([rows[k] for k in train_k], shuffled, len(names), chosen["l2"], training)
    base_rate = min(max(sum(labels) / len(labels), 1e-6), 1 - 1e-6)
    control = {"test_log_loss": round(aggregator.log_loss([predict_row(rows[k], control_weights) for k in test_k], [int(t) for t in test_truth]), 4),
               "base_rate_log_loss": round(aggregator.log_loss([base_rate] * len(test_k), [int(t) for t in test_truth]), 4)}
    control["gain"] = round(control["base_rate_log_loss"] - control["test_log_loss"], 4)
    weights_by_feature = sorted(((feature, round(w, 3)) for feature, w in zip(names, weights)), key=lambda item: -abs(item[1]))
    result = {"name": name, "run": run, "created": data["created"],
              "test": {"messages": len(test_k), "phishing": sum(test_truth), "benign": len(test_k) - sum(test_truth),
                       "auc": stats.auc([probabilities[k] for k in test_k], test_truth)},
              "points": points, "layers_review_or_higher": layers, "control": control,
              "by_source": finaleval.per_source([records[k] for k in test_k], [learned_verdicts[k] in finaleval.settings()["operating_points"]["review_or_higher"] for k in test_k]),
              "thresholds": thresholds, "l2": chosen["l2"], "strongest_weights": weights_by_feature[:12], "limited_by_rules": governed}
    result["gate"] = gate(result, config)
    data["test"] = {"auc": result["test"]["auc"], "gate": result["gate"]}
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
    verdict, kept = govern(model.action(probability), link_actions, signals, rules_verdict, config)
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
    print(f"{result['name']}: trained on run {result['run']}; held-out test part {test['messages']} messages "
          f"({test['phishing']} phishing, {test['benign']} benign); AUC {test['auc']}")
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
    shower = commands.add_parser("show")
    shower.add_argument("name")
    commands.add_parser("status")
    texter = commands.add_parser("textcheck", help="is the live text model the one a run was collected with?")
    texter.add_argument("run")
    args = parser.parse_args(argv)
    try:
        if args.command == "train":
            result = train(args.run, args.name)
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
