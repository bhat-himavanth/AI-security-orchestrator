"""Offline tests for the learned aggregator: settings, features, the logistic regression, cross-validation by domain, thresholds,
the model file, the protection of the test split, the control, the comparison with the rules and the endpoint.

    docker compose exec api python -m app.aggregator_test
"""
import copy
import json
import math
import os
import random
import sys
import tempfile
from pathlib import Path

from fastapi import HTTPException

from app import aggregator, dataset, experiment, stats
from app.fusion import EvidenceRef, fuse
from app.runner import run_modules
from app.schemas import Direction, SecurityEvent, Severity
from app.security_modules.registry import REGISTRY

passed = failed = 0
CONFIG = aggregator.settings()


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def refused(function, *args, **kwargs) -> str | None:
    try:
        function(*args, **kwargs)
    except (ValueError, aggregator.AggregatorError) as error:
        return getattr(error, "message", str(error))
    return None


def fused_for(url: str, age: int | None = None):
    payload = {"url": url, **({"domain_age_days": age} if age is not None else {})}
    event = SecurityEvent(event_id="t-1", payload=payload)
    return fuse(event.event_id, run_modules(event))


def broken(**changes) -> dict:
    config = copy.deepcopy(CONFIG)
    for path, value in changes.items():
        target = config
        *parents, last = path.split("__")
        for key in parents:
            target = target[key]
        target[last] = value
    return config


def main() -> int:
    os.environ["INTEL_ENABLED"] = "false"
    folder = tempfile.mkdtemp()
    os.environ["EVAL_DIR"] = folder

    print("--- the settings file")
    check("The shipped settings are valid", refused(aggregator.validate_settings, CONFIG) is None)
    check("An unknown module to leave out is refused", refused(aggregator.validate_settings, broken(exclude_modules=["nope"])) is not None)
    check("Leaving out every module is refused", refused(aggregator.validate_settings, broken(exclude_modules=list(REGISTRY))) is not None)
    check("One fold is refused", refused(aggregator.validate_settings, broken(training__folds=1)) is not None)
    check("A non-positive l2 is refused", refused(aggregator.validate_settings, broken(training__l2_grid=[0.1, 0])) is not None)
    check("Targets out of order are refused", refused(aggregator.validate_settings, broken(targets={"ALERT": 0.05, "REVIEW": 0.1, "QUARANTINE": 0.01})) is not None)
    check("Targets with a missing level are refused", refused(aggregator.validate_settings, broken(targets={"ALERT": 0.1, "REVIEW": 0.05})) is not None)
    check("An unknown signal to keep the rule action for is refused", refused(aggregator.validate_settings, broken(keep_rule_action_for=["rep.nope"])) is not None)
    check("A zero age cap is refused", refused(aggregator.validate_settings, broken(features__age_cap_days=0)) is not None)

    print("--- the features")
    names = aggregator.feature_names(CONFIG)
    check("The feature names are unique", len(names) == len(set(names)))
    check("The reputation module is left out of the features", not any("rep." in n or "reputation" in n for n in names))
    with_rep = aggregator.feature_names(broken(exclude_modules=[]))
    check("Without the exclusion the reputation signals appear", any(n.startswith("signal:rep.") for n in with_rep) and "module_risk:reputation" in with_rep)
    check("The neutral signals are not features", not any(n in names for n in ("signal:url.clean", "signal:brand.none_detected")))
    by_ip = aggregator.featurize(fused_for("http://192.168.4.4/login/verify-account", 2), CONFIG)
    check("An IP host with credential words gives those signals", by_ip.get("signal:url.ip_host") == 1.0 and ("signal:url.credential_words" in by_ip or "signal:url.credential_word" in by_ip))
    phish = fused_for("http://secure-paypal-login.xyz/verify/account", 2)
    values = aggregator.featurize(phish, CONFIG)
    check("Every feature value is between 0 and 1", all(0.0 <= v <= 1.0 for v in values.values()))
    check("Every feature has a known name", set(values) <= set(names))
    check("A young domain is a small age value and the age is known", values.get("domain_age_known") == 1.0 and values.get("domain_age", 1.0) < 0.3)
    check("No URL or host is in the features", "paypal-login" not in json.dumps(values) and "://" not in json.dumps(values) and "192.168" not in json.dumps(by_ip))
    old = aggregator.featurize(fused_for("https://www.wikipedia.org/", 8000), CONFIG)
    check("An old domain has a large age value", old.get("domain_age", 0) > 0.9)
    check("An event without a domain age says it is unknown", "domain_age_known" not in aggregator.featurize(fused_for("https://www.example.com/"), CONFIG))
    lured = phish.model_copy(update={"risk_signals": phish.risk_signals + ["rep.malicious_url"], "evidence": phish.evidence + [EvidenceRef(
        evidence_id=None, module="reputation", signal="rep.malicious_url", finding="Known malicious URL", direction=Direction.RISK,
        severity=Severity.CRITICAL, confidence=1.0)]})
    check("A reputation finding never becomes a feature", aggregator.featurize(lured, CONFIG) == values)
    check("Counts are capped", max(aggregator.featurize(phish, CONFIG).get("risk_signal_count", 0), 0) <= 1.0)

    print("--- the arithmetic")
    check("The sigmoid is 0.5 at zero and stays inside 0 and 1 for huge values", aggregator.sigmoid(0) == 0.5 and 0 < aggregator.sigmoid(-1e9) < 1e-9 and aggregator.sigmoid(1e9) <= 1.0)
    solution = aggregator.solve([[4.0, 1.0], [1.0, 3.0]], [1.0, 2.0])
    check("The solver solves a small system", abs(solution[0] - 1 / 11) < 1e-9 and abs(solution[1] - 7 / 11) < 1e-9)
    check("The solver survives a singular matrix without crashing", len(aggregator.solve([[1.0, 1.0], [1.0, 1.0]], [1.0, 1.0])) == 2)
    check("Log loss of perfect, certain predictions is near zero", aggregator.log_loss([0.999999, 1e-6], [1, 0]) < 1e-5)
    check("Log loss of a wrong, certain prediction is large", aggregator.log_loss([1e-9], [1]) > 10)

    rng = random.Random(5)
    rows, labels = [], []
    for _ in range(400):
        label = rng.random() < 0.5
        strong = rng.random() < (0.9 if label else 0.1)
        rows.append(([(0, 1.0)] if strong else []) + [(1, rng.random()), (2, 1.0)])
        labels.append(int(label))
    weights = aggregator.fit(rows, labels, 2, 0.1, CONFIG["training"])
    check("The regression learns that the informative feature points to phishing", weights[0] > 1.5)
    check("The regression gives the noise feature a small weight", abs(weights[1]) < 1.0)
    check("Fitting is deterministic", weights == aggregator.fit(rows, labels, 2, 0.1, CONFIG["training"]))
    heavy = aggregator.fit(rows, labels, 2, 1e6, CONFIG["training"])
    check("A very strong penalty shrinks the weights to zero", abs(heavy[0]) < 0.01 and abs(heavy[1]) < 0.01)
    easy_rows = [[(0, 1.0), (1, 1.0)] if k % 2 else [(1, 1.0)] for k in range(60)]
    easy = aggregator.fit(easy_rows, [k % 2 for k in range(60)], 1, 0.01, CONFIG["training"])
    check("Perfectly separable data still gives finite weights", all(math.isfinite(w) for w in easy) and easy[0] > 3)

    print("--- cross-validation by domain and the thresholds")
    check("The same domain always lands in the same fold", len({aggregator.domain_fold("bank.example", 5, 1) for _ in range(5)}) == 1)
    check("Domains spread over all the folds", len({aggregator.domain_fold(f"d{k}.example", 5, 1) for k in range(200)}) == 5)
    domains = [f"d{k % 150}.example" for k in range(400)]
    cv = aggregator.cross_validate(rows, labels, domains, 2, CONFIG["training"])
    check("Cross-validation picks an l2 from the grid", cv["l2"] in CONFIG["training"]["l2_grid"])
    check("Out-of-fold predictions exist for every event and lie in 0..1", len(cv["out_of_fold"]) == 400 and all(0 <= p <= 1 for p in cv["out_of_fold"]))
    check("Out-of-fold predictions rank the events well above chance", stats.auc(cv["out_of_fold"], [bool(l) for l in labels]) > 0.8)
    check("Cross-validation reports the loss for every l2", set(cv["log_loss_by_l2"]) == {str(v) for v in CONFIG["training"]["l2_grid"]})
    check("A fold with a single class is refused", refused(aggregator.cross_validate, rows[:40], [1] * 40, [f"x{k}.example" for k in range(40)], 2, CONFIG["training"]) is not None)
    benign = [k / 100 for k in range(100)]
    check("Threshold: at most the allowed share of benign events is at or above it", sum(p >= aggregator.threshold_for(benign, 0.05) for p in benign) <= 5)
    check("Threshold: a target of zero lets no benign event through", sum(p >= aggregator.threshold_for(benign, 0.0) for p in benign) == 0)
    check("Threshold: a high target gives a lower threshold", aggregator.threshold_for(benign, 0.2) < aggregator.threshold_for(benign, 0.05))
    check("Threshold: with no benign events it is zero", aggregator.threshold_for([], 0.05) == 0.0)
    ladder = aggregator.ladder_thresholds(benign, CONFIG["targets"])
    check("The thresholds rise from ALERT to REVIEW to QUARANTINE", ladder["ALERT"] <= ladder["REVIEW"] <= ladder["QUARANTINE"])

    print("--- training on a dataset")
    rows_made, _ = dataset.assemble(dataset.synthetic_rows(500, 7), 0.3, 7)
    dataset.write_dataset("t16", rows_made, {"synthetic": True})
    data = aggregator.train("t16")
    check("The model has one weight per feature and an intercept", len(data["weights"]) == len(data["features"]) + 1)
    check("The model was trained on the train split only", data["training"]["rows"] == sum(r["split"] == "train" for r in rows_made))
    check("The training rows are all train events", all(r["split"] == "train" for r in aggregator.training_rows("t16", CONFIG["training"])))
    check("The model's thresholds are in order", data["thresholds"]["ALERT"] <= data["thresholds"]["REVIEW"] <= data["thresholds"]["QUARANTINE"])
    check("The tuned cut-offs of the hand-set rule score are in order", data["rule_thresholds"]["ALERT"] <= data["rule_thresholds"]["REVIEW"] <= data["rule_thresholds"]["QUARANTINE"])
    train_rows = aggregator.training_rows("t16", CONFIG["training"])
    benign_risks = [aggregator.fuse_row(r, list(REGISTRY), aggregator.load_data("correlation.json")).scores.combined_risk for r in train_rows if r["label"] == "benign"]
    quarantine_share = sum(risk >= data["rule_thresholds"]["QUARANTINE"] for risk in benign_risks) / len(benign_risks)
    check("On the training events the tuned rule cut-off lets through no more than the target share of benign events", quarantine_share <= CONFIG["targets"]["QUARANTINE"] + 1e-9)
    check("The model learned something (out-of-fold AUC above 0.9 on the synthetic recipe)", data["training"]["out_of_fold_auc"] > 0.9)
    check("The model says it used static features and which dataset", data["static"] is True and data["training"]["dataset"] == "t16" and data["training"]["dataset_synthetic"] is True)
    text = json.dumps(data)
    check("The model file holds no URL, host or event id", "://" not in text and not any(r["url"].split("/")[2] in text for r in rows_made[:50]) and "E00001" not in text)
    again = aggregator.train("t16")
    check("Training twice gives the same weights and thresholds", again["weights"] == data["weights"] and again["thresholds"] == data["thresholds"])
    check("A dataset with too few events of a class is refused", refused(aggregator.training_rows, "t16", {**CONFIG["training"], "min_rows_per_class": 10_000}) is not None)
    check("The row cap keeps the same rows each time", [r["event_id"] for r in aggregator.training_rows("t16", {**CONFIG["training"], "max_rows": 100})] ==
          [r["event_id"] for r in aggregator.training_rows("t16", {**CONFIG["training"], "max_rows": 100})])
    check("A reading of a missing dataset is refused", refused(aggregator.train, "no-such-dataset") is not None)

    print("--- the model file")
    path = aggregator.save_model("t16.logistic", data)
    model = aggregator.load_model("t16.logistic")
    check("A saved model loads again", path.exists() and model.data["weights"] == data["weights"])
    check("The model is listed", "t16.logistic" in aggregator.list_models())
    try:
        aggregator.load_model("nope")
        status = None
    except aggregator.AggregatorError as error:
        status = error.status
    check("A missing model answers with status 404", status == 404)
    check("A model name with a path in it is refused", refused(aggregator.load_model, "../../etc/passwd") is not None)
    check("A model name with a slash is refused", refused(aggregator.save_model, "a/b", data) is not None)
    check("The problem check accepts a good model", aggregator.model_problem(data) is None)
    check("Weights of the wrong length are refused", aggregator.model_problem({**data, "weights": data["weights"][:-2]}) is not None)
    check("A changed feature list is refused", aggregator.model_problem({**data, "features": list(reversed(data["features"]))}) is not None)
    check("Thresholds out of order are refused", aggregator.model_problem({**data, "thresholds": {"ALERT": 0.9, "REVIEW": 0.5, "QUARANTINE": 0.7}}) is not None)
    check("Tuned rule cut-offs out of order are refused", aggregator.model_problem({**data, "rule_thresholds": {"ALERT": 0.9, "REVIEW": 0.5, "QUARANTINE": 0.7}}) is not None)
    check("A model without tuned rule cut-offs (the first format) is refused", aggregator.model_problem({key: value for key, value in data.items() if key != "rule_thresholds"}) is not None)
    check("Another file format is refused", aggregator.model_problem({**data, "format": 99}) is not None)
    probability = model.probability(values)
    check("A probability is between 0 and 1", 0.0 <= probability <= 1.0)
    check("An obvious phishing link scores far above an established site",
          model.probability(aggregator.featurize(fused_for("http://secure-paypal-login.xyz/verify/account", 2), CONFIG)) > 0.9 > 0.1 > model.probability(old))
    check("The action follows the thresholds", model.action(1.0) == "QUARANTINE" and model.action(0.0) == "ALLOW")
    check("The tuned rule action follows its cut-offs", model.rule_action(1.0) == "QUARANTINE" and model.rule_action(0.0) == "ALLOW")
    top = model.contributions(values, 3)
    check("The contributions are the largest pushes, at most the number asked for", len(top) <= 3 and all(set(item) == {"feature", "push"} for item in top) and
          [abs(i["push"]) for i in top] == sorted((abs(i["push"]) for i in top), reverse=True))

    print("--- a known-malicious hit keeps the rule decision")
    check("Without a hit the learned action stands", aggregator.final_action(model, 0.0, "BLOCK", phish, CONFIG) == "ALLOW")
    check("With a known-malicious hit the stronger rule action stands", aggregator.final_action(model, 0.0, "BLOCK", lured, CONFIG) == "BLOCK")
    check("With a hit the learned action wins when it is stronger", aggregator.final_action(model, 1.0, "REVIEW", lured, CONFIG) == "QUARANTINE")
    fake = {"risk": 0.0, "final": "BLOCK", "queue": "none"}
    check("The tuned rules keep the rule action for a known-malicious hit", aggregator.tuned_rules_row(fake, model, lured, CONFIG)["final"] == "BLOCK")
    check("The tuned rules follow their cut-offs without a hit", aggregator.tuned_rules_row(fake, model, phish, CONFIG)["final"] == "ALLOW")

    print("--- judging the model")
    result = aggregator.evaluate("t16.logistic", "t16", "test")
    rules_meta, rules_rows = experiment.load_run(result["rules_run"])
    learned_meta, learned_rows = experiment.load_run(result["learned_run"])
    tuned_meta, tuned_rows = experiment.load_run(result["tuned_run"])
    test_rows = [r for r in rows_made if r["split"] == "test"]
    check("The tuned rules run holds the same events as the others", [r["event_id"] for r in tuned_rows] == [r["event_id"] for r in rules_rows])
    check("The tuned rules keep the hand-set score and say who decided", all(a["risk"] == b["risk"] and b["decided_by"] == "rules_tuned" for a, b in zip(rules_rows, tuned_rows)) and tuned_meta["config"] == "rules_tuned")
    check("Both runs hold exactly the test events", len(rules_rows) == len(learned_rows) == len(test_rows) and
          {r["event_id"] for r in learned_rows} == {r["event_id"] for r in test_rows})
    check("No training event is in the test run", not {r["event_id"] for r in learned_rows} & {r["event_id"] for r in rows_made if r["split"] == "train"})
    check("The learned rows have the same fields as the rule rows", all(set(a) == set(b) for a, b in zip(rules_rows, learned_rows)))
    check("The learned rows say the aggregator decided", all(r["decided_by"] == "aggregator" and r["ai_called"] is False for r in learned_rows))
    check("The run meta names the model and the dataset", learned_meta["model"] == "t16.logistic" and learned_meta["dataset"] == "t16" and learned_meta["config"] == "learned:t16.logistic")
    found = experiment.settings()
    learned = experiment.metrics(learned_rows, found["operating_points"]["blocked"], found, 0)
    ruled = experiment.metrics(rules_rows, found["operating_points"]["blocked"], found, 0)
    check("The experiment tool can analyse the learned run", learned["events"] == len(test_rows) and learned["auc"] is not None)
    check("The learned score ranks the test events at least as well as the rules on the synthetic recipe", learned["auc"] >= ruled["auc"] - 0.01)
    tuned_metrics = experiment.metrics(tuned_rows, found["operating_points"]["blocked"], found, 0)
    check("Tuned rules and plain rules rank identically (same score)", tuned_metrics["auc"] == ruled["auc"])
    check("Tuned rules catch at least as much phishing as the hand-set cut-offs", tuned_metrics["recall"] >= ruled["recall"])
    comparison = experiment.compare_runs(rules_rows, learned_rows, found["operating_points"]["blocked"], found, 0)
    check("The two runs can be compared event by event", comparison["events"] == len(test_rows))
    check("Judging on the training split is refused", refused(aggregator.evaluate, "t16.logistic", "t16", "train") is not None)
    check("Judging on all events is refused", refused(aggregator.evaluate, "t16.logistic", "t16", "all") is not None)
    optimistic = aggregator.evaluate("t16.logistic", "t16", "train", allow_train=True, run="t16.train")
    check("With the flag the training split can be judged and is marked optimistic", optimistic["facts"]["optimistic"] is True and experiment.load_run("t16.train.learned")[0]["optimistic"] is True)
    check("Another dataset needs the flag", refused(aggregator.evaluate, "t16.logistic", "t16b", "test") is not None)
    rows_other, _ = dataset.assemble(dataset.synthetic_rows(120, 11), 0.3, 11)
    dataset.write_dataset("t16b", rows_other, {"synthetic": True})
    check("Another dataset is allowed with --other", aggregator.evaluate("t16.logistic", "t16b", "test", other=True)["events"] == sum(r["split"] == "test" for r in rows_other))
    dataset.write_dataset("t16", rows_made[:-3], {"synthetic": True})
    check("A dataset that changed since training is refused", "changed since" in (refused(aggregator.evaluate, "t16.logistic", "t16", "test") or ""))
    dataset.write_dataset("t16", rows_made, {"synthetic": True})

    print("--- the control")
    shuffled = aggregator.control("t16", 3, 3)
    check("The control trains the number of models asked for", len(shuffled["rounds"]) == 3)
    check("With shuffled labels every out-of-fold AUC is near chance", all(0.3 < r["out_of_fold_auc"] < 0.7 for r in shuffled["rounds"]))
    check("With shuffled labels the mean out-of-fold AUC is near chance", 0.4 < shuffled["mean_out_of_fold_auc"] < 0.6)
    check("The control does not save a model", "control" not in " ".join(aggregator.list_models()))

    print("--- the endpoint")
    event = SecurityEvent(event_id="live-1", payload={"url": "http://secure-paypal-login.xyz/verify/account", "domain_age_days": 2})
    answer = aggregator.score_event(event, "t16.logistic")
    check("The answer has the rules and the learned side by side", set(answer) >= {"rules", "learned", "agree", "model", "note"} and {"action", "probability", "top_features"} <= set(answer["learned"]))
    check("The answer holds no URL or host", "paypal" not in json.dumps(answer) and "://" not in json.dumps(answer))
    check("The answer says it is advisory", "decides nothing" in answer["note"])
    check("agree says whether the two actions are equal", answer["agree"] == (answer["rules"]["action"] == answer["learned"]["action"]))
    check("At most the configured number of features is explained", len(answer["learned"]["top_features"]) <= CONFIG["top_contributions"])
    check("Without a model name and without a default it is refused", refused(aggregator.score_event, event, None) is not None)
    import app.main as main
    check("The route is part of the API", any(getattr(route, "path", None) == "/analyze/learned" for route in main.app.routes))
    served = main.analyze_learned(event, "t16.logistic")
    check("The API function returns the same kind of answer", served["learned"]["action"] == answer["learned"]["action"])
    try:
        main.analyze_learned(event, "nope")
        code = None
    except HTTPException as error:
        code = error.status_code
    check("An unknown model gives 404 through the API", code == 404)
    try:
        main.analyze_learned(event, None)
        code = None
    except HTTPException as error:
        code = error.status_code
    check("No model gives 422 through the API", code == 422)

    print()
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
