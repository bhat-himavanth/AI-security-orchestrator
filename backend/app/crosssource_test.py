"""Tests for Phase 29b: thresholds matched after the rules' limits, and the cross-source test of the mail meta-model
(train on one run, judge on another run the model never saw, by source, with a robustness model).

The mail is invented (app.textsynth); nothing here needs the network, the feeds or Ollama."""
import io
import json
import mailbox
import os
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"
folder = Path(tempfile.mkdtemp(prefix="p29b-"))
os.environ["EVAL_DIR"] = str(folder / "eval")

from app import aggregator, experiment, finaleval, mailmodel, textclf, textsynth

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


def quiet(call, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return call(*args, **kwargs)


def refused(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
        return None
    except mailmodel.MailModelError as error:
        return error.message


# These checks are about the Phase 29 and 29b design; Phase 29c changed the installed design (data/mailmodel.json), so pin it here.
_installed_settings = mailmodel.settings


def _phase29_design():
    return {**_installed_settings(), "features_drop": [], "decide_from": "ALERT", "robustness_drop": ["link.count", "text.unscored"]}


mailmodel.settings = _phase29_design

CONFIG = mailmodel.settings()

# ---------- 1. thresholds matched after the limits ----------
check("thresholds are matched after the limits (set before the cross-source run, still installed)", CONFIG["threshold_matching"] == "after_limits"
      and _installed_settings()["threshold_matching"] == "after_limits" and CONFIG["robustness_drop"] == ["link.count", "text.unscored"])
contained = (0.9, "QUARANTINE", ["QUARANTINE"], set())   # the floor lifts it to REVIEW whatever the model says
blocked = (0.1, "BLOCK", ["BLOCK"], set())               # a feed hit: kept at BLOCK
plain = [(p, "ALLOW", ["ALLOW"], set()) for p in (0.8, 0.6, 0.4, 0.2, 0.1)]
found = mailmodel.matched_after_limits([contained, blocked, *plain], {"ALERT": 4, "REVIEW": 3, "QUARANTINE": 1}, CONFIG)
check("ALERT: 2 forced by the limits, so the model may raise 2 more (0.8 and 0.6)", 0.4 < found["ALERT"] <= 0.6, str(found))
check("REVIEW: 2 forced, budget 1, the model may raise only the top one", 0.6 < found["REVIEW"] <= 0.8)
check("QUARANTINE: 1 forced (the BLOCK) uses the whole budget, the model raises none", found["QUARANTINE"] > 0.8)
none_left = mailmodel.matched_after_limits([contained, contained, *plain], {"ALERT": 1, "REVIEW": 1, "QUARANTINE": 0}, CONFIG)
check("more forced than the rules raised: the model may raise nothing", all(value > 0.8 for value in none_left.values()), str(none_left))
everything = mailmodel.matched_after_limits(plain, {"ALERT": 10, "REVIEW": 10, "QUARANTINE": 10}, CONFIG)
check("a budget above every benign message lets the threshold go to 0", everything["ALERT"] == 0.0)


# ---------- 2. two invented runs with one text model ----------
def write_mbox(name, messages):
    path = folder / name
    box = mailbox.mbox(str(path))
    for message in messages:
        box.add(message)
    box.flush()
    return str(path)


quiet(textclf.main, ["synth", "p29b.corpus", "--n", "600", "--seed", "3"])
quiet(textclf.main, ["train", "p29b.corpus", "--name", "p29b.text"])
first = textsynth.synthetic_items(1600, 41, phishing_share=0.4)
second = textsynth.synthetic_items(900, 77, phishing_share=0.4)
old_bad = [textsynth.eml_bytes(item, number=n) for n, item in enumerate(first) if item["label"] == "phishing"]
old_good = [textsynth.eml_bytes(item, number=5000 + n) for n, item in enumerate(first) if item["label"] != "phishing"]
new_bad = [textsynth.eml_bytes(item, number=20000 + n) for n, item in enumerate(second) if item["label"] == "phishing"]
new_good = [textsynth.eml_bytes(item, number=30000 + n) for n, item in enumerate(second) if item["label"] != "phishing"]
paths = {"old_bad": write_mbox("old_bad.mbox", old_bad), "old_good": write_mbox("old_good.mbox", old_good),
         "new_bad": write_mbox("new_bad.mbox", new_bad + old_bad[:40]),  # 40 messages the training run also holds
         "new_good": write_mbox("new_good.mbox", new_good)}
with experiment.environment(ENABLE_RDAP_LOOKUP="false"):
    quiet(finaleval.collect, "p29btrain", [f"mbox:{paths['old_bad']}?label=phishing&source=archive", f"mbox:{paths['old_good']}?label=benign&source=inbox"], "p29b.text")
    quiet(finaleval.collect, "p29bfresh", [f"mbox:{paths['new_bad']}?label=phishing&source=other-phish", f"mbox:{paths['new_good']}?label=benign&source=second-box"], "p29b.text")
    quiet(finaleval.collect, "p29bnotext", [f"mbox:{paths['new_bad']}?label=phishing&source=other-phish", f"mbox:{paths['new_good']}?label=benign&source=second-box"])
    quiet(finaleval.collect, "p29bfeeds", [f"mbox:{paths['new_bad']}?label=phishing&source=other-phish", f"mbox:{paths['new_good']}?label=benign&source=second-box"], "p29b.text", True)

# ---------- 3. the cross-source test ----------
check("a test run collected without the training run's text model is refused", "not collected with the text model" in (refused(mailmodel.train, "p29btrain", test_run="p29bnotext") or ""))
check("a test run collected with other feeds settings is refused", "feeds" in (refused(mailmodel.train, "p29btrain", test_run="p29bfeeds") or ""))
result = mailmodel.train("p29btrain", test_run="p29bfresh")
_, train_records = finaleval.load("p29btrain")
_, fresh_records = finaleval.load("p29bfresh")
check("the default name says what was trained on and where it was judged", result["name"] == "meta-p29btrain-on-p29bfresh" and result["test_run"] == "p29bfresh")
shared = sum(r["digest"] in {t["digest"] for t in train_records} for r in fresh_records)  # the 40 copied, and invented texts that happen to repeat
check("messages the two runs share are left out of the test", result["test"]["shared_with_training_left_out"] == shared >= 40
      and result["test"]["messages"] == len(fresh_records) - shared, str(result["test"]))
saved = json.loads(aggregator.model_path(result["name"]).read_text())
check("the model is trained on the whole training run", saved["trained_on"]["messages"] == len(train_records) and saved["threshold_matching"] == "after_limits")
check("results by source name the fresh sources, rules and model side by side", set(result["by_source"]) == {"other-phish", "second-box"}
      and all({"rules", "learned"} <= set(row["review_or_higher"]) for row in result["by_source"].values()))
check("a robustness model without link.count and text.unscored is judged on the same messages", result["robustness"]["without"] == ["link.count", "text.unscored"]
      and set(result["robustness"]["points"]) == {"alert_or_higher", "review_or_higher", "quarantine_or_higher"})
check("the rule is applied to the cross-source result", result["gate"]["decide"] in (True, False) and result["gate"]["why"])
check("the control is computed on the fresh messages", result["control"]["gain"] <= CONFIG["gate"]["control_max_log_loss_gain"], str(result["control"]))
order = finaleval.settings()["operating_points"]
fresh_kept = [r for r in fresh_records if r["digest"] not in {t["digest"] for t in train_records}]
fresh_rules = mailmodel.rule_verdicts(finaleval.load("p29bfresh")[0], finaleval.load("p29bfresh")[1])
fresh_rules = [v for r, v in zip(fresh_records, fresh_rules) if r["digest"] not in {t["digest"] for t in train_records}]
model = mailmodel.load_model(result["name"])
learned = [mailmodel.govern(model.action(model.probability(mailmodel.record_features(r, CONFIG))), r["link_actions"], mailmodel.record_signals(r), v, CONFIG)[0]
           for r, v in zip(fresh_kept, fresh_rules)]
second_box = [v in order["review_or_higher"] for r, v in zip(fresh_kept, learned) if r["source"] == "second-box"]
check("the by-source rate is the governed verdict on that source", abs(result["by_source"]["second-box"]["review_or_higher"]["learned"] - sum(second_box) / len(second_box)) < 1e-3)

benign_training = [k for k, r in enumerate(train_records) if r["label"] == "benign"]
train_rules = mailmodel.rule_verdicts(finaleval.load("p29btrain")[0], train_records)
for level, point in mailmodel.POINTS.items():
    rules_raised = sum(train_rules[k] in order[point] for k in benign_training)
    learned_raised = sum(mailmodel.govern(model.action(model.probability(mailmodel.record_features(train_records[k], CONFIG))), train_records[k]["link_actions"],
                                          mailmodel.record_signals(train_records[k]), train_rules[k], CONFIG)[0] in order[point] for k in benign_training)
    check(f"after the limits, the model raises about as much benign training mail as the rules at {point}", learned_raised <= rules_raised + max(2, rules_raised // 10),
          f"{learned_raised} against {rules_raised}")

# rules that contain every fifth benign message: the limits then force many, and matching after them must give other thresholds
heavy = [("QUARANTINE" if r["label"] == "benign" and k % 5 == 0 else v) for k, (r, v) in enumerate(zip(train_records, train_rules))]
fitted = mailmodel.fit_on(train_records, heavy, CONFIG)
benign_rows = [(p, heavy[k], train_records[k]["link_actions"], mailmodel.record_signals(train_records[k]))
               for p, k in zip(fitted["benign_out_of_fold"], benign_training)]
check("the thresholds are the ones matched after the limits", fitted["thresholds"] == mailmodel.matched_after_limits(benign_rows, fitted["rule_counts"], CONFIG)
      and fitted["thresholds"] != mailmodel.matched_thresholds(fitted["benign_out_of_fold"], {l: c / len(benign_training) for l, c in fitted["rule_counts"].items()}),
      str(fitted["thresholds"]))
floored = mailmodel.judge(model, fresh_kept, ["QUARANTINE"] * len(fresh_kept), CONFIG)
check("by source, the model's rate is taken after the limits (a rules containment is never below REVIEW)",
      all(row["review_or_higher"]["learned"] == 1.0 for row in floored["by_source"].values()))

before = mailmodel.train("p29btrain", "p29bbefore", {**CONFIG, "threshold_matching": "before_limits"}, test_run="p29bfresh")
check("before_limits still reproduces the Phase 29 way of matching (kept for the record)", before["threshold_matching"] == "before_limits"
      and json.loads(aggregator.model_path("p29bbefore").read_text())["threshold_matching"] == "before_limits")
check("without a test run the Phase 29 split is used, as before", mailmodel.train("p29btrain", "p29bsplit")["test_run"] is None)
mailmodel.result_path("p29bbefore").unlink()
mailmodel.result_path("p29bsplit").unlink()

words = io.StringIO()
with redirect_stdout(words):
    mailmodel.show(result)
text = words.getvalue()
check("show names the fresh run, the shared messages, each source and the robustness model", "tested on run p29bfresh" in text and f"{shared} messages it shares" in text
      and "second-box" in text and "robustness: the same model without link.count, text.unscored" in text)
check("the command line takes --test-run", quiet(mailmodel.main, ["train", "p29btrain", "--test-run", "p29bfresh", "--name", "p29bcli"]) == 0
      and json.loads(mailmodel.result_path("p29bcli").read_text())["test_run"] == "p29bfresh")
stored = mailmodel.result_path("p29bcli").read_text() + aggregator.model_path("p29bcli").read_text()
check("the stored result holds numbers and names only", "://" not in stored and "@" not in stored and "Subject" not in stored)

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
