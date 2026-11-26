"""Tests for Phase 29: the learned meta-model that combines every layer into the verdict of a mail message.

The mail is invented (app.textsynth) and so is the text model; nothing here needs the network, the feeds or Ollama."""
import io
import json
import mailbox
import os
import re
import shutil
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"
folder = Path(tempfile.mkdtemp(prefix="p29-"))
os.environ["EVAL_DIR"] = str(folder / "eval")

from app import aggregator, experiment, finaleval, finalreport, mailmodel, textclf, textsynth
from app.assurance import Client, isolated
from app.audit import get_store
from app.intel.paths import DATA_DIR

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


def refused(call, *args):
    try:
        call(*args)
        return None
    except mailmodel.MailModelError as error:
        return error.message


# These checks are about the Phase 29 and 29b design; Phase 29c changed the installed design (data/mailmodel.json), so pin it here.
_installed_settings = mailmodel.settings


def _phase29_design():
    return {**_installed_settings(), "features_drop": [], "decide_from": "ALERT", "robustness_drop": ["link.count", "text.unscored"]}


mailmodel.settings = _phase29_design

CONFIG = mailmodel.settings()
INSTALLED = (DATA_DIR / "mailmodel.json").read_text()

# ---------- 1. the features ----------
names = mailmodel.feature_names()
check("the features: link levels, link count, every offline message signal, the text score", names[:6] == ["link.max_ALERT", "link.max_REVIEW", "link.max_QUARANTINE",
      "link.max_BLOCK", "link.count", "link.none"] and names[-2:] == ["text.score", "text.unscored"] and "mail.auth_fail" in names)
check("no sandbox signal is a feature (it cannot be replayed on stored mail)", not any(name.startswith("mail.sandbox_") for name in names))
one = mailmodel.features(["ALLOW", "REVIEW", "ALERT"], {"mail.auth_fail", "mail.sandbox_credential_form", "made.up"}, {"scored": True, "score": 0.83})
check("the strongest link counts once, as one level", one.get("link.max_REVIEW") == 1.0 and "link.max_ALERT" not in one)
check("known message signals become features; unknown and sandbox ones do not", one.get("mail.auth_fail") == 1.0 and "made.up" not in one and "mail.sandbox_credential_form" not in one)
check("the text score is kept as a number", one["text.score"] == 0.83 and "text.unscored" not in one)
none = mailmodel.features([], set(), {"scored": False, "score": None})
check("no links and no text score are features too", none.get("link.none") == 1.0 and none.get("link.count") == 0.0 and none.get("text.unscored") == 1.0)
many = mailmodel.features(["ALLOW"] * 40, set(), None)
check("the link count is capped", many["link.count"] == 1.0)
record = {"link_actions": ["ALERT"], "signals": {"authentication": ["mail.auth_fail"], "text": ["mail.text_phishing_like"]}, "text": {"scored": True, "score": 0.7, "band": "like"}}
check("a stored record and a live message give the same features",
      mailmodel.record_features(record, CONFIG) == mailmodel.features(["ALERT"], {"mail.auth_fail", "mail.text_phishing_like"}, {"scored": True, "score": 0.7}))
sides = [mailmodel.in_training({"digest": f"d{n}"}, CONFIG) for n in range(2000)]
check("the split is fixed per message and about 70 % training", sides == [mailmodel.in_training({"digest": f"d{n}"}, CONFIG) for n in range(2000)]
      and 0.66 < sum(sides) / len(sides) < 0.74, f"{sum(sides) / len(sides):.3f}")

# ---------- 2. training on an invented mail run ----------


def write_mbox(name, messages):
    path = folder / name
    box = mailbox.mbox(str(path))
    for message in messages:
        box.add(message)
    box.flush()
    return str(path)


quiet(textclf.main, ["synth", "p29.corpus", "--n", "600", "--seed", "3"])
quiet(textclf.main, ["train", "p29.corpus", "--name", "p29.text"])
items = textsynth.synthetic_items(1600, 41, phishing_share=0.4)
bad = write_mbox("bad.mbox", [textsynth.eml_bytes(item, number=n) for n, item in enumerate(items) if item["label"] == "phishing"])
good = write_mbox("good.mbox", [textsynth.eml_bytes(item, number=5000 + n) for n, item in enumerate(items) if item["label"] != "phishing"])
sources = [f"mbox:{bad}?label=phishing&source=feed", f"mbox:{good}?label=benign&source=mine"]
with experiment.environment(ENABLE_RDAP_LOOKUP="false"):
    quiet(finaleval.collect, "p29run", sources, "p29.text")
    quiet(finaleval.collect, "p29notext", sources[:1] + [f"mbox:{good}?label=benign&source=mine&limit=200"])
check("a run without a text model is refused (layer 3 would be missing)", "without a text model" in (refused(mailmodel.train, "p29notext") or ""))
small = {**CONFIG, "training": {**CONFIG["training"], "min_per_class": 5000}}
check("a run too small for the split is refused", "at least 5000" in (refused(mailmodel.train, "p29run", "x", small) or ""))

result = mailmodel.train("p29run", "p29model")
saved = json.loads(aggregator.model_path("p29model").read_text())
check("the model is saved with its features, weights, thresholds and what it was trained on", saved["kind"] == "mail_meta" and saved["features"] == names
      and len(saved["weights"]) == len(names) + 1 and saved["trained_on"]["text_model"] == "p29.text")
check("the thresholds rise with the level", saved["thresholds"]["ALERT"] <= saved["thresholds"]["REVIEW"] <= saved["thresholds"]["QUARANTINE"])
text = aggregator.model_path("p29model").read_text() + mailmodel.result_path("p29model").read_text()
check("model and result hold numbers and names only: no message, subject, address or link", "://" not in text and "@" not in text and "Subject" not in text
      and not re.search(r'"digest": "[0-9a-f]{10,}"', text))
meta, records = finaleval.load("p29run")
test_part = [r for r in records if not mailmodel.in_training(r, CONFIG)]
check("the test part is the messages outside the training split, never trained on", result["test"]["messages"] == len(test_part)
      and saved["trained_on"]["messages"] == len(records) - len(test_part))
check("rules and model are compared at three points, with McNemar on phishing and benign",
      set(result["points"]) == {"alert_or_higher", "review_or_higher", "quarantine_or_higher"}
      and all({"learned", "rules", "phishing_test", "benign_test"} <= set(side) for side in result["points"].values()))
check("each layer alone is measured on the same test part", {"links_only", "text_only", "full"} <= set(result["layers_review_or_higher"]))
check("the shuffled-label control predicts no better than the base rate", result["control"]["gain"] <= CONFIG["gate"]["control_max_log_loss_gain"], str(result["control"]))
model = mailmodel.load_model("p29model")
rules_verdicts = mailmodel.rule_verdicts(meta, records)
training_benign = [k for k, r in enumerate(records) if mailmodel.in_training(r, CONFIG) and r["label"] == "benign"]
for level, point in mailmodel.POINTS.items():
    actions = finaleval.settings()["operating_points"][point]
    rules_raised = sum(rules_verdicts[k] in actions for k in training_benign)
    learned_raised = sum(model.action(model.probability(mailmodel.record_features(records[k], CONFIG))) in actions for k in training_benign)
    check(f"on the training part the model raises no more benign mail than the rules at {point}", learned_raised <= rules_raised + max(2, rules_raised // 10),
          f"{learned_raised} against {rules_raised}")
review_actions = finaleval.settings()["operating_points"]["review_or_higher"]
recomputed = [mailmodel.govern(model.action(model.probability(mailmodel.record_features(r, CONFIG))), r["link_actions"], mailmodel.record_signals(r),
                               rules_verdicts[k], CONFIG)[0] in review_actions for k, r in enumerate(records) if not mailmodel.in_training(r, CONFIG)]
check("the held-out result is the governed verdict (the same limits as live)", result["points"]["review_or_higher"]["learned"]["tp"] ==
      sum(flag for flag, r in zip(recomputed, test_part) if r["label"] == "phishing") and result["points"]["review_or_higher"]["learned"]["fp"] ==
      sum(flag for flag, r in zip(recomputed, test_part) if r["label"] != "phishing"))
strict = {**CONFIG, "keep_rules_for": {**CONFIG["keep_rules_for"], "containment_floor": "BLOCK"}}
strict_result = mailmodel.train("p29run", "p29strict", strict)
contained_by_rules = sum(v in ("QUARANTINE", "BLOCK") for k, v in enumerate(rules_verdicts) if not mailmodel.in_training(records[k], CONFIG))
check("the limits are applied in the held-out test: with a BLOCK floor every message the rules contain is changed", strict_result["limited_by_rules"] == contained_by_rules > 0,
      f"{strict_result['limited_by_rules']} against {contained_by_rules}")
mailmodel.result_path("p29strict").unlink()
aggregator.model_path("p29strict").unlink()
words = io.StringIO()
with redirect_stdout(words):
    mailmodel.show(result)
check("show prints both sides, each layer, the control and the answer", "learned" in words.getvalue() and "text_only" in words.getvalue()
      and "shuffled-label control" in words.getvalue() and "may it decide mail?" in words.getvalue())

# ---------- 3. the rule that decides ----------


def side(rules_recall, learned_recall, rules_fp, learned_fp, p):
    return {"rules": {"recall": rules_recall, "false_positive_rate": rules_fp}, "learned": {"recall": learned_recall, "false_positive_rate": learned_fp},
            "phishing_test": {"p_value": p}}


def judged(alert, review, phishing=80, gain=0.0):
    return mailmodel.gate({"test": {"phishing": phishing}, "control": {"gain": gain, "test_log_loss": 0.69, "base_rate_log_loss": 0.69},
                           "points": {"alert_or_higher": alert, "review_or_higher": review}}, CONFIG)


good_side = side(0.70, 0.80, 0.02, 0.021, 0.001)
check("more phishing at the same false alarms, significant: it may decide", judged(good_side, good_side)["decide"] is True)
check("a gain that is not significant is not enough", judged(side(0.7, 0.72, 0.02, 0.02, 0.4), side(0.7, 0.72, 0.02, 0.02, 0.3))["decide"] is False)
check("less phishing at one point refuses it", judged(good_side, side(0.7, 0.69, 0.02, 0.02, 1.0))["decide"] is False)
noisy = judged(good_side, side(0.7, 0.8, 0.02, 0.03, 0.001))
check("more false alarms than allowed refuse it", noisy["decide"] is False and "allowed +0.005" in noisy["why"])
check("too few phishing messages in the test part refuse it", "too few" in judged(good_side, good_side, phishing=10)["why"])
check("a control above chance refuses it (the pipeline leaks the label)", "leaks the label" in judged(good_side, good_side, gain=0.2)["why"])

# ---------- 4. deciding live ----------
learned_config = {**CONFIG, "decider": "learned", "model": "p29model"}
original_settings, original_live_text = mailmodel.settings, textclf.live_model
trained_text = textclf.load_model("p29.text")


class OtherText:
    name = "another.text"

    def digest(self):
        return "0123456789abcdef"


textclf.live_model = lambda: (trained_text, None)  # the live text model is the one the meta-model was trained with
try:
    mailmodel.settings = lambda: dict(CONFIG)
    check("with the rules deciding, the model is not asked", mailmodel.live_decision([{"recommended_action": "REVIEW"}], set(), None, "REVIEW") is None)
    mailmodel.settings = lambda: learned_config
    live = mailmodel.live_decision([{"recommended_action": "ALLOW"}], set(), {"scored": True, "score": 0.02}, "ALLOW")
    check("with the model deciding, it answers with a verdict, its probability and its name", live["used"] and live["verdict"] in ("ALLOW", "ALERT", "REVIEW", "QUARANTINE")
          and 0 <= live["probability"] <= 1 and live["model"] == "p29model")
    blocked = mailmodel.live_decision([{"recommended_action": "BLOCK"}], set(), {"scored": True, "score": 0.01}, "BLOCK")
    check("a link the rules BLOCK (a feed hit) stays blocked whatever the model says", blocked["verdict"] == "BLOCK" and blocked["rules_kept"])
    sandboxed = mailmodel.live_decision([{"recommended_action": "ALLOW"}], {"mail.sandbox_credential_form"}, {"scored": True, "score": 0.01}, "QUARANTINE")
    check("a sandbox finding keeps at least the rules' verdict", sandboxed["verdict"] == "QUARANTINE" and sandboxed["rules_kept"])
    check("textcheck says whether the live text model is the run's one", mailmodel.text_model_check("p29run")["matches"] is True)
    textclf.live_model = lambda: (OtherText(), None)
    check("and says so when it is not", mailmodel.text_model_check("p29run")["matches"] is False)
    other_text = mailmodel.live_decision([{"recommended_action": "ALLOW"}], set(), {"scored": True, "score": 0.5}, "ALLOW")
    check("a live text model other than the one it was trained with (by fingerprint) hands the message back to the rules",
          other_text["used"] is False and "another.text" in other_text["reason"])
    textclf.live_model = lambda: (None, "no_model")
    no_text = mailmodel.live_decision([{"recommended_action": "ALLOW"}], set(), None, "ALLOW")
    check("no live text model hands the message back to the rules too (layer 3 would be missing)", no_text["used"] is False and "no live text model" in no_text["reason"])
    textclf.live_model = lambda: (trained_text, None)
    contained = mailmodel.live_decision([{"recommended_action": "QUARANTINE"}], set(), {"scored": True, "score": 0.0}, "QUARANTINE")
    check("a containment the rules proposed is never lowered below REVIEW", contained["verdict"] in ("REVIEW", "QUARANTINE"), contained["verdict"])
    check("the same limits apply in the held-out test", mailmodel.govern("ALLOW", ["QUARANTINE"], set(), "QUARANTINE", CONFIG) == ("REVIEW", False)
          and mailmodel.govern("ALLOW", ["BLOCK"], set(), "BLOCK", CONFIG) == ("BLOCK", True) and mailmodel.govern("ALERT", ["ALLOW"], set(), "REVIEW", CONFIG) == ("ALERT", False))
    mailmodel.settings = lambda: {**CONFIG, "decider": "learned", "model": "missing-model"}
    missing = mailmodel.live_decision([], set(), None, "ALLOW")
    check("a missing model falls back to the rules and says why", missing["used"] is False and "not found" in missing["reason"])
    with isolated(folder / "live"):
        from app.main import app
        with Client(app) as api:
            eml = (Path(mailmodel.__file__).parent / "data" / "mail_samples" / "auth_fail.eml").read_text()
            mailmodel.settings = lambda: dict(CONFIG)
            by_rules = api.post("/ingest/email", json={"raw": eml}, params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            check("by default the rules decide mail, as before", by_rules["decided_by"] == "rules" and by_rules["verdict"] == by_rules["rules_verdict"] and "learned" not in by_rules)
            mailmodel.settings = lambda: learned_config
            by_model = api.post("/ingest/email", json={"raw": eml}, params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            check("with the model deciding, the answer names it and keeps the rules' verdict beside it", by_model["decided_by"] == "learned"
                  and by_model["learned"]["model"] == "p29model" and by_model["rules_verdict"] == by_rules["verdict"], str({k: by_model.get(k) for k in ("verdict", "rules_verdict", "verdict_source")}))
            original_live = mailmodel.live_decision
            mailmodel.live_decision = lambda *args: {"used": True, "verdict": "QUARANTINE", "probability": 0.97, "model": "p29model", "rules_kept": False}
            try:
                forced = api.post("/ingest/email", json={"raw": eml}, params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            finally:
                mailmodel.live_decision = original_live
            check("the model's verdict is the message's verdict, and says it came from the model", forced["verdict"] == "QUARANTINE" and forced["decided_by"] == "learned"
                  and forced["verdict_source"] == ("learned" if forced["link_verdict"] != "QUARANTINE" else "links") and forced["rules_verdict"] == by_rules["verdict"])
            entry = get_store().entries("mail_verdict", None, 0, 10)[-2]["payload"]
            check("the audit entry says who decided, the rules' verdict and the probability", entry["decided_by"] == "learned" and entry["rules_verdict"] == by_rules["verdict"]
                  and "probability" in entry)
            mailmodel.settings = original_settings
            status = api.get("/mail/decider").json()
            check("GET /mail/decider shows who decides now", status["decider"] == json.loads(INSTALLED)["decider"])
finally:
    mailmodel.settings, textclf.live_model = original_settings, original_live_text

# ---------- 5. the final report: question 4 and --apply ----------
report = quiet(finalreport.build)
check("question 4 reads the newest meta-model test", report["mail_model"]["model"] == "p29model" and report["mail_model"]["keep"] == result["gate"]["decide"])
check("the text has question 4", "QUESTION 4: the learned meta-model deciding mail" in finalreport.text(report))
later = {**json.loads(mailmodel.result_path("p29model").read_text()), "name": "p29later", "created": "2999-01-01T00:00:00+00:00"}
mailmodel.result_path("p29later").write_text(json.dumps(later))
check("a newer test is the one question 4 reads", quiet(finalreport.build)["mail_model"]["model"] == "p29later")
mailmodel.result_path("p29later").unlink()
data = folder / "data"
data.mkdir()
shutil.copy(DATA_DIR / "mailmodel.json", data / "mailmodel.json")
(data / "mailmodel.json").write_text(re.sub(r'^(  "decider": )"[a-z]+"', r'\1"rules"', INSTALLED, count=1, flags=re.M))
passing = {**report, "mail_model": {**report["mail_model"], "keep": True, "why": "catches more phishing"}}
with isolated(folder / "apply"):
    changes = finalreport.apply_mail_model(passing, data)
    logged = get_store().entries("routing_changed", None, 0, 10)
after = json.loads((data / "mailmodel.json").read_text())
check("a passing question 4 lets the model decide mail", after["decider"] == "learned" and after["model"] == "p29model" and changes[0]["to"] == "learned p29model")
diff = [(a, b) for a, b in zip(INSTALLED.splitlines(), (data / "mailmodel.json").read_text().splitlines()) if a != b]
check("only the decider and model lines change", len(diff) <= 2 and all('"decider"' in a or '"model"' in a for a, _ in diff), str(diff))
check("the change is in the audit log", len(logged) == 1 and logged[0]["payload"]["file"] == "mailmodel.json")
with isolated(folder / "apply2"):
    check("applying it again changes nothing", finalreport.apply_mail_model(passing, data) == [])
failing = {**report, "mail_model": {**report["mail_model"], "keep": False, "why": "no gain"}}
with isolated(folder / "apply3"):
    finalreport.apply_mail_model(failing, data)
check("a failing question 4 hands mail back to the rules", json.loads((data / "mailmodel.json").read_text())["decider"] == "rules")
check("an undecided question 4 changes nothing", finalreport.apply_mail_model({**report, "mail_model": {"keep": None}}, data) == [])
check("the installed mailmodel.json was not touched", (DATA_DIR / "mailmodel.json").read_text() == INSTALLED)

# ---------- 6. a model that no longer fits ----------
broken = {**saved, "features": saved["features"][:-1]}
aggregator.save_model("p29broken", broken)
check("a model whose features differ from the code is refused", "features differ" in (refused(mailmodel.load_model, "p29broken") or ""))
aggregator.save_model("p29linkmodel", {"format": 2, "features": [], "weights": [0.0]})
check("a Phase 16 link model is not taken for a mail model", "not a mail meta-model" in (refused(mailmodel.load_model, "p29linkmodel") or ""))

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
