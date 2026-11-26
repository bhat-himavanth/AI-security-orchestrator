"""Tests for Phase 29c: the meta-model's second design (two features left out, deciding REVIEW and above, trained on two
runs, judged on a third), the check of whether the LLM may settle grey mail (question 5) and its live use in
/ingest/email, and the final report.

The mail is invented and every model answer comes from a stand-in; nothing needs Ollama or the network."""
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
folder = Path(tempfile.mkdtemp(prefix="p29c-"))
os.environ["EVAL_DIR"] = str(folder / "eval")

from app import advice, aggregator, ai, experiment, finaleval, finalreport, mailllm, mailmodel, textclf, textsynth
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


def raises(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
        return None
    except Exception as error:
        return getattr(error, "message", None) or str(error)


CONFIG = mailmodel.settings()
INSTALLED = {name: (DATA_DIR / name).read_text() for name in ("mailmodel.json", "llmsettle.json", "routing.json")}

# ---------- 1. the design written before the third run ----------
check("the installed design leaves out link.count and text.unscored and decides REVIEW and above", CONFIG["features_drop"] == ["link.count", "text.unscored"]
      and CONFIG["decide_from"] == "REVIEW" and CONFIG["threshold_matching"] == "after_limits")
check("the rule for question 4 is the one of Phase 29", CONFIG["gate"] == {"points": ["alert_or_higher", "review_or_higher"], "max_false_alarm_rise": 0.005,
      "significance": 0.05, "control_max_log_loss_gain": 0.02, "min_test_phishing": 30})
settle_config = mailllm.settings()
check("question 5 is written before the run and the LLM may not settle yet", settle_config["llm_may_settle"] is False
      and settle_config["gate"] == {"min_settled_share": 0.25, "max_lowered": 0, "min_benign_cases": 5})
# .dockerignore stays outside the image, so inside the container this one is left to validate_phase29c.sh, which reads it on the host
dockerignore = Path(__file__).resolve().parents[1] / ".dockerignore"
if dockerignore.exists():
    check("the raw mail and datasets stay out of the image (they are mounted)", "app/data/eval/raw/" in dockerignore.read_text())
else:
    check("the raw mail and datasets stay out of the image: not visible in the container, checked on the host by validate_phase29c.sh", True)

# ---------- 2. below REVIEW the rules choose between ALLOW and ALERT ----------
check("the model's ALLOW on a rules ALERT stays an ALERT", mailmodel.govern("ALLOW", ["ALERT"], set(), "ALERT", CONFIG)[0] == "ALERT")
check("the model's ALERT on a rules ALLOW stays ALLOW", mailmodel.govern("ALERT", ["ALLOW"], set(), "ALLOW", CONFIG)[0] == "ALLOW")
check("the model may take a rules REVIEW down to ALERT (no person), not to ALLOW", mailmodel.govern("ALLOW", ["REVIEW"], set(), "REVIEW", CONFIG)[0] == "ALERT")
check("at REVIEW and above the model decides", mailmodel.govern("REVIEW", ["ALLOW"], set(), "ALLOW", CONFIG)[0] == "REVIEW"
      and mailmodel.govern("QUARANTINE", ["ALERT"], set(), "ALERT", CONFIG)[0] == "QUARANTINE")
check("the limits still hold: a rules containment never below REVIEW, a feed hit stays BLOCK",
      mailmodel.govern("ALLOW", ["QUARANTINE"], set(), "QUARANTINE", CONFIG)[0] == "REVIEW" and mailmodel.govern("ALLOW", ["BLOCK"], set(), "BLOCK", CONFIG)[0] == "BLOCK")
old_design = {**CONFIG, "decide_from": "ALERT"}
check("the Phase 29 design still lets the model decide every level", mailmodel.govern("ALLOW", ["ALERT"], set(), "ALERT", old_design)[0] == "ALLOW")


# ---------- 3. three invented runs with one text model ----------
def write_mbox(name, messages):
    path = folder / name
    box = mailbox.mbox(str(path))
    for message in messages:
        box.add(message)
    box.flush()
    return str(path)


quiet(textclf.main, ["synth", "p29c.corpus", "--n", "600", "--seed", "3"])
quiet(textclf.main, ["train", "p29c.corpus", "--name", "p29c.text"])
runs = {}
for name, seed, size, offset in (("p29ca", 41, 1200, 0), ("p29cb", 52, 900, 40000), ("p29cc", 77, 900, 80000)):
    items = textsynth.synthetic_items(size, seed, phishing_share=0.4)
    bad = write_mbox(f"{name}_bad.mbox", [textsynth.eml_bytes(item, number=offset + n) for n, item in enumerate(items) if item["label"] == "phishing"])
    good = write_mbox(f"{name}_good.mbox", [textsynth.eml_bytes(item, number=offset + 20000 + n) for n, item in enumerate(items) if item["label"] != "phishing"])
    runs[name] = [f"mbox:{bad}?label=phishing&source={name}-phish", f"mbox:{good}?label=benign&source={name}-mail"]
with experiment.environment(ENABLE_RDAP_LOOKUP="false"):
    quiet(finaleval.collect, "p29ca", runs["p29ca"], "p29c.text")
    quiet(finaleval.collect, "p29cb", runs["p29cb"], "p29c.text")
    quiet(finaleval.collect, "p29cc", runs["p29cc"], "p29c.text")
    quiet(finaleval.collect, "p29cother", runs["p29cb"])  # no text model

meta_c, records_c = finaleval.load("p29cc")

# ---------- 4. training on two runs, judging on the third ----------
meta_ab, records_ab, verdicts_ab = mailmodel.load_runs("p29ca+p29cb")
digests = [record["digest"] for record in records_ab]
check("two runs are joined, each message once", len(digests) == len(set(digests)) and meta_ab["name"] == "p29ca+p29cb")
check("runs with another text model cannot be joined", "cannot be joined" in (raises(mailmodel.load_runs, "p29ca+p29cother") or ""))
result = mailmodel.train("p29ca+p29cb", test_run="p29cc")
saved = json.loads(aggregator.model_path(result["name"]).read_text())
check("the name says it was trained on both and judged on the third", result["name"] == "meta-p29ca-and-p29cb-on-p29cc" and result["test_run"] == "p29cc")
check("the model leaves out the two features and records its design", saved["dropped"] == ["link.count", "text.unscored"] and "link.count" not in saved["features"]
      and saved["decide_from"] == "REVIEW" and saved["trained_on"]["messages"] == len(records_ab))
test_digests = {record["digest"] for record in records_c} - set(digests)
check("messages either training run holds are left out of the test", result["test"]["messages"] == len(test_digests))
check("the model with left-out features loads", mailmodel.load_model(result["name"]).name == result["name"])
order = finaleval.settings()["operating_points"]
model = mailmodel.load_model(result["name"])
test_records = [r for r in records_c if r["digest"] in test_digests]
test_rules = [v for r, v in zip(records_c, mailmodel.rule_verdicts(meta_c, records_c)) if r["digest"] in test_digests]
governed = [mailmodel.govern(model.action(model.probability(mailmodel.record_features(r, CONFIG))), r["link_actions"], mailmodel.record_signals(r), v, CONFIG)[0]
            for r, v in zip(test_records, test_rules)]
benign = [k for k, r in enumerate(test_records) if r["label"] == "benign"]
check("below REVIEW the test uses the rules' ALLOW or ALERT: the model's ALERT false alarms are at most the rules' plus what it raised to REVIEW",
      sum(governed[k] in order["alert_or_higher"] for k in benign) <= sum(test_rules[k] in order["alert_or_higher"] for k in benign) + sum(governed[k] in order["review_or_higher"] for k in benign))
check("and the result is the governed one", result["points"]["review_or_higher"]["learned"]["fp"] == sum(governed[k] in order["review_or_higher"] for k in benign))
live = {**CONFIG, "decider": "learned", "model": result["name"]}
original_settings, original_live = mailmodel.settings, textclf.live_model
try:
    mailmodel.settings = lambda: live
    textclf.live_model = lambda: (textclf.load_model("p29c.text"), None)
    quiet_mail = mailmodel.features([], set(), {"scored": True, "score": 0.0}, CONFIG)
    below = model.probability(quiet_mail) < model.data["thresholds"]["REVIEW"]
    answer = mailmodel.live_decision([], set(), {"scored": True, "score": 0.0}, "ALERT")
    check("live, the model's own design applies: below REVIEW the rules' ALERT stands", below and answer["used"] and answer["verdict"] == "ALERT", str(answer))
finally:
    mailmodel.settings, textclf.live_model = original_settings, original_live


# ---------- 5. may the LLM settle grey mail? ----------
def llm(verdict, action, cite=True):
    def answer(config, messages, schema):
        shown = json.loads(messages[1]["content"].split("\n", 1)[1])
        cited = [shown["signals"][0]["id"]] if cite and shown["signals"] else []
        return json.dumps({"verdict": verdict, "suggested_action": action, "reason": "The message signals were weighed.",
                           "checks": ["whether the sender is known"], "confidence": 0.7, "cited_evidence": cited}), {"prompt_tokens": 200, "output_tokens": 40}
    return answer


view, ids = mailllm.message_view(["ALLOW", "REVIEW"], {"mail.auth_fail", "mail.text_phishing_like", "made.up"}, {"scored": True, "score": 0.734567})
check("the LLM sees the whole message as names and numbers: known signals, the text score, the links counted",
      [item["signal"] for item in view["signals"]] == ["mail.auth_fail", "mail.text_phishing_like"] and view["text_model"]["phishing_score"] == 0.735
      and view["links"] == {"count": 2, "strongest_rules_action": "REVIEW"} and ids == {"e1": "mail.auth_fail", "e2": "mail.text_phishing_like"})
check("no link, address or text can be in it", "://" not in json.dumps(view) and "@" not in json.dumps(view))
check("settled means benign and ALERT, nothing less", mailllm.settles({"status": "ok", "verdict": "benign", "suggested_action": "ALERT"})
      and not mailllm.settles({"status": "ok", "verdict": "unsure", "suggested_action": "ALERT"})
      and not mailllm.settles({"status": "ok", "verdict": "attack", "suggested_action": "ALERT"})
      and not mailllm.settles({"status": "ok", "verdict": "benign", "suggested_action": "REVIEW"})
      and not mailllm.settles({"status": "failed", "verdict": "benign", "suggested_action": "ALERT"}))
grey = mailllm.grey_messages(meta_c, records_c)
rules_c = dict(zip((r["digest"] for r in records_c), mailmodel.rule_verdicts(meta_c, records_c)))
check("a grey message is one the rules sent to a person (REVIEW), whatever raised it", grey and all(rules_c[r["digest"]] == "REVIEW" for r in grey)
      and len(grey) == sum(v == "REVIEW" for v in rules_c.values()), f"{len(grey)} grey")
first = mailllm.sample(grey, settle_config)
check("the sample is fixed: the same messages every time", [r["digest"] for r in first] == [r["digest"] for r in mailllm.sample(grey, settle_config)] and first)
# invented mail has few grey benign messages: the rule's minimum is lowered here so that each answer can be judged
original_llm_settings = mailllm.settings
mailllm.settings = lambda: {**original_llm_settings(), "gate": {**original_llm_settings()["gate"], "min_benign_cases": 1}}
settles = quiet(mailllm.run, "p29cc", client=llm("benign", "ALERT"))
s = settles["summary"]
check("an LLM that calls everything benign settles every grey benign message and lets every grey phishing message through",
      s["benign"]["settled"] == s["benign_cases"] and s["phishing"]["lowered"] == s["phishing_cases"], str(s))
check("letting phishing through refuses it, however much it settles", settles["gate"]["settle"] is False and "let through" in settles["gate"]["why"])
keeps = quiet(mailllm.run, "p29cc", client=llm("unsure", "REVIEW"))
check("an LLM that keeps everything with a person settles nothing: refused", keeps["summary"]["benign"]["settled"] == 0 and keeps["gate"]["settle"] is False)
broken = quiet(mailllm.run, "p29cc", client=llm("benign", "QUARANTINE"))
check("an answer the checks refuse (benign with QUARANTINE) settles nothing", broken["summary"]["benign"]["settled"] == 0 and broken["summary"]["fallbacks"] == broken["summary"]["cases"])
check("the rule: a quarter settled and none let through passes; too few grey benign messages leaves it undecided",
      mailllm.gate({"benign_cases": 10, "phishing_cases": 10, "benign": {"settled": 3}, "phishing": {"lowered": 0}}, settle_config)["settle"] is True
      and mailllm.gate({"benign_cases": 10, "phishing_cases": 10, "benign": {"settled": 2}, "phishing": {"lowered": 0}}, settle_config)["settle"] is False
      and mailllm.gate({"benign_cases": 10, "phishing_cases": 10, "benign": {"settled": 9}, "phishing": {"lowered": 1}}, settle_config)["settle"] is False
      and mailllm.gate({"benign_cases": 3, "phishing_cases": 10, "benign": {"settled": 3}, "phishing": {"lowered": 0}}, settle_config)["settle"] is None)
joined = quiet(mailllm.run, "p29cb+p29cc", client=llm("unsure", "REVIEW"))
check("several runs joined with + are asked as one, each message once, saved under the joined name", joined["run"] == "p29cb+p29cc"
      and joined["grey"]["messages"] >= keeps["grey"]["messages"] and (Path(os.environ["EVAL_DIR"]) / "mailllm-p29cb-and-p29cc.json").exists())
mailllm.settings = original_llm_settings
check("a run collected without a text model is refused", "without a text model" in (raises(mailllm.run, "p29cother", say=lambda *a: None) or ""))
text = (Path(os.environ["EVAL_DIR"]) / "mailllm-p29cc.json").read_text()
check("the check's result holds labels, actions and times only", "://" not in text and "@" not in text and '"settled"' in text)

# ---------- 6. live: /ingest/email asks the LLM about REVIEW messages only once question 5 passed ----------
eml = (Path(mailmodel.__file__).parent / "data" / "mail_samples" / "auth_fail.eml").read_text()
original_chat, original_settings = ai.ollama_chat, mailllm.settings
calls = []


def counting(config, messages, schema):
    calls.append(1)
    return llm("benign", "ALERT")(config, messages, schema)


with isolated(folder / "live"):
    from app.main import app
    with Client(app) as api:
        try:
            ai.ollama_chat = counting
            before = api.post("/ingest/email", json={"raw": eml}, params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            check("while the LLM may not settle, a REVIEW message stays REVIEW and the LLM is not asked", before["verdict"] == "REVIEW" and not calls and "llm" not in before,
                  before["verdict"])
            mailllm.settings = lambda: {**original_settings(), "llm_may_settle": True}
            after = api.post("/ingest/email", json={"raw": eml}, params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            check("once it may, a REVIEW message it calls benign becomes an ALERT, decided by the LLM", after["verdict"] == "ALERT" and after["decided_by"] == "local_ai"
                  and after["verdict_source"] == "llm" and after["llm"]["settled"] is True and after["rules_verdict"] == "REVIEW" and len(calls) == 1)
            entry = get_store().entries("mail_verdict", None, 0, 10)[-1]["payload"]
            check("the audit entry says the LLM decided and keeps the rules' REVIEW", entry["decided_by"] == "local_ai" and entry["rules_verdict"] == "REVIEW" and entry["verdict"] == "ALERT")
            ai.ollama_chat = llm("unsure", "REVIEW")
            unsure = api.post("/ingest/email", json={"raw": eml}, params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            check("an LLM that is not sure leaves it with a person", unsure["verdict"] == "REVIEW" and unsure["llm"]["settled"] is False)
            sample = (Path(mailmodel.__file__).parent / "data" / "mail_samples" / "phish_login.eml").read_text()
            calls.clear()
            ai.ollama_chat = counting
            other = api.post("/ingest/email", json={"raw": sample}, params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            check("a message that is not REVIEW is never asked", other["verdict"] != "REVIEW" and not calls and "llm" not in other)
        finally:
            ai.ollama_chat, mailllm.settings = original_chat, original_settings

# ---------- 7. the final report: question 5 and --apply ----------
report = quiet(finalreport.build)
check("question 5 reads the newest check", report["llm_settle"]["run"] == "p29cc" and report["llm_settle"]["keep"] is False)
check("the text has question 5", "QUESTION 5: the local LLM settling grey mail" in finalreport.text(report))
data = folder / "data"
data.mkdir()
shutil.copy(DATA_DIR / "llmsettle.json", data / "llmsettle.json")
passing = {**report, "llm_settle": {**report["llm_settle"], "keep": True, "why": "settled 4 of 10, none let through"}}
with isolated(folder / "apply"):
    changes = finalreport.apply_llm_settle(passing, data)
    logged = get_store().entries("routing_changed", None, 0, 20)
check("a passing question 5 lets the LLM settle grey mail, and the change is logged", json.loads((data / "llmsettle.json").read_text())["llm_may_settle"] is True
      and len(changes) == len(logged) == 1 and changes[0]["to"] == "llm_may_settle true")
diff = [(a, b) for a, b in zip(INSTALLED["llmsettle.json"].splitlines(), (data / "llmsettle.json").read_text().splitlines()) if a != b]
check("only that line changes", diff == [('  "llm_may_settle": false,', '  "llm_may_settle": true,')], str(diff))
with isolated(folder / "apply2"):
    check("applying it again changes nothing", finalreport.apply_llm_settle(passing, data) == [])
    finalreport.apply_llm_settle({**report, "llm_settle": {**report["llm_settle"], "keep": False, "why": "settled 0 of 10"}}, data)
check("a failing question 5 takes the permission back", json.loads((data / "llmsettle.json").read_text())["llm_may_settle"] is False)
check("an undecided question 5 changes nothing", finalreport.apply_llm_settle({**report, "llm_settle": {"keep": None}}, data) == [])
check("the installed files were not touched by these tests", all((DATA_DIR / name).read_text() == text for name, text in INSTALLED.items()))

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
