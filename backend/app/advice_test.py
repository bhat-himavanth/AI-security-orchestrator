"""Tests for Phase 28c: the AI proposes and the analyst decides (policy), "Ask the AI" on a waiting item (advice), the link
AI check on labelled links (linkcheck) and the final report's third question with --apply. No model is needed: every
model answer here comes from a stand-in function."""
import io
import json
import os
import re
import shutil
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


from app import advice, ai, dashboard, finalreport, linkcheck
from app import dataset as datasets
from app.ai import AiError
from app.apisec import aicheck, evaluate
from app.assurance import Client, isolated
from app.audit import get_store
from app.intel.paths import DATA_DIR
from app.policy import analyze_governed
from app.schemas import SecurityEvent

folder = Path(tempfile.mkdtemp(prefix="p28c-"))
INSTALLED = {name: (DATA_DIR / name).read_text() for name in ("routing.json", "api_routing.json")}  # whatever --apply has set here
os.environ["EVAL_DIR"] = str(folder / "eval")
CANARY = "zq28canary"
PHISH = f"https://paypal-secure-login.{CANARY}.xyz/signin"
GREY = "https://t.co/q2phh6b"


def quiet(call, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return call(*args, **kwargs)


def deciding_model(action, cited=("e1",)):
    """A stand-in for the deciding AI (ai.py) that always answers `action`."""
    def answer(config, messages, schema):
        harmless = action in ("ALLOW", "ALERT")
        return json.dumps({"reason": "The signals were weighed.", "risk": "LOW" if harmless else "HIGH", "attack_type": "NONE" if harmless else "PHISHING",
                           "recommended_action": action, "confidence": 0.8, "requires_more_analysis": False, "cited_evidence": list(cited)}), {}
    return answer


def advice_answer(**change):
    body = {"verdict": "attack", "suggested_action": "QUARANTINE", "reason": "A brand look-alike on a new domain (e1).",
            "checks": ["whether the user entered a password", "whether others got the same link"], "confidence": 0.8, "cited_evidence": ["e1"]}
    body.update(change)
    return body


def advice_model(*bodies, seen=None):
    """A stand-in for the advice model: answers the given bodies in turn (a string is sent as it is)."""
    queue = list(bodies)

    def answer(config, messages, schema):
        if seen is not None:
            seen.append(messages)
        body = queue.pop(0) if len(queue) > 1 else queue[0]
        return (body if isinstance(body, str) else json.dumps(body)), {"prompt_tokens": 300, "output_tokens": 60}
    return answer


def governed(url, age, action, cited=("e1", "e2")):
    _, _, outcome = analyze_governed(SecurityEvent(event_id="p28c", payload={"url": url, "domain_age_days": age}), "ai_always", "semi_auto",
                                     ai_client=deciding_model(action, cited))
    return outcome


# ---------- 1. the AI proposes, the analyst decides (policy.json) ----------
with isolated(folder / "policy"):
    grey_q = governed(GREY, 2, "QUARANTINE")
    check("an AI QUARANTINE on a grey link waits for approval", grey_q.outcome.decision.decided_by == "local_ai" and grey_q.policy.final_action.value == "QUARANTINE"
          and grey_q.policy.execution == "pending_approval" and grey_q.policy.queue == "approval" and "ai_contain_needs_approval" in grey_q.policy.rules_fired,
          str(grey_q.policy.rules_fired))
    strong_q = governed(PHISH, 3, "QUARANTINE")
    check("even on a strong phishing link the AI's containment is proposed, not done", strong_q.policy.execution == "pending_approval" and strong_q.policy.queue == "approval")
    block = governed(GREY, 2, "BLOCK")
    check("an AI BLOCK becomes a QUARANTINE proposal (the old rule), now also waiting for approval",
          block.policy.final_action.value == "QUARANTINE" and block.policy.rules_fired == ["ai_cannot_block_alone", "ai_contain_needs_approval"] and block.policy.execution == "pending_approval")
    grey_allow = governed(GREY, 2, "ALLOW")
    check("an AI 'harmless' on an item the rules sent to a person still goes to a person",
          grey_allow.outcome.baseline.recommended_action.value == "REVIEW" and grey_allow.policy.final_action.value == "REVIEW"
          and grey_allow.policy.queue == "analyst_review" and grey_allow.policy.rules_fired == ["ai_cannot_dismiss_review"])
    grey_alert = governed(GREY, 2, "ALERT")
    check("an AI ALERT there also goes to a person", grey_alert.policy.final_action.value == "REVIEW" and "ai_cannot_dismiss_review" in grey_alert.policy.rules_fired)
    short_allow = governed("http://bit.ly/abc", 400, "ALLOW")
    check("an AI ALLOW on an item the rules alerted on keeps the alert", short_allow.outcome.baseline.recommended_action.value == "ALERT"
          and short_allow.policy.final_action.value == "ALERT" and short_allow.policy.rules_fired == ["ai_cannot_dismiss_alert"])
    clean = governed("https://www.wikipedia.org/", 9000, "ALLOW")
    check("an AI ALLOW that agrees with the rules' ALLOW is left alone", clean.policy.final_action.value == "ALLOW" and clean.policy.rules_fired == [])
    _, _, by_rules = analyze_governed(SecurityEvent(event_id="p28c", payload={"url": PHISH, "domain_age_days": 3}), "baseline_only", "semi_auto")
    check("the new rules touch only AI decisions: the rules' own QUARANTINE still runs as before",
          by_rules.outcome.decision.decided_by == "baseline_rules" and not {"ai_contain_needs_approval", "ai_cannot_dismiss_review", "ai_cannot_dismiss_alert"} & set(by_rules.policy.rules_fired))

# ---------- 2. what the advice model sees, and the guards ----------
export = {
    "record_ref": "ev_x", "final_action": "REVIEW", "decided_by": "baseline_rules", "combined_risk": 0.41, "data_uncertainty": 0.2,
    "baseline_rules": ["needs_review", "bad name <script>"], "correlations": ["brand_on_new_domain"],
    "target": {"kind": "link", "brand": "paypal", "technique": "subdomain", "suffix": "xyz", "age_bucket": "under_7_days", "has_userinfo": False, "ref": "lk_1"},
    "signals": [{"signal": "brand.impersonation", "direction": "risk", "severity": "HIGH", "confidence": 0.9},
                {"signal": "made.up.signal", "direction": "risk", "severity": "HIGH", "confidence": 0.9},
                {"signal": "domain.age_new", "direction": "risk", "severity": "MEDIUM", "confidence": 0.7}],
}
view, ids = advice.view_of(export)
check("the view keeps known signal names only, each with a short id", [s["signal"] for s in view["signals"]] == ["brand.impersonation", "domain.age_new"]
      and ids == {"e1": "brand.impersonation", "e2": "domain.age_new"}, str(ids))
check("rule and correlation names that are not plain ids are dropped", view["rules_fired"] == ["needs_review"] and view["correlations"] == ["brand_on_new_domain"])
check("a link shows its brand, technique, age class and ending, and no reference", view["link"]["brand"] == "paypal" and "ref" not in view["link"] and view["kind"] == "link")
api_view, _ = advice.view_of({**export, "target": {"kind": "client", "ref": "cl_1"}, "signals": [{"signal": "api.internal_address", "direction": "risk", "severity": "HIGH", "confidence": 0.8}]})
check("an API client shows API signals and no link part", api_view["kind"] == "api client" and "link" not in api_view and [s["signal"] for s in api_view["signals"]] == ["api.internal_address"])

good = advice.check_answer(advice_answer(), ids)
check("a good answer passes, with signal names instead of ids", good["cited_signals"] == ["brand.impersonation"] and good["suggested_action"] == "QUARANTINE" and len(good["checks"]) == 2)


def refused(body):
    try:
        advice.check_answer(body, ids)
        return None
    except AiError as error:
        return str(error)


check("a missing or extra field is refused", refused({k: v for k, v in advice_answer().items() if k != "checks"}) == "invalid_schema"
      and refused({**advice_answer(), "approve": True}) == "invalid_schema")
check("an action outside ALERT, REVIEW, QUARANTINE is refused (the advice never says ALLOW or BLOCK)", refused(advice_answer(suggested_action="BLOCK")) == "guard_value"
      and refused(advice_answer(suggested_action="ALLOW")) == "guard_value")
check("'harmless' with QUARANTINE is refused", refused(advice_answer(verdict="benign")) == "guard_inconsistent")
check("benign with ALERT is fine", refused(advice_answer(verdict="benign", suggested_action="ALERT")) is None)
check("a confidence outside 0..1 or a boolean is refused", refused(advice_answer(confidence=1.5)) == "guard_confidence" and refused(advice_answer(confidence=True)) == "guard_confidence")
check("more than three checks is refused", refused(advice_answer(checks=["a", "b", "c", "d"])) == "guard_checks")
check("a link in the reason or a check is refused", refused(advice_answer(reason="Open http://x.example to see")) == "guard_unsafe_text"
      and refused(advice_answer(checks=["visit https://example.org"])) == "guard_unsafe_text")
check("markup, hidden characters and empty text are refused", refused(advice_answer(reason="<b>bad</b>")) == "guard_unsafe_text"
      and refused(advice_answer(reason="ok\u200bok")) == "guard_unsafe_text" and refused(advice_answer(checks=[" "])) == "guard_unsafe_text")
check("a very long reason is refused", refused(advice_answer(reason="x" * 301)) == "guard_unsafe_text")
check("an evidence id that was not shown is refused", refused(advice_answer(cited_evidence=["e9"])) == "guard_unknown_evidence")

seen = []
asked = advice.ask(export, client=advice_model(advice_answer(), seen=seen))
prompt = json.dumps(seen[0])
check("ask returns the checked advice with the model, prompt version and tokens", asked["status"] == "ok" and asked["prompt_version"] == "advice-v1" and asked["prompt_tokens"] == 300)
check("the prompt holds no link, host or reference", CANARY not in prompt and "lk_1" not in prompt and "ev_x" not in prompt and "brand.impersonation" in prompt)
retried = advice.ask(export, client=advice_model("not json", advice_answer()))
check("a broken answer is asked once more", retried["status"] == "ok" and retried["failures"] == ["invalid_json"])
failed = advice.ask(export, client=advice_model(advice_answer(verdict="benign")))
check("two broken answers: no advice, the failure codes kept", failed["status"] == "failed" and failed["failures"] == ["guard_inconsistent", "guard_inconsistent"])


def offline(config, messages, schema):
    raise AiError("ollama_unreachable")


down = advice.ask(export, client=offline)
check("an unreachable model is not asked again", down["status"] == "failed" and down["failures"] == ["ollama_unreachable"])

# ---------- 3. "Ask the AI" through the API and the console ----------
with isolated(folder / "api"):
    from app.main import app
    original = ai.ollama_chat
    with Client(app) as api:
        token = (folder / "api" / "api.token").read_text().strip()
        auth = {"X-Audit-Token": token}
        stored = api.post("/analyze/audited", json={"event_id": "P28C-1", "payload": {"url": PHISH.replace("signin", "verify"), "domain_age_days": 2}},
                          params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
        ref = stored["export"]["record_ref"]
        overview = api.get("/dashboard/api/overview").json()
        item = next(item for item in overview["analyst"]["queue"] if item["record_ref"] == ref)
        check("a waiting item shows no advice until someone asks", item["advice"] is None and item["evidence_read"])
        calls = []
        ai.ollama_chat = advice_model(advice_answer(), seen=calls)
        try:
            no_token = api.post(f"/advice/{ref}", json={"analyst": "tester"})
            check("asking needs the audit token", no_token.status_code in (401, 403) and not calls, str(no_token.status_code))
            bad_name = api.post(f"/advice/{ref}", json={"analyst": "Not Valid!"}, headers=auth)
            check("and a valid analyst id", bad_name.status_code == 422 and not calls)
            check("a reference that is not a record is refused", api.post("/advice/../../etc", json={"analyst": "tester"}, headers=auth).status_code in (400, 404)
                  and api.post("/advice/xx_1", json={"analyst": "tester"}, headers=auth).status_code == 400)
            check("an unknown record gives 404", api.post("/advice/ev_unknown", json={"analyst": "tester"}, headers=auth).status_code == 404 and not calls)
            first = api.post(f"/advice/{ref}", json={"analyst": "tester"}, headers=auth)
            body = first.json()
            check("the first ask calls the model once and answers", first.status_code == 200 and len(calls) == 1 and body["status"] == "ok" and body["cached"] is False
                  and body["asked_by"] == "tester" and body["for_action"] == stored["export"]["final_action"], str(body)[:200])
            again = api.post(f"/advice/{ref}", json={"analyst": "other"}, headers=auth).json()
            check("asking again returns the stored advice, with no model call", again["cached"] is True and len(calls) == 1 and again["asked_by"] == "tester")
            ai.ollama_chat = advice_model(advice_answer(verdict="unsure", suggested_action="REVIEW"), seen=calls)
            fresh = api.post(f"/advice/{ref}", json={"analyst": "other", "refresh": True}, headers=auth).json()
            check("refresh asks the model again and stores the new advice", fresh["cached"] is False and len(calls) == 2 and fresh["verdict"] == "unsure")
            check("GET returns the newest advice", api.get(f"/advice/{ref}").json()["verdict"] == "unsure" and api.get("/advice/ev_unknown").status_code == 404)
            ai.ollama_chat = advice_model(advice_answer(cited_evidence=["e99"]))
            broken = api.post(f"/advice/{ref}", json={"analyst": "other", "refresh": True}, headers=auth).json()
            check("a refused answer is stored as failed, not shown as advice", broken["status"] == "failed" and "guard_unknown_evidence" in broken["failures"])
            ai.ollama_chat = advice_model(advice_answer())
            after_fail = api.post(f"/advice/{ref}", json={"analyst": "other"}, headers=auth).json()
            check("after a failed advice, asking again calls the model (a failure is not cached)", after_fail["cached"] is False and after_fail["status"] == "ok")
        finally:
            ai.ollama_chat = original
        overview = api.get("/dashboard/api/overview").json()
        item = next(item for item in overview["analyst"]["queue"] if item["record_ref"] == ref)
        check("the console item now carries the newest advice", item["advice"]["status"] == "ok" and item["advice"]["reason"].startswith("A brand look-alike"))
        check("the advice changed nothing: the item still waits with the same proposal", item["status"] == "pending" and item["proposed_action"] == stored["export"]["final_action"])
        entries = get_store().entries("ai_advice", ref, 0, 100)
        logged = json.dumps(entries)
        check("each advice is one audit entry, the log still verifies", len(entries) == 4 and api.get("/audit/verify").json()["ok"] is True)
        check("the advice entries hold no link or host", CANARY not in logged and "t.co" not in logged and "http" not in logged)
        try:
            get_store().record_advice(ref, {"record_ref": ref, "status": "ok", "url": PHISH})
            check("the log refuses an advice entry with other fields", False)
        except Exception as error:
            check("the log refuses an advice entry with other fields", getattr(error, "status", None) == 422)
        try:
            get_store().record_advice("ev_a", {"record_ref": "ev_b", "status": "ok"})
            check("and one filed under another record", False)
        except Exception as error:
            check("and one filed under another record", getattr(error, "status", None) == 422)

# ---------- 4. the link AI check (linkcheck.py) ----------
with isolated(folder / "links"):
    quiet(datasets.main, ["synth", "p28clinks", "--n", "400", "--seed", "3"])
report = quiet(linkcheck.run, "p28clinks", 6, client=deciding_model("ALLOW"))
saved = evaluate.results_dir() / "ai-links-p28clinks.json"
text = saved.read_text()
check("linkcheck routes the test links and asks the model about a fixed sample", report["summary"]["cases"] >= 2 and report["routed"]["attack"] > 0
      and report["use_case"] == "links" and report["dataset"] == "links:p28clinks", str(report["routed"]))
check("only the links the router sends to the AI are counted (not those the rules settle)", 0 < report["routed"]["attack"] + report["routed"]["benign"] < report["judged"],
      f'{report["routed"]} of {report["judged"]}')
check("an AI that says ALLOW to every grey link lowers phishing links", report["summary"]["attack"]["lowered"] == report["summary"]["attack_cases"] > 0)
check("ALLOW on a benign link counts as settled, and saves a person", report["summary"]["benign"]["settled"] == report["summary"]["benign_cases"]
      and report["summary"]["persons_saved"] == report["summary"]["cases"])
check("the result holds labels, actions and signal names, no link", "://" not in text and ".xyz" not in text and "signals" in text)
after = report["summary"]["after_policy"]
check("after the policy, an AI ALLOW cannot take a phishing link below the rules' REVIEW",
      after["phishing_lowered_by_ai_but_kept_by_policy"] == sum(1 for c in report["cases"] if c["attack"] and c["rules"] == "REVIEW") > 0
      and all(c["final"] == c["rules"] for c in report["cases"] if c["rules"] in ("REVIEW", "ALERT")), str(after))
contain = quiet(linkcheck.run, "p28clinks", 6, client=deciding_model("QUARANTINE"))
check("an AI QUARANTINE on every grey link: every one waits for approval, none runs",
      all(c["final"] == "QUARANTINE" and c["queue"] == "approval" for c in contain["cases"])
      and contain["summary"]["after_policy"]["benign_sent_for_approval"] == contain["summary"]["benign_cases"]
      and contain["summary"]["after_policy"]["phishing_raised_above_rules"] == contain["summary"]["attack_cases"])
again = quiet(linkcheck.run, "p28clinks", 6, client=deciding_model("REVIEW"))
check("the same sample is drawn again (fixed seed)", [c["signals"] for c in again["cases"]] == [c["signals"] for c in report["cases"]])
check("REVIEW keeps every phishing link and sends benign ones to a person", again["summary"]["attack"]["kept"] == again["summary"]["attack_cases"]
      and again["summary"]["benign"]["to_person"] == again["summary"]["benign_cases"])
check("the judge knows the link actions", aicheck.judge_answer(True, "BLOCK") == "kept" and aicheck.judge_answer(False, "BLOCK") == "contained"
      and aicheck.judge_answer(False, "ALLOW") == "settled" and aicheck.judge_answer(True, "ALLOW") == "lowered")
check("and still judges API actions as in Phase 27", aicheck.judge_answer(True, "ALERT") == "lowered" and aicheck.judge_answer(False, "QUARANTINE") == "contained")

# ---------- 5. the final report: question 3, the mail run, --apply ----------
results = evaluate.results_dir()
for file in results.glob("*.json"):
    file.unlink()


def ai_check(name, benign, settled, attacks, lowered):
    summary = {"cases": benign + attacks, "attack_cases": attacks, "benign_cases": benign, "answered": benign + attacks, "fallbacks": 0,
               "attack": {"kept": attacks - lowered, "lowered": lowered, "fallback": 0},
               "benign": {"settled": settled, "to_person": benign - settled, "contained": 0, "fallback": 0},
               "agrees_with_rules": 3, "latency_s": {"mean": 20.0, "median": 19.0, "max": 31.0}}
    (results / f"ai-{name}.json").write_text(json.dumps({"dataset": name, "model": "qwen2.5:3b", "summary": summary, "cases": []}))


report = quiet(finalreport.build)
check("with no link AI check, question 3 is not decided and says what to run", report["links_ai"]["answer"] is None and "app.linkcheck" in report["links_ai"]["why"])
ai_check("atrdf", 10, 0, 10, 0)
ai_check("links-phiusiil", 10, 5, 10, 0)
report = quiet(finalreport.build)
check("question 2 reads only the API checks", [c["file"] for c in report["api_ai"]["checks"]] == ["ai-atrdf"] and report["api_ai"]["keep"] is False)
check("question 3 reads only the link checks: 5 of 10 settled, none lowered, keep the AI", [c["file"] for c in report["links_ai"]["checks"]] == ["ai-links-phiusiil"]
      and report["links_ai"]["keep"] is True and "keep the AI deciding grey links" == report["links_ai"]["answer"])
ai_check("links-phiusiil", 10, 9, 10, 1)
report = quiet(finalreport.build)
check("one phishing link lowered: switch the deciding AI off for links", report["links_ai"]["keep"] is False and "phishing links lowered: 1" in report["links_ai"]["why"])
words = finalreport.text(report)
check("the text has question 3", "QUESTION 3: the deciding AI for grey links" in words and "switch the deciding AI off for links" in words)

data = folder / "data"
data.mkdir()
for name in ("routing.json", "api_routing.json"):
    shutil.copy(DATA_DIR / name, data / name)
# start from the shipped modes (links adaptive, API baseline_only), whatever this installation runs
(data / "routing.json").write_text(re.sub(r'^(  "mode": )"[a-z_]+"', r'\1"adaptive"', INSTALLED["routing.json"], count=1, flags=re.M))
(data / "api_routing.json").write_text(re.sub(r'^(  "mode": )"[a-z_]+"', r'\1"baseline_only"', INSTALLED["api_routing.json"], count=1, flags=re.M))
before = {name: (data / name).read_text() for name in ("routing.json", "api_routing.json")}
with isolated(folder / "apply"):
    changes = finalreport.apply(report, data)
    logged = get_store().entries("routing_changed", None, 0, 10)
check("--apply switches links to baseline_only (the AI lowered a phishing link); API stays baseline_only",
      [(c["file"], c["from"], c["to"]) for c in changes] == [("routing.json", "adaptive", "baseline_only")] and json.loads((data / "routing.json").read_text())["mode"] == "baseline_only")
changed = [(a, b) for a, b in zip(before["routing.json"].splitlines(), (data / "routing.json").read_text().splitlines()) if a != b]
check("only the mode line changed; the file keeps its layout", changed == [('  "mode": "adaptive",', '  "mode": "baseline_only",')], str(changed))
check("the change is in the audit log with its reason", len(logged) == 1 and logged[0]["subject"] == "system" and logged[0]["payload"]["to"] == "baseline_only"
      and "phishing links lowered" in logged[0]["payload"]["why"])
with isolated(folder / "apply2"):
    check("applying the same answers again changes nothing and logs nothing", finalreport.apply(report, data) == [] and get_store().entries("routing_changed", None, 0, 10) == [])
ai_check("atrdf", 10, 6, 10, 0)
ai_check("links-phiusiil", 10, 5, 10, 0)
report = quiet(finalreport.build)
with isolated(folder / "apply3"):
    changes = finalreport.apply(report, data)
check("when both AI checks pass, --apply turns the AI back on for both", sorted((c["file"], c["to"]) for c in changes) == [("api_routing.json", "adaptive"), ("routing.json", "adaptive")])
for file in results.glob("ai-*.json"):
    file.unlink()
report = quiet(finalreport.build)
with isolated(folder / "apply4"):
    check("undecided questions are never applied", finalreport.apply(report, data) == [])
check("the installed routing files were not touched by these tests", all((DATA_DIR / name).read_text() == text for name, text in INSTALLED.items()))

final = Path(os.environ["EVAL_DIR"]) / "final"
final.mkdir(parents=True, exist_ok=True)
for name, used in (("mailfinal", 1236), ("demo20", 20)):
    (final / f"{name}.meta.json").write_text(json.dumps({"used": used}))
os.utime(final / "mailfinal.meta.json", (1, 1))
check("the mail part uses the run with the most messages, not the newest", finalreport.largest_mail_run() == "mailfinal")
(final / "broken.meta.json").write_text("{not json")
check("a broken meta file is skipped", finalreport.largest_mail_run() == "mailfinal")

# ---------- 6. the console page ----------
page = dashboard.PAGE.read_text(encoding="utf-8")
check("the console has the Ask the AI button and says the advice is a suggestion only",
      "Ask the AI" in page and "A suggestion only: your decision is what counts." in page and "/advice/${item.record_ref}" in page)
check("asking needs the analyst id and token like a decision", "async function askAdvice" in page and page.index("needsToken()", page.index("async function askAdvice")) < page.index("post(`/advice/"))
check("the evaluation card names the three questions", "Final report: the three open questions" in page and "Deciding AI (links)" in page)
check("advice text is put in as text, never as HTML", "innerHTML" not in page[page.index("function adviceBlock"):page.index("async function askAdvice")])

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
