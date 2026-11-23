"""Tests for Phase 28b: the API view of the dashboard, the API section of the evaluation view, the alert cut-off
experiment, the API routing default, and the final report with its two decision rules. No model is needed."""
import io
import json
import mailbox
import os
import tempfile
import time
from contextlib import redirect_stdout
from email.message import EmailMessage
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


from app import dashboard, decision, finaleval, finalreport
from app.apisec import collect, evaluate, simulate
from app.apisec.records import ApiBatch, ApiRecord
from app.apisec.windows import Windows
from app.assurance import Client, isolated
from app.decision import decide_baseline, rules_override
from app.security_modules.utils import load_data

folder = Path(tempfile.mkdtemp(prefix="p28b-"))
os.environ["EVAL_DIR"] = str(folder / "eval")
START = time.time() - 3000


def quiet(call, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return call(*args, **kwargs)


# ---------- 1. the API routing default ----------
routing = load_data("api_routing.json")
check("the API routing default is baseline_only: the AI layer stays, but asks the model only when a batch asks for it",
      routing["mode"] == "baseline_only" and routing["ai_layer"] is True and routing["rules"][-1]["path"] == "ai")
check("the routing note says why (the final evaluation) and how to turn it back on", "Phase 28b" in routing["note"] and '"mode": "adaptive"' in routing["note"])
with isolated(folder / "route"):
    calls = []

    def model(config, messages, schema):
        calls.append(1)
        return json.dumps({"reason": "Signals.", "risk": "MEDIUM", "attack_type": "API_ATTACK", "recommended_action": "REVIEW", "confidence": 0.7,
                           "requires_more_analysis": False, "cited_evidence": []}), {}

    grey = [ApiRecord(**r) for r in simulate.build("ssrf", START)["records"]]
    plain = collect.assess(grey, config=load_data("apisec.json"), store=Windows(300, 1000, 1000), ai_client=model)[0]
    ssrf = next(item for item in plain if item["address"] == "198.51.100.83")
    check("by default a grey client is decided by the rules, with no AI call",
          ssrf["governed"].outcome.route.route_id == "mode_baseline_only" and ssrf["governed"].policy.final_action.value == "REVIEW" and not calls)
    asked = collect.assess(grey, mode="adaptive", config=load_data("apisec.json"), store=Windows(300, 1000, 1000), ai_client=model)[0]
    check("mode=adaptive still asks the model for that batch", next(i for i in asked if i["address"] == "198.51.100.83")["governed"].outcome.route.route_id == "api_second_opinion" and calls)

# ---------- 2. the rules override and the alert cut-off ----------
rules = evaluate.alert_rules(0.075)
weak = next(rule for rule in rules["rules"] if rule["id"] == "api_weak")
check("alert_rules moves only the ALERT cut-off", weak["when"]["scores.combined_risk"]["gte"] == 0.075
      and [r["id"] for r in rules["rules"]] == [r["id"] for r in load_data("api_rules.json")["rules"]])
check("the rule file itself still says 0.2", evaluate.alert_cutoff_now() == 0.2)
try:
    with rules_override("api", {"rules": [{"id": "broken"}]}):
        pass
    check("broken rules are refused by the override", False)
except (KeyError, ValueError):
    check("broken rules are refused by the override", True)

with isolated(folder / "cut"):
    store = Windows(300, 1000, 1000)
    scripted = [ApiRecord(client_ip="198.51.100.140", method="GET", path="/api/v1/products", status=200, ts=START + k, user_agent="python-requests/2.31") for k in range(3)]
    item = collect.assess(scripted, mode="baseline_only", config=load_data("apisec.json"), store=store)[0][0]
    risk = item["fused"].scores.combined_risk
    check("a scripted client alone has a risk between the two cut-offs", 0.075 <= risk < 0.2, str(risk))
    check("with the file's rules it is allowed", decide_baseline(item["fused"]).recommended_action.value == "ALLOW")
    with rules_override("api", rules):
        lowered = decide_baseline(item["fused"]).recommended_action.value
    check("inside the override it gets an ALERT", lowered == "ALERT")
    check("after the block the file's rules apply again", decide_baseline(item["fused"]).recommended_action.value == "ALLOW" and not decision._rules_override)

data = folder / "atrdf"
data.mkdir()
items = []
for n in range(40):
    attack = n % 4 == 0
    request = {"headers": {"User-Agent": "python-requests/2.31" if n % 4 == 1 else "Mozilla/5.0"}, "method": "GET", "body": "",
               "url": f"http://127.0.0.1:5000/login?u=a%27%20or%20%27{n}%27=%27{n}" if attack else f"http://127.0.0.1:5000/greet/Ann{n}"}
    if attack:
        request["Attack_Tag"] = "SQL Injection"
    items.append({"request": request, "response": {"status_code": 200, "body": "ok"}})
(data / "dataset_9_train.json").write_text(json.dumps(items))
now = quiet(evaluate.run_one, "atrdf", str(data), None, "now")
low = quiet(evaluate.run_one, "atrdf", str(data), None, "low", alert_cutoff=0.075)
check("evaluate --alert-cutoff records the cut-off it used, and the normal run the file's", now["alert_cutoff"] == 0.2 and low["alert_cutoff"] == 0.075)
check("a lower cut-off raises the scripted normal requests as alerts (false alarms)", now["raised"]["fp"] == 0 and low["raised"]["fp"] == 10, f"{now['raised']['fp']} {low['raised']['fp']}")
check("and does not change who goes to a person", now["acted"] == low["acted"])
check("the evaluation still counts who would go to the AI, whatever the live default", now["routed_to_ai"]["attack"] == 10)

# ---------- 3. the final report: question 1 ----------
results = evaluate.results_dir()


def result(name, recall, fpr, level="request", judged=1000, attacks=400, alerts=10):
    benign = judged - attacks
    tp, fp = round(recall * attacks), round(fpr * benign)
    body = {"level": level, "judged": judged, "seconds": 2.0, "auc": 0.8, "routed_to_ai": {"attack": 5, "benign": 1},
            "raised": {"tp": tp, "fp": fp, "fn": attacks - tp, "tn": benign - fp, "recall": recall, "false_positive_rate": fpr, "precision": 0.9},
            "acted": {"tp": tp // 2, "fp": fp // 2, "fn": attacks - tp // 2, "tn": benign - fp // 2, "recall": recall / 2, "false_positive_rate": fpr / 2},
            "actions": {"attack:ALERT": alerts, "benign:ALERT": fp, "attack:REVIEW": tp - alerts}}
    (results / f"{name}.json").write_text(json.dumps(body))


for file in results.glob("*.json"):
    file.unlink()
report = quiet(finalreport.build)
check("with no API results the report says what is missing and decides nothing",
      report["cutoff"]["answer"] is None and len(report["api"]["missing"]) == 6 and report["api_ai"]["answer"] is None and report["mail"] is None)
for label, now_name, low_name, kind in finalreport.API_SETS:
    result(now_name, 0.5, 0.01)
    result(low_name, 0.52, 0.011)
report = quiet(finalreport.build)
check("small false-alarm rises (+0.001) with a recall gain (+0.02): lower the cut-off", report["cutoff"]["adopt"] is True and report["cutoff"]["answer"] == "lower the cut-off to 0.075")
result("robots-cut075", 0.52, 0.177, level="client")
report = quiet(finalreport.build)
check("one real-traffic set with +0.167 false alarms: keep the cut-off", report["cutoff"]["adopt"] is False and "Web robot logs" in report["cutoff"]["why"])
result("robots-cut075", 0.52, 0.011, level="client")
result("atrdf-cut075", 0.52, 0.5)
check("the development set (ATRDF) does not decide", quiet(finalreport.build)["cutoff"]["adopt"] is True)
(results / "atrdf-cut075.json").unlink()
check("and need not be run with the lower cut-off at all", quiet(finalreport.build)["cutoff"]["adopt"] is True)
for label, now_name, low_name, kind in finalreport.API_SETS:
    result(low_name, 0.505, 0.0105)
check("no recall gain of at least 0.01: keep the cut-off", quiet(finalreport.build)["cutoff"]["adopt"] is False)
(results / "csic-p27.json").unlink()
result("csic-after", 0.24, 0.0)
check("a Phase 26 result stands in when the Phase 27 run is missing", next(r for r in quiet(finalreport.build)["api"]["datasets"] if r["dataset"] == "CSIC 2010, no schema")["file"] == "csic-after")

# ---------- 4. the final report: question 2 ----------


def ai_check(name, benign, settled, attacks, lowered, contained=0):
    summary = {"cases": benign + attacks, "attack_cases": attacks, "benign_cases": benign, "answered": benign + attacks, "fallbacks": 0,
               "attack": {"kept": attacks - lowered, "lowered": lowered, "fallback": 0},
               "benign": {"settled": settled, "to_person": benign - settled - contained, "contained": contained, "fallback": 0},
               "agrees_with_rules": benign - settled, "latency_s": {"mean": 14.0, "median": 12.3, "max": 30.0}}
    (results / f"ai-{name}.json").write_text(json.dumps({"dataset": name, "model": "qwen2.5:3b", "summary": summary, "cases": []}))


ai_check("atrdf", 10, 0, 10, 0)
ai_check("rba", 10, 0, 10, 0)
report = quiet(finalreport.build)
check("the model settled 0 of 20 benign clients: switch the API AI off", report["api_ai"]["keep"] is False and "0 of 20" in report["api_ai"]["why"])
ai_check("rba", 10, 6, 10, 0)
check("6 of 20 settled (30%) and no attack lowered: keep it", quiet(finalreport.build)["api_ai"]["keep"] is True)
ai_check("rba", 10, 10, 10, 1)
check("one attack lowered to an alert: switch it off, whatever it saved", quiet(finalreport.build)["api_ai"]["keep"] is False)

# ---------- 5. the final report: the mail part, the file and the text ----------


def mail(subject, body, sender, number, html=None):
    message = EmailMessage()
    message["From"], message["To"], message["Subject"], message["Message-ID"] = sender, "user@example.net", subject, f"<p28b-{number}@example.org>"
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")
    return message.as_bytes()


def write_mbox(name, messages):
    path = folder / name
    box = mailbox.mbox(str(path))
    for raw in messages:
        box.add(raw)
    box.flush()
    box.close()
    return str(path)


with isolated(folder / "mail"):
    os.environ["EVAL_DIR"] = str(folder / "eval")
    phish = write_mbox("phish.mbox", [mail(f"Verify your account {n}", f"Your account {n} is locked.", "PayPal <help@secure-login-verify.example.net>", n,
                                          '<a href="http://secure-login-verify.example.net/a">www.paypal.com</a>') for n in range(3)])
    benign = write_mbox("benign.mbox", [mail(f"Lunch {n}", f"Free for lunch on day {n}?", "Alex <alex@example.org>", 10 + n) for n in range(3)])
    quiet(finaleval.collect, "p28b", [f"mbox:{phish}?label=phishing&source=feed", f"mbox:{benign}?label=benign&source=mine"])
    report = quiet(finalreport.build)
    check("the mail part comes from the newest stored mail run, at two operating points",
          report["mail"]["run"] == "p28b" and report["mail"]["phishing"] >= 1 and report["mail"]["benign"] >= 1  # near-duplicates are merged by the run
          and report["mail"]["phishing"] + report["mail"]["benign"] == report["mail"]["messages"] and set(report["mail"]["points"]) == {"alert_or_higher", "review_or_higher"}
          and set(report["mail"]["points"]["review_or_higher"]) == {"full", "links_only"})
    saved = finalreport.report_path().read_text()
    check("the report is saved as JSON, counts and names only", json.loads(saved)["mail"]["run"] == "p28b"
          and not any(word in saved for word in ("127.0.0.1", "greet", "secure-login-verify", "alex@", "Lunch")))
    words = finalreport.text(report)
    check("the text answers both questions and lists mail and API side by side",
          "QUESTION 1" in words and "QUESTION 2" in words and "MAIL  run p28b" in words and "Web robot logs" in words)

# ---------- 6. the dashboard ----------
with isolated(folder / "dash"):
    os.environ["EVAL_DIR"] = str(folder / "eval")
    os.environ["ANALYST_AUTH"] = "off"
    collect.reset_windows()
    from app.main import app
    with Client(app) as api:
        for number, name in enumerate(["sql_injection", "ssrf", "credential_stuffing"]):
            api.post("/ingest/api", json={**simulate.build(name, START + number * 600), "source": "gateway"})
        api.post("/analyze/audited", json={"event_id": "L-28", "payload": {"url": "https://paypal-secure-login.verify-now.xyz/signin", "domain_age_days": 3}}, params={"mode": "baseline_only"})
        overview = api.get("/dashboard/api/overview").json()
        evaluation = api.get("/dashboard/api/evaluation").json()
        page = api.get("/dashboard").text
    os.environ.pop("ANALYST_AUTH")
x = overview["api"]
check("the API view counts batches, requests, judged and raised clients", x["batches"] == 3 and x["records"] > 100 and x["clients"] >= x["raised"] >= 3, f"{x['batches']} {x['records']} {x['clients']} {x['raised']}")
check("every judged client is in the ALLOW-included split", sum(x["judged_by_final"].values()) == x["clients"] and x["judged_by_final"].get("ALLOW", 0) > 0)
check("OWASP categories of the raised clients", any(name.startswith("API7:2023") for name, _ in x["owasp"]) and any(name.startswith("API2:2023") for name, _ in x["owasp"]), str(x["owasp"]))
check("ATT&CK techniques and signals", x["attack"] and dict(x["top_signals"]).get("api.sql_injection"))
check("who decided, the route, and the routing in force", "baseline_rules" in x["by_decided_by"] and x["routing"]["mode"] == "baseline_only" and x["routing"]["max_ai_calls_per_batch"] == 2)
check("the sources table names the batch source", x["sources"][0]["source"] == "gateway" and x["sources"][0]["batches"] == 3)
check("the latest raised clients carry keyed references only", x["recent"] and all(r["client_ref"].startswith("cl_") for r in x["recent"])
      and "198.51.100" not in json.dumps(x))
check("the poller status and the window keys are there", isinstance(x["poller"]["sources"], list) and x["window_keys"] > 0)
check("the link views count links only now", overview["decisions"]["scanned"] == 1, str(overview["decisions"]["scanned"]))
check("the evaluation view carries the API results and the final report", evaluation["api"]["datasets"] and evaluation["final"]["cutoff"]["pairs"])
check("the page has the API tab and its drawing code", '["apitraffic", "API"]' in page and "function drawApiTraffic" in page and 'id="tab-apitraffic"' in page)
check("the overview tile counts links and API clients together", "decisions logged (links and API)" in page)

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
