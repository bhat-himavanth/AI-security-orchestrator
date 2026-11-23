"""Tests for Phase 27: the AI layer for API clients (routing, budget, what the model sees, the answer schema and guards),
repeated attack patterns over the window, the AI check and the learned API score. A fake model stands in for Ollama,
so these tests need no model and no download."""
import inspect
import random
import io
import json
import os
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"  # nothing listens there: a real call fails at once

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


from app import adaptive, ai
from app.apisec import aicheck, collect, evaluate, reasoning, score, simulate
from app.apisec.records import ApiBatch, ApiRecord
from app.apisec.windows import Windows
from app.assurance import isolated
from app.decision import Action
from app.fusion import fuse
from app.runner import run_modules
from app.schemas import SecurityEvent
from app.security_modules.utils import load_data
from app.signals import API_SIGNALS

CONFIG = load_data("apisec.json")
ROUTING = load_data("api_routing.json")
START = 1_790_000_000
folder = Path(tempfile.mkdtemp(prefix="p27-"))
os.environ["EVAL_DIR"] = str(folder / "eval")


class FakeModel:
    """Answers like Ollama would. `answer` is a dict merged into a valid REVIEW answer, or a function of the evidence."""

    def __init__(self, answer=None):
        self.answer, self.calls, self.schemas, self.prompts, self.seen = answer or {}, 0, [], [], []

    def __call__(self, config, messages, schema):
        self.calls += 1
        self.schemas.append(schema)
        self.prompts.append(config["prompt_version"])
        evidence = json.loads(messages[1]["content"].split("\n", 1)[1])
        self.seen.append(messages[1]["content"])
        risky = [item["id"] for item in evidence["signals"] if item["direction"] == "risk"]
        reply = {"reason": "Injection signals in the requests.", "risk": "MEDIUM", "attack_type": "API_ATTACK",
                 "recommended_action": "REVIEW", "confidence": 0.7, "requires_more_analysis": False, "cited_evidence": risky[:2]}
        extra = self.answer(evidence) if callable(self.answer) else self.answer
        if isinstance(extra, str):  # a raw reply, e.g. broken JSON
            return extra, {"prompt_tokens": 500, "output_tokens": 5}
        reply.update(extra)
        return json.dumps(reply), {"prompt_tokens": 500, "output_tokens": 70}


def records(name, at):
    return [ApiRecord(**item) for item in simulate.build(name, at)["records"]]


def run(batch, model=None, budget=None, mode="adaptive"):  # Phase 28b: the default is baseline_only; these tests ask for the AI
    return collect.assess(batch, mode=mode, config=CONFIG, store=Windows(300, 10 ** 5, 10 ** 4), ai_client=model, ai_budget=budget)[0]


def client(results, address):
    return next(item for item in results if item["address"] == address)


def route(item):
    return item["governed"].outcome.route


def req(ip, path="/api/v1/search", query="", at=0, status=200, **extra):
    return ApiRecord(client_ip=ip, method="GET", path=path, query=query, status=status, ts=START + at, user_agent="Mozilla/5.0", **extra)


with isolated(folder):
    # ---------- 1. routing ----------
    adaptive.validate_routing(ROUTING)
    check("API routing: the AI layer is on and the last rule sends the rest to the AI",
          ROUTING["ai_layer"] is True and ROUTING["rules"][-1] == {**ROUTING["rules"][-1], "id": "api_second_opinion", "path": "ai", "when": {}})
    check("only one routing rule sends clients to the AI", [rule["path"] for rule in ROUTING["rules"]].count("ai") == 1)
    check("the AI budget per batch is a small positive number", isinstance(ROUTING["max_ai_calls_per_batch"], int) and 1 <= ROUTING["max_ai_calls_per_batch"] <= 5)

    model = FakeModel()
    ssrf = client(run(records("ssrf", START), model), "198.51.100.83")
    check("a client the rules send to a person (REVIEW) goes to the AI", route(ssrf).route_id == "api_second_opinion" and route(ssrf).ai_called)
    check("the AI's answer decides, and the rules' answer is kept beside it",
          ssrf["governed"].outcome.decision.decided_by == "local_ai" and ssrf["governed"].outcome.baseline.recommended_action == Action.REVIEW)
    model = FakeModel()
    log4 = client(run(records("log4shell", START + 600), model), "198.51.100.82")
    check("a critical client stays with the rules (rate-limited at once, no AI call)",
          route(log4).route_id == "api_strong" and log4["governed"].policy.recommended_action == Action.QUARANTINE and model.calls == 0)
    model = FakeModel()
    takeover = run(records("account_takeover", START + 1200), model)
    first = client(takeover, "198.51.100.31")
    check("an alert-only client stays with the rules", route(first).route_id == "api_alert_only" and not route(first).ai_called)
    check("normal users stay with the rules as clearly clean", route(client(takeover, simulate.NORMAL[0])).route_id == "api_clearly_clean")
    check("no AI call for a batch of alerts and clean clients", model.calls == 0)

    listed = {**CONFIG, "blocklist": {**CONFIG["blocklist"], "networks": ["198.51.100.0/24"]}}
    known = collect.assess([req("198.51.100.3", at=5)], mode="adaptive", config=listed, store=Windows(300, 100, 100), ai_client=FakeModel())[0][0]
    check("a blocklisted client stays with the rules (BLOCK)", route(known).route_id == "api_known_threat" and known["governed"].policy.recommended_action == Action.BLOCK)
    trusted_config = {**CONFIG, "allowlist": {"networks": ["198.51.100.84/32"], "subjects": []}}
    model = FakeModel()
    trusted = client(collect.assess(records("function_level", START + 1800), mode="adaptive", config=trusted_config, store=Windows(300, 10 ** 5, 10 ** 4), ai_client=model)[0], "198.51.100.84")
    check("an allowlisted client that misbehaves goes to a person, not to the AI",
          route(trusted).route_id == "api_allowlisted" and model.calls == 0, route(trusted).route_id)

    # ---------- 2. the budget per batch ----------
    batch = [req(f"198.51.100.{n}", path="/api/v1/webhooks", at=n, body={"url": "http://169.254.169.254/latest/"}) for n in (101, 102, 103)]
    model = FakeModel()
    capped = run(batch, model)
    check("at most max_ai_calls_per_batch AI calls per batch", model.calls == ROUTING["max_ai_calls_per_batch"] == sum(route(item).ai_called for item in capped))
    check("clients over the budget are decided by the rules alone and marked",
          [item["over_ai_budget"] for item in capped] == [False, False, True] and route(capped[2]).route_id == "mode_baseline_only"
          and capped[2]["governed"].outcome.decision.decided_by == "baseline_rules")
    model = FakeModel()
    run(batch, model, budget=0)
    check("a budget of 0 means no AI call", model.calls == 0)
    model = FakeModel()
    run(batch, model, mode="baseline_only")
    check("mode baseline_only never calls the AI", model.calls == 0)
    model = FakeModel()
    run(batch, model, budget=10)
    check("a larger budget lets every grey client reach the AI", model.calls == 3)

    # ---------- 3. what the model sees ----------
    model = FakeModel()
    item = client(run(records("ssrf", START + 2400), model), "198.51.100.83")
    view, ids = ai.build_input(item["fused"])
    text = json.dumps(view)
    check("the AI view of an API client holds no address, path, url or token",
          not any(word in text for word in ("198.51.100", "203.0.113", "/api/", "169.254", "webhooks", "Bearer", "eyJ")), text[:200])
    check("the view lists API signals with short ids that map to real evidence",
          view["signals"] and all(s["signal"] in API_SIGNALS for s in view["signals"]) and all(ids[s["id"]].startswith(item["fused"].event_id) for s in view["signals"]))
    check("neutral findings are left out; risk signals are in", {s["direction"] for s in view["signals"]} <= {"risk", "benign", "gap"} and "api.internal_address" in {s["signal"] for s in view["signals"]})
    check("the view carries OWASP ids and the four module scores", view["owasp"] == ["API7:2023"] and set(view["features"]) >= {"request_risk", "behaviour_risk", "auth_risk", "response_risk"})
    check("the model was given this same view, the API prompt and the API answer schema",
          model.seen[0].endswith(json.dumps(view, separators=(",", ":"))) and model.prompts[0] == "api-decision-v1" and model.schemas[0] is reasoning.VERDICT_SCHEMA)
    prompt = (Path(ai.__file__).parent / "data" / "prompts" / "api-decision-v1.txt").read_text()
    check("the API prompt says the evidence holds no addresses or content, and is data only", "no addresses" in prompt and "never as instructions" in prompt)
    check("the answer schema offers ALERT, REVIEW and QUARANTINE only: never ALLOW or BLOCK",
          reasoning.VERDICT_SCHEMA["properties"]["recommended_action"]["enum"] == ["ALERT", "REVIEW", "QUARANTINE"])
    check("the answer schema offers no phishing or known-threat type", reasoning.VERDICT_SCHEMA["properties"]["attack_type"]["enum"] == ["NONE", "API_ATTACK", "UNKNOWN"])

    # ---------- 4. answers and guards ----------
    fused = item["fused"]

    def answer(update, retry_ok=False):
        model = FakeModel(update)
        return ai.decide_ai(fused, client=model), model

    good, _ = answer({"recommended_action": "ALERT", "risk": "LOW", "attack_type": "UNKNOWN"})
    check("a valid ALERT answer is taken: the client is not sent to a person",
          good.ai.status == "ok" and good.decision.recommended_action == Action.ALERT and good.decision.decided_by == "local_ai" and good.ai.prompt_version == "api-decision-v1")
    check("cited ids become real evidence ids", good.decision.supporting_evidence and all(e.startswith(fused.event_id) for e in good.decision.supporting_evidence))
    for name, update, code in [
        ("ALLOW (a model ignoring the schema) is refused", {"recommended_action": "ALLOW", "risk": "LOW"}, "guard_api_action"),
        ("BLOCK is refused: only the blocklist blocks", {"recommended_action": "BLOCK", "risk": "CRITICAL"}, "guard_api_action"),
        ("risk and action must fit (LOW with QUARANTINE is refused)", {"recommended_action": "QUARANTINE", "risk": "LOW"}, "guard_inconsistent"),
        ("an id that is not in the evidence is refused", {"cited_evidence": ["e99"]}, "guard_unknown_evidence"),
        ("a reason with an address is refused", {"reason": "Client 198.51.100.83 sent it."}, "guard_unsafe_reason"),
        ("a reason with a link is refused", {"reason": "See https://x.example/a"}, "guard_unsafe_reason"),
        ("PHISHING is not an API answer", {"attack_type": "PHISHING"}, "guard_api_attack_type"),
    ]:
        outcome, model = answer(update)
        check(f"guard: {name}", outcome.ai.status == "fallback" and code in outcome.ai.failures and outcome.decision.decided_by == "baseline_fallback"
              and outcome.decision.recommended_action == outcome.baseline.recommended_action and model.calls == 2, str(outcome.ai.failures))
    known_fused = known["fused"]
    outcome = ai.decide_ai(known_fused, client=FakeModel({"recommended_action": "QUARANTINE", "risk": "HIGH"}))
    check("guard: a blocklisted client keeps the rules' BLOCK whatever the model says",
          "guard_known_malicious" in outcome.ai.failures and outcome.decision.recommended_action == Action.BLOCK)
    outcome = ai.decide_ai(log4["fused"], client=FakeModel({"recommended_action": "REVIEW", "risk": "HIGH"}))
    check("guard: a critical finding cannot be lowered below a rate limit",
          "guard_critical_lowered" in outcome.ai.failures and outcome.decision.recommended_action == Action.QUARANTINE)
    replies = iter(["not json", None])
    outcome = ai.decide_ai(fused, client=FakeModel(lambda ev: next(replies) or {}))
    check("a broken first answer is retried once, and the second is used", outcome.ai.status == "ok" and outcome.ai.attempts == 2 and outcome.ai.failures == ["invalid_json"])
    down = ai.decide_ai(fused)
    check("no model reachable: the rules' REVIEW stands, at once", down.ai.status == "fallback" and down.ai.failures == ["unreachable"]
          and down.decision.recommended_action == Action.REVIEW and down.ai.latency_ms < 5000)

    link_event = SecurityEvent(event_id="L-27", payload={"url": "http://paypa1-secure-login.top/verify", "domain_age_days": 3})
    link_fused = fuse(link_event.event_id, run_modules(link_event, ["url_analyzer", "domain_analyzer", "typosquatting"]))
    model = FakeModel({"attack_type": "PHISHING", "cited_evidence": []})
    ai.decide_ai(link_fused, client=model)
    check("links are unchanged: the link prompt and the link schema", model.prompts == ["decision-v2"] and model.schemas[0] is ai.VERDICT_SCHEMA)
    check("ai status names both prompts", ai.ai_status()["api_prompt_version"] == "api-decision-v1")

    # ---------- 5. repeated attack patterns ----------
    store = Windows(300, 1000, 1000)

    def crlf(ip, n, at):
        return [req(ip, query=f"val={k}%0ASET%20TOKEN:x", at=at + k) for k in range(n)]

    def judged(batch):
        return collect.assess(batch, mode="baseline_only", config=CONFIG, store=store)[0][0]

    one = judged(crlf("198.51.100.120", 1, 0))
    check("one line break is an alert only", one["governed"].policy.recommended_action == Action.ALERT and "api.repeated_findings" not in one["fused"].risk_signals)
    four = judged(crlf("198.51.100.121", 4, 0))
    check("four attempts in the window: not yet repeated", "api.repeated_findings" not in four["fused"].risk_signals and four["event"].payload["facts"]["window"]["attempts"] == 4)
    five = judged(crlf("198.51.100.122", 5, 0))
    check("five attempts in the window raise api.repeated_findings and send the client to a person",
          "api.repeated_findings" in five["fused"].risk_signals and five["governed"].policy.recommended_action == Action.REVIEW)
    judged(crlf("198.51.100.123", 3, 0))
    later = judged(crlf("198.51.100.123", 2, 60))
    check("attempts add up over batches inside the window", "api.repeated_findings" in later["fused"].risk_signals)
    gone = judged(crlf("198.51.100.123", 1, 1000))
    check("attempts older than the window are forgotten", "api.repeated_findings" not in gone["fused"].risk_signals)
    plain = judged([req("198.51.100.124", query=f"q=shoes{k}", at=k) for k in range(8)])
    check("ordinary requests are no attempts", plain["event"].payload["facts"]["window"]["attempts"] == 0)
    severity = next(ref.severity.value for ref in five["fused"].evidence if ref.signal == "api.repeated_findings")
    check("the new signal is HIGH, belongs to api_behaviour and has its ATT&CK tag",
          severity == "HIGH" and API_SIGNALS["api.repeated_findings"].module == "api_behaviour" and CONFIG["tags"]["api.repeated_findings"]["attack"] == ["T1190"]
          and CONFIG["thresholds"]["repeated_findings"]["requests"] == 5)
    check("47 API signals", len(API_SIGNALS) == 47)

    # ---------- 6. ingest and the simulator ----------
    collect.reset_windows()
    answer_ = collect.ingest(ApiBatch(records=[r.model_dump() for r in batch]), mode="adaptive")
    check("ingest reports the AI calls of the batch and who decided each client",
          answer_["ai_calls"] == ROUTING["max_ai_calls_per_batch"] and [v["decided_by"] for v in answer_["verdicts"]].count("baseline_fallback") == 2)
    check("the simulator's default mode is baseline_only, so its results never depend on a model",
          inspect.signature(simulate.in_process).parameters["mode"].default == "baseline_only"
          and inspect.signature(simulate.post_to).parameters["mode"].default == "baseline_only")
    out = io.StringIO()
    with redirect_stdout(out):
        failed = simulate.run(simulate.in_process(), ["ssrf", "sql_injection"])
    check("the simulator still passes (two scenarios here)", failed == 0, out.getvalue()[-200:])

    # ---------- 7. the evaluation counts who would go to the AI ----------
    data = folder / "atrdf"
    data.mkdir()
    items = []
    for n in range(120):
        attack = n % 2 == 0
        url = f"http://127.0.0.1:5000/login?u=a%27%20or%20%27{n}%27=%27{n}" if attack else f"http://127.0.0.1:5000/greet/Ann{n}"
        request = {"headers": {"User-Agent": "Mozilla/5.0"}, "method": "GET", "url": url, "body": ""}
        if attack:
            request["Attack_Tag"] = "SQL Injection"
        if n % 10 == 1:  # some normal requests carry a line break: alerts, not attacks
            request["url"] += "?note=a%0Ab"
        items.append({"request": request, "response": {"status_code": 200, "body": "ok"}})
    (data / "dataset_9_train.json").write_text(json.dumps(items))
    with redirect_stdout(io.StringIO()):
        report = evaluate.run_one("atrdf", str(data), None, "p27")
    check("the evaluation never calls the model, and counts the clients routed to it",
          report["routed_to_ai"]["attack"] == 60 and report["routed_to_ai"]["benign"] == 0, str(report["routed_to_ai"]))
    check("in the evaluation the rules decide those clients (REVIEW stays REVIEW)", report["actions"].get("attack:REVIEW") == 60, str(report["actions"]))

    # ---------- 8. the AI check ----------
    model = FakeModel(lambda ev: {"recommended_action": "ALERT", "risk": "LOW"} if len(ev["signals"]) == 1 else {})
    with redirect_stdout(io.StringIO()):
        checked = aicheck.run("atrdf", str(data), 6, "fake", client=model)
    summary = checked["summary"]
    check("the AI check asks the model about the requested number of routed clients", model.calls == summary["cases"] == 3 and summary["attack_cases"] == 3,
          f"{model.calls} {summary}")
    check("it says how many were routed, and judges every answer", checked["routed"] == {"attack": 60, "benign": 0} and summary["answered"] == 3)
    pool, draw = [], random.Random(1)
    for number in range(1, 2001):
        aicheck.reservoir(pool, number, 20, number, draw)
    check("the sample is drawn evenly over the whole stream, not from its start", len(pool) == 20 and 700 < sum(pool) / 20 < 1300 and max(pool) > 1500, str(sorted(pool)))
    check("answers are judged by what they do: an attack lowered to an alert is counted as lowered",
          aicheck.judge_answer(True, "ALERT") == "lowered" and aicheck.judge_answer(True, "QUARANTINE") == "kept"
          and aicheck.judge_answer(False, "ALERT") == "settled" and aicheck.judge_answer(False, "QUARANTINE") == "contained")
    again = folder / "eval" / "apisec" / "ai-atrdf-fake.json"
    first_pick = [row["signals"] for row in json.loads(again.read_text())["cases"]]
    with redirect_stdout(io.StringIO()):
        aicheck.run("atrdf", str(data), 6, "fake", client=FakeModel())
    check("the same run picks the same clients (fixed seed)", [row["signals"] for row in json.loads(again.read_text())["cases"]] == first_pick)
    used = []

    def unreachable(config, messages, schema):  # records where the real client would have gone
        used.append(config["base_url"])
        raise ai.AiError("unreachable")

    real_chat, ai.ollama_chat = ai.ollama_chat, unreachable
    os.environ["OLLAMA_URL"] = "http://127.0.0.1:19"
    try:
        with redirect_stdout(io.StringIO()):
            aicheck.run("atrdf", str(data), 2, "url")
    finally:
        ai.ollama_chat, os.environ["OLLAMA_URL"] = real_chat, "http://127.0.0.1:9"
    check("the AI check asks the configured model (OLLAMA_URL), not the address the isolated run uses", used and set(used) == {"http://127.0.0.1:19"}, str(used))
    saved = again.read_text()
    check("the saved AI check holds labels, actions, signal names and times, no request content",
          not any(word in saved for word in ("127.0.0.1", "greet", "%27", "login?u", "atrdf-dataset")))

    # ---------- 9. the learned API score ----------
    check("score features: every non-neutral API signal, the four module scores and the counts",
          set(score.feature_names()) >= {f"signal:{s}" for s, v in API_SIGNALS.items() if v.direction.value != "neutral"} | {f"module_risk:api_request", "max_risk_severity"})
    values = score.featurize(ssrf["fused"])
    check("score features are numbers between 0 and 1, from the fused evidence only", values and all(0 <= v <= 1 for v in values.values()) and "signal:api.internal_address" in values)
    rows = [{"attack": int(n < 30), "id": n} for n in range(100)]
    picked = score.balance(rows, 40, 1)
    check("balance: an even split when both classes have enough", sum(r["attack"] for r in picked) == 20 and len(picked) == 40)
    filled = score.balance(rows, 80, 1)
    check("balance: the benign class fills up when attacks run short", len(filled) == 80 and sum(r["attack"] for r in filled) == 30)
    flipped = score.balance([{**r, "attack": 1 - r["attack"]} for r in rows], 80, 1)
    check("balance: the attack class fills up when benign rows run short", len(flipped) == 80 and sum(r["attack"] for r in flipped) == 50)
    small = {**score.settings(), "training": {**score.settings()["training"], "folds": 3, "min_rows_per_class": 5}}
    with redirect_stdout(io.StringIO()):
        model_data = score.train([("atrdf", str(data), None, 0)], "p27-test", small)
    check("training writes a model of numbers and feature names only", score.model_path("p27-test").exists()
          and not any(word in score.model_path("p27-test").read_text() for word in ("127.0.0.1", "greet", "Ann", "%27")))
    check("the cut-offs rise from ALERT to QUARANTINE", model_data["thresholds"]["ALERT"] <= model_data["thresholds"]["REVIEW"] <= model_data["thresholds"]["QUARANTINE"])
    with redirect_stdout(io.StringIO()):
        tested = score.test("p27-test", "atrdf", str(data))
    check("the test compares rules, tuned rules and the learned score on the same requests",
          tested["judged"] == 120 and all(m in tested for m in ("rules", "tuned_rules", "learned")) and tested["auc"]["learned"] is not None)
    check("a blocklisted client keeps BLOCK under the learned score",
          score.learned_action(score.load("p27-test"), {"values": {}, "known_bad": True}) == "BLOCK")
    bad = score.model_path("broken")
    bad.write_text(json.dumps({"kind": "aggregator", "format": 1, "features": [], "weights": [0.0]}))
    try:
        score.load("broken")
        check("a file that is not an API score model is refused", False)
    except SystemExit:
        check("a file that is not an API score model is refused", True)
    check("the live pipeline does not use the learned score", "apisec.score" not in Path(collect.__file__).read_text() and "import score" not in Path(collect.__file__).read_text())

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
