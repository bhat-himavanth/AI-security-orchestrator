"""Phase 27: the changes to existing files (AI layer for API clients, AI budget per batch, repeated attack patterns,
the evaluation counting who would go to the AI, the simulator's mode). The new files come from the guide.

Run from the repository root:  python3 scripts/patch_phase27.py
Safe to run twice: a step that is already done says so and changes nothing. If a file differs from Phase 26 the script
stops before writing that file and names the step.
"""
import sys
from pathlib import Path

problems = []


def edit(path, steps):
    file = Path(path)
    if not file.exists():
        problems.append(f"{path} not found: run this from the repository root")
        return
    text = file.read_text()
    changed, done = 0, 0
    for number, (old, new) in enumerate(steps, start=1):
        if new in text:  # already done (the new text can contain the old one, so test the new text first)
            done += 1
            continue
        if text.count(old) != 1:
            problems.append(f"{path}: step {number}: expected the old text once, found it {text.count(old)} times")
            return
        text = text.replace(old, new)
        changed += 1
    if changed:
        file.write_text(text)
    print(f"  {path}: {changed} changed, {done} already done")


edit('backend/app/signals.py', [
    ('    Signal("api.flow_abuse", "api_behaviour", "Sensitive business flow repeated beyond its limit", RISK),\n    Signal("api.known_bad_source", "api_behaviour", "Client address on a blocklist", RISK),\n',
     '    Signal("api.flow_abuse", "api_behaviour", "Sensitive business flow repeated beyond its limit", RISK),\n    Signal("api.repeated_findings", "api_behaviour", "Attack patterns in many requests", RISK),\n    Signal("api.known_bad_source", "api_behaviour", "Client address on a blocklist", RISK),\n'),
])

edit('backend/app/ai.py', [
    ('    Only fixed vocabularies and numbers go in. Event ids, domains and any other free text stay out, so\n    nothing an attacker controls can reach the prompt.\n    """\n    features = fused.features\n',
     '    Only fixed vocabularies and numbers go in. Event ids, domains and any other free text stay out, so\n    nothing an attacker controls can reach the prompt. API clients have their own view (app/apisec/reasoning.py).\n    """\n    if fused.domain == "api":\n        from app.apisec import reasoning\n        return reasoning.build_input(fused)\n    features = fused.features\n'),
    ('    """Safety checks the model cannot talk its way around."""\n    if any(cited not in ids for cited in verdict.cited_evidence):\n',
     '    """Safety checks the model cannot talk its way around."""\n    if fused.domain == "api":\n        from app.apisec import reasoning\n        return reasoning.check_guards(verdict, fused, ids, config)\n    if any(cited not in ids for cited in verdict.cited_evidence):\n'),
    ('    config = {**settings(), **(config or {})}\n    baseline = decide_baseline(fused)\n',
     '    config = {**settings(), **(config or {})}\n    schema = VERDICT_SCHEMA\n    if fused.domain == "api":  # its own prompt and answer schema; the rest of the loop is shared\n        from app.apisec import reasoning\n        config["prompt_version"], schema = config["api_prompt_version"], reasoning.VERDICT_SCHEMA\n    baseline = decide_baseline(fused)\n'),
    ('        try:\n            content, usage = client(config, messages, VERDICT_SCHEMA)\n            prompt_tokens = _add(prompt_tokens, usage.get("prompt_tokens"))\n',
     '        try:\n            content, usage = client(config, messages, schema)\n            prompt_tokens = _add(prompt_tokens, usage.get("prompt_tokens"))\n'),
    ('        "model": config["model"], "base_url": config["base_url"], "prompt_version": config["prompt_version"],\n        "options": config["options"], "keep_alive": config["keep_alive"],\n        "reachable": False, "model_present": False, "installed": [], "loaded": [], "stats": dict(STATS),\n',
     '        "model": config["model"], "base_url": config["base_url"], "prompt_version": config["prompt_version"],\n        "api_prompt_version": config.get("api_prompt_version"), "options": config["options"], "keep_alive": config["keep_alive"],\n        "reachable": False, "model_present": False, "installed": [], "loaded": [], "stats": dict(STATS),\n'),
])

edit('backend/app/apisec/collect.py', [
    ('    items = store.recent("client", client_ref)\n    # each item: (ts, status, endpoint, object, flow, flow_limit, login, account_ref, token_ref)\n    requests = len(items)\n',
     '    items = store.recent("client", client_ref)\n    # each item: (ts, status, endpoint, object, flow, flow_limit, login, account_ref, token_ref, attempt)\n    requests = len(items)\n'),
    ('        "account_countries": max((len({entry[2] for entry in found if entry[2]}) for found in account_windows), default=0),\n        "token_spread": max((len({entry[1] for entry in store.recent("token", ref)}) for ref in used_tokens), default=0),\n',
     '        "account_countries": max((len({entry[2] for entry in found if entry[2]}) for found in account_windows), default=0),\n        "attempts": sum(1 for item in items if item[9]),\n        "token_spread": max((len({entry[1] for entry in store.recent("token", ref)}) for ref in used_tokens), default=0),\n'),
    ('\nREQUEST_FACTS = ("sql", "script", "traversal", "command", "jndi", "crlf", "serialized", "parameter_mismatch", "sensitive_file",\n',
     '\n# findings that mark a request as an attempt; a client with many such requests in the window is persistent\nATTEMPTS = ("sql", "script", "traversal", "command", "jndi", "crlf", "serialized", "parameter_mismatch", "sensitive_file", "internal_address")\n\nREQUEST_FACTS = ("sql", "script", "traversal", "command", "jndi", "crlf", "serialized", "parameter_mismatch", "sensitive_file",\n'),
    ('\ndef assess(records, mode=None, policy_mode=None, config: dict | None = None, inventory=None, store: Windows | None = None) -> tuple[list[dict], str]:\n    """Steps 1 to 4 for a list of records: probe, windows, facts, the shared pipeline. Stores nothing.\n',
     '\ndef assess(records, mode=None, policy_mode=None, config: dict | None = None, inventory=None, store: Windows | None = None,\n           ai_client=None, ai_budget: int | None = None) -> tuple[list[dict], str]:\n    """Steps 1 to 4 for a list of records: probe, windows, facts, the shared pipeline. Stores nothing.\n'),
    ('    returns; the evaluation (app/apisec/evaluate.py) calls it with its own windows so live counters are never touched.\n    """\n',
     '    returns; the evaluation (app/apisec/evaluate.py) calls it with its own windows so live counters are never touched.\n    At most ai_budget clients (default: max_ai_calls_per_batch of data/api_routing.json) get an AI call; once the\n    budget is spent, the remaining clients are decided by the rules, so one batch never waits on many model calls.\n    """\n'),
    ('            store.add("client", client_ref, ts, (record.status, found.endpoint, object_key(found.object_id, key), found.flow,\n                                                 found.flow_limit, found.login, account_ref, token_ref))\n            ok = 200 <= record.status < 300\n',
     '            store.add("client", client_ref, ts, (record.status, found.endpoint, object_key(found.object_id, key), found.flow,\n                                                 found.flow_limit, found.login, account_ref, token_ref,\n                                                 any(found.counts.get(name) for name in ATTEMPTS)))\n            ok = 200 <= record.status < 300\n'),
    ('    # 4: the shared pipeline, one event per client\n    batch_id = secrets.token_hex(8)\n    results = []\n    for number, (address, entry) in enumerate(clients.items(), start=1):\n        event = SecurityEvent(event_id=f"api-{batch_id}-{number:03d}", event_type="api", payload={"client": address, "facts": entry["facts"]})\n        _, fused, governed = analyze_governed(event, mode, policy_mode)\n        results.append({"address": address, "requests": entry["requests"], "event": event, "fused": fused, "governed": governed})\n    return results, batch_id\n',
     '    # 4: the shared pipeline, one event per client\n    routing = load_data("api_routing.json")\n    budget = routing.get("max_ai_calls_per_batch", 0) if ai_budget is None else ai_budget\n    adaptive = (mode.value if hasattr(mode, "value") else mode or routing["mode"]) == "adaptive"\n    batch_id = secrets.token_hex(8)\n    results, ai_calls = [], 0\n    for number, (address, entry) in enumerate(clients.items(), start=1):\n        event = SecurityEvent(event_id=f"api-{batch_id}-{number:03d}", event_type="api", payload={"client": address, "facts": entry["facts"]})\n        over_budget = adaptive and ai_calls >= budget\n        _, fused, governed = analyze_governed(event, "baseline_only" if over_budget else mode, policy_mode, ai_client)\n        ai_calls += governed.outcome.route.ai_called\n        results.append({"address": address, "requests": entry["requests"], "event": event, "fused": fused, "governed": governed,\n                        "over_ai_budget": over_budget})\n    return results, batch_id\n'),
    ('            "final_action": policy.final_action.value,\n            "execution": policy.execution,\n',
     '            "final_action": policy.final_action.value,\n            "decided_by": governed.outcome.decision.decided_by,\n            "execution": policy.execution,\n'),
    ('    summary = {"batch_ref": batch_ref, "source": _slug(batch.source), "records": len(batch.records), "clients": len(results),\n               "notable": len(verdicts), "by_final_action": dict(sorted(by_action.items())), "signals": dict(sorted(by_signal.items()))}\n    audit = get_store().record_api_batch(summary)\n',
     '    summary = {"batch_ref": batch_ref, "source": _slug(batch.source), "records": len(batch.records), "clients": len(results),\n               "notable": len(verdicts), "ai_calls": sum(item["governed"].outcome.route.ai_called for item in results), "by_final_action": dict(sorted(by_action.items())), "signals": dict(sorted(by_signal.items()))}\n    audit = get_store().record_api_batch(summary)\n'),
])

edit('backend/app/apisec/modules.py', [
    ('                                    "Mostly 404 answers: guessing paths with a word list."))\n        rule, ratio = limits["flow_abuse"], window.get("flow_ratio", 0)\n',
     '                                    "Mostly 404 answers: guessing paths with a word list."))\n        rule, attempts = limits["repeated_findings"], window.get("attempts", 0)\n        if attempts >= rule["requests"]:\n            found.append(self.found(event, "Attack patterns in many requests", HIGH, 0.8, {"requests": requests, "attempts": attempts},\n                                    "Many requests in the window carried an attack pattern: a persistent attempt, not a stray value."))\n        rule, ratio = limits["flow_abuse"], window.get("flow_ratio", 0)\n'),
])

edit('backend/app/apisec/evaluate.py', [
    ('REVIEW, QUARANTINE or BLOCK (a person or a containment, not only an alert). Both are reported.\n\n',
     'REVIEW, QUARANTINE or BLOCK (a person or a containment, not only an alert). Both are reported.\n\nThe model is never called here: a client the router would send to the AI is decided by the rules and counted as\n"routed to the AI" (Phase 27). How the model answers such clients is measured by app/apisec/aicheck.py.\n\n'),
    ('from app.apisec.windows import Windows\nfrom app.assurance import isolated\n',
     'from app.apisec.windows import Windows\nfrom app.ai import AiError\nfrom app.assurance import isolated\n'),
    ('\ndef raw_dir() -> Path:\n',
     '\ndef no_ai(config, messages, schema):\n    """Stands in for the model during an evaluation: the rules decide, and the route still shows who would have gone to the AI."""\n    raise AiError("not_called_in_evaluation")\n\n\ndef raw_dir() -> Path:\n'),
    ('def judge(name: str, path: str, limit: int | None, progress=print, inventory_data: dict | None = None, skip: int = 0,\n          window: int | None = None) -> dict:\n    """Run one dataset through the API module and return the per-sample outcomes, in memory."""\n    level = datasets.LEVEL[name]\n',
     'def judge(name: str, path: str, limit: int | None, progress=print, inventory_data: dict | None = None, skip: int = 0,\n          window: int | None = None, keep=None) -> dict:\n    """Run one dataset through the API module and return the per-sample outcomes, in memory.\n\n    keep(result, label) is called for every client result of every batch (used by aicheck.py and score.py)."""\n    level = datasets.LEVEL[name]\n'),
    ('            return\n        results, _ = collect.assess(batch, config=config, inventory=inventory, store=store)\n        for item in results:\n            policy, fused = item["governed"].policy, item["fused"]\n            mine = outcome.setdefault(item["address"], {"action": "ALLOW", "risk": 0.0, "signals": set()})\n            if RANK[policy.final_action.value] > RANK[mine["action"]]:\n',
     '            return\n        results, _ = collect.assess(batch, config=config, inventory=inventory, store=store, ai_client=no_ai, ai_budget=10 ** 9)\n        for item in results:\n            policy, fused = item["governed"].policy, item["fused"]\n            if keep:\n                keep(item, labels[item["address"]])\n            mine = outcome.setdefault(item["address"], {"action": "ALLOW", "risk": 0.0, "signals": set(), "to_ai": False})\n            mine["to_ai"] = mine["to_ai"] or item["governed"].outcome.route.path == "ai"\n            if RANK[policy.final_action.value] > RANK[mine["action"]]:\n'),
    ('    per_kind = defaultdict(lambda: [0, 0, 0])  # judged, raised, acted\n    tp_signals, fp_signals, actions = Counter(), Counter(), Counter()\n    for client, is_attack, was_raised, was_acted in zip(clients, truth, raised, acted):\n',
     '    per_kind = defaultdict(lambda: [0, 0, 0])  # judged, raised, acted\n    tp_signals, fp_signals, actions, to_ai = Counter(), Counter(), Counter(), Counter()\n    for client, is_attack, was_raised, was_acted in zip(clients, truth, raised, acted):\n'),
    ('        actions[(("attack" if is_attack else "benign"), run["outcome"][client]["action"])] += 1\n        if was_raised:\n',
     '        actions[(("attack" if is_attack else "benign"), run["outcome"][client]["action"])] += 1\n        to_ai["attack" if is_attack else "benign"] += run["outcome"][client].get("to_ai", False)\n        if was_raised:\n'),
    ('        "actions": {f"{group}:{action}": count for (group, action), count in sorted(actions.items())},\n        "signals_on_hits": dict(tp_signals.most_common(12)),\n',
     '        "actions": {f"{group}:{action}": count for (group, action), count in sorted(actions.items())},\n        "routed_to_ai": {"attack": to_ai["attack"], "benign": to_ai["benign"]},\n        "signals_on_hits": dict(tp_signals.most_common(12)),\n'),
    ('    print(f"  AUC {report[\'auc\']}   average precision {report[\'average_precision\']}")\n    print(f"  {\'class\':<26} {\'judged\':>9} {\'raised\':>8} {\'acted\':>8}")\n',
     '    print(f"  AUC {report[\'auc\']}   average precision {report[\'average_precision\']}")\n    if "routed_to_ai" in report:\n        print(f"  routed to the AI (would reach a person otherwise): {report[\'routed_to_ai\'][\'attack\']:,} attack, {report[\'routed_to_ai\'][\'benign\']:,} benign")\n    print(f"  {\'class\':<26} {\'judged\':>9} {\'raised\':>8} {\'acted\':>8}")\n'),
])

edit('backend/app/apisec/simulate.py', [
    ('\ndef post_to(base: str):\n    def send(batch: dict) -> dict:\n        request = urllib.request.Request(base.rstrip("/") + "/ingest/api", data=json.dumps(batch).encode(),\n                                         headers={"Content-Type": "application/json"}, method="POST")\n        with urllib.request.urlopen(request, timeout=60) as response:\n            return json.loads(response.read())\n',
     '\ndef post_to(base: str, mode: str = "baseline_only"):\n    def send(batch: dict) -> dict:\n        request = urllib.request.Request(base.rstrip("/") + f"/ingest/api?mode={mode}", data=json.dumps(batch).encode(),\n                                         headers={"Content-Type": "application/json"}, method="POST")\n        with urllib.request.urlopen(request, timeout=60 if mode == "baseline_only" else 600) as response:\n            return json.loads(response.read())\n'),
    ('\ndef in_process():\n    """Run against this process with a throw-away audit database, key and token, so a real log is never touched."""\n',
     '\ndef in_process(mode: str = "baseline_only"):\n    """Run against this process with a throw-away audit database, key and token, so a real log is never touched."""\n'),
    ('    collect.reset_windows()\n    return lambda batch, keep=folder: collect.ingest(ApiBatch(**batch))\n\n',
     '    collect.reset_windows()\n    return lambda batch, keep=folder: collect.ingest(ApiBatch(**batch), mode)\n\n'),
    ('    parser.add_argument("--show", action="store_true", help="print the batch of the chosen scenario as JSON and stop")\n    args = parser.parse_args(argv)\n',
     '    parser.add_argument("--show", action="store_true", help="print the batch of the chosen scenario as JSON and stop")\n    parser.add_argument("--mode", choices=["baseline_only", "adaptive"], default="baseline_only",\n                        help="baseline_only (default): the rules decide, fast and the same every run; adaptive: the router may call the local AI")\n    args = parser.parse_args(argv)\n'),
    ('        return 0\n    return 1 if run(post_to(args.post) if args.post else in_process(), names) else 0\n\n',
     '        return 0\n    return 1 if run(post_to(args.post, args.mode) if args.post else in_process(args.mode), names) else 0\n\n'),
])

edit('backend/app/data/ai.json', [
    ('  "prompt_version": "decision-v2",\n  "base_url": "http://host.docker.internal:11434",\n',
     '  "prompt_version": "decision-v2",\n  "api_prompt_version": "api-decision-v1",\n  "base_url": "http://host.docker.internal:11434",\n'),
])

edit('backend/app/data/apisec.json', [
    ('    "personal_data": {"medium": 20, "high": 200},\n    "error_storm": {"count": 10, "share": 0.3}\n  },\n',
     '    "personal_data": {"medium": 20, "high": 200},\n    "error_storm": {"count": 10, "share": 0.3},\n    "repeated_findings": {"requests": 5}\n  },\n'),
    ('    "api.rate_burst": {"owasp": ["API4:2023"], "attack": ["T1499.003"]},\n    "api.id_enumeration": {"owasp": ["API1:2023"], "attack": ["T1213"]},\n',
     '    "api.rate_burst": {"owasp": ["API4:2023"], "attack": ["T1499.003"]},\n    "api.repeated_findings": {"owasp": [], "attack": ["T1190"]},\n    "api.id_enumeration": {"owasp": ["API1:2023"], "attack": ["T1213"]},\n'),
])

edit('backend/app/data/api_routing.json', [
    ('{\n  "version": "1.0",\n  "note": "Routing of API clients (Phase 25). There is no AI layer for API events yet (planned for Phase 27), so the rules always decide; grey cases reach a person through the policy (REVIEW goes to the analyst_review queue).",\n  "mode": "adaptive",\n  "ai_layer": false,\n  "ai_queue_timeout_seconds": 5,\n',
     '{\n  "version": "1.1",\n  "note": "Routing of API clients (Phase 27). The local AI gives a second opinion only on clients the rules would send to a person (REVIEW), at most max_ai_calls_per_batch per batch; certain, clean, alert-only and strong cases stay with the rules. Clients over the budget are decided by the rules.",\n  "mode": "adaptive",\n  "ai_layer": true,\n  "max_ai_calls_per_batch": 2,\n  "ai_queue_timeout_seconds": 5,\n'),
    ('    {\n      "id": "api_clearly_clean",\n      "when": {"baseline.recommended_action": {"eq": "ALLOW"}, "fused.scores.combined_risk": {"lt": 0.2}},\n      "path": "rules",\n',
     '    {\n      "id": "api_checks_failed",\n      "when": {"baseline.rules_fired": {"contains": "api_checks_failed"}},\n      "path": "rules",\n      "why": "An API check failed, so the AI would see too little. The rules raise an alert."\n    },\n    {\n      "id": "api_clearly_clean",\n      "when": {"baseline.recommended_action": {"eq": "ALLOW"}},\n      "path": "rules",\n'),
    ('    {\n      "id": "api_rules_decide",\n      "when": {},\n      "path": "rules",\n      "why": "API events have no AI layer yet (Phase 27): the rules decide, and unclear cases go to an analyst."\n    }\n',
     '    {\n      "id": "api_alert_only",\n      "when": {"baseline.recommended_action": {"eq": "ALERT"}},\n      "path": "rules",\n      "why": "An alert needs no person. The AI is kept for cases a person would see."\n    },\n    {\n      "id": "api_strong",\n      "when": {"baseline.recommended_action": {"in": ["QUARANTINE", "BLOCK"]}},\n      "path": "rules",\n      "why": "Strong attack signs: the rules contain the client at once."\n    },\n    {\n      "id": "api_allowlisted",\n      "when": {"baseline.rules_fired": {"contains": "api_allowlisted_but_risky"}},\n      "path": "rules",\n      "why": "An allowlisted client behaves like an attacker. A person decides, not a model."\n    },\n    {\n      "id": "api_second_opinion",\n      "when": {},\n      "path": "ai",\n      "why": "The rules would send this client to a person. The AI gives a second opinion first."\n    }\n'),
])

edit('backend/app/apisec_test.py', [
    ('from app.assurance import Client, isolated\n\n',
     'from app.assurance import Client, isolated\n\n# Phase 27: API events may go to the local AI. These tests check the rules, so the model is made unreachable: an AI call\n# falls back to the rules at once, and the results do not depend on whether Ollama runs next to the tests.\nos.environ["OLLAMA_URL"] = "http://127.0.0.1:9"\n\n'),
    ('check("the link catalog is unchanged: 33 signals, none of them api.*", len(SIGNALS) == 33 and not any(name.startswith("api.") for name in SIGNALS))\ncheck("46 API signals, each owned by one of the four API modules", len(API_SIGNALS) == 46 and {s.module for s in API_SIGNALS.values()} == set(API_REGISTRY))\ncheck("the link registry still has exactly its 4 modules", list(REGISTRY) == ["url_analyzer", "domain_analyzer", "typosquatting", "reputation"])\n',
     'check("the link catalog is unchanged: 33 signals, none of them api.*", len(SIGNALS) == 33 and not any(name.startswith("api.") for name in SIGNALS))\ncheck("47 API signals, each owned by one of the four API modules", len(API_SIGNALS) == 47 and {s.module for s in API_SIGNALS.values()} == set(API_REGISTRY))\ncheck("the link registry still has exactly its 4 modules", list(REGISTRY) == ["url_analyzer", "domain_analyzer", "typosquatting", "reputation"])\n'),
    ('adaptive.validate_routing(routing)\ncheck("API routing has no AI layer and every rule keeps the rules path", routing["ai_layer"] is False and all(r["path"] == "rules" for r in routing["rules"]))\nbroken = {**routing, "rules": [*routing["rules"][:-1], {**routing["rules"][-1], "path": "ai"}]}\ntry:\n    adaptive.validate_routing(broken)\n    check("a rule that sends API events to a missing AI is refused", False)\nexcept ValueError:\n    check("a rule that sends API events to a missing AI is refused", True)\ncheck("the link AI is never offered the API_ATTACK type", "API_ATTACK" not in ai.LINK_ATTACK_TYPES if hasattr(ai, "LINK_ATTACK_TYPES") else "API_ATTACK" not in decision.LINK_ATTACK_TYPES)\n',
     'adaptive.validate_routing(routing)\ncheck("API routing has an AI layer, and only its last rule sends clients to the AI",\n      routing["ai_layer"] is True and [r["path"] for r in routing["rules"]].count("ai") == 1 and routing["rules"][-1]["path"] == "ai")\nbroken = {**routing, "ai_layer": False}\ntry:\n    adaptive.validate_routing(broken)\n    check("an AI rule in a routing file without an AI layer is refused", False)\nexcept ValueError:\n    check("an AI rule in a routing file without an AI layer is refused", True)\ncheck("the link AI is never offered the API_ATTACK type", "API_ATTACK" not in ai.LINK_ATTACK_TYPES if hasattr(ai, "LINK_ATTACK_TYPES") else "API_ATTACK" not in decision.LINK_ATTACK_TYPES)\n'),
    ('    for item in items:\n        store.add("client", "c", item[0], item[1:])\n    return collect.window_facts(store, "c", size, CONFIG)\n\n# item: (ts, status, endpoint, object, flow, flow_limit, login, account_ref, token_ref)\nrefused = facts_window([(1000 + n, 404, 4, 1000 + n, None, None, 0, None, None) for n in range(12)])\n',
     '    for item in items:\n        store.add("client", "c", item[0], item[1:] + (False,) * (10 - len(item)))  # Phase 27: not an attempt unless given\n    return collect.window_facts(store, "c", size, CONFIG)\n\n# item: (ts, status, endpoint, object, flow, flow_limit, login, account_ref, token_ref[, attempt])\nrefused = facts_window([(1000 + n, 404, 4, 1000 + n, None, None, 0, None, None) for n in range(12)])\n'),
    ('        status = api.get("/apisec/status").json()\n        check("/apisec/status lists 4 modules, 15 endpoints, a 300 s window and no AI layer",\n              len(status["modules"]) == 4 and status["inventory_endpoints"] == 15 and status["window_seconds"] == 300 and status["ai_layer"] is False)\n        check("/modules still lists only the 4 link modules", len(api.get("/modules").json()) == 4)\n',
     '        status = api.get("/apisec/status").json()\n        check("/apisec/status lists 4 modules, 15 endpoints, a 300 s window and the AI layer",\n              len(status["modules"]) == 4 and status["inventory_endpoints"] == 15 and status["window_seconds"] == 300 and status["ai_layer"] is True)\n        check("/modules still lists only the 4 link modules", len(api.get("/modules").json()) == 4)\n'),
])

edit('backend/app/apisec_eval_test.py', [
    ('# ---------- 1. the new request checks ----------\ncheck("46 API signals now: the four new ones belong to api_request",\n      len(API_SIGNALS) == 46 and all(API_SIGNALS[name].module == "api_request" for name in\n                                     ("api.line_break_injection", "api.serialized_object", "api.parameter_mismatch", "api.sensitive_file")))\n',
     '# ---------- 1. the new request checks ----------\ncheck("the four Phase 26 signals belong to api_request",\n      len(API_SIGNALS) >= 46 and all(API_SIGNALS[name].module == "api_request" for name in\n                                     ("api.line_break_injection", "api.serialized_object", "api.parameter_mismatch", "api.sensitive_file")))\n'),
])

edit('backend/app/apisec_browser_test.py', [
    ('    sys.exit(0)\n\n',
     '    sys.exit(0)\n\nimport os\n\nos.environ["OLLAMA_URL"] = "http://127.0.0.1:9"  # Phase 27: no model in this test; AI calls fall back to the rules at once\n\n'),
])

if problems:
    print("\nNOT DONE:")
    for problem in problems:
        print("  " + problem)
    sys.exit(1)
print("\nPhase 27 patch: done")
