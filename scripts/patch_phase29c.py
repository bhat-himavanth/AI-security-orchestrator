"""Phase 29c: the changes to existing files (the meta-model's second design: two features left out and the model deciding
REVIEW and above only; training on two runs joined with +; question 5, the local LLM settling grey mail, in /ingest/email, the
final report and the dashboard; the older tests pinned to the design they were written for; the raw datasets kept out of the
image). The new files come from the guide.

Run from the repository root:  python3 scripts/patch_phase29c.py
Safe to run twice: a step that is already done says so and changes nothing. If a file differs from Phase 29b the script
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


edit('backend/.dockerignore', [
    ('app/data/exports/\n',
     'app/data/exports/\n# Phase 29c: the raw datasets and mail (gigabytes) are read at run time through the ./backend/app mount, never baked into the image\napp/data/eval/raw/\n'),
])

edit('backend/app/mailmodel.py', [
    ('    keep = config["keep_rules_for"]\n    kept = any(found in keep["link_actions"] for found in link_actions) or any(signal.startswith(tuple(keep["signal_prefixes"])) for signal in signals)\n',
     '    keep = config["keep_rules_for"]\n    if config.get("decide_from") == "REVIEW" and action in ("ALLOW", "ALERT"):\n        # Phase 29c: below REVIEW the model only says "no person needed"; ALLOW against ALERT stays the rules\' call\n        action = rules_verdict if rules_verdict in ("ALLOW", "ALERT") else "ALERT"\n    kept = any(found in keep["link_actions"] for found in link_actions) or any(signal.startswith(tuple(keep["signal_prefixes"])) for signal in signals)\n'),
    ('        return "not a mail meta-model of this version"\n    if data.get("features") != feature_names():\n        return "its features differ from the current mail signals (train it again)"\n',
     '        return "not a mail meta-model of this version"\n    if data.get("features") != [name for name in feature_names() if name not in data.get("dropped", [])]:\n        return "its features differ from the current mail signals (train it again)"\n'),
    ('    """Train on these records: regularisation by cross-validation, weights, and thresholds matched to the rules\' false alarms."""\n    names = [feature for feature in feature_names() if feature not in drop]\n',
     '    """Train on these records: regularisation by cross-validation, weights, and thresholds matched to the rules\' false alarms."""\n    drop = (*config.get("features_drop", []), *drop)\n    names = [feature for feature in feature_names() if feature not in drop]\n'),
    ('        thresholds = matched_thresholds([chosen["out_of_fold"][k] for k in benign], {level: count / len(benign) for level, count in rule_counts.items()})\n    return {"names": names, "rows": rows, "labels": labels, "weights": weights, "l2": chosen["l2"], "thresholds": thresholds, "training": training,\n            "rule_rates": {level: round(count / len(benign), 5) for level, count in rule_counts.items()},\n',
     '        thresholds = matched_thresholds([chosen["out_of_fold"][k] for k in benign], {level: count / len(benign) for level, count in rule_counts.items()})\n    return {"dropped": [name for name in feature_names() if name in drop], "names": names, "rows": rows, "labels": labels, "weights": weights, "l2": chosen["l2"], "thresholds": thresholds, "training": training,\n            "rule_rates": {level: round(count / len(benign), 5) for level, count in rule_counts.items()},\n'),
    ('\ndef train(run: str, name: str | None = None, config: dict | None = None, test_run: str | None = None) -> dict:\n',
     '\ndef load_runs(spec: str) -> tuple[dict, list[dict], list[str]]:\n    """One run, or several joined with \'+\' (Phase 29c: train on every labelled run seen so far). They must share the text\n    model and the feeds setting; a message in more than one is kept once."""\n    metas, records, verdicts, seen = [], [], [], set()\n    for name in spec.split("+"):\n        meta, found = finaleval.load(name)\n        if metas and ((meta.get("model") or {}).get("digest") != (metas[0].get("model") or {}).get("digest") or meta.get("feeds") != metas[0].get("feeds")):\n            raise MailModelError(f"runs \'{metas[0][\'name\']}\' and \'{name}\' differ in text model or feeds: they cannot be joined")\n        metas.append(meta)\n        for record, verdict in zip(found, rule_verdicts(meta, found)):\n            if record["digest"] not in seen:\n                seen.add(record["digest"])\n                records.append(record)\n                verdicts.append(verdict)\n    return {**metas[0], "name": spec}, records, verdicts\n\n\ndef train(run: str, name: str | None = None, config: dict | None = None, test_run: str | None = None) -> dict:\n'),
    ('    config = config or settings()\n    name = name or (f"meta-{run}-on-{test_run}" if test_run else f"meta-{run}")\n    meta, records = finaleval.load(run)\n    if not meta.get("model"):\n        raise MailModelError(f"run \'{run}\' was collected without a text model, so layer 3 is missing; collect one with --model")\n    verdicts = rule_verdicts(meta, records)\n    if test_run:\n',
     '    config = config or settings()\n    label = run.replace("+", "-and-")\n    name = name or (f"meta-{label}-on-{test_run}" if test_run else f"meta-{label}")\n    meta, records, verdicts = load_runs(run)\n    if not meta.get("model"):\n        raise MailModelError(f"run \'{run}\' was collected without a text model, so layer 3 is missing; collect one with --model")\n    if test_run:\n'),
    ('    data = {"kind": KIND, "format": FORMAT, "name": name, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),\n            "features": fitted["names"], "weights": [round(w, 6) for w in fitted["weights"]], "thresholds": fitted["thresholds"], "l2": fitted["l2"],\n            "threshold_matching": config.get("threshold_matching", "before_limits"), "rule_false_alarms_on_training": fitted["rule_rates"],\n',
     '    data = {"kind": KIND, "format": FORMAT, "name": name, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),\n            "features": fitted["names"], "dropped": fitted["dropped"], "decide_from": config.get("decide_from", "ALERT"), "weights": [round(w, 6) for w in fitted["weights"]], "thresholds": fitted["thresholds"], "l2": fitted["l2"],\n            "threshold_matching": config.get("threshold_matching", "before_limits"), "rule_false_alarms_on_training": fitted["rule_rates"],\n'),
    ('    probability = model.probability(features(link_actions, signals, text, config))\n    verdict, kept = govern(model.action(probability), link_actions, signals, rules_verdict, config)\n    return {"used": True, "verdict": verdict, "probability": round(probability, 4), "model": model.name, "rules_kept": kept}\n',
     '    probability = model.probability(features(link_actions, signals, text, config))\n    verdict, kept = govern(model.action(probability), link_actions, signals, rules_verdict, {**config, "decide_from": model.data.get("decide_from", "ALERT")})\n    return {"used": True, "verdict": verdict, "probability": round(probability, 4), "model": model.name, "rules_kept": kept}\n'),
])

edit('backend/app/data/mailmodel.json', [
    ('  "threshold_matching_note": "Set in Phase 29b (25 Nov 2026), before the cross-source run: thresholds matched to the rules\' false alarms on the verdicts after the rules\' limits. Phase 29 used before_limits, and its review_or_higher false alarms doubled because the containment floor added the rules\' own contained messages. The rule (\'gate\') is unchanged.",\n  "robustness_drop": ["link.count", "text.unscored"],\n  "features": {"link_count_cap": 10},\n',
     '  "threshold_matching_note": "Set in Phase 29b (25 Nov 2026), before the cross-source run: thresholds matched to the rules\' false alarms on the verdicts after the rules\' limits. Phase 29 used before_limits, and its review_or_higher false alarms doubled because the containment floor added the rules\' own contained messages. The rule (\'gate\') is unchanged.",\n  "robustness_drop": [],\n  "features_drop": ["link.count", "text.unscored"],\n  "decide_from": "REVIEW",\n  "design_note": "Set in Phase 29c (26 Nov 2026), before the third run, from what Phase 29b showed on mailfresh: the two features link.count and text.unscored are left out (without them the model generalised better), and the model decides REVIEW and above only, while the rules keep the choice between ALLOW and ALERT (its ALERT threshold did not transfer to other benign sources). It is trained on mailfinal and mailfresh together and judged on mailthird, which neither model has seen. The rule (\'gate\') is unchanged.",\n  "features": {"link_count_cap": 10},\n'),
])

edit('backend/app/advice.py', [
    ('    """Ask the model about one stored event. Returns the advice, or the failure codes when no usable answer came."""\n    config = {**ai.settings(), **(config or {})}\n    view, ids = view_of(export)\n    messages = [{"role": "system", "content": ai.load_prompt(PROMPT_VERSION)},\n',
     '    """Ask the model about one stored event. Returns the advice, or the failure codes when no usable answer came."""\n    view, ids = view_of(export)\n    return ask_view(view, ids, client, config)\n\n\ndef ask_view(view: dict, ids: dict[str, str], client=None, config: dict | None = None) -> dict:\n    """Ask the model about a view already built (an event\'s, or a whole mail message\'s in Phase 29c), with the same checks."""\n    config = {**ai.settings(), **(config or {})}\n    messages = [{"role": "system", "content": ai.load_prompt(PROMPT_VERSION)},\n'),
])

edit('backend/app/main.py', [
    ('\nfrom app import advice, mailmodel\nfrom app.apisec import collect as api_collect\n',
     '\nfrom app import advice, mailllm, mailmodel\nfrom app.apisec import collect as api_collect\n'),
    ('        answer["learned"] = {"fallback": learned["reason"]}  # the setting asks for the model but it cannot be used: the rules decide\n    if answer["verdict_source"] in ("mail", "learned"):\n        answer["verdict_event"] = None  # the message was raised by what surrounds the links, not by one link\n',
     '        answer["learned"] = {"fallback": learned["reason"]}  # the setting asks for the model but it cannot be used: the rules decide\n    settled = mailllm.live_settle(results, facts.signals, facts.text, answer["verdict"])  # Phase 29c: only once question 5 passed\n    if settled is not None:\n        answer["llm"] = settled\n        if settled["settled"]:\n            answer.update(verdict="ALERT", decided_by="local_ai", verdict_source="llm")\n    if answer["verdict_source"] in ("mail", "learned", "llm"):\n        answer["verdict_event"] = None  # the message was raised by what surrounds the links, not by one link\n'),
])

edit('backend/app/finalreport.py', [
    ('     significant gain at one of them, and its shuffled-label control predicts no better than chance (app/mailmodel.py).\n\n',
     '     significant gain at one of them, and its shuffled-label control predicts no better than chance (app/mailmodel.py).\n\n  5. May the local LLM settle grey mail (Phase 29c)? Yes only if, replayed on grey messages of a mail run (app/mailllm.py),\n     it settled at least a quarter of the grey benign ones and let no grey phishing message through. A yes sets\n     llm_may_settle in llmsettle.json: /ingest/email then asks the LLM about every REVIEW message and makes the ones it\n     settles an ALERT.\n\n'),
    ('\ndef apply_mail_model(report: dict, data_dir: Path | None = None) -> list[dict]:\n',
     '\ndef llm_settle_question() -> dict:\n    """Question 5 (Phase 29c): may the local LLM settle grey mail? Read from the newest check of app/mailllm.py."""\n    found = sorted(eval_dir().glob("mailllm-*.json"), key=lambda path: json.loads(path.read_text())["created"]) if eval_dir().exists() else []\n    if not found:\n        return {"run": None, "keep": None, "answer": None, "why": "No LLM check on grey mail: run python -m app.mailllm RUN (Phase 29c guide)."}\n    result = json.loads(found[-1].read_text())\n    keep = result["gate"]["settle"]\n    answer = None if keep is None else ("let the LLM settle grey mail (a REVIEW message it calls benign becomes an ALERT)" if keep\n                                         else "keep every grey mail item with a person (the LLM advises)")\n    return {"run": result["run"], "summary": result["summary"], "keep": keep, "answer": answer, "why": result["gate"]["why"]}\n\n\ndef apply_llm_settle(report: dict, data_dir: Path | None = None) -> list[dict]:\n    """Set llm_may_settle in llmsettle.json from question 5, and log the change."""\n    question = report.get("llm_settle") or {}\n    if question.get("keep") is None:\n        return []\n    data_dir = data_dir or DATA_DIR\n    changes = []\n    path = data_dir / "llmsettle.json"\n    old_text = path.read_text(encoding="utf-8")\n    old = json.loads(old_text)["llm_may_settle"]\n    if old != question["keep"]:\n        new_text = re.sub(r\'^(  "llm_may_settle": )(true|false)\', rf\'\\g<1>{"true" if question["keep"] else "false"}\', old_text, count=1, flags=re.M)\n        if json.loads(new_text)["llm_may_settle"] != question["keep"]:\n            raise RuntimeError("could not set llm_may_settle in llmsettle.json")\n        path.write_text(new_text, encoding="utf-8")\n        changes.append({"file": "llmsettle.json", "from": f"llm_may_settle {str(old).lower()}", "to": f"llm_may_settle {str(question[\'keep\']).lower()}",\n                        "question": "llm_settle", "why": question["why"][:300], "report_created": report["created"]})\n    for change in changes:\n        get_store().record_system("routing_changed", change)\n    return changes\n\n\ndef apply_mail_model(report: dict, data_dir: Path | None = None) -> list[dict]:\n'),
    ('        "mail_model": mail_model_question(),\n    }\n',
     '        "mail_model": mail_model_question(),\n        "llm_settle": llm_settle_question(),\n    }\n'),
    ('    lines.append(f"  answer: {model.get(\'answer\') or \'not decided\'}. {model.get(\'why\', \'\')}")\n    if report["learned_score"]:\n',
     '    lines.append(f"  answer: {model.get(\'answer\') or \'not decided\'}. {model.get(\'why\', \'\')}")\n    settle = report.get("llm_settle") or {}\n    lines += ["", "QUESTION 5: the local LLM settling grey mail (fewer items for a person)"]\n    if settle.get("run"):\n        s = settle["summary"]\n        lines.append(f"  run {settle[\'run\']}: {s[\'cases\']} grey messages asked; benign settled {s[\'benign\'][\'settled\']} of {s[\'benign_cases\']}, "\n                     f"phishing let through {s[\'phishing\'][\'lowered\']} of {s[\'phishing_cases\']}; fallbacks {s[\'fallbacks\']}; mean {s[\'seconds\'][\'mean\']} s")\n    lines.append(f"  answer: {settle.get(\'answer\') or \'not decided\'}. {settle.get(\'why\', \'\')}")\n    if report["learned_score"]:\n'),
    ('    if args.apply:\n        changes = apply(report) + apply_mail_model(report)\n        for change in changes:\n',
     '    if args.apply:\n        changes = apply(report) + apply_mail_model(report) + apply_llm_settle(report)\n        for change in changes:\n'),
])

edit('backend/app/web/dashboard.html', [
    ('        : h("div", { class: "empty" }, "No API results stored. Run python -m app.apisec.evaluate (Phase 26 and 27 guides).")),\n    card("Final report: the four open questions", fin ? `Built ${when(fin.created)} by python -m app.finalreport` : "Run: python -m app.finalreport",\n      fin ? kv([["ALERT cut-off", fin.cutoff.answer || "not decided"], ["", fin.cutoff.why], ["AI second opinion (API)", fin.api_ai.answer || "not decided"], ["", fin.api_ai.why],\n        ["Deciding AI (links)", fin.links_ai ? fin.links_ai.answer || "not decided" : "not in this report"], ["", fin.links_ai ? fin.links_ai.why : "Rebuild it: python -m app.finalreport"],\n        ["Learned meta-model (mail)", fin.mail_model ? fin.mail_model.answer || "not decided" : "not in this report"], ["", fin.mail_model ? fin.mail_model.why : "Rebuild it: python -m app.finalreport"]]) : h("div", { class: "empty" }, "Not built yet.")),\n    card("Mail and API side by side", "From the final report", fin ? table(["Use case", "Recall", "False alarms", "Basis"], [\n',
     '        : h("div", { class: "empty" }, "No API results stored. Run python -m app.apisec.evaluate (Phase 26 and 27 guides).")),\n    card("Final report: the five open questions", fin ? `Built ${when(fin.created)} by python -m app.finalreport` : "Run: python -m app.finalreport",\n      fin ? kv([["ALERT cut-off", fin.cutoff.answer || "not decided"], ["", fin.cutoff.why], ["AI second opinion (API)", fin.api_ai.answer || "not decided"], ["", fin.api_ai.why],\n        ["Deciding AI (links)", fin.links_ai ? fin.links_ai.answer || "not decided" : "not in this report"], ["", fin.links_ai ? fin.links_ai.why : "Rebuild it: python -m app.finalreport"],\n        ["Learned meta-model (mail)", fin.mail_model ? fin.mail_model.answer || "not decided" : "not in this report"], ["", fin.mail_model ? fin.mail_model.why : "Rebuild it: python -m app.finalreport"],\n        ["LLM settling grey mail", fin.llm_settle ? fin.llm_settle.answer || "not decided" : "not in this report"], ["", fin.llm_settle ? fin.llm_settle.why : "Rebuild it: python -m app.finalreport"]]) : h("div", { class: "empty" }, "Not built yet.")),\n    card("Mail and API side by side", "From the final report", fin ? table(["Use case", "Recall", "False alarms", "Basis"], [\n'),
])

edit('backend/app/advice_test.py', [
    ('check("asking needs the analyst id and token like a decision", "async function askAdvice" in page and page.index("needsToken()", page.index("async function askAdvice")) < page.index("post(`/advice/"))\ncheck("the evaluation card names the questions", "Final report: the four open questions" in page and "Deciding AI (links)" in page)\ncheck("advice text is put in as text, never as HTML", "innerHTML" not in page[page.index("function adviceBlock"):page.index("async function askAdvice")])\n',
     'check("asking needs the analyst id and token like a decision", "async function askAdvice" in page and page.index("needsToken()", page.index("async function askAdvice")) < page.index("post(`/advice/"))\ncheck("the evaluation card names the questions", "Final report: the five open questions" in page and "Deciding AI (links)" in page)\ncheck("advice text is put in as text, never as HTML", "innerHTML" not in page[page.index("function adviceBlock"):page.index("async function askAdvice")])\n'),
])

edit('backend/app/apisec_dashboard_browser_test.py', [
    ('    check("the evaluation tab has the API results table", "API results per dataset" in words and "CSIC 2010, no schema" in words and "24.0%" in words, words[-400:])\n    check("and the final report\'s two questions", "Final report: the four open questions" in words and "ALERT cut-off" in words and "AI second opinion (API)" in words and "Deciding AI (links)" in words and "Learned meta-model (mail)" in words)\n    check("and mail and API side by side", "Mail and API side by side" in words and "no stored run" in words)\n',
     '    check("the evaluation tab has the API results table", "API results per dataset" in words and "CSIC 2010, no schema" in words and "24.0%" in words, words[-400:])\n    check("and the final report\'s two questions", "Final report: the five open questions" in words and "ALERT cut-off" in words and "AI second opinion (API)" in words and "Deciding AI (links)" in words and "Learned meta-model (mail)" in words)\n    check("and mail and API side by side", "Mail and API side by side" in words and "no stored run" in words)\n'),
])

edit('backend/app/mailmodel_test.py', [
    ('        return error.message\n\n\nCONFIG = mailmodel.settings()\n',
     '        return error.message\n\n\n# These checks are about the Phase 29 and 29b design; Phase 29c changed the installed design (data/mailmodel.json), so pin it here.\n_installed_settings = mailmodel.settings\n\n\ndef _phase29_design():\n    return {**_installed_settings(), "features_drop": [], "decide_from": "ALERT", "robustness_drop": ["link.count", "text.unscored"]}\n\n\nmailmodel.settings = _phase29_design\n\nCONFIG = mailmodel.settings()\n'),
])

edit('backend/app/crosssource_test.py', [
    ('\nCONFIG = mailmodel.settings()\n',
     '\n# These checks are about the Phase 29 and 29b design; Phase 29c changed the installed design (data/mailmodel.json), so pin it here.\n_installed_settings = mailmodel.settings\n\n\ndef _phase29_design():\n    return {**_installed_settings(), "features_drop": [], "decide_from": "ALERT", "robustness_drop": ["link.count", "text.unscored"]}\n\n\nmailmodel.settings = _phase29_design\n\nCONFIG = mailmodel.settings()\n'),
    ('# ---------- 1. thresholds matched after the limits ----------\ncheck("the installed setting matches thresholds after the limits (written before the cross-source run)", CONFIG["threshold_matching"] == "after_limits"\n      and CONFIG["robustness_drop"] == ["link.count", "text.unscored"])\ncontained = (0.9, "QUARANTINE", ["QUARANTINE"], set())   # the floor lifts it to REVIEW whatever the model says\n',
     '# ---------- 1. thresholds matched after the limits ----------\ncheck("thresholds are matched after the limits (set before the cross-source run, still installed)", CONFIG["threshold_matching"] == "after_limits"\n      and _installed_settings()["threshold_matching"] == "after_limits" and CONFIG["robustness_drop"] == ["link.count", "text.unscored"])\ncontained = (0.9, "QUARANTINE", ["QUARANTINE"], set())   # the floor lifts it to REVIEW whatever the model says\n'),
])

if problems:
    print("\nNOT DONE:")
    for problem in problems:
        print("  " + problem)
    sys.exit(1)
print("\nPhase 29c patch: done")
