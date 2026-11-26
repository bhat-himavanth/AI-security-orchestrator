"""The final evaluation of both use cases (Phase 28b, 28c), from results already stored: nothing is run again here.

    python -m app.finalreport                   build the report from the largest mail run and the API results
    python -m app.finalreport --mail-run NAME   a given mail run (Phase 20: python -m app.finaleval collect NAME ...)
    python -m app.finalreport --apply           also set who decides grey items from answers 2 and 3 (routing files, audit log)

It reads:
  mail   a stored run of the final mail evaluation (data/eval/final/NAME.*), analysed at two operating points
  API    the results of app/apisec/evaluate.py, aicheck.py and score.py (data/eval/apisec/*.json)

and answers the two questions Phase 27 left open, each with a rule written down before the numbers were looked at:

  1. Should a client get an ALERT from combined risk 0.075 instead of 0.2?
     Yes only if, on every dataset that was held out or is real traffic, the false-alarm rate rises by at most
     0.002 (0.2 percentage points), and the recall rises by at least 0.01 on one of them.
  2. Should the local AI keep giving a second opinion on API clients?
     Yes only if, in the AI checks, it settled at least a quarter of the benign clients without a person and lowered
     no attack to an alert.
  3. Should the local AI decide the grey links of the mail and URL checks (Phase 28c, the same rule as question 2)?
     Yes only if, in the link AI checks (app/linkcheck.py, real labelled links), it settled at least a quarter of the
     benign links without a person and lowered no phishing link below REVIEW.

  4. May the learned meta-model decide mail (Phase 29)? Yes only if, on the held-out part of a mail run, it catches at least as
     much phishing as the mail rules at the same false alarms (alert_or_higher and review_or_higher, +0.005 allowed), with a
     significant gain at one of them, and its shuffled-label control predicts no better than chance (app/mailmodel.py).

  5. May the local LLM settle grey mail (Phase 29c)? Yes only if, replayed on grey messages of a mail run (app/mailllm.py),
     it settled at least a quarter of the grey benign ones and let no grey phishing message through. A yes sets
     llm_may_settle in llmsettle.json: /ingest/email then asks the LLM about every REVIEW message and makes the ones it
     settles an ALERT.

With --apply, an answer that is decided sets the routing mode: "adaptive" (the AI gets the grey items) when the AI is
kept, "baseline_only" (the rules decide, a person gets the grey items) when it is not. Each change is written to the
audit log as a routing_changed entry. Answer 4 sets "decider" in mailmodel.json ("learned" with the model, or "rules"),
logged the same way. Whatever the mode, an AI containment waits for approval and an AI "harmless" on an item the rules
sent to a person still goes to a person (policy.json, Phase 28c).

The report goes to data/eval/final-report.json and is printed as text. It holds counts, rates and names only.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from app import finaleval, mailmodel
from app.apisec import evaluate
from app.audit import get_store
from app.dataset import eval_dir
from app.intel.paths import DATA_DIR

CUTOFF_NEW = 0.075
MAX_FALSE_ALARM_RISE = 0.002
MIN_RECALL_GAIN = 0.01
MIN_SETTLED_SHARE = 0.25
ROUTING_FILES = {"api_ai": "api_routing.json", "links_ai": "routing.json"}  # question -> the routing file its answer sets

# (label, results file now, results file with the lower cut-off, why it counts)
API_SETS = [
    ("ATRDF", "atrdf-p27", "atrdf-cut075", "development"),
    ("CSIC 2010, no schema", "csic-p27", "csic-cut075", "held out"),
    ("CSIC 2010, learned schema", "csic-p27-learned", "csic-learned-cut075", "held out"),
    ("SR-BH 2020, test rows", "srbh-p27-test", "srbh-test-cut075", "held out"),
    ("RBA logins, test rows", "rba-p27-test-w300", "rba-test-w300-cut075", "held out"),
    ("Web robot logs", "robots-p27", "robots-cut075", "real traffic"),
]
FALLBACK = {"atrdf-p27": "atrdf-after", "csic-p27": "csic-after", "csic-p27-learned": "csic-learned", "srbh-p27-test": "srbh-test-after",
            "rba-p27-test-w300": "rba-test-w300", "robots-p27": "robots-after"}


def report_path() -> Path:
    return eval_dir() / "final-report.json"


def read_result(name: str) -> dict | None:
    """A saved API result, or its Phase 26 name when the Phase 27 run is missing."""
    for candidate in (name, FALLBACK.get(name)):
        if candidate and (evaluate.results_dir() / f"{candidate}.json").exists():
            return {**json.loads((evaluate.results_dir() / f"{candidate}.json").read_text()), "file": candidate}
    return None


def api_row(label: str, result: dict, kind: str) -> dict:
    raised, acted = result["raised"], result["acted"]
    benign = raised["fp"] + raised["tn"]
    return {
        "dataset": label, "kind": kind, "file": result["file"], "level": result.get("level"), "judged": result["judged"],
        "attacks": raised["tp"] + raised["fn"], "benign": benign,
        "recall": raised["recall"], "false_alarms": raised["false_positive_rate"], "precision": raised["precision"],
        "acted_recall": acted["recall"], "acted_false_alarms": acted["false_positive_rate"],
        "benign_to_a_person": acted["fp"], "auc": result.get("auc"),
        "routed_to_ai": result.get("routed_to_ai"),
        "ms_per_sample": round(1000 * result["seconds"] / result["judged"], 3) if result.get("seconds") and result["judged"] else None,
    }


def api_part() -> dict:
    rows, missing = [], []
    for label, now, _, kind in API_SETS:
        found = read_result(now)
        if found:
            rows.append(api_row(label, found, kind))
        else:
            missing.append(now)
    return {"datasets": rows, "missing": missing}


def cutoff_question() -> dict:
    """Question 1, from the pairs of runs (cut-off now, cut-off 0.075)."""
    pairs, missing = [], []
    for label, now, lower, kind in API_SETS:
        a, b = read_result(now), read_result(lower)
        if not (a and b):
            if kind != "development":  # ATRDF is shown when present but never decides
                missing.append(lower if a else now)
            continue
        pairs.append({
            "dataset": label, "kind": kind,
            "recall": [a["raised"]["recall"], b["raised"]["recall"]],
            "false_alarms": [a["raised"]["false_positive_rate"], b["raised"]["false_positive_rate"]],
            "alerts": [sum(n for key, n in a["actions"].items() if key.endswith(":ALERT")), sum(n for key, n in b["actions"].items() if key.endswith(":ALERT"))],
            "recall_gain": round(b["raised"]["recall"] - a["raised"]["recall"], 4),
            "false_alarm_rise": round(b["raised"]["false_positive_rate"] - a["raised"]["false_positive_rate"], 4),
        })
    judged = [pair for pair in pairs if pair["kind"] != "development"]
    if missing or not judged:
        return {"pairs": pairs, "missing": missing, "answer": None,
                "why": "Not every run is there: run app.apisec.evaluate with --alert-cutoff 0.075 on the missing sets (guide, part C)."}
    worst = max(judged, key=lambda pair: pair["false_alarm_rise"])
    best = max(judged, key=lambda pair: pair["recall_gain"])
    ok = worst["false_alarm_rise"] <= MAX_FALSE_ALARM_RISE and best["recall_gain"] >= MIN_RECALL_GAIN
    why = (f"Largest rise in false alarms: {worst['false_alarm_rise']:+.4f} on {worst['dataset']} (limit +{MAX_FALSE_ALARM_RISE}); "
           f"largest recall gain: {best['recall_gain']:+.4f} on {best['dataset']} (needed +{MIN_RECALL_GAIN}).")
    return {"pairs": pairs, "missing": [], "answer": "lower the cut-off to 0.075" if ok else "keep the cut-off at 0.2", "adopt": ok, "why": why}


def ai_checks(links: bool) -> list[dict]:
    """The stored AI checks: ai-links-*.json from app/linkcheck.py, or the API ones (ai-*.json) from app/apisec/aicheck.py."""
    checks = []
    for file in sorted(evaluate.results_dir().glob("ai-*.json")):
        if file.stem.startswith("ai-links-") != links:
            continue
        data = json.loads(file.read_text())
        s = data["summary"]
        checks.append({"file": file.stem, "dataset": data["dataset"], "model": data.get("model"), "cases": s["cases"],
                       "benign": s["benign_cases"], "settled": s["benign"]["settled"], "contained_benign": s["benign"]["contained"],
                       "attacks": s["attack_cases"], "lowered": s["attack"]["lowered"], "fallbacks": s["fallbacks"],
                       "agrees_with_rules": s["agrees_with_rules"], "mean_seconds": s["latency_s"]["mean"], "after_policy": s.get("after_policy")})
    return checks


def ai_question(links: bool = False) -> dict:
    """Question 2 (API clients) or 3 (links): the same rule on the AI checks of that use case."""
    checks = ai_checks(links)
    what = "links" if links else "clients"
    keep_text = "keep the AI deciding grey links" if links else "keep the AI second opinion for API clients"
    drop_text = "switch the deciding AI off for links (the rules decide, a person gets the grey ones)" if links else \
        "switch the AI second opinion for API clients off"
    if not checks:
        hint = "app.linkcheck DATASET (Phase 28c guide)" if links else "app.apisec.aicheck (Phase 27 guide, part C2)"
        return {"checks": [], "answer": None, "keep": None, "why": f"No AI check stored: run {hint}."}
    benign = sum(check["benign"] for check in checks)
    settled = sum(check["settled"] for check in checks)
    lowered = sum(check["lowered"] for check in checks)
    share = settled / benign if benign else 0.0
    keep = share >= MIN_SETTLED_SHARE and lowered == 0
    why = (f"Benign {what} settled without a person: {settled} of {benign} ({share:.0%}, needed {MIN_SETTLED_SHARE:.0%}); "
           f"{'phishing links' if links else 'attacks'} lowered: {lowered}. Mean time per answer: "
           + ", ".join(f"{check['dataset']} {check['mean_seconds']} s" for check in checks) + ".")
    return {"checks": checks, "settled_share": round(share, 3), "lowered": lowered, "keep": keep,
            "answer": keep_text if keep else drop_text, "why": why}


def apply(report: dict, data_dir: Path | None = None) -> list[dict]:
    """Set the routing mode of each decided AI question; return the changes (none when a file already has that mode)."""
    data_dir = data_dir or DATA_DIR
    changes = []
    for question, filename in ROUTING_FILES.items():
        keep = report[question].get("keep")
        if keep is None:
            continue
        path = data_dir / filename
        old_text = path.read_text(encoding="utf-8")
        old = json.loads(old_text)["mode"]
        new = "adaptive" if keep else "baseline_only"
        if old == new:
            continue
        # replace the one top-level "mode" value as text, so the rest of the file keeps its layout and comments-as-keys
        new_text = re.sub(r'^(  "mode": )"[a-z_]+"', rf'\1"{new}"', old_text, count=1, flags=re.M)
        if json.loads(new_text)["mode"] != new:
            raise RuntimeError(f"could not set the mode in {filename}")
        path.write_text(new_text, encoding="utf-8")
        change = {"file": filename, "from": old, "to": new, "question": question, "why": report[question]["why"][:300],
                  "report_created": report["created"]}
        get_store().record_system("routing_changed", change)
        changes.append(change)
    return changes


def mail_model_question() -> dict:
    """Question 4 (Phase 29): may the learned meta-model decide mail? Read from the newest held-out test of app/mailmodel.py."""
    found = sorted(eval_dir().glob("mailmodel-*.json"), key=lambda path: json.loads(path.read_text())["created"]) if eval_dir().exists() else []
    if not found:
        return {"model": None, "keep": None, "answer": None, "why": "No meta-model tested: run python -m app.mailmodel train RUN (Phase 29 guide)."}
    result = json.loads(found[-1].read_text())
    review = result["points"]["review_or_higher"]
    keep = result["gate"]["decide"]
    return {"model": result["name"], "run": result["run"], "test_run": result.get("test_run"), "test": result["test"], "keep": keep,
            "review_or_higher": {who: {key: review[who][key] for key in ("recall", "false_positive_rate", "precision")} for who in ("rules", "learned")},
            "p_value": review["phishing_test"]["p_value"],
            "answer": "let the learned meta-model decide mail" if keep else "keep the mail rules deciding (the meta-model stays advisory)",
            "why": result["gate"]["why"]}


def llm_settle_question() -> dict:
    """Question 5 (Phase 29c): may the local LLM settle grey mail? Read from the newest check of app/mailllm.py."""
    found = sorted(eval_dir().glob("mailllm-*.json"), key=lambda path: json.loads(path.read_text())["created"]) if eval_dir().exists() else []
    if not found:
        return {"run": None, "keep": None, "answer": None, "why": "No LLM check on grey mail: run python -m app.mailllm RUN (Phase 29c guide)."}
    result = json.loads(found[-1].read_text())
    keep = result["gate"]["settle"]
    answer = None if keep is None else ("let the LLM settle grey mail (a REVIEW message it calls benign becomes an ALERT)" if keep
                                         else "keep every grey mail item with a person (the LLM advises)")
    return {"run": result["run"], "summary": result["summary"], "keep": keep, "answer": answer, "why": result["gate"]["why"]}


def apply_llm_settle(report: dict, data_dir: Path | None = None) -> list[dict]:
    """Set llm_may_settle in llmsettle.json from question 5, and log the change."""
    question = report.get("llm_settle") or {}
    if question.get("keep") is None:
        return []
    data_dir = data_dir or DATA_DIR
    changes = []
    path = data_dir / "llmsettle.json"
    old_text = path.read_text(encoding="utf-8")
    old = json.loads(old_text)["llm_may_settle"]
    if old != question["keep"]:
        new_text = re.sub(r'^(  "llm_may_settle": )(true|false)', rf'\g<1>{"true" if question["keep"] else "false"}', old_text, count=1, flags=re.M)
        if json.loads(new_text)["llm_may_settle"] != question["keep"]:
            raise RuntimeError("could not set llm_may_settle in llmsettle.json")
        path.write_text(new_text, encoding="utf-8")
        changes.append({"file": "llmsettle.json", "from": f"llm_may_settle {str(old).lower()}", "to": f"llm_may_settle {str(question['keep']).lower()}",
                        "question": "llm_settle", "why": question["why"][:300], "report_created": report["created"]})
    for change in changes:
        get_store().record_system("routing_changed", change)
    return changes


def apply_mail_model(report: dict, data_dir: Path | None = None) -> list[dict]:
    """Set who decides mail from question 4, and log the change like a routing change."""
    question = report.get("mail_model") or {}
    if question.get("keep") is None:
        return []
    old = json.loads(((data_dir or DATA_DIR) / "mailmodel.json").read_text(encoding="utf-8"))
    decider, model = ("learned", question["model"]) if question["keep"] else ("rules", "")
    if not mailmodel.set_decider(decider, model, data_dir):
        return []
    change = {"file": "mailmodel.json", "from": f"{old['decider']} {old['model']}".strip(), "to": f"{decider} {model}".strip(),
              "question": "mail_model", "why": question["why"][:300], "report_created": report["created"]}
    get_store().record_system("routing_changed", change)
    return [change]


def score_part() -> list[dict]:
    rows = []
    for file in sorted(evaluate.results_dir().glob("score-*.json")):
        data = json.loads(file.read_text())
        rows.append({"file": file.stem, "dataset": data["dataset"], "judged": data["judged"], "auc_rules": data["auc"]["rules_risk"],
                     "auc_learned": data["auc"]["learned"], "recall": {m: data[m]["raised"]["recall"] for m in ("rules", "tuned_rules", "learned")}})
    return rows


def largest_mail_run() -> str | None:
    """The stored mail run with the most messages (the evaluation run, not a small demo made after it); newest on a tie."""
    folder = finaleval.final_dir()
    runs = []
    for path in folder.glob("*.meta.json") if folder.exists() else []:
        try:
            used = json.loads(path.read_text()).get("used") or 0
        except ValueError:
            continue
        runs.append((used, path.stat().st_mtime, path.name[: -len(".meta.json")]))
    return max(runs)[2] if runs else None


def mail_part(name: str | None) -> dict | None:
    name = name or largest_mail_run()
    if not name:
        return None
    meta, records = finaleval.load(name)
    points = {}
    for point in ("alert_or_higher", "review_or_higher"):
        analysis = finaleval.analyse(meta, records, point, 0)
        full, links = analysis["configs"]["full"], analysis["configs"]["links_only"]
        points[point] = {key: {"recall": c["recall"], "recall_ci": c["recall_ci"], "false_alarms": c["false_positive_rate"],
                               "false_alarms_ci": c["false_positive_rate_ci"], "precision": c["precision"]} for key, c in (("full", full), ("links_only", links))}
        timing = analysis["timing"]["all"]
    return {"run": name, "messages": meta.get("used"), "phishing": analysis["phishing"], "benign": analysis["benign"], "feeds": meta.get("feeds"),
            "text_model": (meta.get("model") or {}).get("name"), "points": points, "ms_per_message": timing}


def build(mail_run: str | None = None) -> dict:
    report = {
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rules": {"cutoff_new": CUTOFF_NEW, "max_false_alarm_rise": MAX_FALSE_ALARM_RISE, "min_recall_gain": MIN_RECALL_GAIN,
                  "min_settled_share": MIN_SETTLED_SHARE},
        "mail": mail_part(mail_run),
        "api": api_part(),
        "cutoff": cutoff_question(),
        "api_ai": ai_question(),
        "links_ai": ai_question(links=True),
        "learned_score": score_part(),
        "mail_model": mail_model_question(),
        "llm_settle": llm_settle_question(),
    }
    path = report_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=1) + "\n")
    return report


def text(report: dict) -> str:
    lines = [f"Final evaluation, {report['created']}", ""]
    mail = report["mail"]
    if mail:
        lines.append(f"MAIL  run {mail['run']}: {mail['messages']:,} messages ({mail['phishing']:,} phishing, {mail['benign']:,} benign), "
                     f"feeds {'on' if mail['feeds'] else 'off'}, text model {mail['text_model'] or 'none'}")
        for point, configs in mail["points"].items():
            for name, c in configs.items():
                lines.append(f"  {point:<17} {name:<11} recall {c['recall']}  false alarms {c['false_alarms']}  precision {c['precision']}")
        lines.append(f"  time per message: mean {mail['ms_per_message']['mean']} ms, 95th {mail['ms_per_message']['p95']} ms (no AI, no sandbox)")
    else:
        lines.append("MAIL  no stored mail run (Phase 20: python -m app.finaleval collect NAME ...)")
    lines += ["", "API"]
    lines.append(f"  {'dataset':<28} {'kind':<13} {'judged':>9} {'recall':>7} {'false al.':>9} {'precision':>9} {'to a person':>11} {'AUC':>6}")
    for row in report["api"]["datasets"]:
        lines.append(f"  {row['dataset']:<28} {row['kind']:<13} {row['judged']:>9,} {row['recall']!s:>7} {row['false_alarms']!s:>9} {row['precision']!s:>9} "
                     f"{row['benign_to_a_person']:>11,} {row['auc']!s:>6}")
    if report["api"]["missing"]:
        lines.append(f"  missing: {', '.join(report['api']['missing'])}")
    cut = report["cutoff"]
    lines += ["", "QUESTION 1: the ALERT cut-off (0.2 -> 0.075)"]
    for pair in cut["pairs"]:
        lines.append(f"  {pair['dataset']:<28} recall {pair['recall'][0]} -> {pair['recall'][1]}  false alarms {pair['false_alarms'][0]} -> {pair['false_alarms'][1]}  "
                     f"alerts {pair['alerts'][0]:,} -> {pair['alerts'][1]:,}")
    lines.append(f"  answer: {cut['answer'] or 'not decided'}. {cut['why']}")
    ai = report["api_ai"]
    lines += ["", "QUESTION 2: the AI second opinion for API clients"]
    for check in ai["checks"]:
        lines.append(f"  {check['dataset']:<8} {check['cases']} cases: benign settled {check['settled']} of {check['benign']}, attacks lowered {check['lowered']} "
                     f"of {check['attacks']}, agrees with the rules {check['agrees_with_rules']}, mean {check['mean_seconds']} s")
    lines.append(f"  answer: {ai['answer'] or 'not decided'}. {ai['why']}")
    links = report["links_ai"]
    lines += ["", "QUESTION 3: the deciding AI for grey links (mail and URL checks)"]
    for check in links["checks"]:
        lines.append(f"  {check['dataset']:<20} {check['cases']} cases: benign settled {check['settled']} of {check['benign']}, phishing lowered "
                     f"{check['lowered']} of {check['attacks']}, agrees with the rules {check['agrees_with_rules']}, mean {check['mean_seconds']} s")
        if check.get("after_policy"):
            after = check["after_policy"]
            lines.append(f"  {'':<20} after the policy: phishing kept {after['attack']['kept']} (raised above the rules {after['phishing_raised_above_rules']}), "
                         f"benign settled {after['benign']['settled']}, sent for approval {after['benign_sent_for_approval']}")
    lines.append(f"  answer: {links['answer'] or 'not decided'}. {links['why']}")
    model = report.get("mail_model") or {}
    lines += ["", "QUESTION 4: the learned meta-model deciding mail (all layers combined)"]
    if model.get("model"):
        where = f"tested on run {model['test_run']}" if model.get("test_run") else "held-out part"
        lines.append(f"  {model['model']}, trained on run {model['run']}, {where}: {model['test']['messages']} messages ({model['test']['phishing']} phishing), AUC {model['test']['auc']}")
        for who in ("rules", "learned"):
            row = model["review_or_higher"][who]
            lines.append(f"  review_or_higher  {who:<8} recall {row['recall']}  false alarms {row['false_positive_rate']}  precision {row['precision']}")
        lines.append(f"  McNemar on phishing: p = {model['p_value']}")
    lines.append(f"  answer: {model.get('answer') or 'not decided'}. {model.get('why', '')}")
    settle = report.get("llm_settle") or {}
    lines += ["", "QUESTION 5: the local LLM settling grey mail (fewer items for a person)"]
    if settle.get("run"):
        s = settle["summary"]
        lines.append(f"  run {settle['run']}: {s['cases']} grey messages asked; benign settled {s['benign']['settled']} of {s['benign_cases']}, "
                     f"phishing let through {s['phishing']['lowered']} of {s['phishing_cases']}; fallbacks {s['fallbacks']}; mean {s['seconds']['mean']} s")
    lines.append(f"  answer: {settle.get('answer') or 'not decided'}. {settle.get('why', '')}")
    if report["learned_score"]:
        lines += ["", "LEARNED API SCORE (Phase 27, not used live)"]
        for row in report["learned_score"]:
            lines.append(f"  {row['file']:<28} AUC rules {row['auc_rules']}  learned {row['auc_learned']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mail-run", help="the stored mail run to use (default: the one with the most messages)")
    parser.add_argument("--apply", action="store_true", help="set the routing modes from answers 2 and 3 and log the change")
    args = parser.parse_args(argv)
    report = build(args.mail_run)
    print(text(report))
    print(f"\nsaved {report_path()}")
    if args.apply:
        changes = apply(report) + apply_mail_model(report) + apply_llm_settle(report)
        for change in changes:
            print(f"routing: {change['file']} {change['from']} -> {change['to']} (written to the audit log)")
        if not changes:
            print("routing: nothing to change (every decided answer already matches its routing file)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
