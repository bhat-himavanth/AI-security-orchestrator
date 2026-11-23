"""The final evaluation of both use cases (Phase 28b), from results already stored: nothing is run again here.

    python -m app.finalreport                   build the report from the latest mail run and the API results
    python -m app.finalreport --mail-run NAME   a given mail run (Phase 20: python -m app.finaleval collect NAME ...)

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

The report goes to data/eval/final-report.json and is printed as text. It holds counts, rates and names only.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from app import finaleval
from app.apisec import evaluate
from app.dataset import eval_dir

CUTOFF_NEW = 0.075
MAX_FALSE_ALARM_RISE = 0.002
MIN_RECALL_GAIN = 0.01
MIN_SETTLED_SHARE = 0.25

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


def ai_question() -> dict:
    """Question 2, from the AI checks (aicheck.py)."""
    checks = []
    for file in sorted(evaluate.results_dir().glob("ai-*.json")):
        data = json.loads(file.read_text())
        s = data["summary"]
        checks.append({"file": file.stem, "dataset": data["dataset"], "model": data.get("model"), "cases": s["cases"],
                       "benign": s["benign_cases"], "settled": s["benign"]["settled"], "contained_benign": s["benign"]["contained"],
                       "attacks": s["attack_cases"], "lowered": s["attack"]["lowered"], "fallbacks": s["fallbacks"],
                       "agrees_with_rules": s["agrees_with_rules"], "mean_seconds": s["latency_s"]["mean"]})
    if not checks:
        return {"checks": [], "answer": None, "why": "No AI check stored: run app.apisec.aicheck (Phase 27 guide, part C2)."}
    benign = sum(check["benign"] for check in checks)
    settled = sum(check["settled"] for check in checks)
    lowered = sum(check["lowered"] for check in checks)
    share = settled / benign if benign else 0.0
    keep = share >= MIN_SETTLED_SHARE and lowered == 0
    why = (f"Benign clients settled without a person: {settled} of {benign} ({share:.0%}, needed {MIN_SETTLED_SHARE:.0%}); "
           f"attacks lowered to an alert: {lowered}. Mean time per answer: "
           + ", ".join(f"{check['dataset']} {check['mean_seconds']} s" for check in checks) + ".")
    return {"checks": checks, "settled_share": round(share, 3), "lowered": lowered, "keep": keep,
            "answer": "keep the AI second opinion for API clients" if keep else "switch the AI second opinion for API clients off", "why": why}


def score_part() -> list[dict]:
    rows = []
    for file in sorted(evaluate.results_dir().glob("score-*.json")):
        data = json.loads(file.read_text())
        rows.append({"file": file.stem, "dataset": data["dataset"], "judged": data["judged"], "auc_rules": data["auc"]["rules_risk"],
                     "auc_learned": data["auc"]["learned"], "recall": {m: data[m]["raised"]["recall"] for m in ("rules", "tuned_rules", "learned")}})
    return rows


def latest_mail_run() -> str | None:
    folder = finaleval.final_dir()
    metas = sorted(folder.glob("*.meta.json"), key=lambda path: path.stat().st_mtime) if folder.exists() else []
    return metas[-1].name[: -len(".meta.json")] if metas else None


def mail_part(name: str | None) -> dict | None:
    name = name or latest_mail_run()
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
        "learned_score": score_part(),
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
    if report["learned_score"]:
        lines += ["", "LEARNED API SCORE (Phase 27, not used live)"]
        for row in report["learned_score"]:
            lines.append(f"  {row['file']:<28} AUC rules {row['auc_rules']}  learned {row['auc_learned']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mail-run", help="the stored mail run to use (default: the newest)")
    args = parser.parse_args(argv)
    report = build(args.mail_run)
    print(text(report))
    print(f"\nsaved {report_path()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
