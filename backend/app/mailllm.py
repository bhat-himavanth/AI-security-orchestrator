"""Question 5 (Phase 29c): may the local LLM settle grey mail?

    python -m app.mailllm RUN            RUN: a stored mail run (python -m app.finaleval runs), not one the text model trained on;
                                         several runs joined with '+' are asked as one (a message in more than one is asked once)

A grey message is one the rules sent to a person (REVIEW). On real mail most of these are raised by the message itself
(its wording, its sender, its attachments), not by its links, so the LLM is shown the whole message as the system sees
it: the message signals, the text model's score, how many links and the strongest action the rules gave one. These are
fixed names and numbers only: no address, link, subject or text. It answers with the advice prompt of Phase 28c
(verdict, suggested action, reason, checks), with the same checks on the answer.

A message is settled when the LLM says benign and ALERT: record it, no person needed. A fixed random sample of grey
phishing and grey benign messages is asked. The rule, written before the run (data/llmsettle.json): the LLM may settle
grey mail only if it settled at least a quarter of the grey benign messages and let no grey phishing message through.
Then /ingest/email asks it about every REVIEW message and lowers the settled ones to ALERT, saying so in the answer and in
the audit log. Otherwise a REVIEW message stays with a person and the LLM only advises.
"""
import argparse
import json
import random
import statistics
import sys
from datetime import datetime, timezone

from app import advice, ai
from app import dataset as datasets
from app.mailmodel import MailModelError, load_runs, message_signals, record_signals, rule_verdicts
from app.security_modules.utils import load_data

LEVELS = ["ALLOW", "ALERT", "REVIEW", "QUARANTINE", "BLOCK"]


class MailLlmError(Exception):
    pass


def settings() -> dict:
    return load_data("llmsettle.json")


def message_view(link_actions: list[str], signals, text: dict | None) -> tuple[dict, dict[str, str]]:
    """What the LLM sees of one message: known signal names, the text score, the links in numbers."""
    known = set(message_signals())
    ids, shown = {}, []
    for name in sorted(set(signals) & known):
        short = f"e{len(ids) + 1}"
        ids[short] = name
        shown.append({"id": short, "signal": name, "direction": "risk", "severity": None, "confidence": None})
    strongest = max((LEVELS.index(action) for action in link_actions if action in LEVELS), default=None)
    scored = bool(text and text.get("scored") and isinstance(text.get("score"), (int, float)))
    view = {
        "kind": "mail message", "decision_waiting": "REVIEW", "decided_by": "mail rules", "combined_risk": None, "data_uncertainty": None,
        "rules_fired": [], "correlations": [], "signals": shown,
        "text_model": {"scored": scored, "phishing_score": round(float(text["score"]), 3) if scored else None},
        "links": {"count": len(link_actions), "strongest_rules_action": LEVELS[strongest] if strongest is not None else None},
    }
    return view, ids


def settles(answer: dict) -> bool:
    return answer.get("status") == "ok" and answer.get("verdict") == "benign" and answer.get("suggested_action") == "ALERT"


def grey_messages(meta: dict, records: list[dict]) -> list[dict]:
    return [record for record, verdict in zip(records, rule_verdicts(meta, records)) if verdict == "REVIEW"]


def sample(grey: list[dict], config: dict) -> list[dict]:
    """A fixed random sample per label: the same messages every run."""
    chosen = []
    for label in ("phishing", "benign"):
        pool = sorted((record for record in grey if record["label"] == label), key=lambda record: record["digest"])
        chosen += random.Random(config["cases"]["seed"]).sample(pool, min(config["cases"][label], len(pool)))
    return chosen


def judge(cases: list[dict]) -> dict:
    benign = [case for case in cases if not case["phishing"]]
    phishing = [case for case in cases if case["phishing"]]
    times = [case["seconds"] for case in cases]
    return {
        "cases": len(cases), "benign_cases": len(benign), "phishing_cases": len(phishing),
        "benign": {"settled": sum(case["settled"] for case in benign), "to_person": sum(not case["settled"] for case in benign)},
        "phishing": {"lowered": sum(case["settled"] for case in phishing), "kept": sum(not case["settled"] for case in phishing)},
        "fallbacks": sum(case["status"] != "ok" for case in cases),
        "seconds": {"mean": round(statistics.mean(times), 1) if times else None, "max": max(times) if times else None},
    }


def gate(summary: dict, config: dict) -> dict:
    rule = config["gate"]
    if summary["benign_cases"] < rule["min_benign_cases"]:
        return {"settle": None, "why": f"only {summary['benign_cases']} grey benign messages (need {rule['min_benign_cases']}): not decided"}
    share = summary["benign"]["settled"] / summary["benign_cases"]
    lowered = summary["phishing"]["lowered"]
    return {"settle": share >= rule["min_settled_share"] and lowered <= rule["max_lowered"], "settled_share": round(share, 3),
            "why": (f"grey benign settled {summary['benign']['settled']} of {summary['benign_cases']} ({share:.0%}, needed {rule['min_settled_share']:.0%}); "
                    f"grey phishing let through {lowered} of {summary['phishing_cases']} (allowed {rule['max_lowered']})")}


def run(name: str, client=None, say=print) -> dict:
    config = settings()
    meta, records, verdicts = load_runs(name)
    if not meta.get("model"):
        raise MailLlmError(f"run '{name}' was collected without a text model: the LLM would miss the text score")
    grey = [record for record, verdict in zip(records, verdicts) if verdict == "REVIEW"]
    chosen = sample(grey, config)
    say(f"{name}: {len(grey)} grey messages (REVIEW by the rules; {sum(r['label'] == 'phishing' for r in grey)} phishing); asking the LLM about "
        f"{sum(r['label'] == 'phishing' for r in chosen)} phishing + {sum(r['label'] == 'benign' for r in chosen)} benign")
    cases = []
    for number, record in enumerate(chosen, start=1):
        view, ids = message_view(record["link_actions"], record_signals(record), record.get("text"))
        answer = advice.ask_view(view, ids, client)
        case = {"phishing": record["label"] == "phishing", "source": record["source"], "status": answer["status"],
                "verdict": answer.get("verdict"), "suggested_action": answer.get("suggested_action"), "failures": answer["failures"],
                "seconds": round(answer["latency_ms"] / 1000, 1), "settled": settles(answer)}
        cases.append(case)
        say(f"  {number}/{len(chosen)}  {record['label']:<8} {record['source'][:20]:<20} LLM {case['verdict'] or 'no answer':<8} {case['suggested_action'] or '-':<10} "
            f"{'settled' if case['settled'] else 'to a person'}  {case['seconds']} s")
    summary = judge(cases)
    result = {"run": name, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "model": ai.settings()["model"],
              "prompt_version": advice.PROMPT_VERSION, "grey": {"messages": len(grey), "phishing": sum(r["label"] == "phishing" for r in grey)},
              "summary": summary, "cases": cases}
    result["gate"] = gate(summary, config)
    path = datasets.eval_dir() / f"mailllm-{name.replace('+', '-and-')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    s = summary
    say(f"  grey benign: settled {s['benign']['settled']}, to a person {s['benign']['to_person']}; grey phishing: let through {s['phishing']['lowered']}, "
        f"kept {s['phishing']['kept']}; no usable answer {s['fallbacks']}; mean {s['seconds']['mean']} s per message")
    decided = result["gate"]["settle"]
    say(f"  may the LLM settle grey mail? {'YES' if decided else 'NO' if decided is False else 'NOT DECIDED'}: {result['gate']['why']}")
    say(f"  saved {path}")
    return result


def live_settle(results: list[dict], signals, text: dict | None, verdict: str, client=None) -> dict | None:
    """For /ingest/email: when question 5 passed, ask the LLM about a REVIEW message; settled ones become ALERT."""
    if verdict != "REVIEW" or settings().get("llm_may_settle") is not True:
        return None
    view, ids = message_view([item["recommended_action"] for item in results], signals, text)
    answer = advice.ask_view(view, ids, client)
    return {"settled": settles(answer), "verdict": answer.get("verdict"), "suggested_action": answer.get("suggested_action"),
            "reason": answer.get("reason"), "status": answer["status"], "seconds": round(answer["latency_ms"] / 1000, 1)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run")
    args = parser.parse_args(argv)
    try:
        run(args.run)
    except (MailLlmError, MailModelError, FileNotFoundError) as error:
        print(f"error: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
