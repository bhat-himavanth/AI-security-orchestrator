"""Phase 21: the dashboard. One page that shows what the system has done and how it is doing, without reading JSON.

    http://localhost:8000/dashboard

The page is a single HTML file (app/web/dashboard.html) with no external script, font or image, so it works offline and sends nothing
anywhere. It reads the API it is served from. This module adds the two read-only summaries the page needs; changes of state (approve,
reject, release) go through the existing endpoints and need the audit token, which you type into the page and which stays in the
page's memory only.

    GET /dashboard                      the page
    GET /dashboard/api/overview         counts and lists built from the audit log, the approval queue and the status of every layer
    GET /dashboard/api/evaluation       stored evaluation runs (Phase 20), the assurance result, and the link-level experiment runs

What is shown is what the audit log already holds, which is pseudonymous: no address, text or link of a message.

Phase 21b adds the rest of what the system holds: the pending items by age and kind, how people decided and how fast, analyst feedback,
mailbox actions, ATT&CK tactics, activity by hour, the mail rules that fired, and the active policy, routing and mail rules (read-only).
"""
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from app import adaptive, ai, attack, experiment, finaleval, policy, privacy, retention, sandbox, textclf
from app.audit import MAX_LIMIT, get_store, load_config as audit_config
from app.intel import store as intel_store, update as intel_update
from app.intel.paths import intel_enabled
from app.security_modules.utils import load_data

router = APIRouter()
PAGE = Path(__file__).parent / "web" / "dashboard.html"
VERDICTS = ["ALLOW", "ALERT", "REVIEW", "QUARANTINE", "BLOCK"]
DEFAULT_SCAN = 3000
log = logging.getLogger("uvicorn.error")


def entries_after(store, kind: str, after: int) -> list[dict]:
    """Every entry of one kind with seq > after, read in pages of at most MAX_LIMIT."""
    found: list[dict] = []
    while True:
        batch = store.entries(kind, None, after, MAX_LIMIT)
        found += batch
        if len(batch) < MAX_LIMIT:
            return found
        after = batch[-1]["seq"]


def recent(kind: str, store, limit: int) -> list[dict]:
    """The newest `limit` entries of one kind, oldest first. Starts near the end of the log (estimated from how common the kind is) and
    reaches further back only if that did not give enough, so a long log is not read from the start."""
    count = store.status()["by_kind"].get(kind, 0)
    head = store.head()["seq"]
    if count <= limit:
        return entries_after(store, kind, 0)
    start = max(0, head - int(limit * head / count * 1.3) - 50)
    while True:
        found = entries_after(store, kind, start)
        if len(found) >= limit or start == 0:
            return found[-limit:]
        start = max(0, start - (head - start))


def count_by(items, key) -> dict:
    result: dict = {}
    for item in items:
        value = key(item)
        if value is not None:
            result[value] = result.get(value, 0) + 1
    return dict(sorted(result.items(), key=lambda pair: -pair[1]))


def top(counter: dict, size: int = 10) -> list[list]:
    return [[name, number] for name, number in list(counter.items())[:size]]


def per_day(rows: list[tuple[str, str]], days: int) -> list[dict]:
    """[(day, label)] -> one row per day of the last `days` days: {day, label: count, ...}. Days with nothing are kept so the chart has no gaps."""
    today = datetime.now(timezone.utc).date()
    table = {(today - timedelta(days=offset)).isoformat(): {} for offset in range(days - 1, -1, -1)}
    for day, label in rows:
        if day in table:
            table[day][label] = table[day].get(label, 0) + 1
    return [{"day": day, **counts} for day, counts in table.items()]


def risk_histogram(values: list[float]) -> list[int]:
    bins = [0] * 10
    for value in values:
        bins[min(int(value * 10), 9)] += 1
    return bins


def hourly(entries: list[dict], hours: int = 48) -> list[dict]:
    """Entries per hour for the last `hours` hours, oldest first, with empty hours kept."""
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    table = {(now - timedelta(hours=offset)).strftime("%Y-%m-%dT%H"): 0 for offset in range(hours - 1, -1, -1)}
    for entry in entries:
        key = entry["ts"][:13]
        if key in table:
            table[key] += 1
    return [{"hour": hour, "n": n} for hour, n in table.items()]


def bucket(value: float | None, edges: list[tuple[str, float]], last: str) -> str | None:
    """The label of the first edge the value is below; `last` if it is above all of them."""
    if value is None:
        return None
    for label, limit in edges:
        if value < limit:
            return label
    return last


def decisions_summary(entries: list[dict], days: int) -> dict:
    exports = [entry["payload"].get("export", {}) for entry in entries]
    signals: dict = {}
    for export in exports:
        for item in export.get("signals", []):
            if item.get("direction") == "risk":
                signals[item["signal"]] = signals.get(item["signal"], 0) + 1
    signals = dict(sorted(signals.items(), key=lambda pair: -pair[1]))
    targets = [export.get("target") or {} for export in exports]
    return {
        "scanned": len(entries),
        "by_final": count_by(exports, lambda e: e.get("final_action")),
        "by_decided_by": count_by(exports, lambda e: e.get("decided_by")),
        "by_route": count_by(exports, lambda e: e.get("route")),
        "by_execution": count_by(exports, lambda e: e.get("execution")),
        "by_policy_mode": count_by(exports, lambda e: e.get("policy_mode")),
        "by_day": per_day([(e.get("day", ""), e.get("final_action", "")) for e in exports], days),
        "risk_histogram": risk_histogram([e["combined_risk"] for e in exports if isinstance(e.get("combined_risk"), (int, float))]),
        "top_signals": top(signals, 12),
        "brands": top(count_by(targets, lambda t: t.get("brand")), 8),
        "techniques": top(count_by(targets, lambda t: t.get("technique")), 8),
        "suffixes": top(count_by(targets, lambda t: t.get("suffix")), 8),
        "age_buckets": count_by(targets, lambda t: t.get("age_bucket")),
    }


def mail_summary(entries: list[dict], days: int) -> dict:
    payloads = [entry["payload"] for entry in entries]
    signals: dict = {}
    for payload in payloads:
        for name in payload.get("signals", []):
            signals[name] = signals.get(name, 0) + 1
    signals = dict(sorted(signals.items(), key=lambda pair: -pair[1]))
    rules: dict = {}
    for payload in payloads:
        for name in payload.get("rules", []):
            rules[name] = rules.get(name, 0) + 1
    rules = dict(sorted(rules.items(), key=lambda pair: -pair[1]))
    return {
        "scanned": len(entries),
        "rules_fired": top(rules, 12),
        "links_found": count_by(payloads, lambda p: str(min(p.get("links_found", 0), 4)) if isinstance(p.get("links_found"), int) else None),
        "by_link_verdict": count_by(payloads, lambda p: p.get("link_verdict")),
        "by_verdict": count_by(payloads, lambda p: p.get("verdict")),
        "by_source": count_by(payloads, lambda p: p.get("source")),
        "by_day": per_day([(entry["ts"][:10], entry["payload"].get("verdict", "")) for entry in entries], days),
        "top_signals": top(signals, 12),
        "raised_by_mail_rules": sum(1 for p in payloads if p.get("source") == "mail"),
        "links_per_message": round(sum(p.get("links_analyzed", 0) for p in payloads) / len(payloads), 2) if payloads else None,
    }


def hours_left(created: str, ttl_hours: int) -> float | None:
    try:
        made = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return None
    return round(ttl_hours - (datetime.now(timezone.utc) - made).total_seconds() / 3600, 1)


TIME_LEFT = [("expired", 0), ("under 6 h", 6), ("6 to 24 h", 24), ("24 to 48 h", 48)]
DECISION_TIME = [("under 1 h", 1), ("1 to 6 h", 6), ("6 to 24 h", 24)]


def parse_time(text: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None
    except ValueError:
        return None


def approvals_summary(store, days: int = 30) -> dict:
    ttl = audit_config()["approvals"]["ttl_hours"]
    everything = store.list_approvals(None, None, MAX_LIMIT)
    pending = [item for item in everything if item["status"] == "pending"]
    for item in pending:
        item["hours_left"] = hours_left(item["created_ts"], ttl)
    decided = [item for item in everything if item["status"] != "pending"]
    waits = []
    for item in decided:
        made, done = parse_time(item["created_ts"]), parse_time(item["decided_ts"])
        if made and done:
            waits.append((done - made).total_seconds() / 3600)
    ages = [ttl - item["hours_left"] for item in pending if item["hours_left"] is not None]
    return {
        "ttl_hours": ttl,
        "by_status": count_by(everything, lambda a: a["status"]),
        "by_queue": count_by(everything, lambda a: a["queue"]),
        "pending": pending[:100],
        "pending_by_proposed": count_by(pending, lambda a: a["proposed_action"]),
        "pending_by_queue": count_by(pending, lambda a: a["queue"]),
        "pending_time_left": {label: sum(1 for item in pending if bucket(item["hours_left"], TIME_LEFT, "over 48 h") == label) for label in [*[b[0] for b in TIME_LEFT], "over 48 h"]},
        "oldest_pending_hours": round(max(ages), 1) if ages else None,
        "decided_by": count_by(decided, lambda a: a["decided_by"]),
        "decision_time": count_by(waits, lambda w: bucket(w, DECISION_TIME, "over 24 h")),
        "decided_per_day": per_day([((item["decided_ts"] or "")[:10], item["status"]) for item in decided], days),
        "recent_decided": decided[-30:][::-1],
        "shown_of": len(everything),
    }


def feedback_summary(entries: list[dict], days: int) -> dict:
    payloads = [entry["payload"] for entry in entries]
    return {
        "total": len(entries),
        "by_verdict": count_by(payloads, lambda p: p.get("verdict")),
        "by_via": count_by(payloads, lambda p: p.get("via")),
        "by_analyst": count_by(payloads, lambda p: p.get("analyst")),
        "by_day": per_day([(entry["ts"][:10], entry["payload"].get("verdict", "")) for entry in entries], days),
        "recent": [{"ts": entry["ts"], "verdict": entry["payload"].get("verdict"), "via": entry["payload"].get("via"), "analyst": entry["payload"].get("analyst"), "target_ref": entry["payload"].get("target_ref")} for entry in entries[-15:]][::-1],
    }


def mailbox_summary(entries: list[dict], days: int) -> dict:
    payloads = [entry["payload"] for entry in entries]
    return {
        "total": len(entries),
        "by_action": count_by(payloads, lambda p: p.get("action")),
        "by_verdict": count_by(payloads, lambda p: p.get("verdict")),
        "by_done": count_by(payloads, lambda p: "done" if p.get("done") else "not done"),
        "by_day": per_day([(entry["ts"][:10], entry["payload"].get("action", "")) for entry in entries], days),
        "recent": [{"ts": entry["ts"], "verdict": entry["payload"].get("verdict"), "action": entry["payload"].get("action"), "done": bool(entry["payload"].get("done"))} for entry in entries[-15:]][::-1],
    }


def attack_summary(entries: list[dict]) -> dict:
    found = attack.summarize_entries(entries)
    return {key: found[key] for key in ("attack_version", "entries", "tagged", "clean", "risk_without_tag", "techniques", "tactics")}


def settings_view() -> dict:
    """The rules that are in force now, read from the data files. Nothing here can be changed from the page."""
    policy_config, routing, mail_rules, correlation = load_data("policy.json"), load_data("routing.json"), load_data("mailrules.json"), load_data("correlation.json")
    return {
        "policy": {"mode": policy_config["mode"], "modes": policy_config["modes"], "rules": [{"id": rule["id"], "why": rule.get("why")} for rule in policy_config["rules"]], "circuit_breaker": policy_config["circuit_breaker"]},
        "routing": {"mode": routing["mode"], "assumed_ai_ms": routing.get("assumed_ai_ms"), "rules": [{"id": rule["id"], "path": rule["path"], "why": rule.get("why")} for rule in routing["rules"]]},
        "mail_rules": [{"id": rule["id"], "action": rule["action"], "needs": rule.get("all") or rule.get("any") or [], "link_at_least": rule.get("link_at_least")} for rule in mail_rules["rules"]],
        "correlation": {"enabled": correlation["enabled"], "rules": [{"id": rule["id"], "risk": rule.get("risk"), "why": rule.get("why")} for rule in correlation["rules"]]},
    }


def safely(call, fallback=None):
    """A layer that cannot be read must not take the whole page down; the page shows it as unavailable."""
    try:
        return call()
    except Exception as error:  # noqa: BLE001
        log.warning("dashboard: %s failed: %s", getattr(call, "__name__", "a call"), type(error).__name__)
        return fallback


def layers() -> dict:
    ai_state = safely(ai.ai_status, {}) or {}
    return {
        "ai": {key: ai_state.get(key) for key in ("model", "reachable", "model_present", "stats", "error")},
        "text": safely(textclf.status, {}),
        "sandbox": safely(sandbox.status, {}),
        "intel": {"enabled": intel_enabled(), "feeds": safely(intel_store.feed_status, {}), "last_update": intel_update.last_result},
        "policy": safely(policy.stats_report, {}),
        "adaptive": safely(adaptive.stats_report, {}),
        "privacy": safely(lambda: {key: value for key, value in privacy.privacy_summary().items() if key in ("profile", "hash", "key", "time_granularity", "stats")}, {}),
        "policy_modes": safely(lambda: policy.policy_summary().get("modes"), None),
        "retention": safely(retention.status, {}),
    }


def overview(days: int = 30, scan: int = DEFAULT_SCAN) -> dict:
    store = get_store()
    status = store.status()
    decisions = recent("decision", store, scan)
    mail = recent("mail_verdict", store, scan)
    feedback = recent("feedback", store, 500)
    mailbox = recent("mailbox_action", store, 500)
    actions = store.list_actions(None, 100)
    kinds = status["by_kind"]
    newest = [entry["ts"] for entry in (decisions[-1:] + mail[-1:])]
    return {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "days": days,
        "audit": {"status": status, "verify": store.verify()},
        "decisions": decisions_summary(decisions, days),
        "mail": mail_summary(mail, days),
        "approvals": approvals_summary(store, days),
        "funnel": [{"step": label, "n": kinds.get(kind, 0)} for label, kind in (("proposed", "approval_requested"), ("joined an open item", "approval_merged"), ("decided by a person", "approval_decided"), ("action executed", "action_executed"), ("action released", "action_released"))],
        "feedback": safely(lambda: feedback_summary(feedback, days), {}),
        "mailbox": safely(lambda: mailbox_summary(mailbox, days), {}),
        "attack": safely(lambda: attack_summary(decisions + mail), {}),
        "activity": {"by_hour": hourly(decisions + mail), "last_decision": decisions[-1]["ts"] if decisions else None, "last_message": mail[-1]["ts"] if mail else None, "newest": max(newest) if newest else None},
        "actions": {"by_status": count_by(actions, lambda a: a["status"]), "by_action": count_by(actions, lambda a: a["action"]), "by_source": count_by(actions, lambda a: a["source"]), "recent": actions[:30]},
        "layers": layers(),
        "settings": safely(settings_view, {}),
        "recent_entries": [{key: entry[key] for key in ("seq", "ts", "kind", "subject", "hash")} for entry in store.entries(None, None, max(0, status["head"]["seq"] - 25), 25)][::-1],
    }


def run_summaries() -> list[dict]:
    folder = finaleval.final_dir()
    found = []
    for path in sorted(folder.glob("*.meta.json")) if folder.exists() else []:
        meta = json.loads(path.read_text(encoding="utf-8"))
        found.append({"name": meta["name"], "created": meta.get("created"), "messages": meta.get("used"), "read": meta.get("read"), "model": (meta.get("model") or {}).get("name"), "feeds": meta.get("feeds")})
    return found


def experiment_summaries(point: str) -> list[dict]:
    folder = experiment.runs_dir()
    rules = experiment.settings()
    found = []
    for path in sorted(folder.glob("*/meta.json")) if folder.exists() else []:
        try:
            meta, rows = experiment.load_run(path.parent.name)
            summary = experiment.summarize_run(meta, rows, point, rules, 0)
        except Exception as error:  # noqa: BLE001
            log.warning("dashboard: run %s unreadable: %s", path.parent.name, type(error).__name__)
            continue
        metrics = summary["metrics"]
        found.append({"run": meta["name"], "config": meta["config"], "events": metrics.get("events"), "recall": metrics.get("recall"), "false_positive_rate": metrics.get("false_positive_rate"),
                      "auc": metrics.get("auc"), "ai_calls": metrics.get("cost", {}).get("ai_calls"), "mean_ms": metrics.get("cost", {}).get("mean_ms"),
                      "stub_ai": bool(meta.get("stub_ai")), "synthetic": bool(meta.get("dataset_synthetic")), "dataset": meta.get("dataset")})
    return found


def evaluation(run: str | None, point: str | None, reps: int) -> dict:
    runs = run_summaries()
    chosen = run or (runs[-1]["name"] if runs else None)
    analysis = None
    if chosen:
        try:
            meta, records = finaleval.load(chosen)
        except (FileNotFoundError, ValueError, KeyError):
            raise HTTPException(status_code=404, detail=f"no evaluation run called '{chosen}'")
        analysis = {"meta": {key: meta.get(key) for key in ("name", "created", "used", "read", "skipped", "feeds", "by_source")}, "text_model": (meta.get("model") or {}).get("name"), **finaleval.analyse(meta, records, point, reps)}
    assurance_file = finaleval.final_dir() / "assurance.json"
    assurance = json.loads(assurance_file.read_text(encoding="utf-8")) if assurance_file.exists() else None
    link_point = "flagged" if point in (None, "review_or_higher") else "blocked"
    return {"runs": runs, "selected": chosen, "analysis": analysis, "assurance": assurance, "experiments": safely(lambda: experiment_summaries(link_point), []), "experiment_point": link_point}


@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def dashboard_page():
    return HTMLResponse(PAGE.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:"})


@router.get("/dashboard/api/overview")
def dashboard_overview(days: int = 30, scan: int = DEFAULT_SCAN):
    return overview(min(max(days, 1), 365), min(max(scan, 1), 20000))


@router.get("/dashboard/api/evaluation")
def dashboard_evaluation(run: str | None = None, point: str | None = None, reps: int = 100):
    try:
        return evaluation(run, point, min(max(reps, 0), 1000))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
