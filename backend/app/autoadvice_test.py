"""Tests for Phase 29: the AI's advice made automatically for every item that enters the analyst's queues.

The model is a stand-in function; nothing here needs Ollama."""
import json
import os
import tempfile
import time
from pathlib import Path

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"

from app import advice, ai, dashboard
from app.ai import AiError
from app.assurance import Client, isolated
from app.audit import get_store

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


calls = []


def model(config, messages, schema):
    calls.append(1)
    return json.dumps({"verdict": "attack", "suggested_action": "REVIEW", "reason": "A brand look-alike on a new domain (e1).",
                       "checks": ["whether the user entered a password"], "confidence": 0.7, "cited_evidence": ["e1"]}), {"prompt_tokens": 300, "output_tokens": 50}


def broken(config, messages, schema):
    calls.append(1)
    return "not json", {}


def unreachable(config, messages, schema):
    calls.append(1)
    raise AiError("unreachable")  # the code ai.ollama_chat raises when Ollama does not answer


CONFIG = {"queues": ["analyst_review", "approval"], "interval_seconds": 1, "per_sweep": 3, "max_per_hour": 60, "retry_failed_after_minutes": 30}
folder = Path(tempfile.mkdtemp(prefix="autoadvice-"))

saved = os.environ.get("AUTO_ADVICE")
os.environ.pop("AUTO_ADVICE", None)
check("automatic advice is off unless AUTO_ADVICE is on (tests and one-off tools never ask the model)", advice.auto_on() is False and advice.start_auto() is False)
os.environ["AUTO_ADVICE"] = "on"
check("AUTO_ADVICE=on turns it on", advice.auto_on() is True)
with isolated(folder / "off"):
    check("an isolated test environment turns it off again", advice.auto_on() is False)
os.environ.pop("AUTO_ADVICE", None) if saved is None else os.environ.__setitem__("AUTO_ADVICE", saved)

with isolated(folder / "sweep"):
    from app.main import app
    with Client(app) as api:
        refs = []
        for number in range(4):
            stored = api.post("/analyze/audited", json={"event_id": f"AA-{number}", "payload": {"url": f"https://paypal-secure-login.aa{number}.xyz/verify", "domain_age_days": 2}},
                              params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
            refs.append(stored["export"]["record_ref"])
            time.sleep(1.05)  # approvals are stamped to the second: one second apart, so "newest first" is visible
        clear = api.post("/analyze/audited", json={"event_id": "AA-clear", "payload": {"url": "https://www.wikipedia.org/", "domain_age_days": 9000}},
                         params={"mode": "baseline_only", "policy_mode": "advisory"}).json()
        clear_ref = clear["export"]["record_ref"]
        check("the clear event is decided by the rules and waits for no one", clear["export"]["final_action"] == "ALLOW")
        waiting = {item["record_ref"] for item in get_store().list_approvals("pending", None, 200)}
        check("the four look-alikes wait for a person", set(refs) <= waiting, f"{len(waiting)} waiting")

        advice._auto["made"].clear()
        calls.clear()
        # "newest" as the queue stamps it: approvals carry a time to the second, so on a busy machine two items can share one
        stamped = {item["record_ref"]: (item["created_ts"], item["id"]) for item in get_store().list_approvals("pending", None, 200)}
        newest_first = sorted(refs, key=lambda ref: stamped[ref], reverse=True)
        first = advice.sweep(client=model, now=1_000_000.0, config=CONFIG)
        check("one pass makes advice for at most per_sweep items, the newest first", first["made"] == 3 and first["refs"] == newest_first[:3] and len(calls) == 3, str(first["refs"]))
        second = advice.sweep(client=model, now=1_000_020.0, config=CONFIG)
        check("the next pass takes the rest", second["refs"] == newest_first[3:])
        third = advice.sweep(client=model, now=1_000_040.0, config=CONFIG)
        check("an item that has advice is not asked again", third["made"] == 0 and len(calls) == 4)
        check("the clear event never gets advice (only what a person must look at)", advice.stored(clear_ref) is None)
        made = advice.stored(refs[0])
        check("automatic advice is stored like asked advice, by 'auto'", made["status"] == "ok" and made["asked_by"] == "auto" and made["reason"].startswith("A brand"))
        overview = api.get("/dashboard/api/overview").json()
        items = {item["record_ref"]: item for item in overview["analyst"]["queue"]}
        check("the console items carry it without anyone clicking", all(items[ref]["advice"] and items[ref]["advice"]["asked_by"] == "auto" for ref in refs if ref in items)
              and any(ref in items for ref in refs))
        check("and they still wait with the same proposal", all(items[ref]["status"] == "pending" for ref in refs if ref in items))

        newer = api.post("/analyze/audited", json={"event_id": "AA-new", "payload": {"url": "https://paypal-secure-login.aanew.xyz/verify", "domain_age_days": 2}},
                         params={"mode": "baseline_only", "policy_mode": "advisory"}).json()["export"]["record_ref"]
        tight = {**CONFIG, "max_per_hour": 4}
        check("the hourly budget is kept: 4 made this hour, the new item waits", advice.sweep(client=model, now=1_000_060.0, config=tight)["made"] == 0
              and advice.stored(newer) is None)
        later = advice.sweep(client=model, now=1_003_700.0, config=tight)
        check("an hour later there is room again", later["refs"] == [newer])

        broken_ref = api.post("/analyze/audited", json={"event_id": "AA-broken", "payload": {"url": "https://paypal-secure-login.aabad.xyz/verify", "domain_age_days": 2}},
                              params={"mode": "baseline_only", "policy_mode": "advisory"}).json()["export"]["record_ref"]
        calls.clear()
        failed = advice.sweep(client=broken, now=1_003_800.0, config=CONFIG)
        check("a broken answer is stored as failed", failed["failed_refs"] == [broken_ref] and advice.stored(broken_ref)["status"] == "failed")
        check("a failed item is not asked again at once", advice.sweep(client=model, now=time.time() + 60, config=CONFIG)["made"] == 0)
        retried = advice.sweep(client=model, now=time.time() + 31 * 60, config=CONFIG)
        check("after retry_failed_after_minutes it is asked again", retried["refs"] == [broken_ref] and advice.stored(broken_ref)["status"] == "ok")

        for number in range(3):
            api.post("/analyze/audited", json={"event_id": f"AA-down-{number}", "payload": {"url": f"https://paypal-secure-login.aadown{number}.xyz/verify", "domain_age_days": 2}},
                     params={"mode": "baseline_only", "policy_mode": "advisory"})
        calls.clear()
        down = advice.sweep(client=unreachable, now=time.time() + 2 * 3600, config=CONFIG)
        check("an unreachable model stops the pass after one try", len(calls) == 1 and down["failed"] == 1)
        check("the log still verifies", api.get("/audit/verify").json()["ok"] is True)

        status = api.get("/ai/advice").json()
        check("GET /ai/advice says whether it is automatic, its budget and the last pass", status["automatic"] is False and status["max_per_hour"] == advice.settings()["auto"]["max_per_hour"]
              and status["last_sweep"] is not None)

with isolated(folder / "thread"):
    from app.main import app
    original_chat, original_settings = ai.ollama_chat, advice.settings
    advice._auto["made"].clear()
    ai.ollama_chat = model
    advice.settings = lambda: {"auto": {**CONFIG, "interval_seconds": 0.2}}
    os.environ["AUTO_ADVICE"] = "on"  # set before the application starts: its startup begins the sweep
    try:
        with Client(app) as api:
            check("the application's startup began the background sweep", api.get("/ai/advice").json()["running"] is True)
            ref = api.post("/analyze/audited", json={"event_id": "AA-T", "payload": {"url": "https://paypal-secure-login.aathread.xyz/verify", "domain_age_days": 2}},
                           params={"mode": "baseline_only", "policy_mode": "advisory"}).json()["export"]["record_ref"]
            deadline = time.time() + 10
            while time.time() < deadline and advice.stored(ref) is None:
                time.sleep(0.1)
            check("a new waiting item gets its advice by itself, with no click", advice.stored(ref) is not None and advice.stored(ref)["asked_by"] == "auto")
    finally:
        advice.stop_auto()
        os.environ.pop("AUTO_ADVICE", None)
        ai.ollama_chat, advice.settings = original_chat, original_settings
    check("stop ends the sweep", advice.auto_status()["running"] is False)

page = dashboard.PAGE.read_text(encoding="utf-8")
check("the console says when the advice was made automatically", 'a.asked_by === "auto" ? "made automatically"' in page)
compose = (Path(__file__).resolve().parents[2] / "docker-compose.override.yml")
check("the compose override turns it on for the running service", (not compose.exists()) or "AUTO_ADVICE=${AUTO_ADVICE:-on}" in compose.read_text())

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
