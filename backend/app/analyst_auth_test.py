"""Tests for ANALYST_AUTH: with 'off' the analyst actions need no token, and nothing else does."""
import os
import tempfile
from pathlib import Path

from app.assurance import Client, isolated

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


LINKS = ["https://paypal-secure-login.verify-now.xyz/signin", "https://secure-microsoft365-account.top/login", "https://netflix-billing-update.shop/pay",
         "https://amaz0n-support-center.click/help", "https://dhl-parcel-track.live/track"]
ADMIN = [("/audit/anchor", {}), ("/approvals/expire", {}), ("/ingest/outcome", {}), ("/sandbox/detonate", {}),
         ("/retention/run", {}), ("/retention/rotate", {}), ("/retention/destroy", {})]

with tempfile.TemporaryDirectory() as name, isolated(Path(name)):
    os.environ["EVAL_DIR"] = str(Path(name) / "ev")
    from app.audit import analyst_auth_off, get_store
    from app.main import app
    with Client(app) as api:
        params = {"mode": "baseline_only", "policy_mode": "advisory"}
        for n, link in enumerate(LINKS):
            api.post("/analyze/audited", json={"event_id": f"A-{n}", "payload": {"url": link, "domain_age_days": 3 + n}}, params=params)
        store = get_store()
        waiting = [item["id"] for item in store.list_approvals("pending", "approval", 100)]
        check("the demo events left waiting approvals", len(waiting) >= 4, str(len(waiting)))
        decide = lambda ident, body, **kw: api.post(f"/approvals/{ident}/decide", json=body, **kw)
        trust = lambda: api.get("/dashboard/api/overview").json()["analyst"]["trust"]

        # 1. the default: the token is needed, and the page says nothing about sign-in
        check("by default the switch is on 'token'", not analyst_auth_off() and trust()["auth"] == {"analyst_actions": "token"} and trust()["notes"] == [])
        check("by default an approval without the token is refused", decide(waiting[0], {"decision": "approve", "analyst": "tester"}).status_code == 403)
        check("by default a wrong token is refused too", decide(waiting[0], {"decision": "approve", "analyst": "tester"}, headers={"X-Audit-Token": "x" * 48}).status_code == 403)

        # 2. values that do not say 'off' leave it on (a typo must not open the door)
        for value in ("false", "no", "0", "", "of", "offf", "disabled"):
            os.environ["ANALYST_AUTH"] = value
            check(f"ANALYST_AUTH={value!r} keeps the token required", not analyst_auth_off() and decide(waiting[0], {"decision": "approve", "analyst": "tester"}).status_code == 403)

        # 3. 'off' (any case, with spaces)
        for value in ("off", "OFF", " Off "):
            os.environ["ANALYST_AUTH"] = value
            check(f"ANALYST_AUTH={value!r} switches the token off", analyst_auth_off())
        os.environ["ANALYST_AUTH"] = "off"
        shown = trust()
        check("the overview says sign-in is off, in words, and names the consequence", shown["auth"] == {"analyst_actions": "off"} and len(shown["notes"]) == 1 and "anyone who can open this page can approve" in shown["notes"][0])
        check("the note is not a problem (the status line stays green)", shown["problems"] == [] or all("Sign-in" not in text for text in shown["problems"]))

        bad_id = decide(waiting[0], {"decision": "approve", "analyst": "Bad Name!"})
        no_id = decide(waiting[0], {"decision": "approve"})
        bad_decision = decide(waiting[0], {"decision": "maybe", "analyst": "tester"})
        check("with sign-in off the analyst id is still required and checked", bad_id.status_code == 422 and no_id.status_code == 422, f"{bad_id.status_code} {no_id.status_code}")
        check("with sign-in off an unknown decision is still refused", bad_decision.status_code == 422)
        check("nothing was decided by those refused calls", all(item["status"] == "pending" for item in store.list_approvals(None, "approval", 100) if item["id"] in waiting[:2]))

        done = decide(waiting[0], {"decision": "approve", "analyst": "tester", "note": "no token"})
        body = done.json()
        check("with sign-in off an approval needs no token", done.status_code == 200 and body["approval"]["status"] == "approved", str(done.status_code))
        check("the analyst id and the note are recorded", body["approval"]["decided_by"] == "tester" and body["approval"]["note"] == "no token")
        check("the approval still ran its action", bool(body.get("action")) and body["action"]["status"] in ("executed", "planned", "failed", "pending"))
        again = decide(waiting[0], {"decision": "approve", "analyst": "tester"})
        check("a decided item still cannot be decided again", again.status_code == 409)
        wrong = decide(waiting[1], {"decision": "reject", "analyst": "colleague"}, headers={"X-Audit-Token": "x" * 48})
        check("a wrong token is ignored when sign-in is off (the call does not fail)", wrong.status_code == 200 and wrong.json()["approval"]["status"] == "rejected")

        released = api.post(f"/actions/{body['action']['id']}/release", json={"analyst": "tester", "note": "undo"})
        check("release needs no token when sign-in is off", released.status_code in (200, 409), str(released.status_code))
        check("release of an unknown action is 404, not 403", api.post("/actions/nope/release", json={"analyst": "tester"}).status_code == 404)
        check("retry of an unknown action is 404, not 403", api.post("/actions/nope/retry").status_code == 404)

        ref = next(iter(store.list_approvals("pending", None, 100)), {}).get("record_ref")
        feedback = api.post("/feedback", json={"record_ref": ref, "verdict": "phishing", "analyst": "tester"}) if ref else None
        check("feedback needs no token when sign-in is off", feedback is not None and feedback.status_code == 200, str(getattr(feedback, "status_code", None)))

        # 4. everything administrative still needs the token
        for path, payload in ADMIN:
            check(f"{path} still needs the token with sign-in off", api.post(path, json=payload).status_code == 403)
        check("an administrative call with the token is not refused for the token", api.post("/audit/anchor", json={}, headers={"X-Audit-Token": (Path(name) / "api.token").read_text().strip()}).status_code != 403)

        # 5. and back
        os.environ.pop("ANALYST_AUTH")
        check("without the variable the token is required again", not analyst_auth_off() and decide(waiting[2], {"decision": "approve", "analyst": "tester"}).status_code == 403)
        check("and the note disappears from the overview", trust()["notes"] == [] and trust()["auth"]["analyst_actions"] == "token")

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
