"""Tests for the dashboard: the summaries are right, they are read-only and pseudonymous, and the page is self-contained."""
import json
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import dashboard, finaleval
from app.assurance import Client, isolated

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


# ---------- the pure helpers ----------
check("per_day keeps empty days", [row["day"] for row in dashboard.per_day([], 3)] == [(datetime.now(timezone.utc).date() - timedelta(days=n)).isoformat() for n in (2, 1, 0)])
today = datetime.now(timezone.utc).date().isoformat()
rows = dashboard.per_day([(today, "BLOCK"), (today, "BLOCK"), (today, "ALLOW"), ("1999-01-01", "ALLOW")], 5)
check("per_day counts by label and drops days outside the period", rows[-1] == {"day": today, "BLOCK": 2, "ALLOW": 1} and len(rows) == 5)
check("risk_histogram: 1.0 falls in the last bin, 0 in the first", dashboard.risk_histogram([0, 0.05, 0.1, 0.99, 1.0]) == [2, 1, 0, 0, 0, 0, 0, 0, 0, 2])
check("hours_left counts down from the creation time", abs(dashboard.hours_left((datetime.now(timezone.utc) - timedelta(hours=10)).isoformat(), 72) - 62) < 0.2)
check("hours_left is negative once expired", dashboard.hours_left((datetime.now(timezone.utc) - timedelta(hours=80)).isoformat(), 72) < 0)
check("hours_left on a bad date is None", dashboard.hours_left("not a date", 72) is None)
check("count_by skips missing values and sorts by size", list(dashboard.count_by([{"a": "x"}, {"a": "y"}, {"a": "y"}, {}], lambda i: i.get("a")).items()) == [("y", 2), ("x", 1)])
check("safely returns the fallback", dashboard.safely(lambda: 1 / 0, "fb") == "fb")


class FakeStore:
    """A log of 5000 entries, alternating two kinds, with the same paging rule as the real store."""
    def __init__(self):
        self.rows = [{"seq": n, "kind": "decision" if n % 2 else "other", "ts": "2026-01-01T00:00:00Z", "payload": {}} for n in range(1, 5001)]
        self.calls = 0

    def entries(self, kind, subject, after, limit):
        self.calls += 1
        assert limit <= dashboard.MAX_LIMIT
        return [r for r in self.rows if r["seq"] > after and (kind is None or r["kind"] == kind)][:limit]

    def status(self):
        return {"by_kind": {"decision": 2500, "other": 2500}}

    def head(self):
        return {"seq": 5000}


fake = FakeStore()
check("entries_after pages past the limit", len(dashboard.entries_after(fake, "decision", 0)) == 2500 and fake.calls >= 13)
newest = dashboard.recent("decision", fake, 30)
check("recent returns the newest N, oldest first", len(newest) == 30 and newest[-1]["seq"] == 4999 and newest == sorted(newest, key=lambda r: r["seq"]))
fake.calls = 0
dashboard.recent("decision", fake, 30)
check("recent does not read the log from the start", fake.calls <= 2, f"{fake.calls} reads")
check("recent returns everything when the log is short", len(dashboard.recent("decision", fake, 3000)) == 2500)

# ---------- through the real application ----------
CANARY = "canary-zq81x"
ADDRESS = f"victim.{CANARY}@example.org"
EML = f"""From: Support <support@paypa1-{CANARY}.xyz>
To: {ADDRESS}
Subject: Verify your account now {CANARY}
Message-ID: <{CANARY}@mail.example>
Content-Type: text/plain

Dear customer, your password has expired. Sign in at https://paypa1-{CANARY}.xyz/login/verify to keep access.
"""
LINK = f"https://paypal-secure-login.{CANARY}.xyz/signin"

with tempfile.TemporaryDirectory() as name, isolated(Path(name)):
    import os
    os.environ["EVAL_DIR"] = str(Path(name) / "ev")
    from app.main import app
    with Client(app) as api:
        token = (Path(name) / "api.token").read_text().strip()
        auth = {"X-Audit-Token": token}
        page = api.get("/dashboard")
        check("page is served as html", page.status_code == 200 and "<title>" in page.text and "AI Security Orchestrator" in page.text)
        served = dashboard.dashboard_page()
        csp = served.headers.get("content-security-policy", "")
        check("page is not cached", served.headers.get("cache-control") == "no-store")
        check("page carries a policy that allows no outside connection", "default-src 'none'" in csp and "connect-src 'self'" in csp and "http" not in csp)
        empty = api.get("/dashboard/api/overview").json()
        check("overview on an empty log", empty["decisions"]["scanned"] == 0 and empty["mail"]["scanned"] == 0 and empty["approvals"]["pending"] == [] and empty["audit"]["verify"]["ok"])
        check("empty overview has no division error in mail", empty["mail"]["links_per_message"] is None)

        for mode in ("advisory", "semi_auto", "auto"):
            for n in range(2):
                api.post("/analyze/audited", json={"event_id": f"T-{mode}-{n}", "payload": {"url": LINK.replace("signin", f"signin{n}"), "domain_age_days": 3}}, params={"mode": "baseline_only", "policy_mode": mode})
        api.post("/analyze/audited", json={"event_id": "T-benign", "payload": {"url": "https://www.wikipedia.org/", "domain_age_days": 9000}}, params={"mode": "baseline_only", "policy_mode": "auto"})
        mail = api.post("/ingest/email", json={"raw": EML}, params={"mode": "baseline_only", "policy_mode": "advisory"})
        check("seed mail accepted", mail.status_code == 200, str(mail.status_code))

        before = api.get("/audit/status").json()["entries"]
        data = api.get("/dashboard/api/overview", params={"days": 7}).json()
        after = api.get("/audit/status").json()["entries"]
        check("overview is read-only", before == after)
        status = data["audit"]["status"]
        check("decisions scanned equals decisions logged", data["decisions"]["scanned"] == status["by_kind"]["decision"] == 8,  # 7 sent as links + 1 link inside the message
               str(data["decisions"]["scanned"]))
        check("mail scanned equals mail verdicts logged", data["mail"]["scanned"] == status["by_kind"]["mail_verdict"] == 1)
        check("final actions add up to the decisions", sum(data["decisions"]["by_final"].values()) == 8)
        check("by_day has one row per day and adds up", len(data["decisions"]["by_day"]) == 7 and sum(sum(v for k, v in r.items() if k != "day") for r in data["decisions"]["by_day"]) == 8)
        check("histogram adds up", sum(data["decisions"]["risk_histogram"]) == 8)
        check("messages per day add up", len(data["mail"]["by_day"]) == 7 and sum(sum(v for k, v in r.items() if k != "day") for r in data["mail"]["by_day"]) == 1)
        check("risk signals are counted", any(name == "brand.impersonation" for name, _ in data["decisions"]["top_signals"]), str(data["decisions"]["top_signals"][:3]))

        listed = api.get("/approvals", params={"status": "pending", "limit": 200}).json()
        items = listed if isinstance(listed, list) else listed.get("items", listed.get("approvals", []))
        check("pending approvals match the approval endpoint", len(data["approvals"]["pending"]) == len(items) > 0, f"{len(data['approvals']['pending'])} vs {len(items)}")
        check("each pending item has hours left close to the ttl", all(0 < p["hours_left"] <= data["approvals"]["ttl_hours"] for p in data["approvals"]["pending"]))

        proposal = next(p for p in data["approvals"]["pending"] if p["queue"] == "approval")
        decided = api.post(f"/approvals/{proposal['id']}/decide", json={"decision": "approve", "analyst": "tester"}, headers=auth)
        check("a decision from the page's endpoint works with the token", decided.status_code == 200, decided.text[:120])
        data = api.get("/dashboard/api/overview").json()
        check("decided item leaves the pending list and appears in the history", all(p["id"] != proposal["id"] for p in data["approvals"]["pending"]) and data["approvals"]["recent_decided"][0]["id"] == proposal["id"])
        check("action executed is counted", data["actions"]["by_status"].get("executed", 0) >= 1 and any(a["id"] for a in data["actions"]["recent"]))
        check("decide without the token is refused", api.post(f"/approvals/{proposal['id']}/decide", json={"decision": "reject", "analyst": "x"}).status_code == 403)

        everything = json.dumps(data)
        for secret, label in ((CANARY, "canary"), (ADDRESS, "address"), ("paypal-secure-login", "link host"), ("Verify your account", "subject"), ("password has expired", "body")):
            check(f"overview never contains the {label}", secret not in everything)
        check("overview contains no @ sign", "@" not in everything)
        recent = data["recent_entries"]
        check("recent entries hold only seq, ts, kind, subject, hash", all(set(e) == {"seq", "ts", "kind", "subject", "hash"} for e in recent) and recent[0]["seq"] > recent[-1]["seq"])
        check("layers are all present", set(data["layers"]) >= {"ai", "text", "sandbox", "intel", "policy", "adaptive", "privacy"})
        check("privacy block does not carry key material", "secret" not in json.dumps(data["layers"]["privacy"]).lower() and "key_id" in json.dumps(data["layers"]["privacy"]))
        check("days and scan are limited", api.get("/dashboard/api/overview", params={"days": 100000}).json()["days"] == 365)

        ev = api.get("/dashboard/api/evaluation").json()
        check("evaluation with nothing stored", ev["runs"] == [] and ev["analysis"] is None and ev["assurance"] is None and ev["selected"] is None)
        check("unknown run is a 404 with a detail", api.get("/dashboard/api/evaluation", params={"run": "nope"}).status_code == 404)
        folder = Path(name) / "ev" / "final"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "assurance.json").write_text(json.dumps({"created": "x", "checks": [], "passed": 0, "failed": 0, "facts": {}}))
        check("stored assurance result is returned", api.get("/dashboard/api/evaluation").json()["assurance"]["passed"] == 0)

        src = Path(name) / "src"
        (src / "p").mkdir(parents=True)
        (src / "b").mkdir()
        (src / "p" / "1.eml").write_text(EML)
        (src / "b" / "1.eml").write_text("From: a@example.org\nTo: b@example.org\nSubject: lunch\nMessage-ID: <1@x>\n\nSee you at noon.\n")
        finaleval.collect("t1", [f"folder:{src / 'p'}?label=phishing&source=ph", f"folder:{src / 'b'}?label=benign&source=be"], None, False, say=lambda *a: None)
        ev = api.get("/dashboard/api/evaluation").json()
        check("a stored run is listed and analysed", ev["selected"] == "t1" and ev["analysis"]["meta"]["used"] == 2 and "full" in ev["analysis"]["configs"], str(ev["runs"]))
        check("evaluation holds no address or text", CANARY not in json.dumps(ev) and "@" not in json.dumps(ev))
        check("operating point can be chosen", api.get("/dashboard/api/evaluation", params={"point": "quarantine_or_higher"}).json()["analysis"]["point"] == "quarantine_or_higher")
        check("bad operating point is a 400", api.get("/dashboard/api/evaluation", params={"point": "nonsense"}).status_code == 400)

# ---------- the page itself ----------
html = dashboard.PAGE.read_text(encoding="utf-8")
script = re.search(r"<script>(.*)</script>", html, re.S).group(1)
check("page loads no external resource", not re.search(r"(src|href)\s*=\s*[\"']?(https?:)?//", html) and "@import" not in html and "url(http" not in html)
check("page has no external script tag", "<script src" not in html and "<link" not in html)
check("page never writes HTML from data", "innerHTML" not in script and "outerHTML" not in script and "insertAdjacentHTML" not in script and "document.write" not in script and "eval(" not in script)
check("token is not stored", not re.search(r"localStorage|sessionStorage|document\.cookie|indexedDB", script))
check("token goes only in the header of same-origin calls", script.count("X-Audit-Token") == 1 and not re.search(r"fetch\(\s*[\"'`]https?:", script) and "XMLHttpRequest" not in script and "WebSocket" not in script and "sendBeacon" not in script)
check("page checks the analyst id the way the API does", "^[a-z0-9_.\\-]{1,32}$" in html)
check("page covers every view", all(f'id="tab-{t}"' in html for t in ("overview", "approvals", "actions", "mail", "system", "audit", "evaluation", "tryit")))
check("page has a dark theme and a phone layout", "prefers-color-scheme: dark" in html and "viewport" in html)
print("FAILED:" if failures else "all passed", failures)
print(f"Passed: {passed}   Failed: {len(failures)}")
sys.exit(1 if failures else 0)
