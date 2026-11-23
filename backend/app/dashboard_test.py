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
now_hour = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H")
hours = dashboard.hourly([{"ts": now_hour + ":10:00Z"}, {"ts": now_hour + ":50:00Z"}, {"ts": "1999-01-01T00:00:00Z"}], 48)
check("hourly keeps 48 hours, counts the current one, drops older entries", len(hours) == 48 and hours[-1] == {"hour": now_hour, "n": 2} and sum(h["n"] for h in hours) == 2)
check("bucket picks the first edge the value is below", dashboard.bucket(5, dashboard.TIME_LEFT, "over 48 h") == "under 6 h" and dashboard.bucket(-1, dashboard.TIME_LEFT, "x") == "expired" and dashboard.bucket(60, dashboard.TIME_LEFT, "over 48 h") == "over 48 h" and dashboard.bucket(None, dashboard.TIME_LEFT, "x") is None)
class FakeApprovals:
    """Approvals with known ages: one waiting for 2 h, one waiting for 70 h, one decided after 5 h, one after 30 min."""
    def __init__(self):
        now = datetime.now(timezone.utc)
        stamp = lambda hours: (now - timedelta(hours=hours)).isoformat()
        row = lambda ident, made, status, done=None: {"id": ident, "created_ts": stamp(made), "decided_ts": stamp(done) if done is not None else None, "status": status, "queue": "approval", "proposed_action": "QUARANTINE", "decided_by": "x" if done is not None else None}
        self.rows = [row("a", 2, "pending"), row("b", 70, "pending"), row("c", 6, "approved", 1), row("d", 1, "rejected", 0.5)]

    def list_approvals(self, status, queue, limit):
        return [dict(r) for r in self.rows]


appr = dashboard.approvals_summary(FakeApprovals(), 7)
check("pending are bucketed by time left (70 h waiting of 72 is under 6 h left)", appr["pending_time_left"] == {"expired": 0, "under 6 h": 1, "6 to 24 h": 0, "24 to 48 h": 0, "over 48 h": 1}, str(appr["pending_time_left"]))
check("decision time is the wait from proposal to decision", appr["decision_time"] == {"1 to 6 h": 1, "under 1 h": 1}, str(appr["decision_time"]))
check("oldest pending is the longest wait", abs(appr["oldest_pending_hours"] - 70) < 0.2)
check("mail_summary caps links at four", dashboard.mail_summary([{"ts": "2026-01-01T00:00:00Z", "payload": {"links_found": 9, "verdict": "ALLOW"}}], 3)["links_found"] == {"4": 1})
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

# ---------- the analyst view: pure parts ----------
def export_entry(ref, signals, **more):
    target = more.pop("target", {"kind": "domain", "ref": "dm_" + "a" * 16, "suffix": "xyz", "age_bucket": "lt_7d", "has_userinfo": False, "brand": "paypal", "technique": "brand_name_in_unrelated_domain"})
    export = {"record_ref": ref, "combined_risk": 0.91, "data_uncertainty": 0.2, "recommended_action": "QUARANTINE", "decided_by": "baseline_rules", "route": "mode_baseline_only",
              "signals": signals, "correlations": more.pop("correlations", []), "target": target, **more}
    return {"seq": 1, "ts": "2026-01-01T00:00:00Z", "kind": "decision", "subject": ref, "hash": "h", "payload": {"export": export}}


sig = lambda name, direction, severity, confidence=0.9: {"signal": name, "direction": direction, "severity": severity, "confidence": confidence}
check("no record gives no evidence", dashboard.evidence_of(None) is None)
risky = [sig("domain.age_recent", "risk", "HIGH", 0.8), sig("url.credential_words", "risk", "MEDIUM"), sig("brand.impersonation", "risk", "HIGH", 0.95), sig("domain.suspicious_tld", "risk", "MEDIUM", 0.4),
         sig("url.many_hyphens", "risk", "LOW"), sig("rep.known_safe", "benign", "LOW"), sig("rep.popular", "benign", "LOW"), sig("rep.unknown", "benign", "LOW"), sig("rep.gap", "gap", "LOW"), sig("tld.neutral", "neutral", "INFO")]
ev = dashboard.evidence_of(export_entry("ev_1", risky, correlations=["a", "b", "c", "d"]))
check("evidence lists the strongest risk signals first: severity, then confidence", [x["signal"] for x in ev["signals"]] == ["brand.impersonation", "domain.age_recent", "url.credential_words", "domain.suspicious_tld"], str(ev["signals"]))
check("evidence shows how many risk signals were left out", ev["more_signals"] == 1 and len(ev["signals"]) == dashboard.SIGNALS_SHOWN)
check("evidence names at most two signals that argue against, and none of the gaps", ev["against"] == ["rep.known_safe", "rep.popular"])
check("evidence caps the correlations at three", ev["correlations"] == ["a", "b", "c"])
check("evidence carries the brand, technique, ending and age class", (ev["brand"], ev["technique"], ev["suffix"], ev["age"], ev["userinfo"]) == ("paypal", "brand_name_in_unrelated_domain", "xyz", "lt_7d", False))
check("evidence carries the risk numbers and who decided", (ev["risk"], ev["uncertainty"], ev["recommended"], ev["decided_by"], ev["route"]) == (0.91, 0.2, "QUARANTINE", "baseline_rules", "mode_baseline_only"))
check("evidence carries at most three ATT&CK techniques", 1 <= len(ev["attack"]) <= 3 and all(set(t) == {"id", "name", "status"} for t in ev["attack"]), str(ev["attack"]))
pair = [sig("brand.impersonation", "risk", "HIGH"), sig("domain.age_recent", "risk", "HIGH")]
expected = dashboard.attack.tag(["brand.impersonation", "domain.age_recent"], [], severities={"brand.impersonation": "HIGH", "domain.age_recent": "HIGH"})["tags"][:3]
check("evidence takes its ATT&CK techniques from the same tagging as the ATT&CK view", [(x["id"], x["name"], x["status"]) for x in dashboard.evidence_of(export_entry("ev_3", pair))["attack"]] == [(x["technique"], x["name"], x["status"]) for x in expected] and expected)
every = list(json.load(open(dashboard.attack.ATTACK_FILE if hasattr(dashboard.attack, "ATTACK_FILE") else "app/data/attack.json"))["signals"])
many = dashboard.evidence_of(export_entry("ev_4", [sig(name, "risk", "HIGH") for name in every]))
check("a record that matches many techniques shows the first three, in the tagging order", len(many["attack"]) == 3 and [x["id"] for x in many["attack"]] == [x["technique"] for x in dashboard.attack.tag(every, [], severities={n: "HIGH" for n in every})["tags"][:3]], str(many["attack"]))
real_tag = dashboard.attack.tag_entry
for failure in (KeyError, TypeError, ValueError):
    def broken(entry, found=None, failure=failure):
        raise failure("damaged record")
    dashboard.attack.tag_entry = broken
    try:
        damaged = dashboard.evidence_of(export_entry("ev_5", pair))
    finally:
        dashboard.attack.tag_entry = real_tag
    check(f"a record the tagging cannot read ({failure.__name__}) still gives evidence, without techniques", damaged["attack"] == [] and len(damaged["signals"]) == 2)
bare = dashboard.evidence_of(export_entry("ev_2", [], target={"kind": "unknown", "ref": None, "suffix": None, "age_bucket": "unknown", "has_userinfo": True, "brand": None, "technique": None}))
check("evidence of a record with no signals and no target is still built", bare["signals"] == [] and bare["more_signals"] == 0 and bare["brand"] is None and bare["userinfo"] is True and bare["attack"] == [])
check("an entry without an export gives empty evidence, not a crash", dashboard.evidence_of({"seq": 1, "kind": "decision", "payload": {}})["signals"] == [])


class RecordStore:
    """Records keyed by event reference, counting how often the log is read."""
    def __init__(self, refs):
        self.records = {ref: export_entry(ref, [sig("brand.impersonation", "risk", "HIGH")]) for ref in refs}
        self.reads = []

    def entries(self, kind, subject, after, limit):
        self.reads.append((kind, subject, after, limit))
        return [self.records[subject]] if subject in self.records else []


def waiting(ident, hours, ref=None, queue="approval"):
    return {"id": ident, "record_ref": ref or "ev_" + ident, "created_ts": "2026-01-01T00:00:00Z", "queue": queue, "proposed_action": "QUARANTINE", "hours_left": hours, "merged_events": 0, "status": "pending"}


rs = RecordStore(["ev_a", "ev_b", "ev_c"])
rows = dashboard.queue_view(rs, [waiting("b", 40), waiting("n", None), waiting("a", 5), waiting("c", 5.0, ref="ev_gone"), waiting("d", -2)])
check("the queue puts the items that expire first on top, unknown time last", [r["id"] for r in rows] == ["d", "a", "c", "b", "n"], str([r["id"] for r in rows]))
check("each queue item keeps its fields and gains its evidence", rows[1]["evidence"]["brand"] == "paypal" and rows[1]["queue"] == "approval" and rows[1]["evidence_read"] is True)
check("an item whose record is gone has no evidence and says it was looked for", rows[2]["evidence"] is None and rows[2]["evidence_read"] is True)
check("evidence is read as one log entry per item, by its subject", all(read[0] == "decision" and read[2] == 0 and read[3] == 1 for read in rs.reads) and len(rs.reads) == 5, str(rs.reads))
many = RecordStore([f"ev_{n}" for n in range(40)])
rows = dashboard.queue_view(many, [waiting(str(n), n, ref=f"ev_{n}") for n in range(40)])
check("evidence is read for the first items only, the rest are marked as not read", len(many.reads) == dashboard.QUEUE_SHOWN and sum(r["evidence_read"] for r in rows) == dashboard.QUEUE_SHOWN and rows[dashboard.QUEUE_SHOWN]["evidence"] is None and len(rows) == 40)
crowd = dashboard.analyst_view(many, {"pending": [waiting(str(n), n, ref=f"ev_{n}") for n in range(40)], "by_status": {"pending": 40}, "ttl_hours": 72}, [], {"ok": True}, {"entries": 1}, {})
check("the analyst view lists the 25 most urgent items, all with their evidence, and still reports the total waiting", len(crowd["queue"]) == 25 and crowd["queue_total"] == 40 and [item["id"] for item in crowd["queue"]] == [str(n) for n in range(25)] and all(item["evidence_read"] and item["evidence"] for item in crowd["queue"]), f'{len(crowd["queue"])} of {crowd["queue_total"]}')
few = dashboard.analyst_view(many, {"pending": [waiting(str(n), n, ref=f"ev_{n}") for n in range(40)], "by_status": {"pending": 40}, "ttl_hours": 72}, [], {"ok": True}, {"entries": 1}, {}, 7)
check("the analyst view takes the number of items to list; evidence is read for exactly those", len(few["queue"]) == 7 and all(item["evidence_read"] for item in few["queue"]) and few["queue_total"] == 40, str(len(few["queue"])))
wide = dashboard.queue_view(many, [waiting(str(n), n, ref=f"ev_{n}") for n in range(40)], 30)
check("queue_view reads evidence for as many items as it is told to", sum(1 for item in wide if item["evidence_read"]) == 30 and wide[29]["evidence_read"] and not wide[30]["evidence_read"])
asked = []
real_overview = dashboard.overview
dashboard.overview = lambda days=30, scan=0, queue=0, offset=0: asked.append((queue, offset)) or {}
for wanted in (0, -5, 1, 60, 1000):
    dashboard.dashboard_overview(30, 100, wanted)
check("the endpoint keeps the number of listed items between 1 and 100", [item[0] for item in asked] == [1, 1, 1, 60, 100], str(asked))
asked.clear()
for wanted in (-3, 0, 25, 75, 5000):
    dashboard.dashboard_overview(30, 100, 25, wanted)
dashboard.overview = real_overview
check("the endpoint keeps the start of the page between 0 and 100 and passes it on", [item[1] for item in asked] == [0, 0, 25, 75, 100], str(asked))
pending_forty = [waiting(str(n), n, ref=f"ev_{n}") for n in range(40)]
second_page = dashboard.analyst_view(many, {"pending": pending_forty, "by_status": {"pending": 40}, "ttl_hours": 72}, [], {"ok": True}, {"entries": 1}, {}, 25, 25)
check("the second page holds the items after the first 25, still most urgent first", [item["id"] for item in second_page["queue"]] == [str(n) for n in range(25, 40)] and second_page["queue_offset"] == 25 and second_page["queue_page"] == 25, str([item["id"] for item in second_page["queue"]]))
check("a page reads evidence only for its own items and says so", all(item["evidence_read"] and item["evidence"] for item in second_page["queue"]))
paged_reads = RecordStore([f"ev_{n}" for n in range(40)])
dashboard.queue_view(paged_reads, pending_forty, 10, 20)
check("queue_view reads the log for the page it is asked for, not for the pages before it", len(paged_reads.reads) == 10 and {read[1] for read in paged_reads.reads} == {f"ev_{n}" for n in range(20, 30)}, str(len(paged_reads.reads)))
paged_rows = dashboard.queue_view(paged_reads, pending_forty, 10, 20)
check("queue_view marks as read only the items of the requested page", [row["evidence_read"] for row in paged_rows] == [False] * 20 + [True] * 10 + [False] * 10 and paged_rows[5]["evidence"] is None)
check("the analyst view says how many items can be paged through and how many wait in all", second_page["queue_reachable"] == 40 and second_page["queue_total"] == 40)
huge = dashboard.analyst_view(many, {"pending": [waiting(str(n), n, ref=f"ev_{n % 40}") for n in range(100)], "by_status": {"pending": 130}, "ttl_hours": 72}, [], {"ok": True}, {"entries": 1}, {}, 25, 100)
check("past the 100 the summary keeps, the view is empty and the 100 are reported as the reachable ones", huge["queue"] == [] and huge["queue_reachable"] == 100 and huge["queue_total"] == 130)
beyond = dashboard.analyst_view(many, {"pending": pending_forty, "by_status": {"pending": 40}, "ttl_hours": 72}, [], {"ok": True}, {"entries": 1}, {}, 25, 40)
check("a page that starts after the last item is empty, not an error", beyond["queue"] == [] and beyond["queue_total"] == 40)
rows = [{"id": f"ap_{n}", "queue": "approval", "proposed_action": "QUARANTINE", "status": "approved", "decision": "approve", "decided_by": "tester", "decided_ts": f"2026-01-01T00:{n // 60:02d}:{n % 60:02d}Z", "merged_events": 0, "note": "private words", "record_ref": "ev_x"} for n in range(45)]
answered = dashboard.decided_view({"recent_decided": rows})
check("decided items: newest answer first, at most 30, only the listed fields, never the note", len(answered) == 30 and answered[0]["id"] == "ap_44" and answered[-1]["id"] == "ap_15" and set(answered[0]) == {"id", "queue", "proposed_action", "status", "decision", "decided_by", "decided_ts", "merged_events"}, str(set(answered[0])))
check("decided items: nothing decided gives an empty list", dashboard.decided_view({}) == [] and dashboard.decided_view({"recent_decided": []}) == [])
with_decided = dashboard.analyst_view(many, {"pending": [], "by_status": {}, "ttl_hours": 72, "recent_decided": rows[:3]}, [], {"ok": True}, {}, {})
check("the analyst view carries the decided items", len(with_decided["decided"]) == 3)
check("the queue view does not change the items it was given", "evidence" not in waiting("x", 1))

layer_state = {"intel": {"enabled": True, "feeds": {"openphish": {"age_hours": 3.2, "stale": False}, "urlhaus": {"age_hours": 70.0, "stale": True}, "tranco": {"age_hours": None, "stale": True}}},
               "policy": {"breaker_in_window": 20, "breaker_limit": 20}, "ai": {"model": "m", "reachable": True, "model_present": False}, "sandbox": {"enabled": True}, "retention": {"current": {"days_left": 12.5}}}
trust = dashboard.trust_strip({"ok": True, "first_break": None}, {"entries": 42}, layer_state)
check("trust: the log is intact and its size is shown", trust["audit"] == {"ok": True, "entries": 42, "first_break": None})
check("trust: stale feeds are named and the oldest age is the largest known age", trust["feeds"] == {"enabled": True, "total": 3, "stale": ["tranco", "urlhaus"], "oldest_hours": 70.0})
check("trust: the breaker is tripped when the window is full", trust["breaker"] == {"in_window": 20, "limit": 20, "tripped": True})
layer_state["policy"]["breaker_in_window"] = 19
check("trust: the breaker is not tripped one below the limit", dashboard.trust_strip({"ok": True}, {}, layer_state)["breaker"]["tripped"] is False)
check("trust: AI, sandbox and key are passed on", (trust["ai"], trust["sandbox"], trust["key"]) == ({"model": "m", "reachable": True, "model_present": False}, {"enabled": True}, {"days_left": 12.5}))
check("trust problems: stale feeds, a missing model and a full breaker are named, a healthy log is not", trust["problems"] == ["Threat feeds are stale: tranco, urlhaus", "The local AI is running but its model is not installed", "The circuit breaker is full: further automatic quarantines wait for approval"], str(trust["problems"]))
nine = [{"id": f"ac_{n}", "source": "automatic" if n % 2 else "approval", "created_ts": f"2026-01-01T00:00:{n:02d}Z"} for n in range(18)]
class NoStore:
    def entries(self, *args):
        return []
many_actions = dashboard.analyst_view(NoStore(), {"pending": [], "by_status": {}, "ttl_hours": 72}, nine, {"ok": True}, {}, {})
check("the analyst view hands over at most five automatic and five by-hand actions", len(many_actions["automatic"]) == 5 and len(many_actions["by_hand"]) == 5, f'{len(many_actions["automatic"])} / {len(many_actions["by_hand"])}')
fine = dashboard.trust_strip({"ok": True}, {}, {"ai": {"reachable": True, "model_present": True}, "intel": {"enabled": True, "feeds": {"a": {"age_hours": 1, "stale": False}}}, "policy": {"breaker_in_window": 3, "breaker_limit": 20}})
check("trust problems: a healthy system has none", fine["problems"] == [])
off = dashboard.trust_strip({"ok": True}, {}, {"ai": {"reachable": False, "model_present": False}, "intel": {"enabled": False, "feeds": {"a": {"age_hours": 100, "stale": True}}}})
check("trust problems: an unreachable AI is named; stale feeds are not a problem while feeds are switched off", off["problems"] == ["The local AI is not reachable"], str(off["problems"]))
cut = dashboard.trust_strip({"ok": False, "first_break": {"seq": 7, "reason": "x"}}, {}, {})
unknown = dashboard.trust_strip({"ok": True}, {}, {"ai": {"reachable": None, "model_present": False}})
check("trust problems: an AI whose state is unknown is not reported as missing its model", unknown["problems"] == [], str(unknown["problems"]))
check("trust problems: a broken log says where it broke", cut["problems"] == ["The audit log does not verify (first break at entry 7)"], str(cut["problems"]))
check("trust problems: a break without a position still reads well", dashboard.trust_strip({"ok": False}, {}, {})["problems"] == ["The audit log does not verify"])
broken = dashboard.trust_strip({"ok": False, "first_break": {"seq": 7, "reason": "x"}}, {"entries": 9}, {})
check("trust: a broken log is reported with where it broke", broken["audit"]["ok"] is False and broken["audit"]["first_break"]["seq"] == 7)
check("trust: layers that could not be read give unknowns, not a crash", broken["breaker"] == {"in_window": None, "limit": None, "tripped": False} and broken["feeds"]["enabled"] is False and broken["feeds"]["oldest_hours"] is None and broken["ai"]["reachable"] is None)

acts = [{"id": str(n), "source": "automatic" if n % 3 else "approval", "created_ts": f"2026-01-01T00:00:{n:02d}Z"} for n in range(30)]
view = dashboard.analyst_view(RecordStore([]), {"pending": [waiting("a", 3)], "by_status": {"pending": 7}, "ttl_hours": 72}, acts, {"ok": True}, {"entries": 1}, {})
check("analyst view: actions are split by who started them and limited", len(view["automatic"]) == len(view["by_hand"]) == dashboard.ACTIONS_SHOWN and all(a["source"] == "automatic" for a in view["automatic"]) and all(a["source"] != "automatic" for a in view["by_hand"]))
check("analyst view: the total waiting comes from the status count, not the length shown", view["queue_total"] == 7 and len(view["queue"]) == 1 and view["ttl_hours"] == 72)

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
        api.post("/analyze/audited", json={"event_id": "T-grey", "payload": {"url": "https://t.co/q2phh6b", "domain_age_days": 2}}, params={"mode": "baseline_only", "policy_mode": "advisory"})
        mail = api.post("/ingest/email", json={"raw": EML}, params={"mode": "baseline_only", "policy_mode": "advisory"})
        rule_mail = api.post("/ingest/email", json={"raw": (Path(dashboard.__file__).parent / "data" / "mail_samples" / "auth_fail.eml").read_text()}, params={"mode": "baseline_only", "policy_mode": "advisory"})
        check("seed mail accepted", mail.status_code == 200 and rule_mail.status_code == 200, f"{mail.status_code} {rule_mail.status_code}")

        before = api.get("/audit/status").json()["entries"]
        data = api.get("/dashboard/api/overview", params={"days": 7}).json()
        after = api.get("/audit/status").json()["entries"]
        check("overview is read-only", before == after)
        status = data["audit"]["status"]
        check("decisions scanned equals decisions logged", data["decisions"]["scanned"] == status["by_kind"]["decision"] == 10,  # 8 sent as links + 2 links inside the messages
               str(data["decisions"]["scanned"]))
        check("mail scanned equals mail verdicts logged", data["mail"]["scanned"] == status["by_kind"]["mail_verdict"] == 2)
        check("final actions add up to the decisions", sum(data["decisions"]["by_final"].values()) == 10)
        check("by_day has one row per day and adds up", len(data["decisions"]["by_day"]) == 7 and sum(sum(v for k, v in r.items() if k != "day") for r in data["decisions"]["by_day"]) == 10)
        check("histogram adds up", sum(data["decisions"]["risk_histogram"]) == 10)
        check("messages per day add up", len(data["mail"]["by_day"]) == 7 and sum(sum(v for k, v in r.items() if k != "day") for r in data["mail"]["by_day"]) == 2)
        check("risk signals are counted", any(name == "brand.impersonation" for name, _ in data["decisions"]["top_signals"]), str(data["decisions"]["top_signals"][:3]))

        an = data["analyst"]
        check("analyst view: one row per pending item, with its evidence", len(an["queue"]) == len(data["approvals"]["pending"]) == an["queue_total"] and all(r["evidence"] for r in an["queue"]), str(an["queue_total"]))
        if an["queue_total"] >= 3:
            page_one = api.get("/dashboard/api/overview", params={"queue": 2, "offset": 0}).json()["analyst"]
            page_two = api.get("/dashboard/api/overview", params={"queue": 2, "offset": 2}).json()["analyst"]
            ids_one, ids_two = [r["id"] for r in page_one["queue"]], [r["id"] for r in page_two["queue"]]
            check("analyst view over HTTP: the offset parameter pages through the queue with no item twice and none missing", len(ids_one) == 2 and ids_two and not set(ids_one) & set(ids_two) and (ids_one + ids_two) == [r["id"] for r in an["queue"]][:len(ids_one + ids_two)] and page_two["queue_offset"] == 2 and page_two["queue_total"] == an["queue_total"], str((ids_one, ids_two)))
            check("analyst view over HTTP: every item on the second page has its evidence", all(r["evidence"] for r in page_two["queue"]))
        else:
            check("analyst view over HTTP: enough items to page through", False, str(an["queue_total"]))
        check("analyst view: the queue is ordered by time left", [r["hours_left"] for r in an["queue"]] == sorted(r["hours_left"] for r in an["queue"]))
        first = an["queue"][0]
        stored = dashboard.get_store().entries("decision", first["record_ref"], 0, 1)[0]["payload"]["export"]
        check("analyst view: the evidence is what the log holds for that event", first["evidence"]["risk"] == stored["combined_risk"] and first["evidence"]["brand"] == stored["target"]["brand"] and first["evidence"]["recommended"] == stored["recommended_action"])
        approvals_with_brand = [r for r in an["queue"] if r["queue"] == "approval"]
        check("analyst view: a proposal to quarantine names the brand and its risk signals", approvals_with_brand and all(r["evidence"]["brand"] and any(x["signal"] == "brand.impersonation" for x in r["evidence"]["signals"]) for r in approvals_with_brand))
        check("analyst view: the trust strip says the log is intact and the sandbox is off", an["trust"]["audit"]["ok"] is True and an["trust"]["audit"]["entries"] == status["entries"] and an["trust"]["sandbox"]["enabled"] is False and an["trust"]["breaker"]["tripped"] is False)
        check("analyst view: the key's days left match the retention card", an["trust"]["key"]["days_left"] == data["layers"]["retention"]["current"]["days_left"])
        check("analyst view: actions are listed with who started them", all(x["source"] in ("automatic", "approval") for x in an["automatic"] + an["by_hand"]) and len(an["automatic"]) >= 1)
        broken_call = dashboard.analyst_view
        dashboard.analyst_view = lambda *args, **kwargs: 1 / 0
        try:
            survived = api.get("/dashboard/api/overview").json()
        finally:
            dashboard.analyst_view = broken_call
        check("a failure in the analyst view leaves the other views intact", survived["analyst"] == {} and survived["approvals"]["pending"] and survived["decisions"]["scanned"] == 10)

        listed = api.get("/approvals", params={"status": "pending", "limit": 200}).json()
        items = listed if isinstance(listed, list) else listed.get("items", listed.get("approvals", []))
        check("pending approvals match the approval endpoint", len(data["approvals"]["pending"]) == len(items) > 0, f"{len(data['approvals']['pending'])} vs {len(items)}")
        check("each pending item has hours left close to the ttl", all(0 < p["hours_left"] <= data["approvals"]["ttl_hours"] for p in data["approvals"]["pending"]))

        a = data["approvals"]
        check("pending buckets add up to the pending items", sum(a["pending_time_left"].values()) == len(a["pending"]) == sum(a["pending_by_proposed"].values()) == sum(a["pending_by_queue"].values()))
        check("items just created have more than 48 hours left", a["pending_time_left"]["over 48 h"] == len(a["pending"]) > 0)
        check("oldest pending is a small positive number of hours", a["oldest_pending_hours"] is not None and 0 <= a["oldest_pending_hours"] < 1)
        check("funnel repeats the log's own counts", {f["step"]: f["n"] for f in data["funnel"]}["proposed"] == status["by_kind"].get("approval_requested", 0) and len(data["funnel"]) == 5)
        check("activity by hour has 48 hours and holds what was just logged", len(data["activity"]["by_hour"]) == 48 and sum(h["n"] for h in data["activity"]["by_hour"]) == 12 and data["activity"]["newest"] is not None)
        check("ATT&CK summary reports tagged records and tactics", data["attack"]["entries"] == 12 and data["attack"]["tagged"] >= 1 and len(data["attack"]["tactics"]) >= 1)
        check("rules fired and links per message are summarised", sum(n for _, n in data["mail"]["rules_fired"]) >= 1 and sum(data["mail"]["links_found"].values()) == 2 and data["mail"]["by_link_verdict"])
        shown = data["settings"]
        check("settings show the active policy, router and mail rules from the files", shown["policy"]["mode"] in shown["policy"]["modes"] or shown["policy"]["mode"] == "semi_auto")
        check("each mail rule names the signals it needs", all(r["needs"] and r["action"] for r in shown["mail_rules"]) and all(r["why"] for r in shown["routing"]["rules"]))
        check("settings list every rule of the data files", len(shown["mail_rules"]) == len(dashboard.load_data("mailrules.json")["rules"]) and len(shown["routing"]["rules"]) == len(dashboard.load_data("routing.json")["rules"]) and len(shown["correlation"]["rules"]) == len(dashboard.load_data("correlation.json")["rules"]))
        looked = api.post("/audit/lookup", json={"event_id": "T-advisory-0"}).json()
        check("lookup finds an event by its id and shows only the pseudonymous record", looked["found"] and len(looked["entries"]) >= 1 and CANARY not in json.dumps(looked) and "paypal-secure-login" not in json.dumps(looked))
        check("lookup of an unknown id finds nothing", api.post("/audit/lookup", json={"event_id": "T-nothing-here"}).json()["found"] is False)
        noted = api.post("/ingest/outcome", json={"message_ref": mail.json()["message_ref"], "verdict": "REVIEW", "action": "flag", "done": True}, headers=auth)
        api.post("/ingest/outcome", json={"message_ref": mail.json()["message_ref"], "verdict": "BLOCK", "action": "move", "done": False}, headers=auth)
        api.post("/ingest/outcome", json={"message_ref": mail.json()["message_ref"], "verdict": "ALERT", "action": "flag", "done": True}, headers=auth)
        check("mailbox outcomes are accepted with the token", noted.status_code == 200, noted.text[:100])
        proposal = next(p for p in data["approvals"]["pending"] if p["queue"] == "approval")
        decided = api.post(f"/approvals/{proposal['id']}/decide", json={"decision": "approve", "analyst": "tester"}, headers=auth)
        check("a decision from the page's endpoint works with the token", decided.status_code == 200, decided.text[:120])
        data = api.get("/dashboard/api/overview").json()
        check("decided item leaves the pending list and appears in the history", all(p["id"] != proposal["id"] for p in data["approvals"]["pending"]) and data["approvals"]["recent_decided"][0]["id"] == proposal["id"])
        check("analyst view: a decided item leaves the analyst queue and the total drops", all(r["id"] != proposal["id"] for r in data["analyst"]["queue"]) and data["analyst"]["queue_total"] == len(data["approvals"]["pending"]))
        mbx = data["mailbox"]
        check("mailbox actions are summarised", mbx["total"] == 3 and mbx["by_action"] == {"flag": 2, "move": 1} and mbx["by_done"] == {"done": 2, "not done": 1} and len(mbx["recent"]) == 3 and mbx["recent"][0]["verdict"] == "ALERT")
        a2 = data["approvals"]
        check("decision time, decided by and decided per day agree", sum(a2["decision_time"].values()) == 1 and a2["decided_by"] == {"tester": 1} and sum(sum(v for k, v in r.items() if k != "day") for r in a2["decided_per_day"]) == 1)
        check("the funnel moved after the decision", {f["step"]: f["n"] for f in data["funnel"]}["decided by a person"] == 1)
        api.post(f"/approvals/{next(p for p in data['approvals']['pending'] if p['queue'] == 'analyst_review')['id']}/decide", json={"decision": "benign", "analyst": "tester"}, headers=auth)
        data = api.get("/dashboard/api/overview").json()
        fb = data["feedback"]
        check("analyst feedback is summarised", fb["total"] == 1 and fb["by_verdict"] == {"benign": 1} and fb["by_analyst"] == {"tester": 1} and len(fb["recent"]) == 1 and fb["recent"][0]["target_ref"] and sum(sum(v for k, v in r.items() if k != "day") for r in fb["by_day"]) == 1)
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
        retention = data["layers"].get("retention", {})
        check("layers carry the retention state: current key, limits, schedule", retention.get("current", {}).get("key_id") == data["layers"]["privacy"]["key"]["key_id"] and retention.get("rotate_days") == 30 and "scheduler" in retention)
        check("the retention state carries no key material", not re.search(r"[0-9a-f]{64}", json.dumps(retention)))
        check("privacy counters show the exports made and blocked", data["layers"]["privacy"]["stats"]["exports"] >= 8 and data["layers"]["privacy"]["stats"]["blocked"] == 0, str(data["layers"]["privacy"].get("stats")))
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
check("/dashboard is the analyst console: one view, no tab strip, a link to the full dashboard", 'new URLSearchParams(location.search).get("view") === "full"' in script and 'tab: FULL ? "overview" : "analyst"' in script and 'const TABS = !FULL ? [["analyst", "Analyst"]] : [["overview", "Overview"]' in script and "nav.hidden = !FULL" in script and 'href="?view=full"' in html)
check("?view=full keeps the earlier views (with API since Phase 28b) and leaves the analyst view out of them", re.search(r'\[\["overview", "Overview"\], \["approvals", "Approvals"\], \["actions", "Actions"\], \["mail", "Mail"\], \["apitraffic", "API"\], \["system", "Layers"\], \["audit", "Audit"\], \["evaluation", "Evaluation"\], \["policy", "Policy"\], \["tryit", "Try it"\]\]', script) is not None)
check("the console has no export or print button, and each mode links to the other", 'class="fullonly"' in html and html.count('class="fullonly"') == 2 and "node.hidden = !FULL" in script and 'FULL ? "Analyst console" : "Full dashboard"' in script and "Analyst console" in script)
check("the lookups and the two notes have their own element ids", html.count('id: "lookupid"') == 1 and html.count('id: "al-lookupid"') == 1 and html.count('id: "al-lookupout"') == 1 and html.count('id: "note"') == 1 and html.count('id: "note-analyst"') == 1 and "noteValue" in script)
check("the analyst view keeps its details open across the 30-second redraw", "open: new Set()" in script and script.count("remembered(") >= 3 and "state.open.add(key)" in script and "state.open.delete(key)" in script)
check("the console can filter, sort, pick several items and answer them together after a second click", all(word in script for word in ("function queueRows", "function bulkBar", "function askMany", "function decideMany", "Confirm: ")) and 'id: "al-search"' in html and 'state.sort === "risk"' in script)
check("the console lists who decided what, offers the analyst's own, and pages through the waiting items 25 at a time", "function drawDecided" in script and 'id: "al-decided"' in html and "queue=${PAGE}&offset=${state.page * PAGE}" in script and "Next 25" in script and "Previous 25" in script)
check("a redraw never replaces an input someone is typing in", "do not redraw under someone who is typing" in script)
check("the analyst view shows three signals up front, five recent actions, and a status line that names problems", "SIGNALS_UP_FRONT = 3" in script and "RECENT_SHOWN = 5" in script and "t.problems.map" in script and "All checks normal" in script)
check("the analyst view draws its values as text, never as markup", "innerHTML" not in script and "insertAdjacentHTML" not in script and "document.write" not in script)
check("the analyst view reuses the decision and release buttons of the other views", "decideButtons(item)" in script and "actionButtons(x)" in script and script.count("function decideButtons") == 1 and script.count("function actionButtons") == 1)
check("page checks the analyst id the way the API does", "^[a-z0-9_.\\-]{1,32}$" in html)
check("page covers every view", all(f'id="tab-{t}"' in html for t in ("analyst", "overview", "approvals", "actions", "mail", "system", "audit", "evaluation", "policy", "tryit")))
check("page can look an event up, export and print", "/audit/lookup" in script and "Export JSON" in html and "window.print" in script and "createObjectURL" in script)
check("page shows pending status first on the overview", script.index('"Pending status"') < script.index('"Decisions"'))
check("page has a dark theme and a phone layout", "prefers-color-scheme: dark" in html and "viewport" in html)
print("FAILED:" if failures else "all passed", failures)
print(f"Passed: {passed}   Failed: {len(failures)}")
sys.exit(1 if failures else 0)
