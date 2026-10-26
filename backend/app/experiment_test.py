"""Offline tests for the dataset builder and the experiment runner. No network, no model (a stand-in answers when the AI path is tested).

    docker compose exec api python -m app.experiment_test
"""
import contextlib
import copy
import csv
import io
import json
import mailbox
import os
import sqlite3
import sys
import tempfile
from email.message import EmailMessage
from pathlib import Path

from app import dataset as ds
from app import experiment as ex
from app.adaptive import analyze_adaptive
from app.intel import store
from app.policy import evaluate_policy
from app.policy import reset_state as reset_policy
from app.schemas import SecurityEvent
from app.security_modules.utils import load_data

passed = failed = 0


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def raises(function, *arguments, **keywords) -> bool:
    try:
        function(*arguments, **keywords)
    except ValueError:
        return True
    return False


def prediction(event_id, label, final, risk=0.5, queue="none", domain=None, ai_called=False, ai_status=None, ms=1.0, kind=None, repeat=1) -> dict:
    return {"event_id": event_id, "label": label, "split": "test", "repeat": repeat, "kind": kind, "domain": domain or f"{event_id}.example",
            "recommended": final, "final": final, "risk": risk, "uncertainty": 0.1, "decided_by": "baseline_rules", "route": "x", "path": "rules",
            "ai_called": ai_called, "ai_status": ai_status, "queue": queue, "execution": "automatic", "policy_rules": [], "baseline_rules": [], "ms": ms}


def run_cli(*arguments) -> tuple[int, str]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = ex.main(list(arguments))
    return code, buffer.getvalue()


def write_csv(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def dataset_tests(work: Path) -> None:
    print("--- reading sources")
    check("A source spec is split into kind, path and options", ds.parse_spec("csv:a/b.csv?url=U&label=L") == ("csv", "a/b.csv", {"url": "U", "label": "L"}))
    check("A spec without a kind is refused", raises(ds.parse_spec, "nothing"))

    path = work / "raw.csv"
    write_csv(path, [{"URL": "https://a.example/x", "Label": "bad", "Age": "5"}, {"URL": "https://b.example/", "Label": "good", "Age": ""},
                     {"URL": "", "Label": "bad", "Age": ""}, {"URL": "https://c.example/", "Label": "maybe", "Age": ""}])
    rows, skipped = ds.read_csv(str(path), {"url": "URL", "label": "Label", "phish": "bad", "benign": "good", "age": "Age"})
    check("The CSV reader maps the label words and keeps the age when given", [(r["label"], r.get("domain_age_days")) for r in rows] == [("phishing", 5), ("benign", None)])
    check("Rows with no URL or an unknown label are skipped and counted", skipped == {"no url": 1, "unknown label 'maybe'": 1})
    check("A missing column is refused with a message", raises(ds.read_csv, str(path), {"url": "Nope", "label": "Label"}))

    listing = work / "list.txt"
    listing.write_text("# comment\nhttps://one.example/a\n\nhttps://two.example/b\n", encoding="utf-8")
    rows, _ = ds.read_list(str(listing), {"label": "phishing"})
    check("The list reader skips comments and blank lines", [r["url"] for r in rows] == ["https://one.example/a", "https://two.example/b"])
    check("The list reader needs a label", raises(ds.read_list, str(listing), {}))

    box = work / "mail.mbox"
    mbox = mailbox.mbox(str(box))
    first = EmailMessage()
    first["Subject"] = "Verify"
    first.set_content("Click http://evil-login.example/verify?id=1, or http://www.w3.org/1999/xhtml or http://evil-login.example/second.")
    second = EmailMessage()
    second["Subject"] = "Nothing"
    second.set_content("No links here.")
    third = EmailMessage()
    third["Subject"] = "Html"
    third.set_content("plain")
    third.add_alternative('<a href="https://other-bad.example/a">x</a> <a href="https://other-bad.example/b">y</a> <a href="https://third.example/c">z</a>', subtype="html")
    for message in (first, second, third):
        mbox.add(message)
    mbox.flush()
    rows, skipped = ds.read_mbox(str(box), {"label": "phishing", "per": "2"})
    urls = [r["url"] for r in rows]
    check("The mbox reader finds links in text and in HTML, drops the trailing comma and the schema link", "http://evil-login.example/verify?id=1" in urls and not any("w3.org" in u for u in urls))
    check("At most 'per' links are taken from one message", len([u for u in urls if "other-bad" in u or "third" in u]) == 2)
    check("A message without links is counted", skipped == {"message without links": 1})

    print("--- building and splitting")
    raw = [{"url": f"https://site{i}.example/p{j}", "label": "phishing" if i % 2 else "benign"} for i in range(60) for j in range(3)]
    raw += [raw[0], {**raw[1], "label": "benign" if raw[1]["label"] == "phishing" else "phishing"}]
    final, extra = ds.assemble(raw, 0.3, 1)
    check("Exact duplicates are removed and counted; a URL with two labels is dropped", extra == {"duplicates_removed": 2, "conflicting_urls_dropped": 1})
    check("The conflicting URL is gone and 179 events remain", len(final) == 179 and not any(r["url"] == raw[1]["url"] for r in final))
    check("Event ids are E00001 and on, without gaps", [r["event_id"] for r in final] == [f"E{n:05d}" for n in range(1, 180)])
    domains: dict = {}
    for row in final:
        domains.setdefault(ds.domain_of(row["url"]), set()).add(row["split"])
    check("No registered domain is in both splits", all(len(sides) == 1 for sides in domains.values()))
    check("All three paths of one domain are on the same side", ds.split_of("https://site4.example/a", 0.3, 1) == ds.split_of("https://www.site4.example/zzz?x=1", 0.3, 1))
    check("The split is repeatable and about the requested size", final == ds.assemble(raw, 0.3, 1)[0] and 0.15 < sum(r["split"] == "test" for r in final) / len(final) < 0.45)
    check("A different seed gives a different split", [r["split"] for r in ds.assemble(raw, 0.3, 2)[0]] != [r["split"] for r in final])
    capped, _ = ds.assemble(raw, 0.3, 1, max_per_label=20)
    check("max_per_label caps each class", sorted(__import__("collections").Counter(r["label"] for r in capped).values()) == [20, 20])

    print("--- synthetic data")
    one, two = ds.synthetic_rows(300, 1), ds.synthetic_rows(300, 1)
    check("The same seed gives identical rows, another seed does not", one == two and one != ds.synthetic_rows(300, 2))
    check("The requested size and balance are met", len(one) == 300 and sum(r["label"] == "phishing" for r in one) == 150)
    check("Both easy and hard cases exist in both classes", {(r["label"], r["hard"]) for r in one} == {("phishing", False), ("phishing", True), ("benign", False), ("benign", True)})
    check("Rows are marked as synthetic and hold only ASCII", all(r["source"] == "synthetic" for r in one) and all(r["url"].isascii() for r in one))
    check("IP-host links carry no domain age (an IP has none)", all("domain_age_days" not in r for r in one if r["kind"] == "ip_host"))
    check("Every URL is unique", len({r["url"] for r in one}) == 300)
    ds.write_dataset("t_syn", ds.assemble(one, 0.3, 1)[0], {"synthetic": True})
    back = ds.read_dataset("t_syn")
    check("A written dataset reads back identically", back == ds.assemble(one, 0.3, 1)[0] and ds.read_meta("t_syn")["synthetic"] is True)
    info = ds.describe(back)
    check("The description reports 300 events and no domain in both splits", info["events"] == 300 and info["domains_in_both_splits"] == 0)
    check("A dataset name cannot reach outside the folder", raises(ds.dataset_path, "../evil") and raises(ds.dataset_path, "a/b"))
    check("A missing dataset gives a clear error", raises(ds.read_dataset, "does_not_exist"))

    print("--- the feed overlap check and the feed sample")
    feeds = work / "feeds"
    feeds.mkdir()
    conn = sqlite3.connect(feeds / "intel.db")
    store.create_schema(conn)
    conn.executemany("INSERT INTO popular VALUES (?, ?, ?)", [("goodsite.com", 5, "goodsite"), ("other.org", 9, "other"), ("far.net", 90000, "far")])
    conn.executemany("INSERT INTO bad_urls VALUES (?, ?)", [("https://evil.example/a", "openphish"), ("https://evil.example/b", "openphish"), ("https://evil2.example/c", "phishtank")])
    conn.commit()
    conn.close()
    os.environ["INTEL_FEEDS_DIR"] = str(feeds)
    sample = [{"url": "https://evil.example/a", "label": "phishing"}, {"url": "https://unknown.example/z", "label": "phishing"},
              {"url": "https://www.goodsite.com/", "label": "benign"}, {"url": "https://fresh.example/", "label": "benign"}]
    check("Overlap with the feeds is counted: 1 of 2 phishing URLs listed, 1 of 2 benign domains popular",
          ds.leakage(sample) == {"phishing": 2, "phishing_listed_in_feeds": 1, "benign": 2, "benign_domain_in_popular_list": 1})
    popular, _ = ds.read_intel("popular", {"n": "2", "pool": "100"})
    check("A popularity sample only uses the top of the list (rank <= pool) and has the right size", len(popular) == 2 and all(r["label"] == "benign" and "far.net" not in r["url"] for r in popular))
    bad, _ = ds.read_intel("bad_urls", {"n": "10", "source": "openphish"})
    check("A blocklist sample can be limited to one source", sorted(r["url"] for r in bad) == ["https://evil.example/a", "https://evil.example/b"])
    check("The same seed gives the same feed sample", ds.read_intel("bad_urls", {"n": "2", "seed": "3"}) == ds.read_intel("bad_urls", {"n": "2", "seed": "3"}))
    os.environ["INTEL_FEEDS_DIR"] = str(work / "empty")
    check("Without a feed database the overlap check says 'not checked' and the sample says why", ds.leakage(sample) is None and raises(ds.read_intel, "popular", {}))
    os.environ.pop("INTEL_FEEDS_DIR")


STRONG = {"url": "https://micros0ft-login.xyz", "domain_age_days": 2}
MIDDLE = {"url": "https://completely-new-company-login.example", "domain_age_days": 3}
CLEAN = {"url": "https://www.wikipedia.org", "domain_age_days": 8000}


def sample_rows() -> list[dict]:
    items = [("strong", STRONG, "phishing"), ("middle", MIDDLE, "phishing"), ("clean", CLEAN, "benign")]
    return [{"event_id": f"X{n}", "split": "test", **item, "label": label} for n, (_, item, label) in enumerate(items, start=1)]


def experiment_tests(work: Path) -> None:
    found = ex.settings()
    print("--- settings")
    check("The shipped settings are valid", ex.validate_settings(found) is None)
    for description, change in (
        ("an unknown key in a config", lambda c: c["configs"]["adaptive"].update(colour="red")),
        ("an unknown module to drop", lambda c: c["configs"]["adaptive"].update(drop_modules=["nope"])),
        ("an unknown mode", lambda c: c["configs"]["adaptive"].update(mode="turbo")),
        ("an unknown policy", lambda c: c["configs"]["adaptive"].update(policy="chaos")),
        ("a text where a switch belongs", lambda c: c["configs"]["adaptive"].update(static="yes")),
        ("an operating point with an unknown action", lambda c: c["operating_points"].update(blocked=["DELETE"])),
        ("a default operating point that does not exist", lambda c: c.update(default_operating_point="nowhere")),
    ):
        broken = copy.deepcopy(found)
        change(broken)
        check(f"Refused: {description}", raises(ex.validate_settings, broken))
    check("Only the model configs need the model", sorted(n for n, e in found["configs"].items() if ex.needs_ai(e)) == ["adaptive", "adaptive_semi_auto", "ai_always"])

    print("--- choosing events")
    rows = ds.assemble(ds.synthetic_rows(200, 1), 0.3, 1)[0]
    test_rows = ex.select_rows(rows, "test", None, 1)
    check("The split filter keeps only test events", test_rows and all(r["split"] == "test" for r in test_rows) and len(ex.select_rows(rows, "all", None, 1)) == 200)
    sampled = ex.select_rows(rows, "all", 20, 1)
    check("A limit gives a balanced sample (10 and 10), repeatable, in id order", sorted(__import__("collections").Counter(r["label"] for r in sampled).values()) == [10, 10]
          and sampled == ex.select_rows(rows, "all", 20, 1) and [r["event_id"] for r in sampled] == sorted(r["event_id"] for r in sampled))
    check("Another seed gives another sample", sampled != ex.select_rows(rows, "all", 20, 2))
    check("A wrong split name or an empty selection is refused", raises(ex.select_rows, rows, "dev", None, 1) and raises(ex.select_rows, [], "test", None, 1))

    print("--- running the rules")
    events = sample_rows()
    baseline, facts = ex.execute(events, "baseline_only", found["configs"]["baseline_only"], found)
    direct = [analyze_adaptive(SecurityEvent(event_id=r["event_id"], payload={k: r[k] for k in ("url", "domain_age_days")}), "baseline_only")[2].decision.recommended_action.value for r in events]
    check("The runner gives the same actions as the product pipeline (analyze_adaptive)", [p["final"] for p in baseline] == direct)
    check("The strong case is quarantined and the clean page allowed", [p["final"] for p in baseline] == ["QUARANTINE", "ALERT", "ALLOW"] or (baseline[0]["final"] == "QUARANTINE" and baseline[2]["final"] == "ALLOW"))
    check("No AI was called and the facts say so", not any(p["ai_called"] for p in baseline) and facts["ai"]["calls"] == 0 and facts["stub_ai"] is False)
    check("The facts hold the rule files' fingerprints", len(facts["data_hashes"]) >= 6 and all(len(v) == 12 for v in facts["data_hashes"].values()))
    again, _ = ex.execute(events, "baseline_only", found["configs"]["baseline_only"], found, repeat=3)
    check("Repeating a rules-only config is ignored (it is deterministic)", len(again) == 3 and {p["repeat"] for p in again} == {1})
    check("Each prediction names the registered domain", baseline[0]["domain"] == "micros0ft-login.xyz")

    print("--- ablations change what they should")
    no_age, _ = ex.execute(events, "no_age", found["configs"]["no_age"], found)
    check("Removing the age lowers the risk of a young look-alike domain", no_age[0]["risk"] < baseline[0]["risk"])
    check("Removing the age leaves a clean old page unchanged in action", no_age[2]["final"] == "ALLOW")
    no_corr, _ = ex.execute(events, "no_correlation", found["configs"]["no_correlation"], found)
    check("Without correlation rules the combined risk is never higher", all(a["risk"] <= b["risk"] for a, b in zip(no_corr, baseline)) and any(a["risk"] < b["risk"] for a, b in zip(no_corr, baseline)))
    dropped, _ = ex.execute(events, "drop_url_analyzer", found["configs"]["drop_url_analyzer"], found)
    check("Dropping a module raises the data uncertainty (a missing module is a gap, not a clean bill)", dropped[2]["uncertainty"] > baseline[2]["uncertainty"])
    check("The ablation did not change the shared settings (a rerun gives the first result)", ex.execute(events, "baseline_only", found["configs"]["baseline_only"], found)[0][0]["risk"] == baseline[0]["risk"])
    check("The correlation file on disk is untouched", load_data("correlation.json")["enabled"] is True)

    print("--- the policy modes")
    advisory, _ = ex.execute(events, "policy_advisory", found["configs"]["policy_advisory"], found)
    semi, _ = ex.execute(events, "policy_semi_auto", found["configs"]["policy_semi_auto"], found)
    check("Advisory mode keeps the quarantine as the decision but holds it for approval", advisory[0]["final"] == "QUARANTINE" and advisory[0]["queue"] == "approval" and advisory[0]["execution"] == "pending_approval")
    check("Semi-auto lets the quarantine act without a person", semi[0]["final"] == "QUARANTINE" and semi[0]["queue"] == "none" and semi[0]["execution"] == "automatic")
    waiting = ex.metrics(advisory, found["operating_points"]["blocked"], found, reps=0)["workload"]
    check("Advisory: the quarantine is a detection that waits for approval, and the review of the middle case is queued too", waiting["detections_waiting_for_approval"] == 1 and waiting["events_in_human_queue"] == 2)
    many = [{"event_id": f"M{n}", "split": "test", "url": f"https://micros0ft-login-{n}.xyz", "domain_age_days": 2, "label": "phishing"} for n in range(60)]
    flood, _ = ex.execute(many, "policy_semi_auto", found["configs"]["policy_semi_auto"], found)
    check("60 quarantines in a row all act automatically (the hourly circuit breaker is off in evaluation runs)", all(p["queue"] == "none" and p["execution"] == "automatic" for p in flood) and not any("circuit_breaker" in p["policy_rules"] for p in flood))
    check("The policy file still has its breaker limit", load_data("policy.json")["circuit_breaker"]["max_disruptive_per_window"] == 20)
    reset_policy()
    held = []
    for n in range(25):
        outcome = analyze_adaptive(SecurityEvent(event_id=f"B{n}", payload=STRONG), "baseline_only")[2]
        held.append(evaluate_policy(outcome.decision, outcome.baseline, outcome.route, "semi_auto").queue)
    reset_policy()
    check("For comparison, the normal policy holds the 21st to the 25th quarantine for approval (so switching the breaker off in the runs matters)", held.count("none") == 20 and held.count("approval") == 5)

    print("--- the AI path (stand-in answers only)")
    ai_rows = events + [{"event_id": "X4", "split": "test", "url": "https://www.paypal.com.secure-check.example/login", "domain_age_days": 40, "label": "phishing"}]
    stubbed, facts = ex.execute(ai_rows, "adaptive", found["configs"]["adaptive"], found, stub_ai=True, repeat=3)
    check("A stand-in run is marked as such and has 3 repeats", facts["stub_ai"] is True and {p["repeat"] for p in stubbed} == {1, 2, 3} and len(stubbed) == 12)
    called = [p for p in stubbed if p["ai_called"]]
    check("The router called the (stand-in) AI for some events but not for the clear ones", 0 < len(called) < len(stubbed) and all(p["ai_status"] == "ok" for p in called))
    check("The strong and the clean case were decided by the rules", all(not p["ai_called"] for p in stubbed if p["event_id"] in ("X1", "X3")))
    always, _ = ex.execute(events, "ai_always", found["configs"]["ai_always"], found, stub_ai=True)
    check("ai_always calls the AI for every event", all(p["ai_called"] for p in always))
    original = ex.ai_status
    ex.ai_status = lambda: {"reachable": False, "model_present": False, "error": "unreachable"}
    check("A model config without a model is refused, not silently run on the rules", raises(ex.execute, events, "adaptive", found["configs"]["adaptive"], found))
    ex.ai_status = lambda: {"reachable": True, "model_present": False}
    check("A reachable server without the model is refused too", raises(ex.execute, events, "adaptive", found["configs"]["adaptive"], found))
    ex.ai_status = original

    print("--- metrics on hand-made predictions")
    made = [prediction("a", "phishing", "QUARANTINE", 0.9, kind="k1"), prediction("b", "phishing", "REVIEW", 0.6, queue="analyst_review", kind="k1"),
            prediction("c", "phishing", "ALLOW", 0.2, kind="k2"), prediction("d", "benign", "ALLOW", 0.1, kind="k3"),
            prediction("e", "benign", "QUARANTINE", 0.8, kind="k3"), prediction("f", "benign", "ALERT", 0.3, kind="k3"),
            prediction("g", "benign", "ALLOW", 0.05, kind="k3", ai_called=True, ai_status="fallback", ms=100.0),
            prediction("h", "benign", "REVIEW", 0.5, queue="analyst_review", domain="b.example")]
    made[1]["domain"] = "b.example"
    m = ex.metrics(made, found["operating_points"]["blocked"], found, reps=200)
    check("Blocked point: 1 true positive, 1 false positive, 4 true negatives, 2 false negatives", (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 1, 4, 2))
    check("Recall 1/3 and false positive rate 1/5", m["recall"] == 0.3333 and m["false_positive_rate"] == 0.2)
    flagged = ex.metrics(made, found["operating_points"]["flagged"], found, reps=0)
    check("Flagged point also counts REVIEW: recall 2/3, false positive rate 2/5", flagged["recall"] == 0.6667 and flagged["false_positive_rate"] == 0.4)
    anything = ex.metrics(made, found["operating_points"]["any"], found, reps=0)
    check("Any-alert point also counts ALERT: false positive rate 3/5", anything["false_positive_rate"] == 0.6 and anything["recall"] == 0.6667)
    check("A move to a looser point never lowers recall", m["recall"] <= flagged["recall"] <= anything["recall"])
    check("AUC of the risk score is computed and has an interval", m["auc"] is not None and m["auc_ci"] is not None and m["auc_ci"][0] <= m["auc"] <= m["auc_ci"][1])
    check("reps = 0 skips the intervals", flagged["auc_ci"] is None and flagged["f1_ci"] is None)
    check("Workload: 2 queued events on 1 shared domain and 1 own domain; 1 would join", m["workload"] == {"events_in_human_queue": 2, "share_of_events": 0.25, "unique_domains": 1, "joined_if_merged": 1, "detections_waiting_for_approval": 0, "phishing_in_queue": 1, "benign_in_queue": 1})
    check("Cost: 1 AI call that fell back; the 95th percentile sees the slow one", m["cost"]["ai_calls"] == 1 and m["cost"]["ai_fallbacks"] == 1 and m["cost"]["p95_ms"] == 100.0 and m["cost"]["mean_ms_when_ai_called"] == 100.0)
    check("Slices: k3 holds 4 benign events of which 1 is falsely blocked", m["slices"]["benign/k3"] == {"events": 4, "flagged": 1, "flagged_rate": 0.25})
    check("Final actions are counted", m["final_actions"] == {"ALERT": 1, "ALLOW": 3, "QUARANTINE": 2, "REVIEW": 2})
    check("A run without phishing gives None for recall, not a crash", ex.metrics([prediction("z", "benign", "ALLOW")], ["QUARANTINE"], found, reps=0)["recall"] is None)

    print("--- repeats and comparison on hand-made predictions")
    meta = {"name": "r", "config": "adaptive"}
    twice = made + [{**row, "repeat": 2, "final": "QUARANTINE" if row["event_id"] in ("a", "b") else row["final"]} for row in made]
    summary = ex.summarize_run(meta, twice, "blocked", found, 0)
    check("Repeats give a mean and a spread: recall 1/3 then 2/3", summary["repeats"] == 2 and summary["repeat_summary"]["recall"]["mean"] == 0.5 and summary["repeat_summary"]["recall"]["sd"] > 0)
    check("The first repeat is what is analysed in detail", summary["metrics"]["recall"] == 0.3333)
    a = [prediction(f"e{n}", "phishing" if n < 10 else "benign", "QUARANTINE" if n < 10 else "ALLOW") for n in range(20)]
    b = [{**row, "final": "ALLOW" if row["event_id"] in {"e0", "e1", "e2", "e3", "e4"} else row["final"]} for row in a]
    result = ex.compare_runs(a, b, found["operating_points"]["blocked"], found, 200)
    check("Five phishing events found by the first run only: McNemar 5 against 0, p = 0.0625", (result["mcnemar_phishing"]["b"], result["mcnemar_phishing"]["c"], result["mcnemar_phishing"]["p_value"]) == (5, 0, 0.0625))
    check("Benign events are all the same: p = 1", result["mcnemar_benign"]["p_value"] == 1.0 and result["mcnemar_all"]["b"] == 5)
    check("Recall difference 5/10 = 50 points with an interval above zero; false positive rate difference 0", result["recall_difference"]["value"] == 0.5 and result["recall_difference"]["ci"][0] > 0 and result["false_positive_rate_difference"]["value"] == 0.0)
    check("The differing events are named", result["first_right_second_wrong"] == ["e0", "e1", "e2", "e3", "e4"] and result["first_wrong_second_right"] == [])
    same = ex.compare_runs(a, a, found["operating_points"]["blocked"], found, 0)
    check("A run against itself: p = 1 and no difference", same["mcnemar_all"]["p_value"] == 1.0 and same["recall_difference"]["value"] == 0.0)
    check("Runs with no common event cannot be compared", raises(ex.compare_runs, a, [prediction("other", "benign", "ALLOW")], ["QUARANTINE"], found, 0))

    print("--- stored runs and the command line")
    ex.save_run("t_run", made, {"config": "baseline_only", "events": 8, "repeats": 1})
    meta2, loaded = ex.load_run("t_run")
    check("A saved run reads back identically", loaded == made and meta2["name"] == "t_run")
    check("A run name cannot reach outside the folder and a missing run gives a clear error", raises(ex.run_dir, "../x") and raises(ex.load_run, "missing_run"))
    ds.write_dataset("cli_syn", ds.assemble(ds.synthetic_rows(120, 3), 0.3, 3)[0], {"synthetic": True})
    code, out = run_cli("run", "cli_syn", "baseline_only", "--reps", "50")
    check("'run' stores the predictions and prints the report with the synthetic warning", code == 0 and "SYNTHETIC" in out and "Saved" in out and "recall" in out)
    code, out = run_cli("run", "cli_syn", "no_age", "--name", "cli_noage", "--split", "all", "--reps", "0")
    check("'run' accepts a name and a split", code == 0 and (ex.run_dir("cli_noage") / "predictions.jsonl").exists() and len(ex.load_run("cli_noage")[1]) == 120)
    code, out = run_cli("show", "cli_syn.baseline_only.test", "--point", "flagged", "--json", "--reps", "0")
    check("'show --json' prints valid JSON with the metrics", code == 0 and json.loads(out)["metrics"]["events"] > 0 and json.loads(out)["point"] == "flagged")
    code, out = run_cli("show", "cli_syn.baseline_only.test", "--reps", "0")
    check("'show' lists recipes, calibration and workload", code == 0 and "by recipe" in out and "calibration" in out and "human workload" in out)
    code, out = run_cli("report", "cli_syn.baseline_only.test", "cli_noage", "--reps", "0")
    check("'report' puts several runs in one table", code == 0 and out.count("cli_") >= 2)
    code, out = run_cli("compare", "cli_syn.baseline_only.test", "cli_noage", "--json", "--reps", "0")
    check("'compare' works on runs over different splits, using the events they share", code == 0 and json.loads(out)["events"] == len(ex.load_run("cli_syn.baseline_only.test")[1]))
    code, out = run_cli("runs")
    check("'runs' lists the stored runs and marks the synthetic ones", code == 0 and "cli_noage" in out and "[synthetic]" in out)
    code, out = run_cli("configs")
    check("'configs' lists all 14 configs", code == 0 and len([line for line in out.splitlines() if line.strip()]) == 14)
    code, out = run_cli("run", "cli_syn", "adaptive", "--stub-ai", "--limit", "20", "--repeat", "2", "--reps", "0")
    check("A stand-in model run is named .stub, limited and warned about", code == 0 and "STAND-IN AI" in out and (ex.run_dir("cli_syn.adaptive.test.n20.stub") / "meta.json").exists())
    code, out = run_cli("run", "cli_syn", "adaptive", "--stub-ai", "--split", "all", "--name", "big_stub", "--reps", "0")
    check("A stand-in run over more than the slow-guard size is allowed (no real model is slow)", code == 0)
    ex.ai_status = lambda: {"reachable": True, "model_present": True}
    code, out = run_cli("run", "cli_syn", "ai_always", "--split", "all", "--reps", "0")
    ex.ai_status = original
    check("A real model run over more than 100 events needs --limit or --force", code == 2 and "--limit" in out)
    code, out = run_cli("run", "no_dataset", "baseline_only")
    check("A missing dataset ends with a message and exit code 2", code == 2 and "ERROR" in out)
    code, out = run_cli("run", "cli_syn", "nonsense")
    check("An unknown config ends with a message and exit code 2", code == 2 and "unknown config" in out)
    code, out = run_cli("report", "cli_syn.baseline_only.test", "--point", "nowhere")
    check("An unknown operating point ends with a message and exit code 2", code == 2 and "operating point" in out)
    warnings = ex.run_warnings({"dataset_synthetic": True, "stub_ai": False, "ai": {"calls": 4, "fallbacks": 4}})
    check("A model run where every call fell back is warned about", len(warnings) == 2 and "fell back" in warnings[1])


def main() -> int:
    saved = {key: os.environ.get(key) for key in ("EVAL_DIR", "INTEL_ENABLED", "ENABLE_RDAP_LOOKUP", "INTEL_FEEDS_DIR")}
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        os.environ.update(EVAL_DIR=str(work / "eval"), INTEL_ENABLED="false", ENABLE_RDAP_LOOKUP="false")
        os.environ.pop("INTEL_FEEDS_DIR", None)
        try:
            dataset_tests(work)
            experiment_tests(work)
        finally:
            for key, value in saved.items():
                os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)
    print()
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
