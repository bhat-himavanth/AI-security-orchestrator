"""Phase 23: the dashboard in a real browser, with the API answered from a real overview.

The unit tests read the page as text. This one draws it in Chromium and clicks. It needs Playwright and a browser, which the API image
does not carry, so where they are missing the test says so and exits cleanly:

    python -m app.dashboard_browser_test

No network is used: the page and every call it makes are answered from here.
"""
import json
import sys
import tempfile
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # the API image has no browser
    print("skipped: Playwright is not installed here")
    sys.exit(0)

from app import dashboard
from app.assurance import Client, isolated

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


LINKS = ["https://paypal-secure-login.verify-now.xyz/signin", "https://secure-microsoft365-account.top/login?id=1", "https://t.co/q2phh6b",
         "https://amaz0n-support-center.click/help", "https://netflix-billing-update.shop/pay", "https://dhl-parcel-track.live/track"]
ORIGIN = "http://dashboard.test"

with tempfile.TemporaryDirectory() as name, isolated(Path(name)):
    import os
    os.environ["EVAL_DIR"] = str(Path(name) / "ev")
    from app.audit import get_store
    from app.main import app
    with Client(app) as api:
        params = {"mode": "baseline_only", "policy_mode": "advisory"}
        for n in range(3):  # three links on one domain become one waiting item
            api.post("/analyze/audited", json={"event_id": f"B-{n}", "payload": {"url": LINKS[0].replace("signin", f"signin{n}"), "domain_age_days": 3}}, params=params)
        for n, link in enumerate(LINKS[1:], 3):
            api.post("/analyze/audited", json={"event_id": f"B-{n}", "payload": {"url": link, "domain_age_days": 2 + n}}, params=params)
        store = get_store()
        brand_of = {}
        for item in store.list_approvals("pending", "approval", 100):  # waiting items are created in the same second, so pick by brand, not by position
            record = store.entries("decision", item["record_ref"], 0, 1)
            brand_of[(dashboard.evidence_of(record[0]) or {}).get("brand")] = item
        store.decide_approval(brand_of["amazon"]["id"], "approve", "tester", "private words")
        store.decide_approval(brand_of["microsoft"]["id"], "reject", "colleague")
        overview = api.get("/dashboard/api/overview").json()

queue = overview["analyst"]["queue"]
page_html = dashboard.PAGE.read_text(encoding="utf-8")
sent, lookups, asked = [], [], []
served = {"overview": overview}


def answer(route):
    request = route.request
    url = request.url
    if url.split("?")[0] == ORIGIN + "/dashboard":
        route.fulfill(status=200, content_type="text/html", body=page_html)
    elif "/dashboard/api/overview" in url:
        asked.append(url)
        route.fulfill(status=200, content_type="application/json", body=json.dumps(served["overview"]))
    elif url.endswith("/decide"):
        sent.append({"url": url, "body": json.loads(request.post_data or "{}"), "token": request.headers.get("x-audit-token")})
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"approval": {"status": "approved"}, "action": None}))
    elif url.endswith("/audit/lookup"):
        lookups.append(json.loads(request.post_data or "{}"))
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"found": False, "record_ref": "ev_" + "0" * 16}))
    else:
        route.fulfill(status=404, content_type="application/json", body="{}")


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    context = browser.new_context(viewport={"width": 1280, "height": 900})
    page = context.new_page()
    problems = []
    page.on("console", lambda message: problems.append(message.text) if message.type == "error" else None)
    page.on("pageerror", lambda error: problems.append(str(error)))
    context.route("**/*", answer)
    page.goto(ORIGIN + "/dashboard")
    page.wait_for_selector("#tab-analyst.active", timeout=8000)

    check("/dashboard opens the analyst console: the analyst view, no tab strip, named in the heading and the title", page.is_visible("#tab-analyst") and not page.is_visible("#tabs") and "analyst console" in page.inner_text("#title") and page.title() == f"({overview['analyst']['queue_total']}) Analyst console", page.title())
    check("the console offers the full dashboard and hides export and print", page.inner_text("#modelink") == "Full dashboard" and page.get_attribute("#modelink", "href") == "?view=full" and not page.is_visible("#exportjson") and not page.is_visible("#print"))
    text = page.inner_text("#tab-analyst")
    check("nothing prints null, undefined or NaN", not any(word in text for word in ("null", "undefined", "NaN")), "")
    rows = page.query_selector_all("#tab-analyst table >> nth=0 >> tbody tr")
    check("one table row per waiting item", len(rows) == len(queue) >= 3, f"{len(rows)} rows, {len(queue)} items")
    check("a quarantine proposal shows its risk, brand and top signals up front", all(word in text for word in ("Risk 0.9", "imitates paypal", "brand.impersonation", "domain.age_recent")), "")
    check("the techniques and the other detail are behind the details toggle, not up front", page.query_selector_all("#tab-analyst tbody details[open]") == [] and not page.is_visible("#tab-analyst tbody tr:first-child details >> text=uncertainty"))
    page.click("#tab-analyst tbody tr:first-child summary")
    check("opening details shows uncertainty, who decided and the ATT&CK techniques", all(word in page.inner_text("#tab-analyst tbody tr:first-child") for word in ("uncertainty", "decided by", "T1")))
    page.click("#refresh")
    page.wait_for_timeout(400)
    check("an open details stays open when the page redraws", page.query_selector("#tab-analyst tbody tr:first-child details[open]") is not None)
    status_text = page.inner_text("#tab-analyst .statusline")
    check("the status line names the problem the overview reports", status_text.strip() == "! " + overview["analyst"]["trust"]["problems"][0] and "statusline bad" in page.get_attribute("#tab-analyst .statusline", "class"), status_text)
    served["overview"] = {**overview, "analyst": {**overview["analyst"], "trust": {**overview["analyst"]["trust"], "problems": []}}}
    page.click("#refresh")
    page.wait_for_timeout(400)
    check("with no problem the status line says all checks normal", page.inner_text("#tab-analyst .statusline").strip() == "All checks normal" and "statusline ok" in page.get_attribute("#tab-analyst .statusline", "class"))
    served["overview"] = {**overview, "analyst": {**overview["analyst"], "queue_total": len(queue) + 63}}
    page.click("#refresh")
    page.wait_for_timeout(400)
    flat_text = " ".join(page.inner_text("#tab-analyst").split())
    check("when more items wait than are listed, the console says how many and offers to load more", f"Showing the {len(queue)} that expire first, of {len(queue) + 63} waiting" in flat_text and page.is_visible("#tab-analyst button:has-text('Load 25 more')"))
    page.click("#tab-analyst button:has-text('Load 25 more')")
    page.wait_for_timeout(400)
    check("loading more asks the server for 50 items", "queue=50" in asked[-1] and "queue=25" in asked[-2], str(asked[-2:]))
    page.evaluate("state.queueLimit = 25")
    served["overview"] = overview
    page.click("#refresh")
    page.wait_for_timeout(300)
    flat = " ".join(text.split())
    hidden = [len([s for s in item["evidence"]["signals"][3:]]) + item["evidence"]["more_signals"] for item in queue if item.get("evidence")]
    check("each row says how many more risk signals there are beyond the three shown", all(f"+{n} more" in flat for n in hidden if n), str(hidden))
    check("an item that joined other events says how many events it stands for", all(f"{1 + item['merged_events']} events" in flat for item in queue if item.get("merged_events")) and any(item.get("merged_events") for item in queue))
    check("a review item says what the analyst is asked", "phishing or benign?" in flat)
    tiles = page.eval_on_selector_all("#tab-analyst .tile .l", "ts => ts.map(t => t.textContent)")
    check("the trust strip has five tiles: log, feeds, AI, breaker, sandbox", len(tiles) == 5 and tiles[0].startswith("audit log,") and "circuit breaker" in tiles[3] and tiles[4] == "sandbox", str(tiles))
    first_time_left = page.inner_text("#tab-analyst table tbody tr:first-child td:nth-child(2)")
    check("the time left is shown as hours", "h left" in first_time_left, first_time_left)

    page.click("#tab-analyst button:has-text('Approve') >> nth=0")
    page.wait_for_timeout(200)
    check("Approve without a token and analyst id sends nothing and says why", sent == [] and "Type an analyst id" in page.inner_text("#toast"), page.inner_text("#toast")[:60])

    page.fill("#analyst", "tester")
    page.fill("#token", "T0KEN")
    page.fill("#note-analyst", "from the analyst view")
    page.click("#tab-analyst button:has-text('Approve') >> nth=0")
    page.wait_for_timeout(400)
    first_approval = next(item for item in queue if item["queue"] == "approval")
    check("Approve sends the item, the analyst id, the token and the note typed in the analyst view", len(sent) == 1 and sent[0]["body"] == {"decision": "approve", "analyst": "tester", "note": "from the analyst view"} and sent[0]["token"] == "T0KEN" and first_approval["id"] in sent[0]["url"], str(sent))
    page.click("#tab-analyst button:has-text('Reject') >> nth=0")
    page.wait_for_timeout(300)
    check("Reject sends a reject", len(sent) == 2 and sent[1]["body"]["decision"] == "reject")
    review = next(item for item in queue if item["queue"] == "analyst_review")
    page.click("#tab-analyst button:has-text('Benign') >> nth=0")
    page.wait_for_timeout(300)
    check("an analyst_review item offers phishing and benign, and Benign sends benign", len(sent) == 3 and sent[2]["body"]["decision"] == "benign" and review["id"] in sent[2]["url"], str(sent[-1:]))

    shown = lambda: page.query_selector_all("#tab-analyst #al-list tbody tr")
    page.fill("#al-search", "netflix")
    check("filtering by a brand leaves the items that mention it", len(shown()) == 1 and "netflix" in shown()[0].inner_text())
    page.fill("#al-search", "T1")
    check("filtering by an ATT&CK id finds the items tagged with it", len(shown()) >= 1)
    page.fill("#al-search", "no-such-thing")
    check("a filter that matches nothing says so and offers no empty table", len(shown()) == 0 and "Nothing in the loaded items matches" in page.inner_text("#al-list"))
    page.fill("#al-search", "")
    check("clearing the filter brings every item back", len(shown()) == len(queue))
    page.select_option("#tab-analyst select >> nth=0", "REVIEW")
    check("the proposal filter keeps only the chosen kind", len(shown()) == sum(1 for item in queue if item["proposed_action"] == "REVIEW") >= 1)
    page.select_option("#tab-analyst select >> nth=0", "")
    page.select_option("#tab-analyst select >> nth=1", "risk")
    risks = [float(row.inner_text().split("Risk ")[1].split()[0]) for row in shown()]
    check("sorting by risk puts the highest first", risks == sorted(risks, reverse=True) and len(risks) == len(queue), str(risks))
    page.select_option("#tab-analyst select >> nth=1", "time")

    rows_of = lambda kind: [index for index, item in enumerate(queue) if item["queue"] == kind]
    approvals_rows = rows_of("approval")
    before = len(sent)
    for index in approvals_rows[:2]:
        page.click(f"#tab-analyst #al-list tbody tr:nth-child({index + 1}) input[type=checkbox]")
    check("picking two items shows a bar to answer them together", page.is_visible("#tab-analyst .bulk button:has-text('Approve 2')") and "2 selected" in page.inner_text("#tab-analyst .bulk"))
    page.click("#tab-analyst .bulk button:has-text('Approve 2')")
    check("the first click asks for confirmation and sends nothing", len(sent) == before and page.is_visible("#tab-analyst .bulk button:has-text('Confirm: Approve 2')"))
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({rows_of('analyst_review')[0] + 1}) input[type=checkbox]")
    check("picking another item cancels the confirmation, and a mixed pick offers no bulk answer", "from both queues" in page.inner_text("#tab-analyst #al-list") and len(sent) == before)
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({rows_of('analyst_review')[0] + 1}) input[type=checkbox]")
    page.click("#tab-analyst .bulk button:has-text('Approve 2')")
    page.click("#tab-analyst .bulk button:has-text('Confirm: Approve 2')")
    page.wait_for_timeout(500)
    ids_sent = [entry["url"].split("/approvals/")[1].split("/")[0] for entry in sent[before:]]
    check("the second click answers each picked item once, with the analyst, token and note", len(sent) == before + 2 and sorted(ids_sent) == sorted(queue[i]["id"] for i in approvals_rows[:2]) and all(entry["body"]["decision"] == "approve" and entry["body"]["analyst"] == "tester" and entry["token"] == "T0KEN" and entry["body"]["note"] == "from the analyst view" for entry in sent[before:]), str(sent[before:]))
    check("after answering, the picks are cleared", page.query_selector("#tab-analyst .bulk") is None)
    sent[:] = sent[:before]  # keep the later checks' bookkeeping as before
    for index in approvals_rows[:2]:
        page.click(f"#tab-analyst #al-list tbody tr:nth-child({index + 1}) input[type=checkbox]")
    page.click("#tab-analyst .bulk button:has-text('Reject 2')")
    page.click("#tab-analyst .bulk button:has-text('Confirm: Reject 2')")
    page.wait_for_timeout(500)
    check("a bulk reject sends reject for every picked item", len(sent) == before + 2 and all(entry["body"]["decision"] == "reject" for entry in sent[before:]), str([(e["url"][-12:], e["body"]) for e in sent[before:]]))
    sent[:] = sent[:before]

    page.click("#tab-analyst #al-list tbody tr:nth-child(1) input[type=checkbox]")
    page.fill("#token", "")
    page.click("#tab-analyst .bulk button >> nth=0")
    check("without a token, a bulk answer sends nothing and does not ask for confirmation", len(sent) == before and "Confirm" not in page.inner_text("#tab-analyst .bulk"))
    page.fill("#token", "T0KEN")
    page.click("#tab-analyst .bulk button:has-text('Clear')")

    decided_rows = lambda: page.query_selector_all("#tab-analyst #al-decided tbody tr")
    check("the decided list shows only the analyst's own answers, with no note", len(decided_rows()) == 1 and "tester" in decided_rows()[0].inner_text() and "private words" not in page.inner_text("#tab-analyst"))
    page.uncheck("#al-mine")
    check("unticking 'only mine' shows everyone's answers", len(decided_rows()) == 2 and "colleague" in page.inner_text("#al-decided"))
    page.check("#al-mine")
    page.fill("#analyst", "nobody")
    check("an analyst with no answers yet is told so", "No decision by nobody yet" in page.inner_text("#al-decided"))
    page.fill("#analyst", "tester")

    page.fill("#al-lookupid", "B-0")
    page.click("#tab-analyst button:has-text('Look up')")
    page.wait_for_timeout(300)
    check("the console's own lookup sends the event id and shows the answer there", lookups == [{"event_id": "B-0"}] and "Nothing is stored" in page.inner_text("#al-lookupout") and page.inner_text("#lookupout") == "" if page.query_selector("#lookupout") else lookups == [{"event_id": "B-0"}], page.inner_text("#al-lookupout")[:40])
    lookups.clear()

    page.fill("#al-search", "paypal")
    page.evaluate("load()")
    page.wait_for_timeout(500)
    check("a refresh does not replace the box someone is typing in", page.evaluate("document.activeElement.id") == "al-search" and page.input_value("#al-search") == "paypal")
    page.fill("#al-search", "")
    page.click("#tab-analyst .section-title >> nth=0")

    page.set_viewport_size({"width": 390, "height": 800})
    page.wait_for_timeout(200)
    overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    check("on a phone the console does not scroll sideways", overflow <= 0, f"{overflow}px over")
    page.click("#theme")
    check("the theme switch works on the console", page.evaluate("document.documentElement.dataset.theme") in ("light", "dark"))
    page.set_viewport_size({"width": 1280, "height": 900})

    page.click("#modelink")
    page.wait_for_selector("#tab-overview.active", timeout=8000)
    labels = page.eval_on_selector_all("#tabs button", "bs => bs.map(b => b.textContent)")
    check("?view=full shows the nine earlier views, Overview first, and no analyst view", labels == ["Overview", f"Approvals ({overview['approvals']['by_status']['pending']})", "Actions", "Mail", "Layers", "Audit", "Evaluation", "Policy", "Try it"] and not page.is_visible("#tab-analyst"), str(labels))
    check("the full dashboard says so, links back to the console and has export and print", "full dashboard" in page.inner_text("#title") and page.inner_text("#modelink") == "Analyst console" and page.is_visible("#exportjson") and page.is_visible("#print"))

    page.fill("#analyst", "tester")
    page.fill("#token", "T0KEN")
    page.click("#tabs button:has-text('Approvals')")
    page.fill("#note", "from the approvals view")
    page.click("#tab-approvals button:has-text('Approve') >> nth=0")
    page.wait_for_timeout(300)
    check("the Approvals view sends its own note", len(sent) == 4 and sent[3]["body"]["note"] == "from the approvals view", str(sent[-1:]))

    page.click("#tabs button:has-text('Audit')")
    page.fill("#lookupid", "B-0")
    page.click("#tab-audit button:has-text('Look up')")
    page.wait_for_timeout(300)
    check("the lookup in the Audit view sends the event id and shows its answer there", lookups == [{"event_id": "B-0"}] and "Nothing is stored" in page.inner_text("#lookupout"), page.inner_text("#lookupout")[:50])

    for label in ("Overview", "Approvals", "Actions", "Mail", "Layers", "Audit", "Policy", "Try it"):
        page.click(f"#tabs button:has-text('{label}')")
        page.wait_for_timeout(120)
    check("every view draws without a script error", problems == [], str(problems[:2]))

    page.click("#modelink")
    page.wait_for_selector("#tab-analyst.active", timeout=8000)
    check("the link back opens the console again, without a tab strip", not page.is_visible("#tabs") and "view=full" not in page.url, page.url)
    browser.close()

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    sys.exit(1)
