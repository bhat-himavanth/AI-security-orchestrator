"""Phase 23: the dashboard in a real browser, with the API answered from a real overview.

The unit tests read the page as text. This one draws it in Chromium and clicks. It needs Playwright and a browser, which the API image
does not carry, so where they are missing the test says so and exits cleanly:

    python -m app.dashboard_browser_test

No network is used: the page and every call it makes are answered from here.
"""
import json
import re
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
        route.fulfill(status=200, content_type="application/json", body=json.dumps(served["pager"](url) if served.get("pager") else served["overview"]))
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
    pool = [{**queue[number % len(queue)], "id": f"pool_{number}"} for number in range(60)]

    def pager(url):  # the server's paging, in miniature: 63 items wait, the first 60 can be paged through
        start = int(re.search(r"offset=(\d+)", url).group(1))
        size = int(re.search(r"queue=(\d+)", url).group(1))
        return {**overview, "analyst": {**overview["analyst"], "queue": pool[start:start + size], "queue_total": len(pool) + 3, "queue_offset": start, "queue_page": size, "queue_reachable": len(pool)}}

    served["pager"] = pager
    page.click("#refresh")
    page.wait_for_timeout(400)
    words = lambda: " ".join(page.inner_text("#tab-analyst #al-list").split())
    shown = lambda: page.query_selector_all("#tab-analyst #al-list tbody tr")
    previous, following = "#tab-analyst button:has-text('Previous 25')", "#tab-analyst button:has-text('Next 25')"
    check("the first page asks for 25 items from the start", "queue=25&offset=0" in asked[-1], asked[-1])
    check("the first page says which items it holds and how many pages there are", "Items 1-25 of 63, page 1 of 3" in words(), words()[-160:])
    check("the first page has 25 rows, no way back, a way forward and a note about the items beyond reach", len(shown()) == 25 and page.is_disabled(previous) and not page.is_disabled(following) and "The other 3 are in Approvals" in words())
    page.click("#tab-analyst tbody tr:nth-child(1) input[type=checkbox]")
    page.click(following)
    page.wait_for_timeout(400)
    check("the forward arrow asks for the next 25", "queue=25&offset=25" in asked[-1], asked[-1])
    check("the second page says items 26 to 50 and offers both arrows", "Items 26-50 of 63, page 2 of 3" in words() and not page.is_disabled(previous) and not page.is_disabled(following) and len(shown()) == 25)
    check("moving to another page drops the ticks, so a bulk answer never reaches items that are out of sight", "Approve 1" not in words() and "Reject 1" not in words())
    page.click(following)
    page.wait_for_timeout(400)
    check("the last page holds the remaining items and has no forward arrow", "Items 51-60 of 63, page 3 of 3" in words() and page.is_disabled(following) and len(shown()) == 10)
    page.click(previous)
    page.wait_for_timeout(400)
    check("the back arrow asks for the 25 before", "queue=25&offset=25" in asked[-1], asked[-1])
    page.click(following)
    page.wait_for_timeout(400)
    del pool[45:]  # the last page was answered away while it was open
    page.click("#refresh")
    page.wait_for_timeout(600)
    check("when the page the analyst is on has emptied, the console steps back to the last page that still has items", "offset=50" in asked[-2] and "offset=25" in asked[-1] and "Items 26-45" in words(), str(asked[-2:]))
    page.fill("#analyst", "tester")
    page.fill("#token", "secret-for-the-test")
    approve_rows = lambda: page.evaluate("() => [...document.querySelectorAll('#tab-analyst #al-list tbody tr')].map((row, number) => row.innerText.includes('Approve') ? number : -1).filter(number => number >= 0)")
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({approve_rows()[0] + 1}) input[type=checkbox]")
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({approve_rows()[1] + 1}) input[type=checkbox]")
    page.click("#tab-analyst .bulk button:has-text('Approve 2')")
    check("a first click on a bulk button waits for the second", page.is_visible("#tab-analyst .bulk button:has-text('Confirm: Approve 2')"))
    page.click(previous)
    page.wait_for_timeout(400)
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({approve_rows()[0] + 1}) input[type=checkbox]")
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({approve_rows()[1] + 1}) input[type=checkbox]")
    check("a confirmation waiting on one page does not carry over to the same pick on another page", page.is_visible("#tab-analyst .bulk button:has-text('Approve 2')") and not page.is_visible("#tab-analyst .bulk button:has-text('Confirm: Approve 2')"))
    page.click(following)
    page.wait_for_timeout(400)
    page.fill("#analyst", "")
    page.fill("#token", "")
    check("the old Load more and Back buttons are gone", "Load 25 more" not in words() and "Back to 25" not in words())
    served["pager"] = None
    page.evaluate("state.page = 0")
    many = [{**queue[number % len(queue)], "id": f"many_{number}"} for number in range(30)]
    served["overview"] = {**overview, "analyst": {**overview["analyst"], "queue": many, "queue_total": 30, "queue_reachable": 30}}
    page.click("#refresh")
    page.wait_for_timeout(500)
    box = page.query_selector("#tab-analyst #al-box")
    box_info = box.evaluate("e => ({over: getComputedStyle(e).overflowY, high: e.clientHeight, full: e.scrollHeight})") if box else {}
    check("when every waiting item can be paged through, there is no note about items beyond reach", "are in Approvals" not in page.inner_text("#tab-analyst #al-list"))
    check("a long queue sits in its own scrolling box, not in the page", bool(box) and box_info["over"] == "auto" and box_info["full"] > box_info["high"], str(box_info))
    check("the box is at most 70 percent of the window high", bool(box) and box_info["high"] <= 0.7 * page.viewport_size["height"], f"{box_info} in a window {page.viewport_size['height']} high")
    check("the page says to scroll inside the list", "Scroll inside the list" in page.inner_text("#tab-analyst #al-list"))
    box.evaluate("e => { e.scrollTop = e.scrollHeight; }")
    page.wait_for_timeout(200)
    heads = page.evaluate("() => { const b = document.getElementById('al-box').getBoundingClientRect(); const h = document.querySelector('#al-box thead th').getBoundingClientRect(); return [h.top - b.top, getComputedStyle(document.querySelector('#al-box thead th')).position]; }")
    check("scrolled to the bottom, the column names stay at the top of the box", heads[1] == "sticky" and abs(heads[0]) <= 2, str(heads))
    check("the last item can be reached inside the box", page.is_visible("#tab-analyst #al-box tbody tr:last-child"))
    box.evaluate("e => { e.scrollTop = 0; }")
    served["overview"] = overview
    page.click("#refresh")
    page.wait_for_timeout(300)
    check("a short queue shows no scroll hint", "Scroll inside the list" not in page.inner_text("#tab-analyst #al-list"))
    served["pager"] = None
    page.evaluate("state.page = 0")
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
    check("a filter that matches nothing says so and offers no empty table", len(shown()) == 0 and "Nothing on this page matches" in page.inner_text("#al-list"))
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
    check("?view=full shows the earlier views (with API since Phase 28b), Overview first, and no analyst view", labels == ["Overview", f"Approvals ({overview['approvals']['by_status']['pending']})", "Actions", "Mail", "API", "Layers", "Audit", "Evaluation", "Policy", "Try it"] and not page.is_visible("#tab-analyst"), str(labels))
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

    # sign-in switched off (ANALYST_AUTH=off on the server): no token box, a note, and decisions without a token
    off = {**overview, "analyst": {**overview["analyst"], "trust": {**overview["analyst"]["trust"], "auth": {"analyst_actions": "off"},
           "notes": ["Sign-in is switched off: anyone who can open this page can approve and reject. The analyst id is recorded but not verified."]}}}
    served["overview"] = off
    page.click("#refresh")
    page.wait_for_timeout(400)
    check("with sign-in off the token box is hidden and the analyst id box stays", not page.is_visible("#token") and page.is_visible("#analyst"))
    check("with sign-in off the console says so in amber, not as a problem", "Sign-in is switched off" in page.inner_text("#tab-analyst .statusline.note") and "statusline note" in page.get_attribute("#tab-analyst .statusline.note", "class") and "statusline bad" in page.get_attribute("#tab-analyst .statusline", "class"))
    sent[:] = []
    first_approval = next(index for index, item in enumerate(queue) if item["queue"] == "approval")
    approve_row = f"#tab-analyst #al-list tbody tr:nth-child({first_approval + 1}) button:has-text('Approve')"
    page.click(approve_row)
    check("with sign-in off, Approve without an analyst id sends nothing and asks only for the id", sent == [] and "Type an analyst id in the header first" in page.inner_text("#toast") and "token" not in page.inner_text("#toast"), page.inner_text("#toast")[:70])
    page.fill("#analyst", "tester")
    page.click(approve_row)
    page.wait_for_timeout(400)
    check("with sign-in off, Approve sends the decision and the analyst id and no token header", len(sent) == 1 and sent[0]["body"]["analyst"] == "tester" and sent[0]["body"]["decision"] == "approve" and sent[0]["token"] is None, str(sent))
    sent[:] = []
    approval_rows = [index for index, item in enumerate(queue) if item["queue"] == "approval"]
    for index in approval_rows[:2]:
        page.click(f"#tab-analyst #al-list tbody tr:nth-child({index + 1}) input[type=checkbox]")
    page.click("#tab-analyst .bulk button:has-text('Approve 2')")
    page.click("#tab-analyst .bulk button:has-text('Confirm: Approve 2')")
    page.wait_for_timeout(500)
    check("with sign-in off a bulk answer works without a token as well", len(sent) == 2 and all(entry["token"] is None and entry["body"]["analyst"] == "tester" for entry in sent), str(sent))
    served["overview"] = overview
    page.click("#refresh")
    page.wait_for_timeout(400)
    check("when the server turns sign-in on again, the token box returns and the note goes", page.is_visible("#token") and page.query_selector("#tab-analyst .statusline.note") is None)
    sent[:] = []
    page.click(approve_row)
    check("and Approve asks for the token again", sent == [] and "audit token" in page.inner_text("#toast"), page.inner_text("#toast")[:70])
    browser.close()

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    sys.exit(1)
