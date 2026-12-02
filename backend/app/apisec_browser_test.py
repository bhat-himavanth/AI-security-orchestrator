"""Phase 25: API clients in the analyst console, drawn in Chromium.

Like app/dashboard_browser_test.py it needs Playwright and a browser, which the API image does not carry; where they are
missing it says so and exits cleanly. No network is used: the page and its calls are answered from here.

    python -m app.apisec_browser_test
"""
import json
import sys
import tempfile
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print("skipped: Playwright is not installed here")
    sys.exit(0)

import os

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"  # Phase 27: no model in this test; AI calls fall back to the rules at once

from app import dashboard
from app.apisec import collect, simulate
from app.assurance import Client, isolated

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


ORIGIN = "http://dashboard.test"
LINK = "https://paypal-secure-login.verify-now.xyz/signin"

with tempfile.TemporaryDirectory() as name, isolated(Path(name)):
    import os
    os.environ["EVAL_DIR"] = str(Path(name) / "ev")
    os.environ["ANALYST_AUTH"] = "off"
    collect.reset_windows()
    from app.main import app
    with Client(app) as api:
        start = 1_790_000_000
        for number, scenario in enumerate(["ssrf", "function_level", "mass_assignment"]):  # grey cases: analyst_review
            api.post("/ingest/api", json=simulate.build(scenario, start + number * 600))
        api.post("/ingest/api", json=simulate.build("log4shell", start + 3000), params={"policy_mode": "advisory"})  # a proposed rate limit: approval
        api.post("/analyze/audited", json={"event_id": "L-1", "payload": {"url": LINK, "domain_age_days": 3}}, params={"mode": "baseline_only", "policy_mode": "advisory"})
        overview = api.get("/dashboard/api/overview").json()
    os.environ.pop("ANALYST_AUTH")

queue = overview["analyst"]["queue"]
page_html = dashboard.PAGE.read_text(encoding="utf-8")
sent = []


def answer(route):
    url = route.request.url
    if url.split("?")[0] == ORIGIN + "/dashboard":
        route.fulfill(status=200, content_type="text/html", body=page_html)
    elif "/dashboard/api/overview" in url:
        route.fulfill(status=200, content_type="application/json", body=json.dumps(overview))
    elif url.endswith("/decide"):
        sent.append({"url": url, "body": json.loads(route.request.post_data or "{}")})
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"approval": {"status": "resolved"}, "action": None}))
    else:
        route.fulfill(status=404, content_type="application/json", body="{}")


def row_of(page, words: str) -> int:
    """1-based position of the first queue row whose text holds the words."""
    found = page.evaluate("words => [...document.querySelectorAll('#tab-analyst #al-list tbody tr')].findIndex(row => row.innerText.includes(words))", words)
    return found + 1


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    problems = []
    page.on("pageerror", lambda error: problems.append(str(error)))
    page.route("**/*", answer)
    page.goto(ORIGIN + "/dashboard")
    page.wait_for_selector("#tab-analyst.active", timeout=8000)
    text = " ".join(page.inner_text("#tab-analyst #al-list").split())

    reviews = [item for item in queue if item["target_ref"].startswith("cl_") and item["queue"] == "analyst_review"]
    approvals = [item for item in queue if item["target_ref"].startswith("cl_") and item["queue"] == "approval"]
    check("the queue holds 3 API grey cases, 1 proposed API rate limit and the link", len(reviews) == 3 and len(approvals) == 1 and len(queue) == 5, str(len(queue)))
    check("API rows say they are API clients and ask malicious or benign", text.count("an API client") == 4 and text.count("malicious or benign?") == 3)
    check("the link row still asks nothing of that kind and shows its brand", "imitates paypal" in text and text.count("phishing or benign?") == 0)
    check("API rows show their OWASP API Top 10 category up front", all(word in text for word in ("OWASP API7:2023", "OWASP API5:2023", "OWASP API3:2023")))
    check("API rows say what the proposed action means on an API", "API: rate-limit the client" in text and "API: a person looks" in text)
    ssrf = row_of(page, "API7:2023")
    buttons = page.inner_text(f"#tab-analyst #al-list tbody tr:nth-child({ssrf})")
    check("an API grey case offers Malicious and Benign, not Phishing", "Malicious" in buttons and "Benign" in buttons and "Phishing" not in buttons)
    log4 = row_of(page, "api.jndi_lookup")
    check("the proposed rate limit offers Approve and Reject", log4 > 0 and "Approve" in page.inner_text(f"#tab-analyst #al-list tbody tr:nth-child({log4})"))
    page.eval_on_selector("#analyst", "(box, name) => box.value = name", "tester")
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({ssrf}) button:has-text('Malicious')")
    page.wait_for_timeout(300)
    check("Malicious sends the decision 'malicious' for that item", sent and sent[-1]["body"]["decision"] == "malicious" and sent[-1]["body"]["analyst"] == "tester", str(sent[-1:]))

    for words in ("API5:2023", "API3:2023"):
        page.click(f"#tab-analyst #al-list tbody tr:nth-child({row_of(page, words)}) input[type=checkbox]")
    bulk = page.inner_text("#tab-analyst .bulk")
    check("two API grey cases ticked together offer Malicious 2 and Benign 2", "Malicious 2" in bulk and "Benign 2" in bulk and "Phishing" not in bulk, bulk)
    page.click("#tab-analyst .bulk button:has-text('Benign 2')")
    page.click("#tab-analyst .bulk button:has-text('Confirm: Benign 2')")
    page.wait_for_timeout(500)
    check("the bulk answer sends 'benign' twice", [item["body"]["decision"] for item in sent[-2:]] == ["benign", "benign"])

    link_review = {**reviews[0], "id": "ap_link_review", "target_ref": "dm_" + "0" * 16}  # a link grey case beside an API one
    overview["analyst"]["queue"] = queue + [link_review]
    page.click("#refresh")
    page.wait_for_timeout(400)
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({row_of(page, 'API7:2023')}) input[type=checkbox]")
    page.click(f"#tab-analyst #al-list tbody tr:nth-child({len(queue) + 1}) input[type=checkbox]")
    mixed = page.inner_text("#tab-analyst .bulk") if page.query_selector("#tab-analyst .bulk") else page.inner_text("#tab-analyst #al-list")
    check("a link and an API client ticked together get no shared answer button", "links and API clients mixed" in mixed and "Malicious 2" not in mixed and "Phishing 2" not in mixed, mixed[:120])
    page.click("#tab-analyst button:has-text('Clear')")
    overview["analyst"]["queue"] = queue
    page.click("#refresh")
    page.wait_for_timeout(400)
    page.fill("#al-search", "API7")
    page.wait_for_timeout(200)
    check("searching an OWASP id finds the API row", len(page.query_selector_all("#tab-analyst #al-list tbody tr")) == 1)
    page.fill("#al-search", "api client")
    page.wait_for_timeout(200)
    check("searching 'api client' finds the four API rows", len(page.query_selector_all("#tab-analyst #al-list tbody tr")) == 4)
    page.fill("#al-search", "")
    check("no script errors", not problems, str(problems[:2]))
    browser.close()

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
