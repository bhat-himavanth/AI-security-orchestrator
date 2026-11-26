"""Phase 28b: the API tab and the API part of the evaluation tab, drawn in Chromium.

Like the other browser tests it needs Playwright and a browser, which the API image does not carry; where they are
missing it says so and exits cleanly. No network is used: the page and its calls are answered from here.

    python -m app.apisec_dashboard_browser_test
"""
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print("skipped: Playwright is not installed here")
    sys.exit(0)

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"

from app import dashboard, finalreport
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

with tempfile.TemporaryDirectory() as name, isolated(Path(name)):
    os.environ["EVAL_DIR"] = str(Path(name) / "ev")
    os.environ["ANALYST_AUTH"] = "off"
    collect.reset_windows()
    from app.main import app
    with Client(app) as api:
        start = 1_790_000_000
        for number, scenario in enumerate(["sql_injection", "ssrf", "credential_stuffing", "bola"]):
            api.post("/ingest/api", json={**simulate.build(scenario, start + number * 600), "source": "poller-web"})
        results = Path(name) / "ev" / "apisec"
        results.mkdir(parents=True)
        body = {"level": "request", "judged": 61065, "seconds": 60.0, "auc": 0.62, "routed_to_ai": {"attack": 1666, "benign": 0}, "actions": {"attack:ALERT": 4352},
                "raised": {"tp": 6018, "fp": 0, "fn": 19047, "tn": 36000, "recall": 0.2401, "false_positive_rate": 0.0, "precision": 1.0},
                "acted": {"tp": 1666, "fp": 0, "fn": 23399, "tn": 36000, "recall": 0.0665, "false_positive_rate": 0.0}}
        (results / "csic-p27.json").write_text(json.dumps(body))
        with redirect_stdout(io.StringIO()):
            finalreport.build()
        overview = api.get("/dashboard/api/overview").json()
        evaluation = api.get("/dashboard/api/evaluation").json()
    os.environ.pop("ANALYST_AUTH")

page_html = dashboard.PAGE.read_text(encoding="utf-8")


def answer(route):
    url = route.request.url
    if url.split("?")[0] == ORIGIN + "/dashboard":
        route.fulfill(status=200, content_type="text/html", body=page_html)
    elif "/dashboard/api/overview" in url:
        route.fulfill(status=200, content_type="application/json", body=json.dumps(overview))
    elif "/dashboard/api/evaluation" in url:
        route.fulfill(status=200, content_type="application/json", body=json.dumps(evaluation))
    else:
        route.fulfill(status=404, content_type="application/json", body="{}")


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    problems = []
    page.on("pageerror", lambda error: problems.append(str(error)))
    page.route("**/*", answer)
    page.goto(ORIGIN + "/dashboard?view=full")
    page.wait_for_selector("#tab-overview.active", timeout=8000)
    tabs = page.inner_text("#tabs")
    check("the full dashboard has an API tab between Mail and Layers", tabs.index("Mail") < tabs.index("API") < tabs.index("Layers"), tabs.replace("\n", " "))
    page.click("#tabs button:has-text('API')")
    page.wait_for_selector("#tab-apitraffic.active .tiles", timeout=5000)
    text = " ".join(page.inner_text("#tab-apitraffic").split())
    x = overview["api"]
    check("the tiles show requests read, clients judged and raised", f"{x['records']:,} requests read" in text and f"{x['raised']:,} clients raised" in text, text[:200])
    check("the AI second opinion shows as off (baseline_only)", "off AI second opinion" in text)
    check("OWASP API Top 10 categories are drawn", "API7:2023" in text and "API2:2023" in text)
    check("the latest raised clients show keyed references and no address", "cl_" in text and "198.51.100" not in text)
    check("the sources table names the poller's batches", "poller-web" in text)
    check("the log poller card and the windows card are there", "Log poller" in text and "Window keys in memory" in text)
    check("every card has drawn something (no empty chart frame)", len(page.query_selector_all("#tab-apitraffic .card")) >= 12)
    page.click("#tabs button:has-text('Evaluation')")
    page.wait_for_selector("#tab-evaluation.active .section-title", timeout=5000)
    words = " ".join(page.inner_text("#tab-evaluation").split())
    check("the evaluation tab has the API results table", "API results per dataset" in words and "CSIC 2010, no schema" in words and "24.0%" in words, words[-400:])
    check("and the final report's two questions", "Final report: the five open questions" in words and "ALERT cut-off" in words and "AI second opinion (API)" in words and "Deciding AI (links)" in words and "Learned meta-model (mail)" in words)
    check("and mail and API side by side", "Mail and API side by side" in words and "no stored run" in words)
    empty = {**overview, "api": {}}
    overview.clear()
    overview.update(empty)
    page.click("#tabs button:has-text('API')")
    page.click("#refresh")
    page.wait_for_timeout(400)
    check("with no API traffic the tab says how to send some", "No API traffic yet" in page.inner_text("#tab-apitraffic"))
    check("no script errors", not problems, str(problems[:2]))
    browser.close()

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
