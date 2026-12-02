"""Phase 28c: the "Ask the AI" button of the analyst console, drawn in Chromium against the real application.

Like the other browser tests it needs Playwright and a browser, which the API image does not carry; where they are
missing it says so and exits cleanly. The page's calls are answered by the application in this process; the model is a
stand-in function, so no network and no Ollama are used.

    python -m app.advice_browser_test
"""
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print("skipped: Playwright is not installed here")
    sys.exit(0)

os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"

from app import ai, dashboard
from app.assurance import Client, isolated

failures = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    passed += bool(ok)
    if not ok:
        failures.append(name)


ORIGIN = "http://console.test"
calls = []


def model(config, messages, schema):
    calls.append(1)
    return json.dumps({"verdict": "attack", "suggested_action": "QUARANTINE", "reason": "A PayPal look-alike on a domain a few days old (e1).",
                       "checks": ["whether the user typed a password", "whether others got the same link"], "confidence": 0.82,
                       "cited_evidence": ["e1"]}), {"prompt_tokens": 310, "output_tokens": 70}


with tempfile.TemporaryDirectory() as name, isolated(Path(name)):
    os.environ["EVAL_DIR"] = str(Path(name) / "ev")
    from app.main import app
    with Client(app) as api:
        token = (Path(name) / "api.token").read_text().strip()
        api.post("/analyze/audited", json={"event_id": "B-1", "payload": {"url": "https://paypal-secure-login.zq28b.xyz/verify", "domain_age_days": 2}},
                 params={"mode": "baseline_only", "policy_mode": "advisory"})
        page_html = dashboard.PAGE.read_text(encoding="utf-8")
        original, ai.ollama_chat = ai.ollama_chat, model

        def answer(route):
            request = route.request
            parts = urlsplit(request.url)
            if parts.path == "/dashboard":
                route.fulfill(status=200, content_type="text/html", body=page_html)
                return
            path, params = parts.path, dict(parse_qsl(parts.query))
            headers = {"X-Audit-Token": request.headers["x-audit-token"]} if "x-audit-token" in request.headers else {}
            if request.method == "POST":
                reply = api.post(path, json=json.loads(request.post_data or "{}"), headers=headers, params=params)
            else:
                reply = api.get(path, headers=headers, params=params)
            route.fulfill(status=reply.status_code, content_type="application/json", body=reply.text)

        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch()
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                problems = []
                page.on("pageerror", lambda error: problems.append(str(error)))
                page.route("**/*", answer)
                page.goto(ORIGIN + "/dashboard")
                page.wait_for_selector(".advice button", timeout=8000)
                check("a waiting item has an Ask the AI button", page.inner_text(".advice button").strip() == "Ask the AI")
                page.click(".advice button")
                page.wait_for_timeout(300)
                check("without the audit token nothing is asked", not calls)
                page.eval_on_selector("#analyst", "(box, name) => box.value = name", "himavanth")
                page.fill("#token", token)
                page.click(".advice button")
                page.wait_for_selector(".advice ul.checks", timeout=8000)
                text = " ".join(page.inner_text(".advice").split())
                check("the advice shows the verdict, the suggested action and the confidence", "AI: looks like an attack" in text and "QUARANTINE" in text and "0.82" in text, text[:160])
                check("and the reason and the checks", "PayPal look-alike" in text and "whether the user typed a password" in text)
                check("and who asked, and that it is a suggestion only", "asked by himavanth" in text and "A suggestion only" in text)
                check("the item's approve and reject buttons are still there", page.locator("button:has-text('Approve')").count() >= 1)
                page.click("#refresh")
                page.wait_for_selector(".advice ul.checks", timeout=8000)
                check("after a reload the stored advice is shown, with no new model call", len(calls) == 1 and "Ask again" in page.inner_text(".advice button"))
                check("no script errors", not problems, str(problems[:2]))
                browser.close()
        finally:
            ai.ollama_chat = original

print(f"\nPassed: {passed}   Failed: {len(failures)}")
if failures:
    print("FAILED:", failures)
    raise SystemExit(1)
