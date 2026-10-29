"""One visit: open an address in a fresh browser, watch what the page does, and report facts about it (never the page itself).

Run as its own process by server.py (python -m app.sandboxd.probe, the job as JSON on standard input, the answer as JSON on
standard output), so that a page that hangs or crashes the browser only costs that one process.

What is reported: how the visit ended, the host the page ended on, how many redirects and hosts were involved, whether the page
has a visible password field, which hosts its password forms send to, which of the given brand names the page mentions, and
whether opening it started a download. The text of the page, its address after the host, its cookies and its screenshots are
not reported, kept or written anywhere.

What the browser is not allowed to do: connect to anything but through egress.py (which refuses every address the guard refuses, for
pages, redirects, frames, scripts and web sockets alike), start more than MAX_REQUESTS requests, load images, audio, video or fonts,
keep downloads, use service workers, or stay longer than the time limits.
"""
import json
import re
import sys
import time
from urllib.parse import urlsplit

from app.sandboxd.egress import REFUSED_HEADER, Egress
from app.sandboxd.guard import Refused, allowed_for_tests, check_url

NAVIGATION_MS = 15000
SETTLE_MS = 3000
MAX_REQUESTS = 40
MAX_FRAMES = 5
SKIPPED_TYPES = {"image", "media", "font"}
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
LAUNCH_ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--disable-extensions", "--mute-audio", "--no-first-run",
               "--disable-background-networking", "--proxy-bypass-list=<-loopback>", "--disable-sync", "--disable-default-apps", "--disable-component-update"]
READ_PAGE = """() => {
  const shown = el => { const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && s.opacity !== '0'; };
  const secret = [...document.querySelectorAll('input[type=password]')];
  const forms = [...document.querySelectorAll('form')].filter(f => f.querySelector('input[type=password]'));
  const meta = [...document.querySelectorAll('meta[property="og:site_name"], meta[name="application-name"]')].map(m => m.content || '');
  const alts = [...document.querySelectorAll('img[alt]')].slice(0, 30).map(i => i.alt);
  const words = [document.title, document.body ? document.body.innerText.slice(0, 20000) : '', meta.join(' '), alts.join(' ')].join(' ').toLowerCase();
  // Where a brand counts: the title, the site name, the headings, and the sign-in box itself (its text and the alt text of its images).
  // A brand named elsewhere (a footer, a 'fork me on' ribbon, a 'pay with' button) does not make a page an imitation of it.
  const box = input => { let el = input.closest('form'); if (el) return el;
    el = input.parentElement; for (let i = 0; el && el.parentElement && i < 4; i++, el = el.parentElement) { if ((el.innerText || '').length > 600) break; } return el; };
  const boxes = secret.filter(shown).map(box).filter(Boolean).slice(0, 3);
  const heads = [...document.querySelectorAll('h1, h2')].filter(shown).slice(0, 6).map(h => h.innerText.slice(0, 200));
  const inside = boxes.map(b => (b.innerText || '').slice(0, 600) + ' ' + [...b.querySelectorAll('img[alt]')].map(i => i.alt).join(' '));
  const lead = [document.title, meta.join(' '), heads.join(' '), inside.join(' ')].join(' ').toLowerCase();
  return {visible_password_fields: secret.filter(shown).length, form_actions: forms.map(f => f.action || location.href), words: words, lead: lead,
          iframes: document.querySelectorAll('iframe').length};
}"""
TYPE_EXTENSIONS = {"application/pdf": "pdf", "application/zip": "zip", "application/x-msdownload": "exe", "application/vnd.microsoft.portable-executable": "exe"}


def blank(status: str, reason: str = "") -> dict:
    return {"status": status, "reason": reason, "http_status": None, "content_type": None, "final_host": None, "redirects": 0, "hosts": 0,
            "requests": 0, "blocked": 0, "password_fields": 0, "form_hosts": [], "brands_mentioned": [], "brands_prominent": [], "iframes": 0,
            "download": False, "download_ext": None, "elapsed_ms": 0}


def extension_of(name: str) -> str | None:
    found = re.search(r"\.([A-Za-z0-9]{1,8})$", name or "")
    return found.group(1).lower() if found else None


def host_of(url: str) -> str | None:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".") or None
    except ValueError:
        return None


def mentioned(words: str, brands: list[str]) -> list[str]:
    return sorted(name for name in set(brands) if re.search(r"(?<![a-z0-9])" + re.escape(name.lower()) + r"(?![a-z0-9])", words))


def run(job: dict, allow=frozenset(), resolver=None) -> dict:
    """The visit. job: {'url': ..., 'brands': [names]}. Always returns a dict; it never raises for a page's behaviour."""
    started = time.monotonic()
    kwargs = {"resolver": resolver} if resolver else {}
    try:
        url = check_url(job["url"], allow=allow, **kwargs)
    except Refused as refusal:
        return blank("refused", refusal.reason)
    brands = [name for name in job.get("brands", []) if isinstance(name, str)][:200]
    from playwright.sync_api import Error as PlaywrightError, sync_playwright  # only here: the API has no browser

    state = {"requests": 0, "redirects": 0, "download": None, "attachment": None, "main_type": None}
    out = blank("error", "not_started")
    egress = Egress(allow=allow, **kwargs)

    def route(handler):
        """Images, audio, video and fonts are not loaded, and a page may start only so many requests. The address checks are in egress.py."""
        if handler.request.resource_type in SKIPPED_TYPES or state["requests"] >= MAX_REQUESTS:
            handler.abort()
            return
        state["requests"] += 1
        handler.continue_()

    def requested(request):
        if request.redirected_from is not None:
            state["redirects"] += 1

    def answered(response):
        request = response.request
        if request.is_navigation_request() and request.frame.parent_frame is None:
            headers = response.headers
            if headers.get(REFUSED_HEADER.lower()):
                state["refused_page"] = True
            state["main_type"] = (headers.get("content-type") or "").split(";")[0].strip().lower() or None
            disposition = headers.get("content-disposition") or ""
            if disposition.lower().lstrip().startswith("attachment") and 200 <= response.status < 300:
                named = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", disposition, re.IGNORECASE)
                state["attachment"] = extension_of(named.group(1).strip() if named else urlsplit(request.url).path) or ""

    def downloaded(download):
        state["download"] = extension_of(download.suggested_filename) or ""
        try:
            download.cancel()
        except PlaywrightError:
            pass

    port = egress.start()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(args=LAUNCH_ARGS, proxy={"server": f"http://127.0.0.1:{port}"})
            try:
                context = browser.new_context(user_agent=USER_AGENT, locale="en-US", viewport={"width": 1280, "height": 800}, accept_downloads=False,
                                              service_workers="block", ignore_https_errors=True, permissions=[], java_script_enabled=True)
                context.route("**/*", route)
                page = context.new_page()
                page.on("request", requested)
                page.on("response", answered)
                page.on("download", downloaded)
                page.on("dialog", lambda dialog: dialog.dismiss())
                page.on("popup", lambda popup: popup.close())
                try:
                    response = page.goto(url, wait_until="domcontentloaded", timeout=NAVIGATION_MS)
                except PlaywrightError as error:
                    text = str(error)
                    if "Download is starting" in text or state["download"] is not None or state["attachment"] is not None:
                        out = blank("download")
                    elif "Timeout" in text:
                        out = blank("timeout", "navigation")
                    elif egress.blocked:
                        out = blank("refused", "blocked_request")
                    else:
                        code = re.search(r"net::(ERR_[A-Z_]+)", text)
                        out = blank("unreachable", code.group(1) if code else "failed")
                else:
                    out = blank("refused", "blocked_request") if state.get("refused_page") else blank("ok")
                    out["http_status"] = response.status if response else None
                    try:
                        page.wait_for_load_state("networkidle", timeout=SETTLE_MS)
                    except PlaywrightError:
                        pass  # a page that never goes quiet is still read
                    out["content_type"] = state["main_type"]
                    if out["content_type"] in (None, "text/html", "application/xhtml+xml"):
                        words, lead, form_hosts = "", "", set()
                        for frame in page.frames[:MAX_FRAMES]:
                            try:
                                seen = frame.evaluate(READ_PAGE)
                            except PlaywrightError:
                                continue
                            out["password_fields"] += seen["visible_password_fields"]
                            out["iframes"] += seen["iframes"] if frame == page.main_frame else 0
                            words += " " + seen["words"]
                            lead += " " + seen["lead"]
                            if seen["visible_password_fields"]:
                                form_hosts |= {host for host in map(host_of, seen["form_actions"]) if host}
                        out["form_hosts"] = sorted(form_hosts)
                        out["brands_mentioned"] = mentioned(words, brands)
                        out["brands_prominent"] = mentioned(lead, brands) if out["password_fields"] else []
                out["final_host"] = host_of(page.url) if out["status"] in ("ok", "download") and page.url.startswith("http") else None
                kept = state["attachment"] if state["attachment"] is not None else state["download"]
                if kept is None and out["status"] == "download":
                    kept = extension_of(urlsplit(url).path) or TYPE_EXTENSIONS.get(state["main_type"] or "", "")
                if kept is not None:
                    out["download"], out["download_ext"] = True, kept or None
                    out["content_type"] = out["content_type"] or state["main_type"]
                    if out["status"] == "ok":
                        out["status"] = "download"
            except PlaywrightError as error:
                out = blank("error", str(error).split("\n")[0][:80])
            finally:
                try:
                    browser.close()
                except PlaywrightError:
                    pass
    finally:
        egress.stop()
    out["requests"], out["blocked"] = state["requests"], egress.blocked
    out["hosts"], out["redirects"] = len(egress.hosts), state["redirects"]
    out["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return out


def main() -> int:
    allow = allowed_for_tests()
    try:
        job = json.loads(sys.stdin.read(70000))
        result = run(job, allow=allow)
    except Exception as error:  # the answer must always be JSON
        result = blank("error", type(error).__name__)
    sys.stdout.write(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
