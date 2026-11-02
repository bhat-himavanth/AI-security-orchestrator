"""Offline tests for the sandbox layer in the API: the address guard, the choice of links, what a visit means, the limits, the rules, the endpoints.

    docker compose exec api python -m app.sandbox_test

No browser and no network are used: the sandbox is replaced by a function or by a tiny local HTTP server. What the browser itself does is
checked inside the sandbox container by 'python -m app.sandboxd.selftest'.
"""
import copy
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app import ingest, mailsignals, sandbox
from app.mailsignals import Facts
from app.sandboxd import guard
from app.sandboxd.egress import Egress
from app.sandboxd.guard import Refused, check_url

passed = failed = 0
SAMPLES = Path(__file__).parent / "data" / "mail_samples"
PUBLIC = lambda host, port, type=None: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
RULES = mailsignals.load_rules()
CONFIG = sandbox.load_config()
BRANDS = mailsignals._brands()
EXECUTABLE = RULES["attachments"]["executable"]


guarded = lambda url, **kwargs: check_url(url, resolver=PUBLIC)  # the real guard, with every name resolving to a public address


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def refusal(url: str, resolver=PUBLIC) -> str | None:
    try:
        check_url(url, resolver=resolver)
    except Refused as error:
        return error.reason
    return None


def seen(**changes) -> dict:
    """An invented answer of the sandbox: a reached page with nothing special on it."""
    base = {"status": "ok", "reason": "", "http_status": 200, "content_type": "text/html", "final_host": "shop.example", "redirects": 0, "hosts": 1,
            "requests": 1, "blocked": 0, "password_fields": 0, "form_hosts": [], "brands_mentioned": [], "iframes": 0, "download": False, "download_ext": None}
    return {**base, **changes}


def fake(observation: dict, calls: list | None = None):
    def call(address, brands, config):
        if calls is not None:
            calls.append((address, brands))
        return observation
    return call


class Fixed(BaseHTTPRequestHandler):
    """A stand-in for the sandbox service, to test the HTTP side of ask()."""
    mode = "ok"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        mode = Fixed.mode
        self.send_response({"busy": 503, "broken": 500}.get(mode, 200))
        self.end_headers()
        self.wfile.write({"ok": json.dumps(seen()).encode(), "text": b"not json", "nostatus": b'{"a": 1}'}.get(mode, b"{}"))


def broken_config(change) -> bool:
    bad = copy.deepcopy(CONFIG)
    change(bad)
    try:
        sandbox.validate_config(bad)
    except (ValueError, KeyError):
        return True
    return False


def main() -> int:
    print("--- the address guard")
    check("An ordinary web address passes", refusal("https://example.com/path?x=1") is None)
    check("The ports 80, 443, 8080 and 8443 pass", all(refusal(f"http://example.com:{port}/") is None for port in (80, 443, 8080, 8443)))
    for url, reason in [
        ("ftp://example.com/", "scheme"), ("file:///etc/passwd", "scheme"), ("javascript:alert(1)", "scheme"), ("data:text/html,hi", "scheme"),
        ("http://127.0.0.1/", "private_address"), ("http://127.0.0.1:8000/", "port"), ("http://[::1]/", "private_address"), ("http://0.0.0.0/", "private_address"),
        ("http://169.254.169.254/latest/meta-data/", "private_address"), ("http://10.0.0.5/", "private_address"), ("http://192.168.1.1/", "private_address"),
        ("http://172.17.0.2/", "private_address"), ("http://100.64.0.1/", "private_address"), ("http://203.0.113.9/", "private_address"),
        ("http://[::ffff:127.0.0.1]/", "private_address"), ("http://[64:ff9b::7f00:1]/", "private_address"), ("http://[fe80::1]/", "private_address"),
        ("http://api/", "single_label_name"), ("http://n8n/", "single_label_name"), ("http://sandbox/", "single_label_name"), ("http://localhost/", "single_label_name"),
        ("http://localhost./", "single_label_name"), ("HTTP://LOCALHOST/", "single_label_name"),
        ("http://2130706433/", "odd_address_form"), ("http://0x7f000001/", "odd_address_form"), ("http://127.1/", "odd_address_form"), ("http://017700000001/", "odd_address_form"),
        ("http://printer.local/", "internal_name"), ("http://db.internal/", "internal_name"), ("http://x.lan/", "internal_name"), ("http://a.b.localhost/", "internal_name"),
        ("http://user:pw@example.com/", "credentials_in_url"), ("http://example.com@127.0.0.1/", "credentials_in_url"),
        ("http://example.com:22/", "port"), ("http://example.com:6379/", "port"), ("http:///path", "no_host"),
        ("", "bad_url"), ("http://exa mple.com/", "bad_url"), ("http://example.com/\n", "bad_url"), ("http://example.com/" + "a" * 2100, "bad_url"),
    ]:
        check(f"Refused ({reason}): {url[:50]!r}", refusal(url) == reason)
    check("A value that is not text is refused", refusal(None) == "bad_url")
    mixed = lambda host, port, type=None: [(socket.AF_INET, 1, 6, "", ("93.184.216.34", port)), (socket.AF_INET, 1, 6, "", ("10.0.0.7", port))]
    check("A name that resolves to a public and a private address is refused", refusal("http://both.example.com/", mixed) == "private_address")
    inside = lambda host, port, type=None: [(socket.AF_INET, 1, 6, "", ("127.0.0.1", port))]
    check("A name that resolves to the loopback address is refused", refusal("http://127.0.0.1.nip.example.com/", inside) == "private_address")
    mapped = lambda host, port, type=None: [(socket.AF_INET6, 1, 6, "", ("::ffff:10.0.0.1", port, 0, 0))]
    check("A name that resolves to a mapped private address is refused", refusal("http://v6.example.com/", mapped) == "private_address")

    def unresolvable(host, port, type=None):
        raise socket.gaierror("no such name")
    check("A name that does not resolve is refused as unresolvable", refusal("http://no-such-name.example.com/", unresolvable) == "unresolvable")
    check("An address on the test allowance passes without a lookup", check_url("http://127.0.0.1:9000/x", allow=frozenset({("127.0.0.1", 9000)})) == "http://127.0.0.1:9000/x")
    check("The allowance covers that host and port only", refusal("http://127.0.0.1:9001/") == "port")
    check("The test allowance is read from SANDBOX_TEST_ALLOW and is empty by default", guard.allowed_for_tests({"SANDBOX_TEST_ALLOW": "127.0.0.1:9000, Host.Example:81"}) == frozenset({("127.0.0.1", 9000), ("host.example", 81)}) and guard.allowed_for_tests({}) == frozenset())
    check("The environment of this test run has no allowance", guard.allowed_for_tests() == frozenset())

    print("--- the settings")
    check("The shipped settings pass the check", sandbox.validate_config(CONFIG) is None)
    check("A link that is allowed cannot be listed for a visit", broken_config(lambda c: c.update(detonate_when=["ALLOW"])))
    check("A blocked link cannot be listed for a visit", broken_config(lambda c: c.update(detonate_when=["BLOCK"])))
    check("An empty list is refused", broken_config(lambda c: c.update(detonate_when=[])))
    check("A limit of zero is refused", broken_config(lambda c: c.update(max_per_message=0)))
    check("A limit that is not a number is refused", broken_config(lambda c: c.update(budget_per_hour="many")))
    check("strip_query must be true or false", broken_config(lambda c: c.update(strip_query="yes")))
    check("By default only the grey zone is visited and the query is removed", CONFIG["detonate_when"] == ["ALERT", "REVIEW"] and CONFIG["strip_query"] is True)
    check("The layer is off unless SANDBOX_ENABLED says so", not sandbox.enabled({}) and not sandbox.enabled({"SANDBOX_ENABLED": "false"}) and sandbox.enabled({"SANDBOX_ENABLED": "true"}) and sandbox.enabled({"SANDBOX_ENABLED": " 1 "}))
    check("The address of the service has a default and can be set", sandbox.service_url({}) == "http://sandbox:8090" and sandbox.service_url({"SANDBOX_URL": "http://x:1/"}) == "http://x:1")

    print("--- which links are opened")
    check("The fragment is always removed and the query by default", sandbox.prepare("https://a.example/p/q?id=alice@x.example&t=1#top", CONFIG) == "https://a.example/p/q")
    check("The query is kept when the setting says so", sandbox.prepare("https://a.example/p?id=1#top", {**CONFIG, "strip_query": False}) == "https://a.example/p?id=1")
    links = ["https://a.example/1", "https://b.example/2", "https://c.example/3", "https://d.example/4"]

    def results(*actions):
        return [{"final_action": action} for action in actions]
    check("Only grey-zone links are chosen", sandbox.pick(links, results("ALLOW", "REVIEW", "QUARANTINE", "ALERT"), CONFIG) == [1, 3])
    check("The more serious comes first, ties by position", sandbox.pick(links, results("ALERT", "REVIEW", "REVIEW", "ALERT"), {**CONFIG, "max_per_message": 4}) == [1, 2, 0, 3])
    check("No more than the limit per message", len(sandbox.pick(links, results("REVIEW", "REVIEW", "REVIEW", "REVIEW"), CONFIG)) == 2)
    check("One link per domain", sandbox.pick(["https://www.a.example/1", "https://shop.a.example/2", "https://b.example/3"], results("REVIEW", "REVIEW", "ALERT"), CONFIG) == [0, 2])
    check("Nothing is chosen when nothing is in the grey zone", sandbox.pick(links, results("ALLOW", "ALLOW", "QUARANTINE", "BLOCK"), CONFIG) == [])
    check("Fewer results than links is fine", sandbox.pick(links, results("REVIEW"), CONFIG) == [0])
    check("A link that cannot be read is skipped", sandbox.pick(["http://[bad/", "https://b.example/2"], results("REVIEW", "REVIEW"), CONFIG) == [1])

    print("--- what a visit means")
    reduce = lambda observation: sandbox.reduce(observation, BRANDS, EXECUTABLE)
    plain = reduce(seen())
    check("A plain page gives no signal", plain["reached"] and not any(plain[name] for name in sandbox.SIGNALS))
    form = reduce(seen(password_fields=1, form_hosts=["shop.example"]))
    check("A password field is a credential form", form["credential_form"] and not form["brand_login"] and not form["cross_domain_form"])
    check("A form on the same registered domain is not a cross-domain form", not reduce(seen(password_fields=1, form_hosts=["login.shop.example"]))["cross_domain_form"])
    check("A form sending to another registered domain is", reduce(seen(password_fields=1, form_hosts=["collector.other.example"]))["cross_domain_form"])
    check("A form without a password field cannot be a cross-domain form", not reduce(seen(form_hosts=["collector.other.example"]))["cross_domain_form"])
    check("A brand on a sign-in page of another domain is a brand login", reduce(seen(password_fields=1, brands_mentioned=["paypal"], final_host="paypal-secure.example"))["brand_login"])
    check("A brand's own domain is not", not reduce(seen(password_fields=1, brands_mentioned=["paypal"], final_host="www.paypal.com"))["brand_login"])
    check("A brand's domain used as a prefix of another is", reduce(seen(password_fields=1, brands_mentioned=["paypal"], final_host="paypal.com.evil.example"))["brand_login"])
    check("A brand without a password field is not a brand login", not reduce(seen(brands_mentioned=["paypal"], final_host="blog.example"))["brand_login"])
    check("A brand that is mentioned but not prominent is not a brand login", not reduce(seen(password_fields=1, brands_mentioned=["paypal"], brands_prominent=[], final_host="portal.example"))["brand_login"])
    check("A prominent brand on another domain is", reduce(seen(password_fields=1, brands_mentioned=["paypal"], brands_prominent=["paypal"], final_host="portal.example"))["brand_login"])
    check("A prominent brand on its own domain is not", not reduce(seen(password_fields=1, brands_prominent=["paypal"], final_host="www.paypal.com"))["brand_login"])
    check("Only prominent brands count when the field is present", not reduce(seen(password_fields=1, brands_mentioned=["paypal", "apple"], brands_prominent=[], final_host="x.example"))["brand_login"])
    check("A word that is not a known brand is ignored", not reduce(seen(password_fields=1, brands_mentioned=["acme"]))["brand_login"])
    check("A download of a program is flagged", reduce(seen(status="download", download=True, download_ext="exe"))["download_executable"])
    check("A download of a PDF is not", not reduce(seen(status="download", download=True, download_ext="pdf"))["download_executable"])
    check("A download without a type is not", not reduce(seen(status="download", download=True, download_ext=None))["download_executable"])
    gone = reduce(seen(status="unreachable", reason="ERR_NAME_NOT_RESOLVED", password_fields=1))
    check("A page that was not reached gives no signal, even when fields are reported", not gone["reached"] and not any(gone[name] for name in sandbox.SIGNALS))
    check("A missing field is read as nothing", reduce({"status": "ok"})["credential_form"] is False)
    check("The reduced facts hold no host, address or text", set(form) == {"status", "reached", "credential_form", "brand_login", "cross_domain_form", "download_executable", "redirects", "blocked"})

    real_ask, real_check = sandbox.ask, sandbox.check_url
    sandbox.check_url = guarded
    print("--- one link, with every limit")
    sandbox.reset()
    sent = []
    first = sandbox.open_link("https://login.shop.example/a/b?id=alice@victim.example&t=1#frag", CONFIG, fake(seen(password_fields=1), sent))
    check("A visit reports reduced facts", first["credential_form"] is True and first["status"] == "ok")
    check("The sandbox is asked for the address without query and fragment", sent == [("https://login.shop.example/a/b", sorted(BRANDS))])
    again = sandbox.open_link("https://login.shop.example/a/b?other=1", CONFIG, fake(seen(), sent))
    check("The same address is answered from the memory, not asked again", again["cached"] is True and again["credential_form"] is True and len(sent) == 1)
    check("The memory is keyed by a hash and holds facts only", all(len(key) == 64 and "shop.example" not in key for key in sandbox.CACHE) and "shop.example" not in json.dumps([value[1] for value in sandbox.CACHE.values()]))
    sandbox.open_link("https://login.shop.example/a/b", CONFIG, fake(seen(), sent), now=lambda: __import__("time").time() + 61 * 60)
    check("An answer is asked for again after the memory time", len(sent) == 2)
    sandbox.reset()
    check("A refused address makes no request", sandbox.open_link("http://127.0.0.1/x", CONFIG, fake(seen(), sent)) == {"status": "refused", "reason": "private_address", "reached": False} and len(sent) == 2)
    check("A refused address is not counted against the budget", len(sandbox.CALLS) == 0)
    tiny = {**CONFIG, "budget_per_hour": 2}
    states = [sandbox.open_link(f"https://site{n}.example/", tiny, fake(seen())) ["status"] for n in range(3)]
    check("After the hourly budget no more visits are made", states == ["ok", "ok", "skipped"])
    later = sandbox.open_link("https://site9.example/", tiny, fake(seen()), now=lambda: __import__("time").time() + 3700)
    check("The budget is free again an hour later", later["status"] == "ok")
    sandbox.reset()

    def down(address, brands, config):
        raise sandbox.SandboxError("the sandbox cannot be reached")
    check("A sandbox that cannot be reached gives 'unavailable', not an error", sandbox.open_link("https://down.example/", CONFIG, down)["status"] == "unavailable")
    check("An unavailable visit is not remembered", len(sandbox.CACHE) == 0)

    print("--- the HTTP side")
    service = ThreadingHTTPServer(("127.0.0.1", 0), Fixed)
    threading.Thread(target=service.serve_forever, daemon=True).start()
    environ = {"SANDBOX_URL": f"http://127.0.0.1:{service.server_address[1]}", "HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}
    os.environ.update({"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"})  # a proxy that is not there: the call must not use it

    def asked(mode):
        Fixed.mode = mode
        try:
            return sandbox.ask("https://x.example/", ["paypal"], CONFIG, environ)
        except sandbox.SandboxError as error:
            return error
    check("A good answer is returned as it is", asked("ok")["status"] == "ok")
    busy = asked("busy")
    check("A busy sandbox gives 503", isinstance(busy, sandbox.SandboxError) and busy.status == 503)
    check("An error of the sandbox gives 502", asked("broken").status == 502)
    check("An answer that is not JSON is refused", asked("text").status == 502)
    check("An answer without a status is refused", asked("nostatus").status == 502)
    try:
        sandbox.ask("https://x.example/", [], {**CONFIG, "request_seconds": 2}, {"SANDBOX_URL": "http://127.0.0.1:9"})
        unreachable = None
    except sandbox.SandboxError as error:
        unreachable = error
    check("A service that is not there gives 502", unreachable is not None and unreachable.status == 502)
    for key in ("HTTP_PROXY", "http_proxy"):
        os.environ.pop(key, None)

    print("--- a message with links")
    sandbox.reset()
    on = {"SANDBOX_ENABLED": "true"}
    mail_links = ["https://a.example/1", "https://b.example/2"]
    mail_results = results("REVIEW", "ALLOW")
    facts = Facts()
    sandbox.sandbox_facts(mail_links, mail_results, facts, "REVIEW", CONFIG, fake(seen(password_fields=1), sent), {})
    check("While the layer is off nothing is asked and nothing is added", facts.sandbox is None and not facts.signals)
    facts = Facts()
    calls = []
    sandbox.sandbox_facts(mail_links, mail_results, facts, "REVIEW", CONFIG, fake(seen(password_fields=1, brands_mentioned=["microsoft"], final_host="ms-login.example"), calls), on)
    check("A grey-zone link is opened and its signals are added", facts.signals == {"mail.sandbox_credential_form", "mail.sandbox_brand_login"} and len(calls) == 1)
    check("The summary holds counts only", facts.sandbox == {"enabled": True, "candidates": 1, "opened": 1, "reached": 1, "cached": 0, "refused": 0, "skipped": 0, "unavailable": 0, "blocked_requests": 0})
    facts = Facts()
    sandbox.reset()
    sandbox.sandbox_facts(["http://127.0.0.1/x"], results("REVIEW"), facts, "REVIEW", CONFIG, fake(seen(), calls), on)
    check("A refused link is counted as refused", facts.sandbox["refused"] == 1 and facts.sandbox["opened"] == 0 and not facts.signals)
    facts = Facts()
    sandbox.sandbox_facts(["https://z.example/"], results("REVIEW"), facts, "REVIEW", CONFIG, down, on)
    check("A sandbox that is down leaves the message to the other layers", facts.sandbox["unavailable"] == 1 and not facts.signals)
    facts = Facts()
    calls = []
    sandbox.reset()
    sandbox.sandbox_facts(mail_links, results("ALLOW", "QUARANTINE"), facts, "QUARANTINE", CONFIG, fake(seen(), calls), on)
    check("No link in the grey zone means no visit", calls == [] and facts.sandbox["candidates"] == 0)
    facts = Facts()
    sandbox.sandbox_facts(mail_links, results("REVIEW", "REVIEW"), facts, "QUARANTINE", CONFIG, fake(seen(), calls), on)
    check("A message that is already QUARANTINE is not visited, and the summary says why", calls == [] and facts.sandbox["already_decided"] is True and facts.sandbox["candidates"] == 0)
    facts = Facts()
    sandbox.sandbox_facts(mail_links, results("REVIEW", "REVIEW"), facts, "ALERT", CONFIG, fake(seen(), calls), on)
    check("A message that is below QUARANTINE is visited", len(calls) == 2 and "already_decided" not in facts.sandbox)

    print("--- the rules")
    order = ["ALLOW", "ALERT", "REVIEW", "QUARANTINE", "BLOCK"]

    def judged(link, *names):
        facts = Facts()
        facts.signals = {f"mail.sandbox_{name}" for name in names}
        return mailsignals.judge(link, facts, RULES)
    for names, expected, rule in [(("credential_form",), "REVIEW", "sandbox_credential_form"), (("brand_login",), "QUARANTINE", "sandbox_brand_login"),
                                  (("credential_form", "cross_domain_form"), "QUARANTINE", "sandbox_cross_domain_form"), (("download_executable",), "QUARANTINE", "sandbox_download_executable")]:
        outcome = judged("ALERT", *names)
        check(f"{rule}: {expected}", outcome["verdict"] == expected and rule in outcome["mail"]["rules"] and outcome["verdict_source"] == "mail")
    check("A cross-domain form needs a credential form to count", judged("ALLOW", "cross_domain_form")["verdict"] == "ALLOW")
    check("A verdict is never lowered", judged("QUARANTINE", "credential_form")["verdict"] == "QUARANTINE" and judged("BLOCK", "brand_login")["verdict"] == "BLOCK")
    check("A sandbox rule never gives BLOCK", all(rule["action"] != "BLOCK" for rule in RULES["rules"] if "sandbox" in rule["id"]))
    check("All four signals together give QUARANTINE at most", judged("ALLOW", *sandbox.SIGNALS)["verdict"] == "QUARANTINE")
    check("The answer shows the sandbox summary only when the layer ran", "sandbox" not in judged("ALLOW")["mail"] and "sandbox" in mailsignals.judge("ALLOW", Facts(sandbox={"enabled": True}), RULES)["mail"])
    check("The new signals and rules are in the rule file", set(f"mail.sandbox_{name}" for name in sandbox.SIGNALS) <= set(RULES["signals"]) and {"sandbox_credential_form", "sandbox_brand_login", "sandbox_cross_domain_form", "sandbox_download_executable"} <= {r["id"] for r in RULES["rules"]})

    print("--- the endpoints (called directly, with a temporary audit log)")
    folder = tempfile.mkdtemp()
    os.environ["AUDIT_DB_FILE"], os.environ["AUDIT_TOKEN_FILE"] = f"{folder}/audit.db", f"{folder}/api.token"
    os.environ["INTEL_ENABLED"] = "false"
    os.environ["EVAL_DIR"] = folder  # no text model of the live system may change the verdicts under test
    from app import audit, main as service_app
    from app.adaptive import Mode
    audit.reset_default_store()
    logged = []

    class Capture(logging.Handler):
        def emit(self, record):
            logged.append(record.getMessage())
    logging.getLogger().addHandler(Capture())
    logging.getLogger().setLevel(logging.DEBUG)
    answers = {"call": seen()}
    sandbox.ask = lambda address, brands, config, environ=os.environ: answers["call"]
    mail = lambda name: ingest.IngestRequest(raw=(SAMPLES / f"{name}.eml").read_text())
    try:
        os.environ.pop("SANDBOX_ENABLED", None)
        sandbox.reset()
        off = service_app.ingest_email(mail("sandbox_ip_link"), Mode.BASELINE_ONLY)
        check("While off, the link keeps its verdict and the answer has no sandbox part", off["verdict"] == "REVIEW" and off["verdict_source"] == "links" and "sandbox" not in off["mail"])
        os.environ["SANDBOX_ENABLED"] = "true"
        sandbox.reset()
        answers["call"] = seen(password_fields=1, brands_mentioned=["microsoft"], final_host="ms-secure-login.example", form_hosts=["collector.other.example"])
        phish = service_app.ingest_email(mail("sandbox_ip_link"), Mode.BASELINE_ONLY)
        check("A sign-in page of a brand on another domain raises the message to QUARANTINE", phish["verdict"] == "QUARANTINE" and phish["verdict_source"] == "mail" and phish["link_verdict"] == "REVIEW")
        check("The rules that fired are named", {"sandbox_credential_form", "sandbox_brand_login", "sandbox_cross_domain_form"} <= set(phish["mail"]["rules"]))
        check("The answer counts the visit", phish["mail"]["sandbox"]["opened"] == 1 and phish["mail"]["sandbox"]["reached"] == 1)
        check("A message raised by the sandbox names no single link", phish["verdict_event"] is None)
        entry = audit.get_store().entries(kind="mail_verdict", limit=10)[-1]["payload"]
        check("The audit entry holds signal and rule names", "mail.sandbox_brand_login" in entry["signals"] and "sandbox_brand_login" in entry["rules"])
        dump = json.dumps(phish) + json.dumps(audit.get_store().entries(limit=100), default=str) + "\n".join(logged)
        check("No address, host or page word in the answer, the log or the audit entries", not any(word in dump for word in ["1.1.1.1", "ms-secure-login", "collector.other", "ZZ-SBX-4471"]))
        sandbox.reset()
        answers["call"] = seen()
        clean = service_app.ingest_email(mail("sandbox_ip_link"), Mode.BASELINE_ONLY)
        check("A clean visit changes nothing", clean["verdict"] == "REVIEW" and clean["verdict_source"] == "links" and clean["mail"]["sandbox"]["opened"] == 1)
        sandbox.reset()
        sandbox.ask = lambda address, brands, config, environ=os.environ: (_ for _ in ()).throw(sandbox.SandboxError("down"))
        missing = service_app.ingest_email(mail("sandbox_ip_link"), Mode.BASELINE_ONLY)
        check("A sandbox that is down does not stop the message", missing["verdict"] == "REVIEW" and missing["mail"]["sandbox"]["unavailable"] == 1)
        sandbox.reset()
        spoof = (SAMPLES / "display_spoof.eml").read_text().rstrip("\n") + "\n\nhttp://1.1.1.1/login\n"
        decided_answer = service_app.ingest_email(ingest.IngestRequest(raw=spoof), Mode.BASELINE_ONLY)
        check("A message the mail rules already put in QUARANTINE is not visited", decided_answer["verdict"] == "QUARANTINE" and decided_answer["mail"]["sandbox"].get("already_decided") is True and decided_answer["mail"]["sandbox"]["opened"] == 0)
        sandbox.reset()
        counter = []
        sandbox.ask = lambda address, brands, config, environ=os.environ: counter.append(address) or seen()
        service_app.ingest_email(mail("phish_login"), Mode.BASELINE_ONLY)
        service_app.ingest_email(mail("benign_newsletter"), Mode.BASELINE_ONLY)
        check("Links that are already QUARANTINE or ALLOW are not opened", counter == [])
        sandbox.check_url = guarded
        refused = service_app.ingest_email(mail("text_lure_link"), Mode.BASELINE_ONLY)
        check("With the real guard the reserved address is counted as refused", counter == [] and refused["mail"]["sandbox"]["refused"] == 1 and refused["verdict"] == "REVIEW")
        sandbox.check_url = guarded

        print("--- the sandbox endpoints")
        answers["call"] = seen(password_fields=1)
        sandbox.ask = lambda address, brands, config, environ=os.environ: answers["call"]
        sandbox.reset()
        os.environ.pop("SANDBOX_ENABLED", None)

        def error_of(function, *args):
            try:
                function(*args)
            except sandbox.SandboxError as error:
                return error
            return None
        check("detonate says 409 while the layer is off", error_of(sandbox.analyze_url, sandbox.DetonateRequest(url="https://a.example/")).status == 409)
        os.environ["SANDBOX_ENABLED"] = "true"
        page = sandbox.analyze_url(sandbox.DetonateRequest(url="https://login.a.example/x?secret=1"))
        check("detonate reports the visit, the signals and the verdict from the page", page["signals"] == ["mail.sandbox_credential_form"] and page["verdict_from_page"] == "REVIEW" and page["rules"] == ["sandbox_credential_form"])
        check("detonate returns no address, host or text", "a.example" not in json.dumps(page) and "secret" not in json.dumps(page))
        answers["call"] = seen()
        check("A clean page gives ALLOW and no signal", sandbox.analyze_url(sandbox.DetonateRequest(url="https://clean.a.example/"))["verdict_from_page"] == "ALLOW")
        sandbox.check_url = guarded
        denied = error_of(sandbox.analyze_url, sandbox.DetonateRequest(url="http://169.254.169.254/latest/"))
        check("detonate refuses a forbidden address with 422 and a reason", denied.status == 422 and "private_address" in denied.message)
        sandbox.check_url = guarded
        sandbox.reset()
        for n in range(CONFIG["budget_per_hour"]):
            sandbox.open_link(f"https://b{n}.example/", CONFIG, fake(seen()))
        check("detonate says 429 when the hourly budget is used", error_of(sandbox.analyze_url, sandbox.DetonateRequest(url="https://over.example/")).status == 429)
        sandbox.reset()
        sandbox.ask = lambda address, brands, config, environ=os.environ: (_ for _ in ()).throw(sandbox.SandboxError("the sandbox cannot be reached"))
        check("detonate says 503 when the sandbox is down", error_of(sandbox.analyze_url, sandbox.DetonateRequest(url="https://x.example/")).status == 503)
        try:
            sandbox.DetonateRequest(url="https://a.example/", extra=1)
            extra_refused = False
        except ValueError:
            extra_refused = True
        check("The request body takes an address and nothing else", extra_refused)
        route = next(item for item in service_app.app.routes if getattr(item, "path", "") == "/sandbox/detonate")
        check("detonate needs the audit token", service_app.require_audit_token in [dep.call for dep in route.dependant.dependencies])
        status_route = next(item for item in service_app.app.routes if getattr(item, "path", "") == "/sandbox/status")
        check("status is open and detonate is a POST", not status_route.dependant.dependencies and "POST" in route.methods)
    finally:
        sandbox.ask, sandbox.check_url = real_ask, real_check
        os.environ.pop("SANDBOX_ENABLED", None)

    sandbox.reset()
    off_status = sandbox.status({}, CONFIG)
    check("status while off: not enabled and not probed", off_status["enabled"] is False and off_status["reachable"] is None and off_status["budget"]["used"] == 0)
    Fixed.mode = "ok"
    on_status = sandbox.status({"SANDBOX_ENABLED": "true", "SANDBOX_URL": f"http://127.0.0.1:{service.server_address[1]}"}, CONFIG)
    check("status while on: reachable when the service answers /health", on_status["enabled"] is True and on_status["reachable"] is True)
    check("status while on: not reachable when it does not", sandbox.status({"SANDBOX_ENABLED": "true", "SANDBOX_URL": "http://127.0.0.1:9"}, CONFIG)["reachable"] is False)
    check("status lists the settings that matter", {"detonate_when", "max_per_message", "strip_query", "budget", "cached_results"} <= set(on_status))
    check("Status never shows the address of the service", "127.0.0.1" not in json.dumps(on_status))

    print("--- the egress proxy")

    def through(egress, request: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", egress.port), timeout=5) as client:
            client.sendall(request)
            data = b""
            try:
                while True:
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                    if b"\r\n\r\n" in data and request.startswith(b"CONNECT"):
                        break
            except OSError:
                pass
            return data

    calls, connected = [], []

    def rebinding(host, port, type=None):  # public the first time it is asked, private every time after
        calls.append(host)
        address = "93.184.216.34" if len(calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    def connector(address, timeout=None):
        connected.append(address)
        local, remote = socket.socketpair()
        remote.close()
        return local

    egress = Egress(resolver=rebinding, connector=connector)
    egress.start()
    reply = through(egress, b"CONNECT rebind.test:443 HTTP/1.1\r\nHost: rebind.test:443\r\n\r\n")
    check("A tunnel to a name that checks out as public is opened", reply.startswith(b"HTTP/1.1 200"))
    check("The proxy connected to the address it checked", connected == [("93.184.216.34", 443)])
    check("The name was looked up once only (a second answer cannot change the target)", len(calls) == 1)
    reply = through(egress, b"CONNECT rebind.test:443 HTTP/1.1\r\n\r\n")
    check("The same name answering with a private address next time is refused", reply.startswith(b"HTTP/1.1 403") and len(connected) == 1)
    check("A refusal is counted and its reason kept", egress.blocked == 1 and egress.refusals == ["private_address"])
    egress.stop()

    egress = Egress(resolver=PUBLIC, connector=connector)
    egress.start()
    for target, why in (("localhost:443", "name"), ("10.0.0.5:443", "private"), ("169.254.169.254:80", "metadata"), ("example.com:22", "port"), ("intranet:443", "name")):
        reply = through(egress, f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())
        check(f"A tunnel to {target} is refused ({why})", reply.startswith(b"HTTP/1.1 403") and b"X-Egress-Refused" in reply)
    check("Nothing was connected for any of them", connected == [("93.184.216.34", 443)] and egress.blocked == 5)
    reply = through(egress, b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
    check("A web socket over plain http is refused", reply.startswith(b"HTTP/1.1 403") and "upgrade" in egress.refusals)
    reply = through(egress, b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")
    check("A chunked request is refused", reply.startswith(b"HTTP/1.1 400"))
    check("Something that is not a proxy request is refused", through(egress, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").startswith(b"HTTP/1.1 400"))
    egress.stop()

    class Origin(BaseHTTPRequestHandler):
        seen = []

        def do_GET(self):
            Origin.seen.append((self.path, self.headers.get("Connection"), self.headers.get("Proxy-Connection")))
            body = b"hello"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    origin_port = origin.server_address[1]
    egress = Egress(allow=frozenset({("127.0.0.1", origin_port)}))
    egress.start()
    reply = through(egress, f"GET http://127.0.0.1:{origin_port}/page?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Connection: keep-alive\r\n\r\n".encode())
    check("A plain http page is forwarded and its answer returned", reply.startswith(b"HTTP/1.0 200") or reply.startswith(b"HTTP/1.1 200"))
    check("... with the body", reply.endswith(b"hello"))
    check("... asked for with the path and query, one request per connection, without the proxy header",
          Origin.seen == [("/page?x=1", "close", None)])
    egress.stop()
    egress = Egress()
    egress.start()
    reply = through(egress, f"GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    check("The same local server is refused when it is not on the test allowance", reply.startswith(b"HTTP/1.1 403") and Origin.seen == [("/page?x=1", "close", None)])
    egress.stop()
    capped = Egress(resolver=PUBLIC, connector=connector, max_connections=2)
    capped.start()
    for _ in range(3):
        through(capped, b"CONNECT a.test:443 HTTP/1.1\r\n\r\n")
    check("Connections beyond the limit are refused", capped.blocked == 1 and capped.refusals == ["too_many_connections"])
    capped.stop()
    origin.shutdown()
    print()

    print("--- the package")
    code = "import sys; sys.modules['playwright'] = None; import app.sandboxd.guard, app.sandboxd.egress, app.sandboxd.probe, app.sandbox; print('imported')"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=Path(__file__).parent.parent)
    check("The API side imports without Playwright installed", done.stdout.strip() == "imported")
    check("The guard does not import Playwright", "playwright" not in Path(guard.__file__).read_text().replace("Playwright", ""))

    print()
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
