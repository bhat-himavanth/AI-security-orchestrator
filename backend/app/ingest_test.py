"""Offline tests for mail ingestion: reading links, the verdict, the endpoint, privacy and the mailbox poller (with a fake mailbox).

    docker compose exec api python -m app.ingest_test
"""
import base64
import copy
import imaplib
import io
import json
import os
import re
import sys
import tempfile
from contextlib import redirect_stdout
from email.message import EmailMessage
from pathlib import Path

from fastapi import HTTPException

from app import ingest
from app.schemas import SecurityEvent

passed = failed = 0
CONFIG = ingest.load_config()
SAMPLES = Path(__file__).parent / "data" / "mail_samples"
PUNY = "xn--micrsoft-login-secure-khr.xyz"


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def links(raw: bytes | str, found: dict | None = None) -> list[str]:
    return ingest.parse_message(raw.encode() if isinstance(raw, str) else raw, found or CONFIG).links


def mail(body: str, kind: str = "plain", **headers) -> bytes:
    message = EmailMessage()
    for name, value in {"Subject": "s", "Message-ID": "<t@x>", **headers}.items():
        message[name] = value
    message.set_content(body, subtype=kind)
    return message.as_bytes()


def raises(function, *args) -> ingest.IngestError | None:
    try:
        function(*args)
    except ingest.IngestError as error:
        return error
    return None


def config_error(change) -> bool:
    broken = copy.deepcopy(CONFIG)
    change(broken)
    try:
        ingest.validate_config(broken)
    except (ValueError, KeyError):
        return True
    return False


# ---- a fake mailbox ----
class FakeImap:
    def __init__(self, messages, validity="7", move_works=True):
        self.messages, self.validity, self.move_works = dict(messages), validity, move_works
        self.calls, self.readonly, self.created, self.loggedout = [], None, [], False

    def select(self, folder, readonly=False):
        self.readonly = readonly
        return ("OK", [b"1"])

    def response(self, name):
        return (name, [self.validity.encode()])

    def create(self, folder):
        self.created.append(folder)
        return ("NO", [b"exists"])

    def logout(self):
        self.loggedout = True
        return ("BYE", [])

    def uid(self, command, *args):
        self.calls.append((command,) + args)
        if command == "SEARCH":
            return ("OK", [" ".join(str(uid) for uid in sorted(self.messages)).encode()])
        if command == "FETCH" and args[1] == "(RFC822.SIZE)":
            return ("OK", [f"{args[0]} (UID {args[0]} RFC822.SIZE {len(self.messages[int(args[0])])})".encode()])
        if command == "FETCH":
            return ("OK", [(f"{args[0]} (UID {args[0]} BODY[] {{1}}".encode(), self.messages[int(args[0])]), b")"])
        if command == "MOVE":
            if not self.move_works:
                raise imaplib.IMAP4.error("command MOVE illegal in state SELECTED")
            return ("OK", [b"done"])
        return ("OK", [b"done"])

    def commands(self):
        return [call[0] for call in self.calls]


def poll(box, verdicts, apply=False, state=None, found=None, settings=None, post=None):
    seen = []

    def fake_post(raw, mode):
        seen.append(raw)
        if post:
            return post(raw, mode)
        return {"verdict": verdicts[len(seen) - 1] if isinstance(verdicts, list) else verdicts, "links_analyzed": 1, "links_found": 1}

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        summary = ingest.poll_once(lambda s: box, fake_post, found or CONFIG, settings or {"host": "h", "user": "u", "password": "SECRET-PW-1", "folder": None},
                                   apply=apply, path=state, say=print)
    return summary, buffer.getvalue(), seen


def main() -> int:
    print("--- the settings")
    check("The shipped settings pass the check", ingest.validate_config(CONFIG) is None)
    check("A limit of 0 is refused", config_error(lambda c: c["limits"].update(max_links=0)))
    check("A skip scheme in capitals is refused", config_error(lambda c: c.update(skip_schemes=["MAILTO"])))
    check("A verdict order that misses an action is refused", config_error(lambda c: c.update(verdict_order=["ALLOW", "BLOCK"])))
    check("A mailbox action that does not exist is refused", config_error(lambda c: c["mailbox"]["actions"].update(BLOCK="delete")))
    check("A mailbox rule missing an action is refused", config_error(lambda c: c["mailbox"]["actions"].pop("ALERT")))
    check("A folder name with a control character is refused", config_error(lambda c: c["mailbox"].update(quarantine_folder="a\nb")))
    check("A wrapper without parameters is refused", config_error(lambda c: c["unwrap"]["wrappers"][0].update(params=[])))
    check("Two wrappers with the same id are refused", config_error(lambda c: c["unwrap"]["wrappers"].append(dict(c["unwrap"]["wrappers"][0]))))

    print("--- finding links")
    check("A link written in plain text is found", links(mail("see https://a.example/x now")) == ["https://a.example/x"])
    check("Punctuation after a link in text is not part of it", links(mail("go to https://a.example/x, then https://b.example/y.")) == ["https://a.example/x", "https://b.example/y"])
    check("A www address gets http://", links(mail("visit www.a.example/p")) == ["http://www.a.example/p"])
    check("An HTML link target is found, with entities read", links(mail('<a href="https://a.example/?a=1&amp;b=2">x</a>', "html")) == ["https://a.example/?a=1&b=2"])
    check("A form target is found", links(mail('<form action="https://f.example/post"><input></form>', "html")) == ["https://f.example/post"])
    check("An image map target is found", links(mail('<map><area href="https://m.example/"></map>', "html")) == ["https://m.example/"])
    check("A link inside a script is not taken from the page text", links(mail("<script>var u='https://s.example/';</script><p>hi</p>", "html")) == [])
    check("A link written as visible text in HTML is found", links(mail("<p>open https://v.example/a today</p>", "html")) == ["https://v.example/a"])
    got = ingest.parse_message(mail('<a href="mailto:a@b.example">m</a><a href="tel:123">t</a><a href="cid:img1">c</a>', "html"), CONFIG)
    check("mailto, tel and cid targets are skipped and counted", got.links == [] and got.stats["scheme_skipped"] == 3)
    got = ingest.parse_message(mail('<a href="#top">t</a><a href="/login">l</a><a href="page.html">p</a>', "html"), CONFIG)
    check("A fragment and relative targets are skipped and counted", got.links == [] and got.stats["relative_skipped"] == 3)
    check("A protocol-relative target gets https:", links(mail('<a href="//p.example/x">x</a>', "html")) == ["https://p.example/x"])
    check("javascript: and data: targets are kept for the checks to judge", len(links(mail('<a href="javascript:alert(1)">x</a><a href="data:text/html,hi">y</a>', "html"))) == 2)
    check("A scheme broken by a tab is still recognised as javascript:", links(mail('<a href="java&#9;script:alert(1)">x</a>', "html"))[0].replace("\t", "").startswith("javascript:"))
    check("A mailto broken by a line break is still skipped", links(mail('<a href="mail&#10;to:a@b.example">x</a>', "html")) == [])
    got = ingest.parse_message(mail("https://a.example/1 https://a.example/1 https://a.example/1"), CONFIG)
    check("Repeats are removed and counted", got.links == ["https://a.example/1"] and got.stats["duplicates"] == 2)
    combo = EmailMessage()
    combo["Message-ID"] = "<c@x>"
    combo.set_content("text link https://text.example/")
    combo.add_alternative('<a href="https://html.example/">h</a>', subtype="html")
    check("In a message with both parts the HTML target is first and the text link second", links(combo.as_bytes()) == ["https://html.example/", "https://text.example/"])
    check("A link repeated in both parts is counted once", len(links((SAMPLES / "phish_login.eml").read_bytes())) == 2)
    got = ingest.parse_message(mail("a " + "https://a.example/" + "x" * 2100), CONFIG)
    check("A link over the length limit is skipped and counted", got.links == [] and got.stats["too_long"] == 1)
    got = ingest.parse_message((SAMPLES / "many_links.eml").read_bytes(), CONFIG)
    check("More links than the limit: 15 found, 10 kept", got.links_found == 15 and len(got.links) == 10)
    check("The first links are the ones kept", got.links[0].endswith("Topic_1") and got.links[-1].endswith("Topic_10"))

    print("--- encodings and structure")
    check("Quoted-printable text is decoded", links(b"Message-ID: <q@x>\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\nsee https://q.example/a=3Db\n") == ["https://q.example/a=b"])
    body = base64.b64encode(b"open https://b64.example/z").decode()
    check("Base64 text is decoded", links(f"Message-ID: <b@x>\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{body}\n") == ["https://b64.example/z"])
    check("An iso-8859-1 message is read", links("Message-ID: <i@x>\nContent-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: 8bit\n\ncaf\xe9 https://i.example/\n".encode("latin-1")) == ["https://i.example/"])
    check("An unknown charset name does not stop the message", links(b"Message-ID: <u@x>\nContent-Type: text/plain; charset=no-such-charset\n\nsee https://u.example/\n") == ["https://u.example/"])
    check("An HTML-only message is read", links((SAMPLES / "benign_newsletter.eml").read_bytes()) == ["https://en.wikipedia.org/wiki/Python_(programming_language)", "https://www.python.org/downloads/"])
    outer = EmailMessage()
    outer["Message-ID"] = "<o@x>"
    outer.set_content("see the attachment")
    outer.add_attachment(b"link https://attached.example/ in a file", maintype="text", subtype="plain", filename="notes.txt")
    got = ingest.parse_message(outer.as_bytes(), CONFIG)
    check("A text attachment is not read and is counted", got.links == [] and got.stats["attachments_skipped"] == 1)
    inner = EmailMessage()
    inner["Message-ID"] = "<in@x>"
    inner.set_content("forwarded https://forwarded.example/p")
    fwd = EmailMessage()
    fwd["Message-ID"] = "<fw@x>"
    fwd.set_content("please check this")
    fwd.add_attachment(inner)
    check("A message forwarded as an attachment is read through", links(fwd.as_bytes()) == ["https://forwarded.example/p"])
    tiny = copy.deepcopy(CONFIG)
    tiny["limits"]["max_parts"] = 2
    tall = EmailMessage()
    tall["Message-ID"] = "<tp@x>"
    tall.set_content("one https://one.example/")
    tall.add_related("two https://two.example/")
    tall.add_related("three https://three.example/")
    got = ingest.parse_message(tall.as_bytes(), tiny)
    check("The part limit stops the reading and says so", got.stats["parts_truncated"] is True and "https://three.example/" not in got.links)
    check("An empty message is refused with 422", getattr(raises(ingest.parse_message, b"", CONFIG), "status", 0) == 422)
    check("A message over the size limit is refused with 413", getattr(raises(ingest.parse_message, b"x" * (CONFIG["limits"]["max_message_bytes"] + 1), CONFIG), "status", 0) == 413)
    check("Random bytes do not crash the reader", isinstance(ingest.parse_message(os.urandom(5000), CONFIG).links, list))
    check("A header-only message has no links and no crash", links(b"Subject: nothing\n\n") == [])

    print("--- links hidden behind a security gateway")
    wrapped = f"https://eur01.safelinks.protection.outlook.com/?url=http%3A%2F%2F{PUNY}%2Fv&data=1"
    check("A Microsoft Safe Links address is replaced by its destination", ingest.unwrap(wrapped, CONFIG) == (f"http://{PUNY}/v", 1))
    check("A Google redirect is replaced by its destination", ingest.unwrap("https://www.google.com/url?q=https%3A%2F%2Fa.example%2Fp&sa=D", CONFIG) == ("https://a.example/p", 1))
    check("A Google address that is not a redirect is left alone", ingest.unwrap("https://www.google.com/search?q=https%3A%2F%2Fa.example", CONFIG)[1] == 0)
    check("A host that only starts with the gateway name is not unwrapped", ingest.unwrap("https://safelinks.protection.outlook.com.evil.example/?url=http%3A%2F%2Fa.example", CONFIG)[1] == 0)
    check("A destination that is not a web address is not followed", ingest.unwrap("https://x.safelinks.protection.outlook.com/?url=javascript%3Aalert(1)", CONFIG)[1] == 0)
    twice = "https://a.safelinks.protection.outlook.com/?url=" + "https%3A%2F%2Fb.safelinks.protection.outlook.com%2F%3Furl%3Dhttp%253A%252F%252Fend.example%252F"
    check("A wrapper inside a wrapper is followed", ingest.unwrap(twice, CONFIG) == ("http://end.example/", 2))
    off = copy.deepcopy(CONFIG)
    off["unwrap"]["enabled"] = False
    check("With unwrapping off the wrapper stays", ingest.unwrap(wrapped, off) == (wrapped, 0))
    check("The sample with a wrapped link yields the real destination", links((SAMPLES / "safelink_wrapped.eml").read_bytes()) == [f"http://{PUNY}/verify/account"])

    print("--- message identity")
    one = ingest.parse_message(mail("a https://a.example/", **{"Message-ID": "<same@x>"}) , CONFIG)
    two = ingest.parse_message(mail("different https://b.example/", **{"Message-ID": "<same@x>"}), CONFIG)
    other = ingest.parse_message(mail("a https://a.example/", **{"Message-ID": "<other@x>"}), CONFIG)
    check("The reference comes from the Message-ID", one.ref == two.ref and one.ref != other.ref)
    check("The reference is 16 hex characters", re.fullmatch(r"[0-9a-f]{16}", one.ref) is not None)
    bare = b"Subject: x\n\nhello https://nid.example/\n"
    check("Without a Message-ID the content decides, the same every time", ingest.parse_message(bare, CONFIG).ref == ingest.parse_message(bare, CONFIG).ref)
    events = ingest.build_events(ingest.parse_message((SAMPLES / "many_links.eml").read_bytes(), CONFIG))
    check("Every event id is valid, unique and carries only the link", len(events) == 10 and len({e.event_id for e in events}) == 10 and all(set(e.payload) == {"url"} for e in events))
    check("Event ids are numbered from 1 after the reference", events[0].event_id.endswith("-1") and events[9].event_id.endswith("-10"))
    check("An event id fits the event rules", all(isinstance(SecurityEvent(event_id=e.event_id, payload={}), SecurityEvent) for e in events))

    print("--- the request")
    for name, kwargs in {"nothing": {}, "raw and parts": {"raw": "x", "text": "y"}, "raw and raw_base64": {"raw": "x", "raw_base64": "eA=="}}.items():
        try:
            ingest.IngestRequest(**kwargs)
            check(f"A request with {name} is refused", False)
        except ValueError:
            check(f"A request with {name} is refused", True)
    check("Text and html together are accepted", ingest.IngestRequest(text="a", html="<p>b</p>").html == "<p>b</p>")
    check("Raw text is read", ingest.parse_request(ingest.IngestRequest(raw=mail("see https://r.example/").decode())).links == ["https://r.example/"])
    check("Base64 is read", ingest.parse_request(ingest.IngestRequest(raw_base64=base64.b64encode(mail("see https://r64.example/")).decode())).links == ["https://r64.example/"])
    check("Bad base64 is refused with 422", getattr(raises(ingest.parse_request, ingest.IngestRequest(raw_base64="!!notbase64!!")), "status", 0) == 422)
    check("Pre-split html and text are read", ingest.parse_request(ingest.IngestRequest(html='<a href="https://h.example/">x</a>', text="t https://t.example/")).links == ["https://h.example/", "https://t.example/"])
    check("Empty parts are refused with 422", getattr(raises(ingest.parse_request, ingest.IngestRequest(text="  ", html="")), "status", 0) == 422)
    check("A given message id decides the reference of split parts", ingest.parse_request(ingest.IngestRequest(text="https://x.example/", message_id="<m@x>")).ref == ingest.parse_request(ingest.IngestRequest(text="https://y.example/", message_id="<m@x>")).ref)

    print("--- the verdict")
    parsed = ingest.Parsed(ref="0" * 16, links=[], links_found=0, stats=ingest.new_stats())
    pick = lambda actions: ingest.assemble(parsed, [{"event_id": f"e{i}", "final_action": a} for i, a in enumerate(actions)], CONFIG)
    check("No links: ALLOW with the reason no_links", pick([])["verdict"] == "ALLOW" and pick([])["reason"] == "no_links" and pick([])["verdict_event"] is None)
    check("The strongest action wins", pick(["ALLOW", "REVIEW", "ALERT"])["verdict"] == "REVIEW" and pick(["ALLOW", "REVIEW", "ALERT"])["verdict_event"] == "e1")
    check("QUARANTINE outranks REVIEW and BLOCK outranks QUARANTINE", pick(["REVIEW", "QUARANTINE"])["verdict"] == "QUARANTINE" and pick(["QUARANTINE", "BLOCK", "ALLOW"])["verdict"] == "BLOCK")
    check("All ALLOW stays ALLOW with the first link named", pick(["ALLOW", "ALLOW"])["verdict"] == "ALLOW" and pick(["ALLOW", "ALLOW"])["verdict_event"] == "e0")
    check("Ties name the first link", pick(["REVIEW", "REVIEW"])["verdict_event"] == "e0")
    parsed_more = ingest.Parsed(ref="0" * 16, links=[], links_found=15, stats=ingest.new_stats())
    check("Links that were not analysed are counted", ingest.assemble(parsed_more, [{"event_id": "e", "final_action": "ALLOW"}], CONFIG)["links_not_analyzed"] == 14)

    print("--- the endpoint (called directly, with a temporary audit log)")
    folder = tempfile.mkdtemp()
    os.environ["AUDIT_DB_FILE"], os.environ["AUDIT_TOKEN_FILE"] = f"{folder}/audit.db", f"{folder}/api.token"
    os.environ["INTEL_ENABLED"] = "false"  # the expected verdicts do not depend on downloaded feeds
    from app import audit, main as service
    from app.adaptive import Mode
    audit.reset_default_store()

    def endpoint(name: str, **kwargs):
        return service.ingest_email(ingest.IngestRequest(raw=(SAMPLES / f"{name}.eml").read_text()), Mode.BASELINE_ONLY, **kwargs)

    phish = endpoint("phish_login")
    check("The phishing sample is QUARANTINE", phish["verdict"] == "QUARANTINE" and phish["links_found"] == 2 and phish["links_analyzed"] == 2)
    check("The verdict names the link that caused it", phish["verdict_event"] == phish["results"][0]["event_id"])
    check("The benign footer link is ALLOW", phish["results"][1]["final_action"] == "ALLOW")
    check("The newsletter is ALLOW", endpoint("benign_newsletter")["verdict"] == "ALLOW")
    wrapped_result = endpoint("safelink_wrapped")
    check("The wrapped phishing link is QUARANTINE and one wrapper was removed", wrapped_result["verdict"] == "QUARANTINE" and wrapped_result["skipped"]["unwrapped"] == 1)
    check("A message without links is ALLOW, reason no_links", endpoint("no_links")["reason"] == "no_links" and endpoint("no_links")["verdict"] == "ALLOW")
    many_result = endpoint("many_links")
    check("The many-links sample: 15 found, 10 analysed, 5 not analysed", (many_result["links_found"], many_result["links_analyzed"], many_result["links_not_analyzed"]) == (15, 10, 5))
    check("A numeric IP link is REVIEW and goes to the analyst queue", endpoint("ip_link")["verdict"] == "REVIEW" and endpoint("ip_link")["results"][0]["queue"] == "analyst_review")
    try:
        service.ingest_email(ingest.IngestRequest(raw="   "), Mode.BASELINE_ONLY)
        check("An empty message gives an HTTP error", False)
    except HTTPException as error:
        check("An empty message gives HTTP 422", error.status_code == 422)
    again = endpoint("phish_login")
    check("Posting the same message again gives the same verdict and ids", again["verdict"] == phish["verdict"] and [r["event_id"] for r in again["results"]] == [r["event_id"] for r in phish["results"]])
    audited = audit.get_store().entries(limit=500)
    dump = json.dumps(audited, default=str)
    answer = json.dumps([phish, wrapped_result, many_result], default=str)
    check("The audit log holds entries for the decisions", len(audited) >= 10)
    sample = (SAMPLES / "phish_login.eml").read_text()
    forbidden = ["ZZ-MARKER-7431", "ZZ-SENDER-5521", "Account Team", "victim@mail.example", PUNY, "wikipedia.org", "Your account will be closed"]
    check("The answer holds no subject, sender, text or link", not any(word in answer for word in forbidden))
    check("The audit log holds no subject, sender, text or link", not any(word in dump for word in forbidden))
    check("The sample really contains what the privacy checks look for", all(word in sample for word in ["ZZ-MARKER-7431", "ZZ-SENDER-5521", PUNY]))

    print("--- the mailbox poller")
    state = Path(folder) / "state.json"
    msgs = {uid: mail(f"https://m{uid}.example/", **{"Message-ID": f"<m{uid}@x>"}) for uid in range(1, 16)}
    found3 = copy.deepcopy(CONFIG)
    found3["mailbox"]["first_run_messages"] = 3
    box = FakeImap(msgs)
    summary, output, seen = poll(box, "ALLOW", state=state, found=found3)
    check("Dry run, first time: the last 3 messages are read", summary["new"] == 3 and summary["processed"] == 3 and len(seen) == 3)
    check("Dry run opens the folder read-only", box.readonly is True)
    check("Dry run changes nothing in the mailbox", not set(box.commands()) & {"MOVE", "COPY", "STORE"} and box.created == [])
    check("Dry run remembers nothing", not state.exists())
    check("Messages are fetched with PEEK so they stay unread", any(call[0] == "FETCH" and "PEEK" in call[2] for call in box.calls if len(call) > 2))
    check("Dry run output is labelled", "(dry run)" in output and "uid 15" in output)
    box = FakeImap(msgs)
    summary, output, seen = poll(box, "ALLOW", apply=True, state=state, found=found3)
    check("Apply, first time: the last 3 messages, folder opened for changes", summary["processed"] == 3 and box.readonly is False)
    saved = json.loads(state.read_text())
    entry = next(iter(saved.values()))
    check("The position is saved under a hash, not the address", entry == {"uidvalidity": "7", "last_uid": 15} and re.fullmatch(r"[0-9a-f]{16}", next(iter(saved))) is not None)
    box = FakeImap(msgs)
    summary, _, seen = poll(box, "ALLOW", apply=True, state=state, found=found3)
    check("A second run finds nothing new", summary["new"] == 0 and seen == [])
    msgs[16], msgs[17] = mail("https://m16.example/", **{"Message-ID": "<m16@x>"}), mail("https://m17.example/", **{"Message-ID": "<m17@x>"})
    summary, _, seen = poll(FakeImap(msgs), "ALLOW", apply=True, state=state, found=found3)
    check("New mail is picked up from where it stopped", summary["new"] == 2 and len(seen) == 2)
    box = FakeImap(msgs, validity="99")
    summary, output, _ = poll(box, "ALLOW", apply=True, state=state, found=found3)
    check("A changed UIDVALIDITY starts again and says so", summary["new"] == 3 and "UIDVALIDITY changed" in output)
    check("The new validity is saved", next(iter(json.loads(state.read_text()).values()))["uidvalidity"] == "99")

    fresh = lambda: Path(tempfile.mkdtemp()) / "s.json"
    two_msgs = {1: msgs[1], 2: msgs[2]}
    box = FakeImap(two_msgs)
    summary, output, _ = poll(box, ["QUARANTINE", "BLOCK"], apply=True, state=fresh())
    check("QUARANTINE and BLOCK are moved with MOVE", box.commands().count("MOVE") == 2 and summary["applied"] == 2 and box.created == ["AI-Quarantine"])
    check("The destination folder is the configured one", all(call[2] == "AI-Quarantine" for call in box.calls if call[0] == "MOVE"))
    box = FakeImap(two_msgs, move_works=False)
    summary, _, _ = poll(box, ["QUARANTINE", "BLOCK"], apply=True, state=fresh())
    store_calls = [call for call in box.calls if call[0] == "STORE"]
    check("Without MOVE the message is copied, then marked deleted", box.commands().count("COPY") == 2 and len(store_calls) == 2 and store_calls[0][2:] == ("+FLAGS", r"(\Deleted)"))
    check("The fallback never empties the mailbox", "EXPUNGE" not in box.commands() and summary["applied"] == 2)
    box = FakeImap(two_msgs)
    summary, _, _ = poll(box, ["REVIEW", "ALLOW"], apply=True, state=fresh())
    flagged = [call for call in box.calls if call[0] == "STORE"]
    check("REVIEW is flagged, ALLOW is left alone", len(flagged) == 1 and flagged[0][2:] == ("+FLAGS", r"(\Flagged)") and "MOVE" not in box.commands())
    box = FakeImap(two_msgs)
    summary, output, _ = poll(box, ["QUARANTINE", "REVIEW"], apply=False, state=fresh())
    check("Dry run names what it would do and does it not", "would move to AI-Quarantine" in output and "would flag" in output and not set(box.commands()) & {"MOVE", "STORE", "COPY"})
    quiet = copy.deepcopy(CONFIG)
    quiet["mailbox"]["actions"]["QUARANTINE"] = "none"
    box = FakeImap(two_msgs)
    poll(box, "QUARANTINE", apply=True, state=fresh(), found=quiet)
    check("An action set to none changes nothing", not set(box.commands()) & {"MOVE", "STORE", "COPY"})

    big = copy.deepcopy(CONFIG)
    big["limits"]["max_message_bytes"] = 400
    summary, output, seen = poll(FakeImap({1: b"x" * 500, 2: mail("https://ok.example/")}), "ALLOW", apply=True, state=fresh(), found=big)
    check("A message over the size limit is skipped without being downloaded", summary["too_large"] == 1 and len(seen) == 1)

    def down(raw, mode):
        raise ingest.ApiDown("URLError")

    state_down = fresh()
    summary, output, seen = poll(FakeImap({1: msgs[1], 2: msgs[2]}), "ALLOW", apply=True, state=state_down, post=down)
    check("When the API is down the poller stops and says so", summary["stopped"] is not None and "STOP" in output)
    check("Nothing is marked as done, so the messages are tried again", not state_down.exists() and summary["processed"] == 0)
    calls = {"n": 0}

    def flaky(raw, mode):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"verdict": "ALLOW", "links_analyzed": 1, "links_found": 1}
        raise ingest.ApiDown("HTTP 502")

    state_flaky = fresh()
    summary, _, _ = poll(FakeImap({1: msgs[1], 2: msgs[2]}), "ALLOW", apply=True, state=state_flaky, post=flaky)
    check("A message done before the failure stays done", next(iter(json.loads(state_flaky.read_text()).values()))["last_uid"] == 1 and summary["processed"] == 1)

    def refused(raw, mode):
        raise ingest.ApiRejected(422)

    state_refused = fresh()
    summary, output, _ = poll(FakeImap({1: msgs[1], 2: msgs[2]}), "ALLOW", apply=True, state=state_refused, post=refused)
    check("A message the API refuses is skipped and counted, the next one still runs", summary["rejected"] == 2 and summary["stopped"] is None)
    check("A refused message is not retried forever", next(iter(json.loads(state_refused.read_text()).values()))["last_uid"] == 2)

    secret_msg = mail("https://s.example/", Subject="ZZ-SUBJECT-9917", From="ZZ-FROM-4410@x.example")
    box = FakeImap({1: secret_msg})
    summary, output, _ = poll(box, "ALLOW", apply=True, state=fresh())
    check("The output holds no password, subject, sender or link", not any(word in output for word in ["SECRET-PW-1", "ZZ-SUBJECT-9917", "ZZ-FROM-4410", "s.example"]))
    check("The connection is closed afterwards", box.loggedout is True)
    check("A folder that cannot be opened is an error", box_error())
    check("A missing password is reported by name", env_error())
    base = {"IMAP_HOST": "imap.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "p"}
    check("By default the connection is encrypted on port 993", ingest.settings_from_env(base)["encrypted"] is True and ingest.settings_from_env(base)["port"] == 993)
    check("A local test server may be used without encryption, on port 143", ingest.settings_from_env({**base, "IMAP_HOST": "localhost", "IMAP_SSL": "false"})["port"] == 143)
    check("A docker service name may be used without encryption", ingest.settings_from_env({**base, "IMAP_HOST": "testmail", "IMAP_SSL": "false"})["encrypted"] is False)
    check("A real host over an unencrypted connection is refused", plain_refused({**base, "IMAP_SSL": "false"}))
    check("An explicit port overrides the default", ingest.settings_from_env({**base, "IMAP_PORT": "1143"})["port"] == 1143)
    check("The saved state holds no password, user or host", not any(word in state.read_text() for word in ["SECRET-PW-1", '"u"', '"h"']))

    print()
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


def box_error() -> bool:
    class NoFolder(FakeImap):
        def select(self, folder, readonly=False):
            return ("NO", [b"no such folder"])

    try:
        poll(NoFolder({}), "ALLOW", state=Path(tempfile.mkdtemp()) / "s.json")
    except ValueError as error:
        return "cannot open the folder" in str(error)
    return False


def plain_refused(env: dict) -> bool:
    try:
        ingest.settings_from_env(env)
    except ValueError as error:
        return "local test server" in str(error)
    return False


def env_error() -> bool:
    try:
        ingest.settings_from_env({"IMAP_HOST": "h", "IMAP_USER": "u"})
    except ValueError as error:
        return "IMAP_PASSWORD" in str(error) and "IMAP_HOST" not in str(error)
    return False


if __name__ == "__main__":
    sys.exit(main())
