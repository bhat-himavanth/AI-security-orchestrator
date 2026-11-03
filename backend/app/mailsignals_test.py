"""Offline tests for the message-level evidence: link text, sender, authentication results, attachments, the rules, the audit entries.

    docker compose exec api python -m app.mailsignals_test
"""
import copy
import email
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stdout
from email import policy
from email.message import EmailMessage
from pathlib import Path

from fastapi import HTTPException

from app import ingest, mailsignals
from app.ingest_test import FakeImap
from app.mailsignals import Facts, MailboxOutcome
from app.privacy import message_reference

passed = failed = 0
RULES = mailsignals.load_rules()
SAMPLES = Path(__file__).parent / "data" / "mail_samples"


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def signals(raw: bytes | str) -> set:
    return mailsignals.facts_from_message(raw.encode() if isinstance(raw, str) else raw, RULES).signals


def html_mail(html: str, **headers) -> bytes:
    message = EmailMessage()
    for name, value in {"Subject": "s", "Message-ID": "<t@x>", **headers}.items():
        message[name] = value
    message.set_content(html, subtype="html")
    return message.as_bytes()


def headers_only(**headers) -> bytes:
    lines = [f"{name.replace('_', '-')}: {value}" for name, value in headers.items()]
    return ("\n".join(lines) + "\nContent-Type: text/plain\n\nhello\n").encode()


def with_attachment(filename: str) -> bytes:
    message = EmailMessage()
    message["Message-ID"] = "<a@x>"
    message.set_content("see attached")
    message.add_attachment(b"data", maintype="application", subtype="octet-stream", filename=filename)
    return message.as_bytes()


def rule_error(change) -> bool:
    broken = copy.deepcopy(RULES)
    change(broken)
    try:
        mailsignals.validate_rules(broken)
    except (ValueError, KeyError):
        return True
    return False


def main() -> int:
    print("--- the rule file")
    check("The shipped rule file passes the check", mailsignals.validate_rules(RULES) is None)
    check("A signal not named mail.* is refused", rule_error(lambda r: r["signals"].update({"other.x": "t"})))
    check("A rule with an unknown signal is refused", rule_error(lambda r: r["rules"][0].update(all=["mail.nope"])))
    check("A rule with an empty signal list is refused", rule_error(lambda r: r["rules"][0].update(all=[])))
    check("A rule that gives BLOCK is refused", rule_error(lambda r: r["rules"][0].update(action="BLOCK")))
    check("A rule with an unknown action is refused", rule_error(lambda r: r["rules"][0].update(action="DELETE")))
    check("A bad link_at_least is refused", rule_error(lambda r: r["rules"][0].update(link_at_least="MAYBE")))
    check("Two rules with one id are refused", rule_error(lambda r: r["rules"].append(dict(r["rules"][0]))))
    check("An unknown mechanism is refused", rule_error(lambda r: r["authentication"].update(mechanisms=["spf", "arc"])))
    check("An extension with a dot or capitals is refused", rule_error(lambda r: r["attachments"]["executable"].append(".EXE")))
    check("An extension in two groups is refused", rule_error(lambda r: r["attachments"]["document"].append("exe")))
    check("A limit of 0 is refused", rule_error(lambda r: r["limits"].update(max_anchor_text=0)))

    print("--- the text a link shows")
    check("A text that is a domain is read", mailsignals.shown_domain("www.paypal.com", 200) == "paypal.com")
    check("A text that is a full address is read", mailsignals.shown_domain("https://www.paypal.com/account/confirm.", 200) == "paypal.com")
    check("A sentence is not a domain claim", mailsignals.shown_domain("Visit paypal.com now", 200) is None)
    check("Words are not a domain claim", mailsignals.shown_domain("Verify your account", 200) is None)
    check("A very long text is not read", mailsignals.shown_domain("a." * 150 + "com", 200) is None)
    check("A different domain gives a mismatch", "mail.link_text_mismatch" in signals(html_mail('<a href="https://evil-site.example/x">www.mybank.example</a>')))
    check("The same domain is no mismatch", "mail.link_text_mismatch" not in signals(html_mail('<a href="https://www.mybank.example/login">mybank.example</a>')))
    check("A sub-domain of the same domain is no mismatch", "mail.link_text_mismatch" not in signals(html_mail('<a href="https://login.mybank.example/x">www.mybank.example</a>')))
    check("A text that is not a domain gives no signal", signals(html_mail('<a href="https://evil-site.example/x">Click here</a>')) == set())
    check("A mailto target is not checked", signals(html_mail('<a href="mailto:a@b.example">www.mybank.example</a>')) == set())
    check("A relative target is not checked", signals(html_mail('<a href="/login">www.mybank.example</a>')) == set())
    found = signals(html_mail('<a href="https://click.tracker.example/x">https://www.paypal.com/confirm</a>'))
    check("A known brand's domain shown, another reached: the brand signal as well", {"mail.link_text_mismatch", "mail.link_text_brand_mismatch"} <= found)
    check("A brand domain shown and reached on another of its own domains is no mismatch of brand", "mail.link_text_brand_mismatch" not in signals(html_mail('<a href="https://www.paypal.me/x">paypal.com</a>')))
    wrapped = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.mybank.example%2Flogin&data=1"
    check("A gateway-wrapped link to the shown domain is no mismatch", "mail.link_text_mismatch" not in signals(html_mail(f'<a href="{wrapped}">www.mybank.example</a>')))
    wrapped_other = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-site.example%2F&data=1"
    check("A gateway-wrapped link to another domain is a mismatch", "mail.link_text_mismatch" in signals(html_mail(f'<a href="{wrapped_other}">www.mybank.example</a>')))
    check("An IP address behind a domain text is a mismatch", "mail.link_text_mismatch" in signals(html_mail('<a href="http://203.0.113.9/login">www.mybank.example</a>')))
    check("Text split by markup is joined", "mail.link_text_mismatch" in signals(html_mail('<a href="https://evil-site.example/"><b>www.</b>mybank.example</a>')))
    check("Broken markup does not stop the check", isinstance(signals(html_mail('<a href="https://x.example/" <<<>>> www.mybank.example')), set))
    counted = mailsignals.facts_from_message(html_mail('<a href="https://evil-site.example/">mybank.example</a><a href="https://ok.example/">ok.example</a>'), RULES)
    check("The counts say how many were checked and how many differed", counted.counts["anchors_checked"] == 2 and counted.counts["link_text_mismatches"] == 1)

    print("--- the servers' verdict on the sender")
    check("A failed SPF check is a signal", "mail.auth_fail" in signals(headers_only(Authentication_Results="mx.example; spf=fail smtp.mailfrom=a.example")))
    check("A failed DMARC check is a signal", "mail.auth_fail" in signals(headers_only(Authentication_Results="mx.example; dkim=pass; dmarc=fail")))
    check("A soft fail is a signal", "mail.auth_fail" in signals(headers_only(Authentication_Results="mx.example; spf=softfail")))
    check("All checks passing is no signal", "mail.auth_fail" not in signals(headers_only(Authentication_Results="mx.example; spf=pass; dkim=pass; dmarc=pass")))
    check("No result and neutral are no signal", "mail.auth_fail" not in signals(headers_only(Authentication_Results="mx.example; spf=none; dkim=neutral")))
    check("No header is no signal", "mail.auth_fail" not in signals(headers_only(Subject="x")))
    two = "Authentication-Results: mx.own.example; spf=pass; dkim=pass\nAuthentication-Results: fake.example; spf=fail\nContent-Type: text/plain\n\nhi\n"
    check("Only the topmost header counts: a lower one added by the sender is ignored", "mail.auth_fail" not in signals(two))
    flipped = "Authentication-Results: mx.own.example; spf=fail\nAuthentication-Results: fake.example; spf=pass\nContent-Type: text/plain\n\nhi\n"
    check("A failure in the topmost header counts", "mail.auth_fail" in signals(flipped))
    trusting = copy.deepcopy(RULES)
    trusting["authentication"]["trusted_authserv_ids"] = ["mx.own.example"]
    check("A header from a server that is not trusted is ignored", "mail.auth_fail" not in mailsignals.facts_from_message(headers_only(Authentication_Results="mx.other.example; spf=fail"), trusting).signals)
    check("A header from a trusted server counts", "mail.auth_fail" in mailsignals.facts_from_message(headers_only(Authentication_Results="mx.own.example; spf=fail"), trusting).signals)
    onlydkim = copy.deepcopy(RULES)
    onlydkim["authentication"]["mechanisms"] = ["dkim"]
    check("Only the configured mechanisms count", "mail.auth_fail" not in mailsignals.facts_from_message(headers_only(Authentication_Results="mx; spf=fail; dkim=pass"), onlydkim).signals)

    print("--- who the message says it is from")
    check("A Reply-To on another domain is a signal", "mail.reply_to_differs" in signals(headers_only(From="A <a@one.example>", Reply_To="b@two.example")))
    check("A Reply-To on the same domain is no signal", "mail.reply_to_differs" not in signals(headers_only(From="A <a@one.example>", Reply_To="b@mail.one.example")))
    check("No Reply-To is no signal", "mail.reply_to_differs" not in signals(headers_only(From="A <a@one.example>")))
    check("A brand in the display name and a foreign address is a signal", "mail.display_name_brand" in signals(headers_only(From='"PayPal Support" <help@mailer.example>')))
    check("A brand in the display name and its own address is no signal", "mail.display_name_brand" not in signals(headers_only(From='"PayPal" <service@paypal.com>')))
    check("A brand in the display name and a sub-domain of its own is no signal", "mail.display_name_brand" not in signals(headers_only(From='"PayPal" <service@mail.paypal.com>')))
    check("A word that only contains a brand is no signal", "mail.display_name_brand" not in signals(headers_only(From='"Snapple Fans" <hi@juice.example>')))
    check("The brand is found whatever the case and punctuation", "mail.display_name_brand" in signals(headers_only(From='"Micro-PAYPAL.Team" <x@mailer.example>')))
    check("No address gives no brand signal", "mail.display_name_brand" not in signals(headers_only(From='"PayPal"')))
    check("A broken From header does not crash", isinstance(signals(b"From: <<<>>>\nTo: x\n\nhi\n"), set))

    print("--- attachments")
    check("An .exe is executable", "mail.attachment_executable" in signals(with_attachment("setup.exe")))
    check("A script is executable", "mail.attachment_executable" in signals(with_attachment("run.js")))
    check("A disk image is executable", "mail.attachment_executable" in signals(with_attachment("invoice.iso")))
    check("A web page is html", "mail.attachment_html" in signals(with_attachment("statement.HTML")))
    check("A plain pdf is nothing", signals(with_attachment("report.pdf")) == set())
    check("A zip file is nothing", signals(with_attachment("photos.zip")) == set())
    both = signals(with_attachment("invoice.pdf.exe"))
    check("A pdf that is an .exe is executable and a double extension", {"mail.attachment_executable", "mail.attachment_double_extension"} <= both)
    check("A name with dots and a final exe is still executable", "mail.attachment_executable" in signals(with_attachment("a.b.c.exe")))
    check("An html file behind a document extension is a double extension", "mail.attachment_double_extension" in signals(with_attachment("statement.pdf.html")))
    check("A name without an extension is nothing", signals(with_attachment("README")) == set())
    check("The text part of a message is not an attachment", signals("Subject: x\nContent-Type: text/plain\n\nhi\n") == set())
    forwarded = EmailMessage()
    forwarded["Message-ID"] = "<f@x>"
    forwarded.set_content("see the forwarded message")
    forwarded.add_attachment(email.message_from_bytes(with_attachment("setup.exe"), policy=policy.default))
    check("An attachment inside a forwarded message is found", "mail.attachment_executable" in signals(forwarded.as_bytes()))
    check("An html attachment is not mistaken for the body", "mail.link_text_mismatch" not in signals(with_attachment("a.html")))

    print("--- the verdict of a message")
    facts = lambda *names: Facts(signals=set(names))
    check("No signal leaves the verdict of the links", mailsignals.judge("ALLOW", Facts(), RULES)["verdict"] == "ALLOW" and mailsignals.judge("ALLOW", Facts(), RULES)["verdict_source"] == "links")
    check("A text mismatch alone raises ALLOW to ALERT", mailsignals.judge("ALLOW", facts("mail.link_text_mismatch"), RULES)["verdict"] == "ALERT")
    check("A text mismatch with a risky link gives QUARANTINE", mailsignals.judge("ALERT", facts("mail.link_text_mismatch"), RULES)["verdict"] == "QUARANTINE")
    check("A text mismatch with a harmless link does not", mailsignals.judge("ALLOW", facts("mail.link_text_mismatch"), RULES)["verdict"] != "QUARANTINE")
    check("A brand text mismatch gives REVIEW", mailsignals.judge("ALLOW", facts("mail.link_text_mismatch", "mail.link_text_brand_mismatch"), RULES)["verdict"] == "REVIEW")
    check("A failed authentication alone gives ALERT", mailsignals.judge("ALLOW", facts("mail.auth_fail"), RULES)["verdict"] == "ALERT")
    check("A failed authentication and a Reply-To elsewhere give REVIEW", mailsignals.judge("ALLOW", facts("mail.auth_fail", "mail.reply_to_differs"), RULES)["verdict"] == "REVIEW")
    check("A Reply-To elsewhere alone changes nothing", mailsignals.judge("ALLOW", facts("mail.reply_to_differs"), RULES)["verdict"] == "ALLOW")
    check("A brand name and a failed authentication give QUARANTINE", mailsignals.judge("ALLOW", facts("mail.display_name_brand", "mail.auth_fail"), RULES)["verdict"] == "QUARANTINE")
    check("An executable attachment gives QUARANTINE", mailsignals.judge("ALLOW", facts("mail.attachment_executable"), RULES)["verdict"] == "QUARANTINE")
    check("An html attachment gives REVIEW", mailsignals.judge("ALLOW", facts("mail.attachment_html"), RULES)["verdict"] == "REVIEW")
    check("A rule never lowers the verdict of the links", mailsignals.judge("BLOCK", facts("mail.attachment_html"), RULES)["verdict"] == "BLOCK")
    check("When the links decide, the source says links", mailsignals.judge("QUARANTINE", facts("mail.attachment_html"), RULES)["verdict_source"] == "links")
    check("Nothing gives BLOCK", mailsignals.judge("ALLOW", facts(*RULES["signals"]), RULES)["verdict"] != "BLOCK")
    every = mailsignals.judge("ALLOW", facts(*RULES["signals"]), RULES)
    check("The answer names the rules that applied and no text", every["mail"]["rules"] == [rule["id"] for rule in RULES["rules"] if rule.get("link_at_least") is None] and set(every) == {"verdict", "verdict_source", "link_verdict", "mail"})

    print("--- the endpoint (called directly, with a temporary audit log)")
    folder = tempfile.mkdtemp()
    os.environ["AUDIT_DB_FILE"], os.environ["AUDIT_TOKEN_FILE"] = f"{folder}/audit.db", f"{folder}/api.token"
    os.environ["INTEL_ENABLED"] = "false"
    from app import audit, main as service
    from app.adaptive import Mode
    audit.reset_default_store()

    def endpoint(name: str):
        return service.ingest_email(ingest.IngestRequest(raw=(SAMPLES / f"{name}.eml").read_text()), Mode.BASELINE_ONLY)

    expected = {"phish_login": ("QUARANTINE", "links"), "benign_newsletter": ("ALLOW", "links"), "safelink_wrapped": ("QUARANTINE", "links"),
                "no_links": ("ALLOW", "links"), "ip_link": ("REVIEW", "links"), "text_mismatch": ("REVIEW", "mail"), "auth_fail": ("REVIEW", "mail"),
                "auth_pass": ("ALLOW", "links"), "display_spoof": ("QUARANTINE", "mail"), "attachment_exe": ("QUARANTINE", "mail"), "attachment_html": ("REVIEW", "mail")}
    answers = {name: endpoint(name) for name in expected}
    for name, (verdict, source) in expected.items():
        check(f"{name}: {verdict} from the {source}", (answers[name]["verdict"], answers[name]["verdict_source"]) == (verdict, source))
    check("A message raised by the mail rules names no single link", answers["text_mismatch"]["verdict_event"] is None and answers["text_mismatch"]["link_verdict"] == "ALLOW")
    check("A message decided by a link still names it", answers["phish_login"]["verdict_event"] == answers["phish_login"]["results"][0]["event_id"])
    check("Authentication that passes changes nothing", answers["auth_pass"]["mail"]["signals"] == [])
    check("The answer carries the audit position of the message", all("seq" in item["audit"] and len(item["audit"]["hash"]) == 64 for item in answers.values()))
    entries = audit.get_store().entries(kind="mail_verdict", limit=100)
    check("One mail_verdict entry per message", len(entries) == len(expected))
    first = next(item for item in entries if item["payload"]["source"] == "mail")
    check("An entry holds the verdict, the signals and the rules", {"message_ref", "verdict", "link_verdict", "source", "signals", "rules", "links_found", "links_analyzed"} <= set(first["payload"]))
    dump = json.dumps(entries) + json.dumps(list(answers.values()), default=str)
    forbidden = ["ZZ-MARKER-8842", "ZZ-SENDER-8842", "ZZ-ATTACH-8842", "invoice.pdf.exe", "statement.html", "PayPal Support", "mailer-notes", "shipments-update", "tracker-example", "other-domain", "user@mail.example"]
    check("No subject, sender, display name, file name, link or address in the answers or the log", not any(word in dump for word in forbidden))
    check("The samples really hold what the check looks for", all(word in (SAMPLES / f"{name}.eml").read_text() for word, name in [("ZZ-MARKER-8842", "text_mismatch"), ("ZZ-SENDER-8842", "display_spoof"), ("ZZ-ATTACH-8842", "attachment_exe")]))
    split = service.ingest_email(ingest.IngestRequest(html='<a href="https://evil-site.example/">www.mybank.example</a>', message_id="<split@x>"), Mode.BASELINE_ONLY)
    check("A message split by a tool is checked for link text only", split["mail"]["signals"] == ["mail.link_text_mismatch"] and split["verdict"] in ("ALERT", "QUARANTINE"))
    check("The same message again gives the same verdict", endpoint("auth_fail")["verdict"] == answers["auth_fail"]["verdict"])
    try:
        service.ingest_email(ingest.IngestRequest(raw="   "), Mode.BASELINE_ONLY)
        check("An empty message is still refused", False)
    except HTTPException as error:
        check("An empty message is still refused", error.status_code == 422)

    print("--- what the poller did")
    done = service.ingest_outcome(MailboxOutcome(message_ref=answers["phish_login"]["message_ref"], verdict="QUARANTINE", action="move", done=True))
    logged = audit.get_store().entries(kind="mailbox_action", limit=10)
    check("A reported move is written to the audit log", len(logged) == 1 and logged[0]["payload"] == {"verdict": "QUARANTINE", "action": "move", "done": True} and done["seq"] == logged[0]["seq"])
    check("The entry is filed under the keyed form of the message reference, not under the plain hash",
          logged[0]["subject"] == message_reference(answers["phish_login"]["message_ref"]) != answers["phish_login"]["message_ref"])
    check("The chain still verifies", audit.get_store().verify()["ok"] is True)
    for bad in ({"message_ref": "short", "verdict": "ALLOW", "action": "move", "done": True}, {"message_ref": "a" * 16, "verdict": "NOPE", "action": "move", "done": True},
                {"message_ref": "a" * 16, "verdict": "ALLOW", "action": "delete", "done": True}):
        try:
            MailboxOutcome(**bad)
            check("A malformed outcome is refused", False)
        except ValueError:
            check("A malformed outcome is refused", True)
    reports = []
    messages = {1: html_mail("see https://a.example/", **{"Message-ID": "<m1@x>"}), 2: html_mail("see https://b.example/", **{"Message-ID": "<m2@x>"})}

    def run(report, box=None, apply=True, verdicts=("QUARANTINE", "ALLOW")):
        box = box or FakeImap(messages)
        sequence = iter(verdicts)
        buffer = io.StringIO()
        post = lambda raw, mode: {"verdict": next(sequence), "message_ref": "f" * 16, "links_analyzed": 1, "links_found": 1}
        with redirect_stdout(buffer):
            summary = ingest.poll_once(lambda s: box, post, ingest.load_config(), {"host": "h", "user": "u", "password": "x", "folder": None},
                                       apply=apply, path=Path(tempfile.mkdtemp()) / "s.json", say=print, report=report)
        return summary, buffer.getvalue()

    run(lambda outcome: reports.append(outcome) or True)
    check("With --apply every change is reported, and only changes", reports == [{"message_ref": "f" * 16, "verdict": "QUARANTINE", "action": "move", "done": True}])
    reports.clear()
    run(lambda outcome: reports.append(outcome) or True, apply=False)
    check("A dry run reports nothing", reports == [])
    _, output = run(lambda outcome: False)
    check("A report that fails is noted and does not stop the poller", "could not be recorded in the audit log" in output and "uid 2" in output)
    _, output = run(None, verdicts=("QUARANTINE", "ALLOW"))
    check("A line does not mention the mail rules when the links decided", "(mail rules)" not in output)
    with redirect_stdout(io.StringIO()) as buffer:
        ingest.poll_once(lambda s: FakeImap({1: messages[1]}), lambda raw, mode: {"verdict": "REVIEW", "verdict_source": "mail", "message_ref": "f" * 16, "links_analyzed": 0, "links_found": 0},
                         ingest.load_config(), {"host": "h", "user": "u", "password": "x", "folder": None}, path=Path(tempfile.mkdtemp()) / "s.json", say=print)
    check("A line says when the mail rules decided", "verdict REVIEW (mail rules): would flag" in buffer.getvalue())
    _, output = run(None)
    check("Without a reporter nothing changes in the output", "could not be recorded" not in output)
    check("The reporter returns False when the service cannot be reached", ingest.http_report("http://127.0.0.1:9", {"message_ref": "f" * 16, "verdict": "ALLOW", "action": "flag", "done": True}) is False)

    print()
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
