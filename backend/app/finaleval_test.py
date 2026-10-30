"""Offline tests for Phase 20, the final evaluation of the mail pipeline (app/finaleval.py).

    docker compose exec api python -m app.finaleval_test

The mail is invented. Nothing here needs the network, the model, the feeds or the sandbox.
"""
import copy
import io
import json
import mailbox
import os
import sys
import tempfile
from contextlib import redirect_stdout
from email.message import EmailMessage
from pathlib import Path

from app import experiment, finaleval, sandbox, stats, textclf, textdata, textsynth
from app.ingest import load_config as ingest_config
from app.mailsignals import facts_from_message, load_rules

passed = failed = 0
TEMPORARY = tempfile.TemporaryDirectory()
os.environ["EVAL_DIR"] = TEMPORARY.name
ORDER = ingest_config()["verdict_order"]
RULES = load_rules()
CANARY = "canary7731"


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def refused(function, *args, **kwargs) -> bool:
    try:
        function(*args, **kwargs)
    except ValueError:
        return True
    except Exception:  # noqa: BLE001 - a different failure is a different bug
        return False
    return False


def quiet(function, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return function(*args, **kwargs)


def run_cli(*args: str) -> tuple[int, str]:
    output = io.StringIO()
    with redirect_stdout(output):
        code = finaleval.main(list(args))
    return code, output.getvalue()


def mail(subject: str, body: str, sender: str = "Alex <alex@example.org>", html: str | None = None, headers: dict | None = None, attachments: tuple = (), number: int = 1) -> bytes:
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, f"{CANARY}-user@example.net", subject
    message["Message-ID"] = f"<fe-{number}@example.org>"
    for name, value in (headers or {}).items():
        message[name] = value
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")
    for name in attachments:
        message.add_attachment(b"MZ placeholder", maintype="application", subtype="octet-stream", filename=name)
    return message.as_bytes()


def write_mbox(name: str, messages: list[bytes]) -> str:
    path = Path(TEMPORARY.name) / name
    path.unlink(missing_ok=True)
    box = mailbox.mbox(str(path))
    for raw in messages:
        box.add(raw)
    box.flush()
    box.close()
    return str(path)


PHISH_ONE = mail("Verify your account today", "Dear customer, your account is locked. Verify now.", sender="PayPal Support <help@secure-login-verify.example.net>",
                 html='<p>Dear customer <a href="http://secure-login-verify.example.net/a">www.paypal.com</a> to keep your account.</p>',
                 headers={"Authentication-Results": "mx.example.net; spf=fail smtp.mailfrom=secure-login-verify.example.net; dkim=none"},
                 attachments=("invoice.pdf.exe",), number=1)
PHISH_TWO = mail("Payment pending", f"Hello, a payment of 4,200 is pending. Confirm at http://198.51.100.7/{CANARY}/login before it is returned.", number=2)
BENIGN_ONE = mail("Lunch on Friday", f"Hi, are you free for lunch on Friday? I booked a table for {CANARY} and two others. See you there.", number=3)
BENIGN_TWO = mail("Minutes of the meeting", "The minutes are at https://www.wikipedia.org/wiki/Minutes and the next meeting is on Tuesday at ten.", number=4)


# ---------- settings ----------

def test_settings() -> None:
    found = finaleval.settings()
    check("The settings file is valid", True)
    claimed = [signal for entry in found["families"].values() for signal in entry["signals"]]
    check("Every mail signal belongs to exactly one family", sorted(claimed) == sorted(load_rules()["signals"]))
    check("Only the sandbox cannot be replayed offline", [name for name, entry in found["families"].items() if not entry["offline"]] == ["sandbox"])
    check("The three operating points are nested", set(found["operating_points"]["quarantine_or_higher"]) < set(found["operating_points"]["review_or_higher"]) < set(found["operating_points"]["alert_or_higher"]))
    broken = copy.deepcopy(found)
    broken["families"]["text"]["signals"].append("mail.auth_fail")
    check("A signal in two families is refused", refused(finaleval.validate_settings, broken))
    broken = copy.deepcopy(found)
    broken["families"]["sender"]["signals"].remove("mail.display_name_brand")
    check("A signal that belongs to no family is refused", refused(finaleval.validate_settings, broken))
    broken = copy.deepcopy(found)
    broken["families"]["text"]["offline"] = False
    check("A family wrongly marked as not replayable is refused", refused(finaleval.validate_settings, broken))
    broken = copy.deepcopy(found)
    broken["default_point"] = "never"
    check("An unknown default operating point is refused", refused(finaleval.validate_settings, broken))
    broken = copy.deepcopy(found)
    broken["operating_points"]["alert_or_higher"] = ["MAYBE"]
    check("An operating point with an unknown verdict is refused", refused(finaleval.validate_settings, broken))
    del broken["families"]["sandbox"]
    check("A missing family is refused", refused(finaleval.validate_settings, broken))


def test_configurations() -> None:
    families = finaleval.OFFLINE_ORDER
    configs = finaleval.configurations(families)
    check("17 configurations for 5 families", len(configs) == 1 + 5 + 1 + 1 + 5 + 5)
    check("links_only has the links and no family", configs["links_only"] == {"links": True, "families": []})
    check("full has the links and every family", configs["full"] == {"links": True, "families": families})
    check("no_links has every family and no links", configs["no_links"] == {"links": False, "families": families})
    check("full-text has everything but the text", configs["full-text"]["families"] == ["link_text", "authentication", "sender", "attachments"] and configs["full-text"]["links"])
    check("text_only has the text alone", configs["text_only"] == {"links": False, "families": ["text"]})
    without = finaleval.configurations([name for name in families if name != "text"])
    check("Without a model there is no text configuration", not {"links+text", "full-text", "text_only"} & set(without) and len(without) == 1 + 4 + 1 + 1 + 4 + 4)


# ---------- the verdict of a configuration ----------

def record(label: str, signals: dict | None = None, actions: list[str] | None = None, routes: list[str] | None = None, source: str = "s", keys: list[str] | None = None, ms: float = 1.0) -> dict:
    actions = actions or []
    return {"label": label, "source": source, "digest": os.urandom(6).hex(), "link_keys": keys or [f"h{number:010d}" for number in range(len(actions))], "link_actions": actions,
            "link_routes": routes or ["rules"] * len(actions), "signals": {name: sorted((signals or {}).get(name, [])) for name in finaleval.OFFLINE_ORDER}, "text": None,
            "ms": {name: ms for name in finaleval.TIMED}}


HAND = (
    [record("phishing", {"link_text": ["mail.link_text_mismatch"]}, source="p"),                                   # words about the link: ALERT
     record("phishing", {"authentication": ["mail.auth_fail"]}, ["ALERT"], ["ai"], source="p"),                    # failed auth next to a risky link: QUARANTINE
     record("phishing", {"attachments": ["mail.attachment_executable"]}, source="p"),                              # a program attached: QUARANTINE
     record("phishing", {"text": ["mail.text_phishing_strong", "mail.text_phishing_like"]}, source="p"),           # strong wording: REVIEW
     record("phishing", {}, ["REVIEW"], ["ai"], source="p"),                                                         # the link alone: REVIEW
     record("phishing", {}, [], source="p")]                                                                         # nothing seen: ALLOW
    + [record("benign", {}, [], source="b") for _ in range(5)]
    + [record("benign", {"link_text": ["mail.link_text_mismatch"]}, [], source="b"),                                # a newsletter: ALERT
       record("benign", {}, ["REVIEW"], ["ai"], source="b")]                                                         # a link the rules dislike: REVIEW
)


def test_verdicts() -> None:
    full = finaleval.verdicts(HAND, {"links": True, "families": finaleval.OFFLINE_ORDER}, ORDER, RULES)
    check("full gives the expected verdicts", full == ["ALERT", "QUARANTINE", "QUARANTINE", "REVIEW", "REVIEW", "ALLOW"] + ["ALLOW"] * 5 + ["ALERT", "REVIEW"])
    links = finaleval.verdicts(HAND, {"links": True, "families": []}, ORDER, RULES)
    check("links_only sees the link verdicts and nothing else", links == ["ALLOW", "ALERT", "ALLOW", "ALLOW", "REVIEW", "ALLOW"] + ["ALLOW"] * 5 + ["ALLOW", "REVIEW"])
    no_links = finaleval.verdicts(HAND, {"links": False, "families": finaleval.OFFLINE_ORDER}, ORDER, RULES)
    check("without the links a rule that needs a risky link does not fire (auth fail alone is ALERT)", no_links[1] == "ALERT" and no_links[4] == "ALLOW")
    text_only = finaleval.verdicts(HAND, {"links": False, "families": ["text"]}, ORDER, RULES)
    check("the text alone raises only the message with the wording", text_only[3] == "REVIEW" and text_only.count("ALLOW") == len(HAND) - 1)
    check("a verdict is never lower than the link verdict", all(ORDER.index(a) >= ORDER.index(b) for a, b in zip(full, links)))
    check("every verdict is one of the known verdicts and never BLOCK", set(full) <= set(ORDER) - {"BLOCK"})
    check("a message with no links has the strongest link verdict ALLOW", finaleval.link_verdict_of(HAND[0], ORDER) == "ALLOW")
    check("... and with two links the stronger one", finaleval.link_verdict_of(record("benign", actions=["ALERT", "QUARANTINE", "ALLOW"]), ORDER) == "QUARANTINE")


def test_analysis() -> None:
    meta = {"name": "hand", "model": {"name": "m"}, "feeds": False, "by_source": {}}
    result = finaleval.analyse(meta, HAND, "review_or_higher", 50)
    full, links = result["configs"]["full"], result["configs"]["links_only"]
    check("full finds 4 of 6 phishing at REVIEW or higher, links only finds 1", (full["tp"], full["phishing"]) == (4, 6) and links["tp"] == 1)
    check("... and flags 1 of 7 benign messages, as the links alone do", (full["fp"], full["benign"]) == (1, 7) and links["fp"] == 1)
    check("the interval is the Wilson interval of the counts", list(full["recall_ci"]) == list(stats.wilson(4, 6)))
    alert = finaleval.analyse(meta, HAND, "alert_or_higher", 0)["configs"]
    check("at ALERT or higher the newsletter is a false alarm too", alert["full"]["fp"] == 2 and alert["full"]["tp"] == 5)
    blocked = finaleval.analyse(meta, HAND, "quarantine_or_higher", 0)["configs"]
    check("at QUARANTINE or higher only the two serious messages are found", blocked["full"]["tp"] == 2 and blocked["full"]["fp"] == 0)
    leave = result["compare"]["full-attachments vs full"]
    check("removing the attachments family loses the program-attachment phishing (recall -16.7 points)", leave["recall_difference"]["value"] == -0.1667)
    check("... and costs nothing in false alarms", leave["false_positive_rate_difference"]["value"] == 0.0)
    add = result["compare"]["links+text vs links_only"]
    check("adding the text family to the links finds one more phishing message", add["recall_difference"]["value"] == 0.1667)
    check("the comparison carries a McNemar test", set(add["mcnemar_all"]) == {"b", "c", "p_value"})
    check("with reps 0 there is no bootstrap interval", finaleval.analyse(meta, HAND, "review_or_higher", 0)["compare"]["full vs links_only"]["recall_difference"]["ci"] is None)
    check("the verdicts of full are counted", result["verdicts_full"] == {"ALERT": 2, "ALLOW": 6, "QUARANTINE": 2, "REVIEW": 3})
    check("per source: the phishing source is detected 4 of 6, the benign source flagged 1 of 7", result["by_source"]["p"]["flagged"] == 4 and result["by_source"]["b"]["flagged"] == 1)
    check("an unknown operating point is refused", refused(finaleval.analyse, meta, HAND, "sometimes"))
    meta_no_model = {**meta, "model": None}
    names = finaleval.analyse(meta_no_model, HAND, "review_or_higher", 0)["configs"]
    check("without a text model the text configurations are absent", "full-text" not in names and "text_only" not in names and "links+authentication" in names)


def test_frequency() -> None:
    config = sandbox.load_config()
    grey = [record("benign", actions=["ALERT"], routes=["rules"], keys=["hA"]),                                        # one grey link: one visit
            record("benign", actions=["ALERT", "REVIEW", "ALERT"], routes=["ai", "ai", "rules"], keys=["hA", "hB", "hC"]),  # three grey links: two visits (the limit)
            record("benign", actions=["ALERT", "ALERT"], routes=["rules", "rules"], keys=["hA", "hA"]),                  # one domain twice: one visit
            record("benign", actions=["QUARANTINE", "ALERT"], routes=["rules", "ai"], keys=["hA", "hB"]),                # decided already: no visit
            record("benign", actions=["ALLOW"], routes=["rules"], keys=["hA"]),                                         # clean: no visit
            record("benign", actions=[], keys=[]),                                                                    # no link
            record("phishing", actions=["REVIEW"], routes=["ai"], keys=["hZ"])]
    full = finaleval.verdicts(grey, {"links": True, "families": finaleval.OFFLINE_ORDER}, ORDER, RULES)
    result = finaleval.frequency(grey, full, ORDER)
    benign = result["benign"]
    check("the benign messages and their link events are counted", benign["messages"] == 6 and benign["link_events"] == 9)
    check("links sent to the AI: 3 of 9", benign["ai_events"] == 3 and benign["ai_event_share"] == 0.3333)
    check("messages with at least one AI call: 2 of 6", benign["messages_with_ai"] == 2)
    check("AI calls per 1000 messages follow", benign["ai_calls_per_1000_messages"] == 500.0)
    check("a message already QUARANTINE is not sent to the sandbox", benign["already_decided"] == 1)
    check("the sandbox visits are 1 + 2 + 1 = 4 over 3 messages", benign["sandbox_visits"] == 4 and benign["sandbox_messages"] == 3)
    check("... that is 666.7 visits per 1000 messages", benign["sandbox_visits_per_1000_messages"] == 666.7)
    check("the limits come from sandbox.json", result["sandbox_max_per_message"] == config["max_per_message"] and result["sandbox_budget_per_hour"] == config["budget_per_hour"])
    check("the assumed AI duration comes from routing.json", result["assumed_ai_ms"] == 30000)
    check("a class with no message has no rates", finaleval.frequency([grey[0]], full[:1], ORDER)["phishing"]["ai_event_share"] is None)
    real = ["https://a.example.com/x", "https://www.a.example.com/y", "https://b.example.org/z"]
    fake = [f"https://{finaleval.domain_key(link)}.example/" for link in real]
    results = [{"final_action": "ALERT"}] * 3
    check("a domain is reduced to a hash and the sandbox picks the same links with it", sandbox.pick(real, results, config, ORDER) == sandbox.pick(fake, results, config, ORDER))
    check("the hash of a domain is the same for its sub-domains and hides the name", finaleval.domain_key(real[0]) == finaleval.domain_key(real[1]) and "example" not in finaleval.domain_key(real[0]))


def test_timing() -> None:
    result = finaleval.timing([record("benign", ms=2.0), record("benign", ms=4.0)])
    check("the time of a part is summarised", result["links"] == {"mean": 3.0, "median": 4.0, "p95": 4.0})
    check("the total is the sum of the parts", result["all"]["mean"] == 3.0 * len(finaleval.TIMED))


# ---------- reading and recording real messages ----------

def test_records() -> None:
    with experiment.environment(ENABLE_RDAP_LOOKUP="false", INTEL_ENABLED="false"):
        ctx = finaleval.Context(None)
        one, reason = finaleval.make_record(PHISH_ONE, "phishing", "p", ctx)
        two, _ = finaleval.make_record(PHISH_TWO, "phishing", "p", ctx)
        benign, _ = finaleval.make_record(BENIGN_ONE, "benign", "b", ctx)
        again, why = finaleval.make_record(BENIGN_ONE, "benign", "b", ctx)
        clash, clash_why = finaleval.make_record(BENIGN_ONE, "phishing", "p", ctx)
    check("a message becomes a record", one is not None and reason == "" and one["label"] == "phishing")
    check("the link text signals are found", "mail.link_text_mismatch" in one["signals"]["link_text"] and "mail.link_text_brand_mismatch" in one["signals"]["link_text"])
    check("the failed SPF is found", one["signals"]["authentication"] == ["mail.auth_fail"])
    check("the display name of a brand on another domain is found", "mail.display_name_brand" in one["signals"]["sender"])
    check("the program and the double extension are found", {"mail.attachment_executable", "mail.attachment_double_extension"} <= set(one["signals"]["attachments"]))
    check("a clean message raises no signal", all(not values for values in benign["signals"].values()))
    check("without a text model the text family is empty and free", one["signals"]["text"] == [] and one["ms"]["text"] == 0.0 and one["text"] is None)
    check("each link is rated and routed", len(two["link_actions"]) == 1 and two["link_actions"][0] in ORDER and two["link_routes"][0] in ("rules", "ai"))
    check("every part is timed", set(one["ms"]) == set(finaleval.TIMED) and all(value >= 0 for value in one["ms"].values()))
    check("the same message twice is a copy", again is None and why == "copy")
    check("the same message with the other label is a copy, and the clash is remembered", clash is None and benign["digest"] in ctx.conflicts)
    stored = json.dumps([one, two, benign])
    check("a record holds no address, no text and no link", all(text not in stored for text in (CANARY, "paypal.com", "198.51.100.7", "example.net", "alex@", "Verify your account", "secure-login")))
    check("links are kept only as hashes", all(key.startswith("h") and len(key) == 11 for key in two["link_keys"]))
    equal = []
    with experiment.environment(ENABLE_RDAP_LOOKUP="false", INTEL_ENABLED="false"):
        for raw in (PHISH_ONE, PHISH_TWO, BENIGN_ONE, BENIGN_TWO):
            made, _ = finaleval.make_record(raw, "benign", "x", finaleval.Context(None))
            joined = {signal for name in finaleval.OFFLINE_ORDER for signal in made["signals"][name]}
            equal.append(joined == facts_from_message(raw).signals)
    check("the signals of the families are exactly those of the live pipeline", all(equal))
    unreadable, why = finaleval.make_record(b"", "benign", "x", finaleval.Context(None))
    check("an empty message is unreadable and skipped", unreadable is None and why == "unreadable")


def test_sources() -> None:
    path = write_mbox("labels.mbox", [mail("a", "first message about lunch", headers={"X-Gmail-Labels": "Inbox"}, number=10),
                                      mail("b", "second message about spam", headers={"X-Gmail-Labels": "Spam"}, number=11),
                                      mail("c", "third message without labels", number=12)])
    got = list(finaleval.iter_source(f"mbox:{path}?label=benign&source=me&include=Inbox&exclude=Spam"))
    check("the label filter drops what does not pass", [item[0] for item in got].count(None) == 2 and sum(item[0] == "benign" for item in got) == 1)
    check("a plain source reads all messages with its label and source", [item[:2] for item in finaleval.iter_source(f"mbox:{path}?label=phishing&source=feed")] == [("phishing", "feed")] * 3)
    check("a csv source is refused (no headers in it)", refused(lambda: list(finaleval.iter_source("csv:x.csv?label=benign"))))
    check("a source with no label is refused", refused(lambda: list(finaleval.iter_source(f"mbox:{path}"))))
    check("a spec without a kind is refused", refused(lambda: list(finaleval.iter_source("nothing"))))
    folder = Path(TEMPORARY.name) / "folder"
    folder.mkdir(exist_ok=True)
    (folder / "one.eml").write_bytes(BENIGN_TWO)
    check("a folder of message files is read", [item[0] for item in finaleval.iter_source(f"folder:{folder}?label=benign")] == ["benign"])
    limited = list(finaleval.iter_source(f"mbox:{path}?label=benign&limit=2"))
    check("a limit takes a sample before the filter", len(limited) == 2)


# ---------- the whole run ----------

def test_collect_and_show() -> None:
    bad = write_mbox("bad.mbox", [PHISH_ONE, PHISH_TWO, PHISH_ONE])
    good = write_mbox("good.mbox", [BENIGN_ONE, BENIGN_TWO, mail("Tiny", "ok thanks", number=20)])
    with experiment.environment(ENABLE_RDAP_LOOKUP="false"):
        meta = quiet(finaleval.collect, "run1", [f"mbox:{bad}?label=phishing&source=feed", f"mbox:{good}?label=benign&source=mine"])
    check("collect counts the messages used and the copies skipped", meta["read"] == 6 and meta["used"] == 5 and meta["skipped"] == {"copy": 1})
    check("... per source", meta["by_source"] == {"feed": {"label": "phishing", "messages": 2}, "mine": {"label": "benign", "messages": 3}})
    check("the run knows its data files by hash", set(finaleval.DATA_FILES) <= set(meta["data_hashes"]))
    check("the feeds are off by default", meta["feeds"] is False and meta["model"] is None)
    meta_path, records_path = finaleval.run_paths("run1")
    stored = meta_path.read_text() + records_path.read_text()
    check("neither file holds an address, text or link", all(text not in stored for text in (CANARY, "paypal.com", "198.51.100.7", "alex@", "Verify your account", "wikipedia")))
    loaded_meta, loaded = finaleval.load("run1")
    check("the records load back", len(loaded) == 5 and loaded_meta["name"] == "run1")
    code, text = run_cli("show", "run1", "--reps", "0")
    check("show prints the configurations, the sources, the timing and the frequency", code == 0 and all(word in text for word in ("links_only", "full-sender", "feed", "mine", "95th percentile", "sandbox visits per 1000")))
    check("show warns that no text model was given and that the feeds were off", "No text model" in text and "feeds were off" in text)
    code, text = run_cli("show", "run1", "--reps", "0", "--json", "--point", "alert_or_higher")
    check("show --json is valid JSON at the chosen point", code == 0 and json.loads(text)["point"] == "alert_or_higher")
    code, text = run_cli("show", "run1", "--reps", "0", "--json", "--ai-ms", "2500")
    check("--ai-ms replaces the assumed time of one AI call, and only for that run", code == 0 and json.loads(text)["frequency"]["assumed_ai_ms"] == 2500
          and json.loads(run_cli("show", "run1", "--reps", "0", "--json")[1])["frequency"]["assumed_ai_ms"] == 30000)
    code, text = run_cli("show", "missing")
    check("a missing run is an error with exit code 2", code == 2 and text.startswith("ERROR"))
    code, text = run_cli("show", "run1", "--point", "never")
    check("a bad operating point is an error with exit code 2", code == 2 and text.startswith("ERROR"))
    code, text = run_cli("runs")
    check("runs lists it", code == 0 and text.startswith("run1") and "feeds off" in text)
    out = Path(TEMPORARY.name) / "report.md"
    code, text = run_cli("report", "run1", "--out", str(out), "--reps", "0")
    page = out.read_text()
    check("report writes a page with the tables", code == 0 and all(word in page for word in ("# Final evaluation: run1", "## Ablation by layer", "## False positives by source", "## Cost and frequency", "| full-attachments |")))
    check("report without --assurance does not mention it", "Assurance" not in page)
    code, text = run_cli("report", "run1", "--assurance", "--reps", "0")
    check("report --assurance says when it has not been run", code == 0 and "has not been run" in text)
    with experiment.environment(ENABLE_RDAP_LOOKUP="false"):
        only = write_mbox("only.mbox", [PHISH_ONE])
        error = refused(finaleval.collect, "one_class", [f"mbox:{only}?label=phishing&source=x"])
        none = refused(finaleval.collect, "none", [f"mbox:{good}?label=benign&source=x&include=NoSuchLabel"])
    check("one class only is refused", error)
    check("a filter that leaves nothing is refused", none)
    check("a run name with a slash is refused", refused(finaleval.run_paths, "../x"))


def test_text_model() -> None:
    quiet(textclf.main, ["synth", "fe.corpus", "--n", "600", "--seed", "3"])
    quiet(textclf.main, ["train", "fe.corpus", "--name", "fe.model"])
    items = textsynth.synthetic_items(400, 41, phishing_share=0.5)
    bad = write_mbox("tbad.mbox", [textsynth.eml_bytes(item, number=number) for number, item in enumerate(items) if item["label"] == "phishing"][:60])
    good = write_mbox("tgood.mbox", [textsynth.eml_bytes(item, number=1000 + number) for number, item in enumerate(items) if item["label"] != "phishing"][:60])
    train_digests = {row["digest"] for row in textdata.read_corpus("fe.corpus") if row["split"] == "train"}
    expected = sum(textclf.text_digest(textclf.message_text(raw).text) in train_digests for raw in
                   [message.as_bytes() for message in mailbox.mbox(bad)] + [message.as_bytes() for message in mailbox.mbox(good)])
    with experiment.environment(ENABLE_RDAP_LOOKUP="false"):
        meta = quiet(finaleval.collect, "withtext", [f"mbox:{bad}?label=phishing&source=feed", f"mbox:{good}?label=benign&source=mine"], "fe.model")
    check("the model's name, fingerprint and corpus are recorded", meta["model"]["name"] == "fe.model" and meta["model"]["corpus"] == "fe.corpus" and len(meta["model"]["digest"]) == 16)
    left_out = meta["skipped"].get("in the training split of the text model", 0)
    check("messages of the training split are left out and counted", left_out == expected)
    _, records = finaleval.load("withtext")
    check("the text family is recorded with a score and a time", all(item["text"] is not None and item["ms"]["text"] > 0 for item in records))
    result = finaleval.analyse(meta, records, "alert_or_higher", 0)
    only_text = result["configs"]["text_only"]
    check("the wording alone finds most invented phishing and flags few invented legitimate messages", only_text["recall"] is not None and only_text["recall"] > 0.6 and only_text["false_positive_rate"] < 0.2)
    check("the text configurations exist", {"full-text", "links+text", "text_only"} <= set(result["configs"]))
    check("adding the text to the links raises recall", result["configs"]["links+text"]["tp"] > result["configs"]["links_only"]["tp"])
    text_flag = [record["text"]["band"] for record in records]
    check("the bands of the model are recorded as 'like', 'strong' or nothing", set(text_flag) <= {None, "like", "strong"})
    page = finaleval.report_text("withtext", [], False, None, 0)
    check("the report names the model and the exclusion", "fe.model" in page and "training messages are excluded" in page)
    check("a model that does not exist is an error", run_cli("collect", "x", "--source", f"mbox:{good}?label=benign", "--source", f"mbox:{bad}?label=phishing", "--model", "nope")[0] == 2)


def test_report_with_urls() -> None:
    from app import dataset as datasets
    rows = datasets.synthetic_rows(60, 5)
    datasets.write_dataset("fe.urls", *datasets.assemble(rows))
    found = experiment.settings()
    entry = found["configs"]["baseline_only"]
    selected = experiment.select_rows(datasets.read_dataset("fe.urls"), "all", None, 1)
    predictions, facts = experiment.execute(selected, "baseline_only", entry, found)
    experiment.save_run("fe.urls.baseline", predictions, {**facts, "dataset": "fe.urls", "split": "all", "limit": None, "dataset_synthetic": True})
    page = finaleval.report_text("run1", ["fe.urls.baseline"], False, None, 0)
    check("a URL-level run is added to the report", "## URL-level run `fe.urls.baseline`" in page and "| Recall (95% CI)" in page)
    check("a URL run that does not exist is an error", refused(finaleval.report_text, "run1", ["nope"], False, None, 0))


def main() -> int:
    for group in (test_settings, test_configurations, test_verdicts, test_analysis, test_frequency, test_timing, test_records, test_sources,
                  test_collect_and_show, test_text_model, test_report_with_urls):
        print(f"\n== {group.__name__[5:].replace('_', ' ')}")
        group()
    print(f"\nPassed: {passed}   Failed: {failed}")
    TEMPORARY.cleanup()
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
