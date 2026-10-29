"""Offline tests for the ATT&CK tags: the catalog and its checks, tagging, ordering and strength, the endpoint functions,
the audit log summary (with a real temporary audit database), the dataset report, the Navigator layer and the check against ATT&CK data.

    docker compose exec api python -m app.attack_test
"""
import copy
import io
import json
import re
import sys
import tempfile
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException

from app import attack, audit, dataset, experiment, main
from app.attack import AttackError, KINDS, TagRequest
from app.audit import AuditStore
from app.fusion import fuse
from app.policy import analyze_governed, reset_state
from app.privacy import export_event, load_config as load_privacy_config, make_key
from app.runner import run_modules
from app.schemas import Direction, SecurityEvent
from app.signals import SIGNALS

passed = failed = 0
FOUND = attack.catalog()
KNOWN = attack.known_ids()
BAD_LINK = "http://secure-paypal-login.xyz/verify/account"
STATIC = {"INTEL_ENABLED": "false", "ENABLE_RDAP_LOOKUP": "false"}
PRIVACY = load_privacy_config()
KEY = make_key(b"k" * 32, "test")
NOW = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def refused(function, *args, **kwargs) -> str | None:
    try:
        function(*args, **kwargs)
    except (ValueError, OSError, AttackError) as error:
        return getattr(error, "message", None) or str(error)
    return None


def broken(change) -> str | None:
    """The message the catalog check gives for a catalog changed by `change`, or None when it was accepted."""
    copy_of = copy.deepcopy(FOUND)
    change(copy_of)
    return refused(attack.validate, copy_of, KNOWN)


def ids(result: dict) -> list[str]:
    return [item["technique"] for item in result["tags"]]


def by(result: dict, technique: str) -> dict:
    return next(item for item in result["tags"] if item["technique"] == technique)


class NoActions:
    """An executor that does nothing, so that a test never reaches a real mailbox or workflow."""

    name = "none"

    def execute(self, action_id, record_ref, target_ref, action, reversible):
        return True, "no_action"


def export_for(event_id: str, url: str, age: int | None):
    """The pseudonymous export record of one link, made the way the pipeline makes it, with the rules only (no model)."""
    reset_state()  # the policy's circuit breaker would otherwise trip after many automatic quarantines
    event = SecurityEvent(event_id=event_id, payload={"url": url} if age is None else {"url": url, "domain_age_days": age})
    _, fused, governed = analyze_governed(event, "baseline_only", None)
    return export_event(event, fused, governed, None, PRIVACY, KEY, NOW)


def test_catalog() -> None:
    print("\n--- the catalog")
    check("The shipped catalog passes its own check", refused(attack.validate, FOUND, KNOWN) is None)
    check("It names the ATT&CK version and the enterprise domain", FOUND["attack"]["version"] == "20.0" and FOUND["attack"]["domain"] == "enterprise-attack")
    check("Every technique ID has the form T1234 or T1234.567", all(attack.TECHNIQUE_ID.match(key) for key in FOUND["techniques"]))
    check("Every risk signal is mapped or has a reason for having no technique",
          all(name in FOUND["signals"] or name in FOUND["unmapped"]["signals"] for name in KNOWN["signals"]))
    check("Every correlation rule and every mail rule is mapped or has a reason for having no technique",
          set(KNOWN["correlations"]) == set(FOUND["correlations"]) | set(FOUND["unmapped"]["correlations"])
          and set(KNOWN["mail_rules"]) == set(FOUND["mail_rules"]) | set(FOUND["unmapped"]["mail_rules"]))
    check("The mail signals are part of what can be mapped", {"mail.auth_fail", "mail.display_name_brand"} <= KNOWN["signals"])
    check("Benign, gap and neutral signals are not part of what can be mapped",
          not any(signal.id in KNOWN["signals"] for signal in SIGNALS.values() if signal.direction != Direction.RISK))
    check("Every technique is used by at least one finding", {link["technique"] for kind in KINDS for links in FOUND[kind].values() for link in links} == set(FOUND["techniques"]))
    check("Techniques are listed under real tactics only", all(name in {t["shortname"] for t in FOUND["tactics"]} for item in FOUND["techniques"].values() for name in item["tactics"]))
    check("The retired IDs T1656 and T1672 are not used (ATT&CK 20 moved them to T1684)", not {"T1656", "T1672"} & set(FOUND["techniques"]))
    check("The display name of a sub-technique is 'Parent: Name'", attack.display_name(FOUND["techniques"]["T1566.002"]) == "Phishing: Spearphishing Link")
    check("A technique link points at attack.mitre.org with a slash for the sub-technique", attack.technique_url("T1566.002") == "https://attack.mitre.org/techniques/T1566/002/")
    check("Direct signals are few and named on purpose", sorted(name for name, links in FOUND["signals"].items() if any(l["relation"] == "direct" for l in links))
          == ["mail.attachment_double_extension", "mail.display_name_brand", "mail.sandbox_brand_login", "mail.sandbox_cross_domain_form", "rep.malicious_url"])


def test_broken_catalogs() -> None:
    print("\n--- a broken catalog is refused")

    def drop_mapping(found):
        del found["signals"]["brand.impersonation"]

    def twice(found):
        found["unmapped"]["signals"]["brand.impersonation"] = "also unmapped"

    def stray_technique(found):
        found["signals"]["url.shortener"][0]["technique"] = "T9999.001"

    def stray_name(found):
        found["signals"]["not.a.signal"] = found["signals"]["url.shortener"]

    def stray_rule(found):
        found["mail_rules"]["not_a_rule"] = found["mail_rules"]["auth_fail"]

    def stray_correlation(found):
        found["correlations"]["not_a_rule"] = found["correlations"]["shortener_hides_destination"]

    def nothing_mapped(found):
        found["signals"]["url.shortener"] = []

    def repeated(found):
        found["signals"]["url.shortener"].append(dict(found["signals"]["url.shortener"][0]))

    def unused(found):
        found["techniques"]["T1059.001"] = {"name": "PowerShell", "parent": "Command and Scripting Interpreter", "tactics": ["execution"]}

    def lonely_sub(found):
        found["techniques"]["T1566.002"]["parent"] = None

    def parent_on_top(found):
        found["techniques"]["T1566"] = {"name": "Phishing", "parent": "Something", "tactics": ["initial-access"]}

    def other_tactic(found):
        found["techniques"]["T1566.002"]["tactics"] = ["persistence"]

    def tactic_twice(found):
        found["tactics"].append(dict(found["tactics"][0]))

    def bad_tactic_id(found):
        found["tactics"][0]["id"] = "TA1"

    def no_reason(found):
        found["unmapped"]["signals"]["url.long"] = " "

    def bad_id(found):
        found["techniques"]["1566.002"] = found["techniques"].pop("T1566.002")

    def odd_domain(found):
        found["attack"]["domain"] = "mobile-attack"

    def no_version(found):
        found["attack"]["version"] = ""

    cases = [
        ("a risk signal that is neither mapped nor excused", drop_mapping, "neither mapped"),
        ("a finding both mapped and unmapped", twice, "both mapped and unmapped"),
        ("a mapping to a technique that is not in the catalog", stray_technique, "not in 'techniques'"),
        ("a mapped signal that does not exist", stray_name, "does not exist"),
        ("a mapped mail rule that does not exist", stray_rule, "does not exist"),
        ("a mapped correlation rule that does not exist", stray_correlation, "does not exist"),
        ("an empty mapping", nothing_mapped, "mapped to nothing"),
        ("the same technique listed twice for one finding", repeated, "twice"),
        ("a technique nothing maps to", unused, "nothing maps to it"),
        ("a sub-technique without a parent", lonely_sub, "parent"),
        ("a top-level technique with a parent", parent_on_top, "parent"),
        ("a technique under a tactic that is not listed", other_tactic, "tactics must be listed"),
        ("a tactic listed twice", tactic_twice, "listed twice"),
        ("a tactic ID that is not TA and four digits", bad_tactic_id, "not usable"),
        ("an unmapped finding without a reason", no_reason, "needs a reason"),
        ("a technique ID of the wrong form", bad_id, "needs an ID"),
        ("a domain other than enterprise-attack", odd_domain, "enterprise-attack"),
        ("a missing ATT&CK version", no_version, "attack.version"),
    ]
    for description, change, expected in cases:
        message = broken(change)
        check(f"Refused: {description}", message is not None and expected in message)

    def relation(found):
        found["signals"]["url.shortener"][0]["relation"] = "strong"

    def reason(found):
        found["signals"]["url.shortener"][0]["why"] = ""

    check("Refused: a relation other than direct or supporting", "relation" in (broken(relation) or ""))
    check("Refused: a mapping without a why", "needs a 'why'" in (broken(reason) or ""))
    grown = {kind: set(names) for kind, names in KNOWN.items()}
    grown["signals"].add("url.brand_new_signal")
    message = refused(attack.validate, FOUND, grown)
    check("A new signal added to the pipeline must be mapped before the catalog is accepted again", message is not None and "url.brand_new_signal" in message)
    shrunk = {kind: set(names) for kind, names in KNOWN.items()}
    shrunk["signals"].discard("url.shortener")
    check("A signal removed from the pipeline must be removed from the catalog", "does not exist" in (refused(attack.validate, FOUND, shrunk) or ""))


def test_tagging() -> None:
    print("\n--- tagging")
    empty = attack.tag()
    check("No findings give no tags and the ATT&CK version", empty["tags"] == [] and empty["tactics"] == [] and empty["attack_version"] == "20.0")
    check("Every risk signal alone gives at least one tag, or is one of the excused signals",
          all((attack.tag([name])["tags"] != []) == (name in FOUND["signals"]) for name in KNOWN["signals"]))
    check("Every correlation rule and every mail rule alone gives at least one tag, or is one of the excused rules",
          all(bool(attack.tag(correlations=[name])["tags"]) == (name in FOUND["correlations"]) for name in KNOWN["correlations"])
          and all(bool(attack.tag(mail_rules=[name])["tags"]) == (name in FOUND["mail_rules"]) for name in KNOWN["mail_rules"]))
    double = attack.tag(["mail.attachment_double_extension"])
    check("A double file extension is an observed T1036.007", by(double, "T1036.007")["status"] == "observed")
    check("The same attachment also supports T1566.001 and T1204.002, only as suspected", {t["technique"]: t["status"] for t in double["tags"]} == {"T1566.001": "suspected", "T1204.002": "suspected", "T1036.007": "observed"})
    check("A signal common in harmless traffic is only suspected", by(attack.tag(["url.credential_word"]), "T1598.003")["status"] == "suspected")
    feed = attack.tag(["rep.malicious_url", "rep.malicious_domain"])
    check("One direct signal is enough: a feed hit on the exact URL makes T1204.001 observed", ids(feed) == ["T1204.001"] and by(feed, "T1204.001")["status"] == "observed")
    check("Support counts the findings behind a tag", by(feed, "T1204.001")["support"] == 2 and by(feed, "T1204.001")["signals"] == ["rep.malicious_domain", "rep.malicious_url"])
    check("The same finding given twice counts once", by(attack.tag(["url.shortener", "url.shortener"]), "T1204.001")["support"] == 1)
    mixed = by(attack.tag(["brand.impersonation"], ["new_domain_impersonation"], ["display_brand"]), "T1684.001")
    check("Signals, correlation rules and mail rules are kept apart, and all three count as support",
          mixed["signals"] == ["brand.impersonation"] and mixed["correlations"] == ["new_domain_impersonation"] and mixed["mail_rules"] == ["display_brand"] and mixed["support"] == 3)
    check("A direct mail rule makes the tag observed even when the other findings are only supporting", mixed["status"] == "observed")
    check("Benign, gap and neutral signals are skipped without complaint", attack.tag(["rep.popular", "rep.unknown", "domain.age_established", "url.clean"]) == {**empty, "tags": [], "tactics": []})
    excused = attack.tag(["url.long", "url.not_https"])
    check("An excused signal is reported as seen but without a technique", excused["tags"] == [] and excused["unmapped"] == ["url.long", "url.not_https"])
    unknown = attack.tag(["url.nonsense"], ["no_rule"], ["no_mail_rule"])
    check("Names the catalog has never heard of are returned, not guessed at", unknown["unknown"] == ["signals:url.nonsense", "correlations:no_rule", "mail_rules:no_mail_rule"] and unknown["tags"] == [])
    rich = attack.tag(["brand.impersonation", "domain.age_recent", "url.credential_words", "mail.attachment_double_extension", "mail.auth_fail"])
    order = [item["tactics"][0]["id"] for item in rich["tags"]]
    check("Tags follow the order of the attack: reconnaissance, resource development, initial access, execution, stealth", order == sorted(order, key=lambda t: [x["id"] for x in FOUND["tactics"]].index(t)))
    check("The tactics list groups the same techniques, in the same order", [g["id"] for g in rich["tactics"]] == ["TA0043", "TA0042", "TA0001", "TA0002", "TA0005"] and sum(len(g["techniques"]) for g in rich["tactics"]) == len(rich["tags"]))
    stealth = [item for item in rich["tags"] if item["tactics"][0]["id"] == "TA0005"]
    check("Within a tactic, observed comes before suspected", [t["status"] for t in stealth] == sorted((t["status"] for t in stealth), key=lambda s: s != "observed"))
    sample = by(attack.tag(["brand.impersonation"]), "T1684.001")
    check("A tag carries its technique link, tactic and the findings behind it", sample["url"].startswith("https://attack.mitre.org/techniques/T1684/001") and sample["tactics"] == [{"id": "TA0005", "name": "Stealth"}])
    check("Severity is the worst severity among the findings behind a tag",
          by(attack.tag(["brand.impersonation", "domain.age_recent"], severities={"brand.impersonation": "MEDIUM", "domain.age_recent": "HIGH"}), "T1583.001")["severity"] == "HIGH")
    check("Without severities the field is empty", sample["severity"] is None)
    check("worst() ranks severities and ignores a missing one", attack.worst("LOW", "HIGH") == "HIGH" and attack.worst("CRITICAL", "INFO") == "CRITICAL" and attack.worst(None, "LOW") == "LOW" and attack.worst(None, None) is None)
    text = json.dumps(rich)
    check("A tag holds names and IDs only: no URL other than the ATT&CK page, no address", set(re.findall(r"https?://\S+?(?=\")", text)) <= {t["url"] for t in rich["tags"]})
    check("Tagging is deterministic", json.dumps(attack.tag(["url.shortener", "brand.impersonation"])) == json.dumps(attack.tag(["brand.impersonation", "url.shortener"])))


def test_request() -> None:
    print("\n--- the request model and the endpoint functions")
    check("A request may hold signals, correlation rules and mail rules", TagRequest(signals=["url.shortener"], mail_rules=["auth_fail"]).mail_rules == ["auth_fail"])
    check("An unknown field is refused", refused(TagRequest, signals=[], extra=1) is not None)
    for description, value in [("a name with spaces", "bad name"), ("a name in capitals", "URL.Long"), ("a URL", "http://x.example/"), ("a name of 81 characters", "a" * 81)]:
        check(f"Refused in a request: {description}", refused(TagRequest, signals=[value]) is not None)
    check("More than 100 names are refused", refused(TagRequest, signals=["url.long"] * 101) is not None)
    check("tag_request answers for known names", ids(attack.tag_request(["rep.malicious_url"], [], [])) == ["T1204.001"])
    error = _catch(attack.tag_request, ["nope.nope"], [], [])
    check("tag_request refuses unknown names with 422 and says which", error.status == 422 and "signals:nope.nope" in error.message)
    try:
        main.attack_tag(TagRequest(signals=["nope.nope"]))
        code = None
    except HTTPException as error:
        code = error.status_code
    check("The endpoint turns that into HTTP 422", code == 422)
    overview = main.attack_catalog()
    check("The catalog endpoint lists the version, the techniques and what is excused", overview["attack"]["version"] == "20.0" and len(overview["techniques"]) == 10 and "url.long" in overview["unmapped"]["signals"])
    check("Each technique in the overview says how many findings map to it", all(item["mapped_from"] >= 1 for item in overview["techniques"]))


def _catch(function, *args):
    try:
        function(*args)
    except AttackError as error:
        return error
    raise AssertionError("no error")


def test_events() -> None:
    print("\n--- one event through the modules")
    with experiment.environment(**STATIC):
        event = SecurityEvent(event_id="atk-1", payload={"url": BAD_LINK, "domain_age_days": 2})
        fused = fuse(event.event_id, run_modules(event))
        result = attack.from_fused(fused)
        answer = main.analyze_attack(event)
        clean = main.analyze_attack(SecurityEvent(event_id="atk-2", payload={"url": "https://www.wikipedia.org/", "domain_age_days": 8000}))
    check("A phishing-style link is tagged with impersonation, domains and the credential lure", set(ids(result)) >= {"T1684.001", "T1583.001", "T1598.003"})
    check("The tags come from the risk signals and the correlation rules that fired", by(result, "T1583.001")["signals"] == sorted(s for s in fused.risk_signals if s in FOUND["signals"] and any(l["technique"] == "T1583.001" for l in FOUND["signals"][s]))
          and "new_domain_impersonation" in by(result, "T1583.001")["correlations"])
    check("Severity comes from the evidence: the brand look-alike is HIGH", by(result, "T1684.001")["severity"] == "HIGH")
    check("A plain-HTTP link shows up as seen without a technique", "url.not_https" in result["unmapped"])
    check("Nothing here is observed: link features are only suspected", all(item["status"] == "suspected" for item in result["tags"]))
    check("The endpoint answers with the event id, the risk, the tags and a note", answer["event_id"] == "atk-1" and answer["combined_risk"] == fused.scores.combined_risk and ids(answer) == ids(result) and "Advisory" in answer["note"])
    check("The answer holds neither the link nor the host", "paypal" not in json.dumps(answer) and "secure-" not in json.dumps(answer))
    check("A clean, established site gets no tags", clean["tags"] == [] and clean["tactics"] == [])
    known_bad = SecurityEvent(event_id="atk-3", payload={"url": "https://example.test/x"})
    with experiment.environment(**STATIC):
        fused_bad = fuse(known_bad.event_id, run_modules(known_bad))
    fused_bad = fused_bad.model_copy(update={"risk_signals": fused_bad.risk_signals + ["rep.malicious_url"]})
    check("A feed hit on the exact URL (added to the evidence by hand) is an observed malicious link", by(attack.from_fused(fused_bad), "T1204.001")["status"] == "observed")


def test_audit() -> None:
    print("\n--- the audit log")
    with tempfile.TemporaryDirectory() as folder, experiment.environment(**STATIC):
        store = AuditStore(Path(folder) / "audit.db", audit.load_config(), executor=NoActions())
        for number, (url, age) in enumerate([(BAD_LINK, 2), ("https://www.wikipedia.org/", 8000), ("http://203.0.113.9/long/path/here", None)]):
            store.record_decision(export_for(f"atk-a{number}", url, age))
        store.record_mail({"message_ref": "mx_one", "verdict": "QUARANTINE", "link_verdict": "ALLOW", "source": "mail", "signals": ["mail.attachment_double_extension", "mail.auth_fail"],
                           "rules": ["attachment_double_extension"], "links_found": 0, "links_analyzed": 0})
        store.record_mail({"message_ref": "mx_two", "verdict": "ALLOW", "link_verdict": "ALLOW", "source": "links", "signals": [], "rules": [], "links_found": 1, "links_analyzed": 1})
        store.record_mail({"message_ref": "mx_three", "verdict": "ALLOW", "link_verdict": "ALLOW", "source": "links", "signals": ["mail.reply_to_differs"], "rules": [], "links_found": 1, "links_analyzed": 1})
        summary = attack.summarize_entries(attack.read_entries(store, 100))
    check("Decisions and mail verdicts are read; the genesis entry is not counted", summary["entries"] == 6)
    check("Entries without risk evidence are counted as clean", summary["clean"] >= 2)
    check("Entries whose only findings have no technique are counted apart", summary["risk_without_tag"] >= 1)
    check("The three kinds of entry add up", summary["tagged"] + summary["risk_without_tag"] + summary["clean"] == summary["entries"])
    names = {item["technique"]: item for item in summary["techniques"]}
    check("The phishing-style link and the mail show up as techniques", {"T1684.001", "T1583.001", "T1036.007"} <= set(names))
    check("An observed tag is counted as observed", names["T1036.007"]["observed"] == 1 and names["T1684.001"]["observed"] == 0)
    check("Techniques are sorted by how often they were seen", [item["entries"] for item in summary["techniques"]] == sorted((item["entries"] for item in summary["techniques"]), reverse=True))
    check("Tactics are counted once per entry", all(item["entries"] <= summary["entries"] for item in summary["tactics"]) and [t["id"] for t in summary["tactics"]] == sorted((t["id"] for t in summary["tactics"]), key=lambda x: [y["id"] for y in FOUND["tactics"]].index(x)))
    check("The summary says nothing is written back", "Nothing is written back" in summary["note"])
    check("Other kinds of entries are ignored", attack.tag_entry({"kind": "approval", "payload": {}}) is None)

    class Pages:
        """A store with 450 entries of one kind and 3 of the other: the reader must page through all of them and keep the newest."""

        def __init__(self):
            self.rows = [{"seq": n, "kind": "decision", "payload": {}} for n in range(1, 451)] + [{"seq": 500 + n, "kind": "mail_verdict", "payload": {}} for n in range(3)]
            self.calls = 0

        def entries(self, kind=None, subject=None, after_seq=0, limit=50):
            self.calls += 1
            return [row for row in self.rows if row["kind"] == kind and row["seq"] > after_seq][:limit]

    pages = Pages()
    kept = attack.read_entries(pages, 100)
    check("The reader pages through every entry and keeps the newest of each kind", len([e for e in kept if e["kind"] == "decision"]) == 100 and min(e["seq"] for e in kept if e["kind"] == "decision") == 351 and pages.calls >= 4)
    check("Entries come back oldest first", [e["seq"] for e in kept] == sorted(e["seq"] for e in kept))


def test_dataset() -> None:
    print("\n--- a labelled dataset")
    with tempfile.TemporaryDirectory() as folder:
        import os
        saved = os.environ.get("EVAL_DIR")
        os.environ["EVAL_DIR"] = folder
        try:
            rows, extra = dataset.assemble(dataset.synthetic_rows(300, 3), 0.3, 3)
            dataset.write_dataset("atk", rows, {"synthetic": True, "seed": 3, "test_fraction": 0.3, **extra, "skipped": {}})
            report = attack.dataset_report("atk", "test")
            everything = attack.dataset_report("atk", "all")
            small = attack.dataset_report("atk", "test", limit=40)
            missing = refused(attack.dataset_report, "no-such-dataset")
            test_events = [row for row in rows if row["split"] == "test"]
            check("The report covers exactly the test split", report["events"] == len(test_events) and report["phishing"] + report["benign"] == len(test_events))
            check("'all' covers every event", everything["events"] == len(rows))
            check("--limit takes a fixed sample", small["events"] == 40 and attack.dataset_report("atk", "test", limit=40)["events"] == 40)
            check("It says the data is synthetic", report["synthetic"] is True)
            check("Tags are counted per technique with their precision", all(0 <= item["precision"] <= 1 and item["tagged"] == item["phishing"] + item["benign"] for item in report["techniques"]))
            check("The shares are shares of the phishing and of the benign events",
                  all(abs(item["share_of_phishing"] - item["phishing"] / report["phishing"]) < 1e-9 and abs(item["share_of_benign"] - item["benign"] / report["benign"]) < 1e-9 for item in report["techniques"]))
            check("The synthetic phishing links carry tags far more often than the benign ones", report["phishing_tagged"] / report["phishing"] > report["benign_tagged"] / report["benign"] + 0.3)
            check("Phishing events are either tagged, or have findings without a technique, or have no finding",
                  report["phishing_tagged"] + report["phishing_signal_but_no_tag"] + report["phishing_no_signal"] == report["phishing"])
            check("Wilson intervals are given for both shares", len(report["phishing_tagged_interval"]) == 2 and report["phishing_tagged_interval"][0] <= report["phishing_tagged"] / report["phishing"] <= report["phishing_tagged_interval"][1])
            check("Techniques are sorted by their share of phishing", [t["share_of_phishing"] for t in report["techniques"]] == sorted((t["share_of_phishing"] for t in report["techniques"]), reverse=True))
            check("An unknown dataset is refused with its name", missing is not None and "no-such-dataset" in missing)
            layer = attack.layer_from_dataset(report)
            check("The layer scores each technique by its share of phishing (0 to 100)", all(0 <= item["score"] <= 100 for item in layer["techniques"]) and layer["gradient"]["maxValue"] == 100)
            check("The layer says when the data is synthetic", "SYNTHETIC" in layer["description"])
            output = io.StringIO()
            with redirect_stdout(output):
                attack.print_dataset(report)
            check("The printed report starts with the version and the dataset", output.getvalue().startswith("ATT&CK 20.0   dataset atk (test)") and "WARNING: SYNTHETIC" in output.getvalue())
        finally:
            os.environ.pop("EVAL_DIR", None) if saved is None else os.environ.__setitem__("EVAL_DIR", saved)


def test_layer() -> None:
    print("\n--- the Navigator layer")
    summary = {"entries": 9, "techniques": [{"technique": "T1566.002", "name": "x", "entries": 4, "observed": 1}, {"technique": "T1204.001", "name": "y", "entries": 2, "observed": 0}]}
    layer = attack.layer_from_audit(summary)
    check("The layer file follows format 4.5 (name, domain, versions, techniques, gradient)", {"name", "domain", "versions", "techniques", "gradient"} <= set(layer))
    check("The versions name the ATT&CK major version, Navigator 4.9.0 or later and layer 4.5",
          layer["versions"]["attack"] == "20" and layer["versions"]["layer"] == "4.5" and tuple(int(p) for p in layer["versions"]["navigator"].split(".")) >= (4, 9, 0))
    check("The domain is enterprise-attack", layer["domain"] == "enterprise-attack")
    check("Each technique entry has an ID from the catalog, a numeric score and a comment", all(item["techniqueID"] in FOUND["techniques"] and isinstance(item["score"], (int, float)) and item["comment"] for item in layer["techniques"]))
    check("The gradient has two hex colours and a maximum above its minimum", len(layer["gradient"]["colors"]) == 2 and all(re.fullmatch(r"#[0-9a-f]{6}", c) for c in layer["gradient"]["colors"]) and layer["gradient"]["maxValue"] > layer["gradient"]["minValue"])
    check("The maximum is the highest count", layer["gradient"]["maxValue"] == 4)
    check("An empty summary still gives a valid layer", attack.layer_from_audit({"entries": 0, "techniques": []})["gradient"]["maxValue"] == 1)
    check("The layer can be written as JSON", json.loads(json.dumps(layer)) == layer)
    with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
        target = Path(folder) / "layer.json"
        attack.write_layer(str(target), layer)
        written = json.loads(target.read_text())
    check("write_layer writes the same layer to a file", written == layer)
    with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
        nested = Path(folder) / "new" / "folder" / "layer.json"
        attack.write_layer(str(nested), layer)
        made = nested.exists()
    check("write_layer creates the folder when it does not exist yet", made)


def official_bundle(found: dict, version: str = "20.0") -> dict:
    """A small stand-in for an ATT&CK STIX bundle that matches the catalog exactly."""
    objects = [{"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": version}]
    for tactic in found["tactics"]:
        objects.append({"type": "x-mitre-tactic", "id": f"x-mitre-tactic--{tactic['id']}", "x_mitre_shortname": tactic["shortname"], "name": tactic["name"],
                        "external_references": [{"source_name": "mitre-attack", "external_id": tactic["id"]}]})
    parents = {}
    for key, item in found["techniques"].items():
        parents.setdefault(item["parent"], f"attack-pattern--{key.split('.')[0]}")
    for name, stix_id in parents.items():
        objects.append({"type": "attack-pattern", "id": stix_id, "name": name, "x_mitre_domains": ["enterprise-attack"], "kill_chain_phases": [],
                        "external_references": [{"source_name": "mitre-attack", "external_id": "T" + stix_id[-4:]}]})
    for key, item in found["techniques"].items():
        stix_id = f"attack-pattern--{key}"
        objects.append({"type": "attack-pattern", "id": stix_id, "name": item["name"], "x_mitre_domains": ["enterprise-attack"],
                        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": name} for name in item["tactics"]],
                        "external_references": [{"source_name": "mitre-attack", "external_id": key}]})
        objects.append({"type": "relationship", "id": f"relationship--{key}", "relationship_type": "subtechnique-of", "source_ref": stix_id, "target_ref": parents[item["parent"]]})
    return {"type": "bundle", "objects": objects}


def check_bundle(change=None, version: str = "20.0") -> dict:
    bundle = official_bundle(FOUND, version)
    if change:
        change(bundle["objects"])
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "bundle.json"
        path.write_text(json.dumps(bundle))
        return attack.verify(str(path), FOUND)


def pattern(objects: list[dict], technique: str) -> dict:
    return next(o for o in objects if o["id"] == f"attack-pattern--{technique}")


def test_verify() -> None:
    print("\n--- the check against the official ATT&CK data")
    fine = check_bundle()
    check("A bundle that matches the catalog gives no problems and no warnings", fine["problems"] == [] and fine["warnings"] == [] and fine["checked"] == 15)

    def renamed(objects):
        pattern(objects, "T1566.002")["name"] = "Link Spearphishing"

    def revoked(objects):
        pattern(objects, "T1684.001")["revoked"] = True
        objects.append({"type": "attack-pattern", "id": "attack-pattern--new", "name": "Impersonation 2", "x_mitre_domains": ["enterprise-attack"], "kill_chain_phases": [],
                        "external_references": [{"source_name": "mitre-attack", "external_id": "T9999.001"}]})
        objects.append({"type": "relationship", "id": "relationship--r", "relationship_type": "revoked-by", "source_ref": "attack-pattern--T1684.001", "target_ref": "attack-pattern--new"})

    def deprecated(objects):
        pattern(objects, "T1204.001")["x_mitre_deprecated"] = True

    def missing(objects):
        objects.remove(pattern(objects, "T1036.007"))

    def other_tactic(objects):
        pattern(objects, "T1036.007")["kill_chain_phases"] = [{"kill_chain_name": "mitre-attack", "phase_name": "defense-evasion"}]

    def other_parent(objects):
        next(o for o in objects if o.get("external_references", [{}])[0].get("external_id") == "T1583")["name"] = "Acquire Something Else"

    def tactic_renamed(objects):
        next(o for o in objects if o["type"] == "x-mitre-tactic" and o["x_mitre_shortname"] == "stealth")["name"] = "Defense Evasion"

    def tactic_gone(objects):
        objects.remove(next(o for o in objects if o["type"] == "x-mitre-tactic" and o["x_mitre_shortname"] == "execution"))

    def other_domain(objects):
        pattern(objects, "T1204.002")["x_mitre_domains"] = ["mobile-attack"]

    for description, change, expected in [
        ("a renamed technique", renamed, "T1566.002 is named"), ("a revoked technique, with the technique that replaced it", revoked, "revoked or deprecated in ATT&CK 20.0; replaced by T9999.001 (Impersonation 2)"),
        ("a deprecated technique", deprecated, "T1204.001 is revoked or deprecated"), ("a technique that does not exist", missing, "T1036.007 does not exist"),
        ("a technique under another tactic", other_tactic, "T1036.007: the tactics are"), ("a technique under another parent", other_parent, "T1583.001: the parent is"),
        ("a renamed tactic", tactic_renamed, "tactic stealth is TA0005"), ("a tactic that is gone", tactic_gone, "tactic execution is not in"),
        ("a technique outside the enterprise domain", other_domain, "not in the enterprise-attack domain"),
    ]:
        found = check_bundle(change)
        check(f"Reported: {description}", any(expected in line for line in found["problems"]))
    newer = check_bundle(version="21.0")
    check("A newer ATT&CK version is a warning, not a problem", newer["problems"] == [] and "written for ATT&CK 20.0; this file is ATT&CK 21.0" in newer["warnings"][0])
    check("The revoked-technique problem names the old ID", any(line.startswith("T1684.001 ") for line in check_bundle(revoked)["problems"]))
    with tempfile.TemporaryDirectory() as folder:
        broken_file = Path(folder) / "bad.json"
        broken_file.write_text("not json")
        check("A file that is not JSON is refused", refused(attack.verify, str(broken_file), FOUND) is not None)
    check("A file that does not exist is refused", refused(attack.verify, "/no/such/file.json", FOUND) is not None)


def test_command_line() -> None:
    print("\n--- the command line")

    def run(*arguments) -> tuple[int, str]:
        output = io.StringIO()
        with redirect_stdout(output), experiment.environment(**STATIC):
            code = attack.main(list(arguments))
        return code, output.getvalue()

    code, text = run("catalog")
    check("catalog lists the tactics with their techniques", code == 0 and "Stealth (TA0005)" in text and "T1684.001" in text)
    code, text = run("coverage")
    check("coverage lists what has no technique, with the reason", code == 0 and "no technique: url.long" in text and "signals: 28 mapped, 7 without a technique (of 35)" in text)
    code, text = run("explain", "T1036.007")
    check("explain takes a technique and lists what points to it", code == 0 and "mail.attachment_double_extension (direct)" in text and "mail rule attachment_double_extension (direct)" in text)
    code, text = run("explain", "brand.impersonation")
    check("explain takes a signal and says where it leads", code == 0 and "-> T1684.001" in text and "-> T1583.001" in text)
    code, text = run("explain", "url.long")
    check("explain says why a signal has no technique", code == 0 and "has no technique" in text)
    code, text = run("explain", "T1059.001")
    check("explain on a technique outside the catalog fails with exit 2", code == 2 and "not in the catalog" in text)
    code, text = run("explain", "nonsense")
    check("explain on an unknown name fails with exit 2", code == 2 and "is not a signal" in text)
    code, text = run("tag", "--url", BAD_LINK, "--age", "2")
    check("tag prints the tags grouped by tactic", code == 0 and "Resource Development (TA0042)" in text and "T1684.001" in text and "suspected" in text)
    code, text = run("tag", "--url", "https://www.wikipedia.org/", "--age", "8000")
    check("tag on a clean link says nothing is supported", code == 0 and "no technique is supported by this evidence" in text)
    code, text = run("verify", "/no/such/file.json")
    check("verify on a missing file fails with exit 2", code == 2 and text.startswith("error:"))
    code, text = run("dataset", "no-such-dataset")
    check("dataset on an unknown dataset fails with exit 2", code == 2 and "not found" in text)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "bundle.json"
        path.write_text(json.dumps(official_bundle(FOUND)))
        code, text = run("verify", str(path))
        check("verify on a matching bundle exits 0 and says so", code == 0 and "Catalog matches the official data." in text)
        path.write_text(json.dumps(official_bundle(FOUND)).replace('"Spearphishing Link"', '"Link"'))
        code, text = run("verify", str(path))
        check("verify on a mismatching bundle exits 1 and lists the problems", code == 1 and "PROBLEM:" in text)


def main_tests() -> int:
    test_catalog()
    test_broken_catalogs()
    test_tagging()
    test_request()
    test_events()
    test_audit()
    test_dataset()
    test_layer()
    test_verify()
    test_command_line()
    print()
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main_tests())
