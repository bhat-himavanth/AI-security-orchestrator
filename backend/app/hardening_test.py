"""Offline tests for Phase 13: disguised links are read as what they are, and repeat events join one review item.

    docker compose exec api python -m app.hardening_test

Nothing here needs the network, the model or the threat feeds.
"""
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from app import audit as audit_module
from app.audit import AuditStore, SimulatedExecutor, load_config as load_audit_config
from app.decision import Action, decide_baseline
from app.fusion import fuse
from app.intel.update import load_confusables
from app.privacy import load_config as load_privacy_config, make_key
from app.runner import run_modules
from app.schemas import SecurityEvent
from app.security_eval import FixedClock, audited, deterministic
from app.security_modules.utils import blocked_scheme, canonical_ip, confusable_table, load_data, parse_url, skeleton

passed = failed = 0
CYRILLIC_O = "\u043e"


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


@contextmanager
def feeds_folder(folder: str):
    """Point the downloaded-data folder somewhere else for a moment."""
    saved = os.environ.get("INTEL_FEEDS_DIR")
    os.environ["INTEL_FEEDS_DIR"] = folder
    try:
        yield
    finally:
        if saved is None:
            os.environ.pop("INTEL_FEEDS_DIR", None)
        else:
            os.environ["INTEL_FEEDS_DIR"] = saved


def decide(address: str, age: int | None = None):
    payload = {"url": address} if age is None else {"url": address, "domain_age_days": age}
    event = SecurityEvent(event_id="EVT-P13", payload=payload)
    results = run_modules(event)
    fused = fuse("EVT-P13", results)
    return results, fused, decide_baseline(fused)


def signals_of(results) -> list[str]:
    return [item.signal for result in results for item in result.evidence]


def main() -> int:
    with tempfile.TemporaryDirectory() as folder, feeds_folder(folder), deterministic():  # an empty data folder: only the bundled table is used
        numeric_hosts()
        look_alike_letters()
        non_web_schemes()
        shorteners()
        unicode_table()
        review_queue()
    print(f"\nPassed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


def numeric_hosts() -> None:
    print("--- hosts written as numbers")
    for text, expected in (("3232235777", "192.168.1.1"), ("0xC0A80101", "192.168.1.1"), ("0300.0250.0.1", "192.168.0.1"),
                           ("0xC0.168.1.1", "192.168.1.1"), ("192.168.1.1", "192.168.1.1"), ("1", "0.0.0.1")):
        check(f"{text} is read as {expected}", canonical_ip(text.lower()) == expected)
    for text in ("example.com", "1.2.3.4.5", "999999999999", "0xZZ", "12abc", "a.b.c.d", ""):
        check(f"{text!r} is not an IP address", canonical_ip(text) is None)
    parsed = parse_url("http://3232235777/login")
    check("a decimal host becomes an IP host with the dotted form", parsed is not None and parsed.is_ip and parsed.host == "192.168.1.1")
    check("the normalized URL uses the dotted form, so it matches a feed entry for the same address",
          parsed.normalized_url == "http://192.168.1.1/login" == parse_url("http://192.168.1.1/login").normalized_url)
    check("a decimal host that is too large stays a name", not parse_url("http://999999999999/").is_ip)
    check("full-width digits are read as well", parse_url("http://\uff13\uff12\uff13\uff12\uff12\uff13\uff15\uff17\uff17\uff17/x").host == "192.168.1.1")
    for address in ("http://3232235777/login", "http://0xC0A80101/login", "http://0300.0250.0.1/login"):
        results, _, decision = decide(address)
        check(f"{address} is reported as an IP host and goes at least to REVIEW",
              "url.ip_host" in signals_of(results) and decision.recommended_action in (Action.REVIEW, Action.QUARANTINE, Action.BLOCK))


def look_alike_letters() -> None:
    print("--- look-alike letters")
    cyrillic = f"https://micr{CYRILLIC_O}soft-login-secure.xyz/verify"
    parsed = parse_url(cyrillic)
    check("a host with a Cyrillic letter gets a punycode form", parsed.host.startswith("xn--") and parsed.host.isascii())
    check("the readable form is kept next to it", CYRILLIC_O in parsed.unicode_host)
    check("replacing look-alike letters gives the brand name back", skeleton(parsed.unicode_host) == "microsoft-login-secure.xyz")
    check("the normalized URL is plain ASCII", parsed.normalized_url.isascii())
    results, _, decision = decide(cyrillic)
    check("the punycode signal fires", "url.punycode" in signals_of(results))
    impersonation = [item for result in results for item in result.evidence if item.signal == "brand.impersonation"]
    check("the brand imitation is found at HIGH severity", len(impersonation) == 1 and impersonation[0].severity.value == "HIGH")
    check("the matched word shown to analysts is plain ASCII", impersonation[0].evidence["matched_word"].isascii())
    check("without a domain age the link goes to QUARANTINE", decision.recommended_action == Action.QUARANTINE)

    greek = parse_url("https://micr\u03bfsoft-login-secure.xyz/verify")
    check("a Greek omicron is handled the same way", skeleton(greek.unicode_host) == "microsoft-login-secure.xyz")
    wide = parse_url("https://\uff4d\uff49cros0ft-login-secure.xyz/verify")
    check("full-width letters become ordinary letters", wide.host == "micros0ft-login-secure.xyz" and wide.host.isascii())

    ordinary = parse_url("https://b\u00fccher-shop.de/produkte")
    check("an ordinary umlaut host is not changed into something else", skeleton(ordinary.unicode_host) == "b\u00fccher-shop.de")
    _, _, benign = decide("https://b\u00fccher-shop.de/produkte?id=5", 8000)
    check("a normal page with an umlaut is not flagged", benign.recommended_action in (Action.ALLOW, Action.ALERT) and benign.recommended_action != Action.REVIEW)
    check("a host that cannot be encoded does not crash the parser", parse_url("https://" + "\u00e9" * 80 + ".example/") is not None)
    check("an ASCII host is left exactly as before", parse_url("https://Example.com./a").host == "example.com" and parse_url("https://example.com/a").unicode_host == "example.com")
    check("the punycode of an old test link still decodes without error", parse_url("https://xn--pple-43d.com").unicode_host != "")
    check("text that is not a valid punycode label does not crash", parse_url("https://xn--zz--.example/") is not None)


def non_web_schemes() -> None:
    print("--- links that are not web links")
    for text, expected in (("javascript:alert(1)", "javascript"), ("JaVaScRiPt:alert(1)", "javascript"), ("java\tscript:alert(1)", "javascript"),
                           ("  data:text/html;base64,PHNjcmlwdD4=", "data"), ("vbscript:msgbox(1)", "vbscript"), ("file:///etc/passwd", "file"),
                           ("java\nscript:x", "javascript")):
        check(f"{text!r} is a {expected}: link", blocked_scheme(text) == expected)
    for text in ("https://example.com/?u=javascript:1", "micros0ft-login-secure.xyz:8443/verify", "mailto:someone@example.com",
                 "https://data.example.com/", "example.com/data:x", ""):
        check(f"{text!r} is not treated as a non-web link", blocked_scheme(text) is None)
    check("the list of schemes comes from heuristics.json", "javascript" in load_data("heuristics.json")["url"]["blocked_schemes"])
    check("such a link has no host to parse", parse_url("javascript:alert(1)") is None)
    results, fused, decision = decide("javascript:alert(1)")
    check("the url analyzer reports exactly one finding, at HIGH severity",
          [(item.signal, item.severity.value) for result in results if result.module == "url_analyzer" for item in result.evidence] == [("url.non_web_scheme", "HIGH")])
    check("the other modules say there is nothing to analyze", signals_of(results).count("event.no_url") == 3)
    check("the baseline sends it to a person (REVIEW)", decision.recommended_action == Action.REVIEW)
    check("a data: link goes the same way", decide("data:text/html;base64,PHNjcmlwdD4=")[2].recommended_action == Action.REVIEW)
    check("a normal link containing the word javascript is not affected", decide("https://docs.example-docs.org/javascript:guide", 8000)[2].recommended_action != Action.REVIEW)


def shorteners() -> None:
    print("--- link shorteners")
    results, fused, decision = decide("https://bit.ly/3xYzAbC")
    check("a shortener is no longer allowed silently: ALERT", decision.recommended_action == Action.ALERT)
    check("the correlation rule that did it is named", [item.id for item in fused.correlations] == ["shortener_hides_destination"])
    check("a shortener on a fresh domain is still REVIEW or stronger", decide("https://bit.ly/3xYzAbC", 2)[2].recommended_action in (Action.REVIEW, Action.QUARANTINE))
    check("an ordinary established page is still ALLOW", decide("https://www.wikipedia.org/wiki/Phishing", 8000)[2].recommended_action == Action.ALLOW)
    rule = [item for item in json.loads(Path("app/data/correlation.json").read_text())["rules"] if item["id"] == "shortener_hides_destination"][0]
    check("the rule needs only the shortener signal and adds a moderate risk", rule["require"] == [["url.shortener"]] and rule["risk"] == 0.3)


def unicode_table() -> None:
    print("--- the table of look-alike letters")
    with tempfile.TemporaryDirectory() as folder, feeds_folder(folder):
        bundled = confusable_table()
        check("the bundled table maps Cyrillic o to o", bundled[CYRILLIC_O] == "o")
        check("every key is a single non-ASCII character and every value is ASCII letters or digits",
              all(len(key) == 1 and not key.isascii() and value.isascii() and value.isalnum() for key, value in bundled.items()))
        check("the bundled file shows no look-alike characters (all escapes)", Path("app/data/confusables.json").read_text().isascii())

        sample = "\ufeff# confusables-sample\n\n" + "".join(f"{code:04X} ;\t0061 ;\tMA\t# ( x -> a ) SAMPLE\n" for code in range(0x4E00, 0x4E00 + 120))
        sample += "0410 ;\t0041 ;\tMA\t# ( CYRILLIC CAPITAL A -> A )\n2025 ;\t002E 002E ;\tMA\t# ( two dots )\n0061 ;\t0061 ;\tMA\t# ascii\nnot a line\n05D0 ;\tzz ;\tMA\t#\n"
        count, _ = load_confusables(None, "confusables", sample.encode("utf-8"), {"min_entries": 100})
        written = json.loads((Path(folder) / "confusables.json").read_text())["map"]
        check("the loader keeps single characters that map to letters or digits (120 + the capital A)", count == 121 and len(written) == 121)
        check("a capital target is stored in lower case", written["\u0410"] == "a")
        check("a target of punctuation, an ASCII source and a damaged line are skipped", "\u2025" not in written and "a" not in written)
        check("the downloaded table is used when present", skeleton("x\u4e00y") == "xay" and skeleton("x" + CYRILLIC_O + "y") == "x" + CYRILLIC_O + "y")
        try:
            load_confusables(None, "confusables", b"just text\n", {"min_entries": 100})
            refused = False
        except ValueError:
            refused = True
        check("a file that is not the table is refused", refused)
        (Path(folder) / "confusables.json").write_text("{damaged")
        check("a damaged downloaded table falls back to the bundled one", confusable_table()[CYRILLIC_O] == "o")
    check("sources.json lists the confusables source", load_data("sources.json")["confusables"]["type"] == "confusables")


def review_queue() -> None:
    print("--- one review item per target")
    key, config, audit_config = make_key(b"k" * 32, "test"), load_privacy_config(), load_audit_config()
    event = lambda number, address="https://completely-new-company-login-p13.example": SecurityEvent(
        event_id=f"P13-{number}", payload={"url": address, "domain_age_days": 3})
    with tempfile.TemporaryDirectory() as folder:
        def new_store(name: str, settings: dict | None = None) -> AuditStore:
            return AuditStore(Path(folder) / name, settings or audit_config, FixedClock(), SimulatedExecutor())

        store = new_store("merge.db")
        first = audited(store, event(1), key, config)[1]["approval"]
        second = audited(store, event(2), key, config)[1]["approval"]
        third = audited(store, event(3), key, config)[1]["approval"]
        check("the first event opens an item", first["merged"] is False and first["merged_events"] == 0)
        check("the second and third join it", second["merged"] and third["merged"] and second["id"] == third["id"] == first["id"])
        check("the item counts the events that joined", third["merged_events"] == 2 and store.get_approval(first["id"])["merged_events"] == 2)
        check("only one item is pending", len(store.list_approvals("pending")) == 1 and store.list_approvals("pending")[0]["merged_events"] == 2)
        kinds = store.status()["by_kind"]
        check("the log keeps every event: 3 decisions, 1 request, 2 joins",
              (kinds["decision"], kinds["approval_requested"], kinds["approval_merged"]) == (3, 1, 2) and store.status()["merged_events"] == 2)
        check("the log and the working tables still agree", store.verify()["ok"] and store.check_state()["ok"])

        other = audited(store, event(4, "https://another-new-company-login-p13.example"), key, config)[1]["approval"]
        check("a different domain gets its own item", other["merged"] is False and other["id"] != first["id"] and len(store.list_approvals("pending")) == 2)

        with store._tx() as conn:
            target = store.get_approval(first["id"])["target_ref"]
            different_action = store._queue_approval(conn, "dm_other", target, "analyst_review", "ALERT")
            different_queue = store._queue_approval(conn, "dm_other2", target, "approval", "REVIEW")
            no_target_a = store._queue_approval(conn, "dm_n1", None, "analyst_review", "REVIEW")
            no_target_b = store._queue_approval(conn, "dm_n2", None, "analyst_review", "REVIEW")
        check("a different proposed action or queue for the same target is not merged", not different_action["merged"] and not different_queue["merged"])
        check("events without a target are never merged", not no_target_a["merged"] and not no_target_b["merged"] and no_target_a["id"] != no_target_b["id"])

        decided = store.decide_approval(first["id"], "phishing", "ana", "checked")
        check("deciding the item resolves it and keeps the count", decided["approval"]["status"] == "resolved" and decided["approval"]["merged_events"] == 2)
        later = audited(store, event(5), key, config)[1]["approval"]
        check("after a decision the next event for the domain opens a new item", later["merged"] is False and later["id"] != first["id"])
        check("the analyst verdict is kept for the domain", store.cache_entry(target)["analyst_verdict"] == "phishing")
        check("the log still verifies after decisions and joins", store.verify()["ok"])

        off = new_store("off.db", {**audit_config, "dedup": {"enabled": False}})
        a, b = audited(off, event(6), key, config)[1]["approval"], audited(off, event(7), key, config)[1]["approval"]
        check("with merging switched off every event opens its own item", a["id"] != b["id"] and len(off.list_approvals("pending")) == 2)

        old_schema = audit_module.SCHEMA.replace(
            "CREATE TABLE IF NOT EXISTS approval_merges (\n    id INTEGER PRIMARY KEY AUTOINCREMENT, approval_id TEXT NOT NULL, record_ref TEXT NOT NULL, ts TEXT NOT NULL);\n"
            "CREATE INDEX IF NOT EXISTS merges_approval ON approval_merges(approval_id);\n", "")
        check("the test really removes the new table from the schema", "approval_merges" not in old_schema)
        old_file = Path(folder) / "old.db"
        connection = sqlite3.connect(old_file)
        connection.executescript(old_schema)
        connection.close()
        upgraded = new_store("old.db")
        audited(upgraded, event(8), key, config)
        again = audited(upgraded, event(9), key, config)[1]["approval"]
        check("a database made before this phase gets the new table when it is opened", again["merged"] is True and upgraded.verify()["ok"])


if __name__ == "__main__":
    sys.exit(main())
