"""Offline self-test for the data-source layer.

Starts a tiny local web server with fixture feeds, runs the real updater against it,
then checks the security modules. It never touches your real data or the internet.

    docker compose exec api python -m app.intel.selftest
"""
import io
import json
import os
import sqlite3
import sys
import tempfile
import threading
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

TEST_KEY = "selftest-key"

TRANCO_CSV = "\n".join(
    ["1,google.com", "2,microsoft.com", "3,zorbexa.com", "4,applebees.com", "5,wikipedia.org", "6,github.com"]
    + [f"{n},filler{n}.com" for n in range(7, 60)]
    + ["5000,quietsite.com"]
)
PHISH_URLS = [
    "https://login.phish-fixture.test/account/verify",
    "http://other.phish-fixture.test/x",
] + [f"http://h{n}.badtld/" for n in range(30)]
URLHAUS_CSV = "\n".join(
    [
        "################################################################",
        "# abuse.ch URLhaus fixture",
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
        '"1","2026-01-01 00:00:00","http://evil-host.test/payload.exe","online","2026-01-02","malware_download","exe","https://urlhaus.abuse.ch/url/1/","fixture"',
        '"2","2026-01-01 00:00:00","http://applebees.com/hacked.exe","offline","2026-01-02","malware_download","exe","https://urlhaus.abuse.ch/url/2/","fixture"',
    ]
)
PSL_TEXT = (
    "// ===BEGIN ICANN DOMAINS===\ncom\norg\nxyz\nuk\nco.uk\n// ===END ICANN DOMAINS===\n"
    "// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n"
)


def tranco_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("top-1m.csv", TRANCO_CSV)
    return buffer.getvalue()


class FixtureServer(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {
            "/tranco.zip": tranco_zip(),
            "/tranco-id": b"TESTID",
            "/openphish.txt": "\n".join(PHISH_URLS).encode(),
            "/psl.dat": PSL_TEXT.encode(),
            f"/exports/{TEST_KEY}/recent.csv": URLHAUS_CSV.encode(),
        }
        body = routes.get(self.path)
        if body is None:
            self.send_error(401 if self.path.startswith("/exports/") else 404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


passed = failed = 0


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="intel-selftest-"))
    os.environ["INTEL_FEEDS_DIR"] = str(work)
    os.environ["ABUSECH_AUTH_KEY"] = TEST_KEY
    for name in ("INTEL_ENABLED", "ENABLE_RDAP_LOOKUP"):
        os.environ.pop(name, None)

    server = HTTPServer(("127.0.0.1", 0), FixtureServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    sources = {
        "public_suffix_list": {"type": "public_suffix_list", "url": f"{base}/psl.dat", "max_age_hours": 24},
        "tranco": {"type": "ranking", "url": f"{base}/tranco.zip", "id_url": f"{base}/tranco-id",
                   "keep_top": 10000, "max_age_hours": 24},
        "urlhaus": {"type": "url_list", "url": base + "/exports/{auth_key}/recent.csv",
                    "auth_env": "ABUSECH_AUTH_KEY", "max_age_hours": 24},
        "openphish": {"type": "url_list", "url": f"{base}/openphish.txt", "max_age_hours": 24},
    }
    sources_file = work / "sources.json"
    sources_file.write_text(json.dumps(sources))
    os.environ["INTEL_SOURCES_FILE"] = str(sources_file)

    from app.intel import store, update
    from app.intel.paths import db_path
    from app.schemas import SecurityEvent
    from app.security_modules.registry import REGISTRY
    from app.security_modules.utils import parse_url

    def findings(module: str, url: str, **extra) -> dict:
        event = SecurityEvent(event_id="EVT-SELFTEST", payload={"url": url, **extra})
        return {item.finding: item for item in REGISTRY[module].analyze(event)}

    print("--- updater")
    results = update.run_update()
    for source in sources:
        check(f"{source} downloaded and loaded", results[source].startswith("ok"))
    status = store.feed_status()
    check("tranco records the list id", "TESTID" in status["tranco"]["note"])
    check("tranco keeps all 60 fixture rows", status["tranco"]["records"] == 60)
    check("nothing is stale right after an update", not any(info["stale"] for info in status.values()))
    check("TLD risk computed (badtld flagged)", "badtld" in store.tld_summary()["flagged"])

    print("--- public suffix list")
    check("co.uk handled", parse_url("https://a.b.example.co.uk/x").registered_domain == "example.co.uk")
    check("private suffix github.io separates tenants", parse_url("https://user.github.io/").registered_domain == "user.github.io")

    print("--- reputation")
    check("exact phishing URL is CRITICAL",
          findings("reputation", "https://login.phish-fixture.test/account/verify").get("Known malicious URL") is not None)
    check("other URL on a listed host is HIGH",
          findings("reputation", "https://login.phish-fixture.test/other").get("Host serves known malicious URLs") is not None)
    check("URLhaus URL is CRITICAL",
          findings("reputation", "http://evil-host.test/payload.exe").get("Known malicious URL") is not None)
    check("feed entry carries its source and date",
          "urlhaus" in findings("reputation", "http://evil-host.test/payload.exe")["Known malicious URL"].evidence["list_updated"])
    check("popular host with one listed URL is not blocked wholesale",
          findings("reputation", "https://applebees.com/other").get("Popular domain") is not None)
    check("but the exact listed URL on that host is CRITICAL",
          findings("reputation", "http://applebees.com/hacked.exe").get("Known malicious URL") is not None)
    check("local blocklist override works",
          findings("reputation", "https://malicious-example.test/x").get("Known malicious domain") is not None)
    check("local allowlist override works", findings("reputation", "https://github.com/x").get("Known safe domain") is not None)
    check("unlisted domain is unknown", findings("reputation", "https://nobody-knows.example").get("Domain reputation unknown") is not None)

    print("--- typosquatting")
    check("curated brand: g00gle-login.xyz is HIGH",
          findings("typosquatting", "https://g00gle-login.xyz")["Possible brand impersonation"].severity == "HIGH")
    unseen = findings("typosquatting", "https://z0rbexa-login.xyz")["Possible brand impersonation"]
    check("brand that is in no JSON file is caught from the ranking (HIGH)",
          unseen.severity == "HIGH" and unseen.evidence["brand_source"] == "tranco")
    plain = findings("typosquatting", "https://zorbexa-login.xyz")["Possible brand impersonation"]
    check("plain ranking-only brand word is capped at MEDIUM", plain.severity == "MEDIUM")
    check("curated brand word stays HIGH",
          findings("typosquatting", "https://microsoft-login.xyz")["Possible brand impersonation"].severity == "HIGH")
    check("top-ranked domain counts as its own brand", "Trusted brand domain" in findings("typosquatting", "https://applebees.com"))
    check("lower-ranked popular domain is never treated as an imitation",
          "Popular domain" in findings("typosquatting", "https://quietsite.com"))
    check("official domain is trusted", "Trusted brand domain" in findings("typosquatting", "https://login.zorbexa.com"))
    check("protected organization is monitored",
          findings("typosquatting", "https://examp1ecorp-login.xyz")["Possible brand impersonation"].evidence["brand_source"] == "protected")

    print("--- domain_analyzer")
    flagged = findings("domain_analyzer", "https://foo.badtld")
    check("computed TLD risk flags badtld", flagged["Suspicious top-level domain"].evidence["basis"] == "computed from feeds")
    check(".xyz is not flagged once real stats exist", "Suspicious top-level domain" not in findings("domain_analyzer", "https://foo.xyz"))

    print("--- failure handling")
    os.environ["ABUSECH_AUTH_KEY"] = "wrong-key-123"
    outcome = update.run_update(["urlhaus"])["urlhaus"]
    check("wrong key fails cleanly", outcome.startswith("failed"))
    check("the key never appears in the message", "wrong-key-123" not in outcome)
    check("old data survives a failed update",
          findings("reputation", "http://evil-host.test/payload.exe").get("Known malicious URL") is not None)
    os.environ.pop("ABUSECH_AUTH_KEY")
    check("missing key is skipped, not failed", update.run_update(["urlhaus"])["urlhaus"].startswith("skipped"))
    os.environ["ABUSECH_AUTH_KEY"] = TEST_KEY

    print("--- stale data")
    old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
    with sqlite3.connect(db_path()) as conn:
        conn.execute("UPDATE meta SET fetched_at = ? WHERE source = 'openphish'", (old,))
    check("old feed is reported stale", store.feed_status()["openphish"]["stale"])
    check("stale feed adds a warning to the reputation evidence",
          "Threat feed data stale or missing" in findings("reputation", "https://nobody-knows.example"))

    print("--- static baseline mode (INTEL_ENABLED=false)")
    os.environ["INTEL_ENABLED"] = "false"
    baseline = findings("reputation", "https://login.phish-fixture.test/account/verify")
    check("feeds are ignored", "Domain reputation unknown" in baseline)
    check("no stale warning in baseline mode", "Threat feed data stale or missing" not in baseline)
    check("ranking-only brand is not recognized",
          "No brand impersonation detected" in findings("typosquatting", "https://z0rbexa-login.xyz"))
    check("fallback TLD list is used", findings("domain_analyzer", "https://foo.xyz")["Suspicious top-level domain"].evidence["basis"] == "fallback list")

    print(f"\nPassed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
