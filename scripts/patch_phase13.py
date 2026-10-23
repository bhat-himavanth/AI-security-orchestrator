"""Phase 13 hardening of the cheap checks and the review queue. Safe to run twice; each file is checked and patched on its own.

  utils.py            numeric IP hosts (3232235777, 0xC0A80101, 0300.0250.1.1) read as the IP they are; look-alike letters
                      mapped to Latin ones; non-web schemes (javascript:, data:) recognised; international hosts get a punycode form
  url_analyzer        reports a non-web scheme
  typosquatting       compares brands with the host after look-alike letters are replaced
  signals.py          the new signal url.non_web_scheme
  heuristics.json     the list of non-web schemes
  correlation.json    a shortener is an alert, not an allow (its destination is hidden and is not followed)
  intel/update.py     a loader for the Unicode confusables table
  sources.json        the confusables source
  audit.py            one open review item per target; repeat events join it
  audit.json          the dedup setting
  main.py             version 0.13.0
  security_eval.py    the flooding measurement now shows the effect of merging
  security_test.py    new expected numbers (28 variants, merged queue)
  validate_phase12.sh the same numbers
"""
from pathlib import Path


def patch(path: str, pairs: list[tuple[str, str]], skip_if_present: str) -> None:
    file = Path(path)
    text = file.read_text()
    if skip_if_present in text:
        print(f"already patched: {path}")
        return
    for old, new in pairs:
        assert old in text, f"{path}: text not found: {old[:70]!r}"
        text = text.replace(old, new, 1)
    file.write_text(text)
    print(f"patched: {path}")


patch("backend/app/security_modules/utils.py", [
    ("import ipaddress\nimport json\n", "import ipaddress\nimport json\nimport re\nimport socket\nimport unicodedata\n"),
    ("    normalized_url: str\n", "    normalized_url: str\n    unicode_host: str = \"\"\n"),
    ('''def public_suffix_list()''', '''NUMERIC_HOST = re.compile(r"(0x[0-9a-f]+|[0-9]+)(\\.(0x[0-9a-f]+|[0-9]+)){0,3}")
_confusable_cache: dict = {"stamp": "unset", "table": {}}


def canonical_ip(host: str) -> str | None:
    """Browsers read 3232235777, 0xC0A80101 and 0300.0250.1.1 as 192.168.1.1. Return the dotted form, or None for a name."""
    if not NUMERIC_HOST.fullmatch(host):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return None


def blocked_scheme(url: str) -> str | None:
    """Name the scheme when the link is not a web link at all (javascript:, data:, ...). Browsers ignore tabs and line breaks inside it."""
    cleaned = re.sub(r"[\\x00-\\x20]+", "", url).lower()
    for scheme in load_data("heuristics.json")["url"]["blocked_schemes"]:
        if cleaned.startswith(scheme + ":"):
            return scheme
    return None


def confusable_table() -> dict[str, str]:
    """Letters from other alphabets that look like Latin ones. The downloaded Unicode table when present, else the bundled one."""
    path = feeds_dir() / "confusables.json"
    stamp = (str(path), path.stat().st_mtime_ns) if path.exists() else None
    if _confusable_cache["stamp"] != stamp:
        table = None
        if stamp is not None:
            try:
                table = json.loads(path.read_text(encoding="utf-8"))["map"]
            except (OSError, ValueError, KeyError):
                table = None
        if not isinstance(table, dict):
            table = load_data("confusables.json")["map"]
        _confusable_cache.update(stamp=stamp, table=table)
    return _confusable_cache["table"]


def skeleton(text: str) -> str:
    """Lower-case text with look-alike letters replaced by Latin ones, so a Cyrillic 'o' inside 'microsoft' reads as 'o'."""
    table = confusable_table()
    return "".join(table.get(char, char) for char in unicodedata.normalize("NFKC", text).lower())


def public_suffix_list()'''),
    ('''    try:
        parts = urlsplit(url if "://" in url else "//" + url)''', '''    if blocked_scheme(url):
        return None
    try:
        parts = urlsplit(url if "://" in url else "//" + url)'''),
    ('''    try:
        ipaddress.ip_address(host)
        is_ip = True''', '''    raw_host = host
    unicode_host = host
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    elif any(label.startswith("xn--") for label in host.split(".")):
        try:
            unicode_host = host.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    ip_text = canonical_ip(host)
    if ip_text:
        host = unicode_host = ip_text

    try:
        ipaddress.ip_address(host)
        is_ip = True'''),
    ('''        normalized_url=f"{parts.scheme.lower() or 'http'}://{parts.netloc.lower()}{parts.path or '/'}{query}",
''', '''        normalized_url=f"{parts.scheme.lower() or 'http'}://{parts.netloc.lower().replace(raw_host, host, 1)}{parts.path or '/'}{query}",
        unicode_host=unicode_host,
'''),
], "def canonical_ip")

patch("backend/app/security_modules/url_analyzer/__init__.py", [
    ("from app.security_modules.utils import get_url, load_data, parse_url", "from app.security_modules.utils import blocked_scheme, get_url, load_data, parse_url"),
    ('''        parsed = parse_url(url)
        if parsed is None:
            return [''', '''        scheme = blocked_scheme(url)
        if scheme:
            return [
                self.make_evidence(
                    event,
                    finding="Non-web URL scheme",
                    severity=Severity.HIGH,
                    confidence=0.95,
                    data={"scheme": scheme},
                    explanation=f"A {scheme}: link runs code or embeds content instead of opening a web page.",
                )
            ]

        parsed = parse_url(url)
        if parsed is None:
            return ['''),
], "blocked_scheme(url)")

patch("backend/app/security_modules/typosquatting/__init__.py", [
    ("from app.security_modules.utils import get_url, load_data, parse_url", "from app.security_modules.utils import get_url, load_data, parse_url, skeleton"),
    ("        for word in candidate_words(parsed.host, rules[\"min_word_length\"]):",
     "        compared_host = skeleton(parsed.unicode_host) if parsed.unicode_host != parsed.host else parsed.host\n"
     "        for word in candidate_words(compared_host, rules[\"min_word_length\"]):"),
], "compared_host")

patch("backend/app/signals.py", [
    ('    Signal("url.malformed", "url_analyzer", "Malformed URL", RISK),\n',
     '    Signal("url.malformed", "url_analyzer", "Malformed URL", RISK),\n    Signal("url.non_web_scheme", "url_analyzer", "Non-web URL scheme", RISK),\n'),
], "url.non_web_scheme")

patch("backend/app/data/heuristics.json", [
    ('''    "shorteners": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly"]
''', '''    "shorteners": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly"],
    "blocked_schemes": ["javascript", "data", "vbscript", "file", "blob"]
'''),
], "blocked_schemes")

patch("backend/app/data/correlation.json", [
    ('''    {
      "id": "insecure_credential_lure",''', '''    {
      "id": "shortener_hides_destination",
      "require": [["url.shortener"]],
      "risk": 0.3,
      "why": "A shortened link hides its destination. Following it would contact the sender's server, so the link is flagged instead of followed."
    },
    {
      "id": "insecure_credential_lure",'''),
], "shortener_hides_destination")

patch("backend/app/intel/update.py", [
    ('''LOADERS = {"ranking": load_ranking, "url_list": load_url_list, "public_suffix_list": load_suffix_list}''',
     '''def load_confusables(conn, name, data, cfg):
    """Keep the single characters of the Unicode confusables table that look like Latin letters or digits."""
    mapping = {}
    for line in data.decode("utf-8-sig").splitlines():
        fields = [part.strip() for part in line.split("#", 1)[0].split(";")]
        if len(fields) < 2 or not fields[0]:
            continue
        try:
            source = "".join(chr(int(code, 16)) for code in fields[0].split())
            target = "".join(chr(int(code, 16)) for code in fields[1].split())
        except ValueError:
            continue
        if len(source) == 1 and not source.isascii() and 1 <= len(target) <= 3 and target.isascii() \\
                and all(char.isalnum() or char == "-" for char in target):
            mapping[source] = target.lower()
    if len(mapping) < cfg.get("min_entries", 100):
        raise ValueError("this does not look like the Unicode confusables table")
    path = feeds_dir() / "confusables.json"
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps({"version": "unicode", "map": mapping}, ensure_ascii=True), encoding="utf-8")
    os.replace(temp, path)
    return len(mapping), ""


LOADERS = {"ranking": load_ranking, "url_list": load_url_list, "public_suffix_list": load_suffix_list, "confusables": load_confusables}'''),
    ("import io\nimport os\n", "import io\nimport json\nimport os\n"),
], "def load_confusables")

patch("backend/app/data/sources.json", [
    ('''  "tranco": {''', '''  "confusables": {
    "enabled": true,
    "type": "confusables",
    "description": "Unicode confusables table (UTS #39): letters from other alphabets that look like Latin letters",
    "url": "https://www.unicode.org/Public/security/latest/confusables.txt",
    "min_entries": 100,
    "max_age_hours": 4320
  },
  "tranco": {'''),
], '"confusables"')

patch("backend/app/audit.py", [
    ('''CREATE TABLE IF NOT EXISTS actions (''', '''CREATE TABLE IF NOT EXISTS approval_merges (
    id INTEGER PRIMARY KEY AUTOINCREMENT, approval_id TEXT NOT NULL, record_ref TEXT NOT NULL, ts TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS merges_approval ON approval_merges(approval_id);
CREATE TABLE IF NOT EXISTS actions ('''),
    ('''                approval = self._new_approval(conn, export.record_ref, target, export.queue, export.final_action.value)''',
     '''                approval = self._queue_approval(conn, export.record_ref, target, export.queue, export.final_action.value)'''),
    ('''    def _new_approval(self, conn, record_ref: str, target: str | None, queue: str, proposed: str) -> dict:''',
     '''    def _queue_approval(self, conn, record_ref: str, target: str | None, queue: str, proposed: str) -> dict:
        """One open item per target, queue and proposed action: later events for the same target join it instead of adding another."""
        if target and self.config.get("dedup", {}).get("enabled", True):
            row = conn.execute("SELECT id FROM approvals WHERE status = 'pending' AND target_ref = ? AND queue = ? AND proposed_action = ? "
                               "ORDER BY created_ts, id LIMIT 1", (target, queue, proposed)).fetchone()
            if row:
                conn.execute("INSERT INTO approval_merges (approval_id, record_ref, ts) VALUES (?,?,?)", (row["id"], record_ref, self._now()))
                self._append(conn, "approval_merged", record_ref, {"approval_id": row["id"], "queue": queue, "proposed_action": proposed})
                joined = conn.execute("SELECT COUNT(*) AS n FROM approval_merges WHERE approval_id = ?", (row["id"],)).fetchone()["n"]
                return {"id": row["id"], "queue": queue, "proposed_action": proposed, "status": "pending", "merged": True, "merged_events": joined}
        return {**self._new_approval(conn, record_ref, target, queue, proposed), "merged": False, "merged_events": 0}

    def _new_approval(self, conn, record_ref: str, target: str | None, queue: str, proposed: str) -> dict:'''),
    ('''            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None:
            raise AuditError(404, "unknown approval")
        return dict(row)''', '''            row = conn.execute("SELECT a.*, (SELECT COUNT(*) FROM approval_merges m WHERE m.approval_id = a.id) AS merged_events "
                               "FROM approvals a WHERE a.id = ?", (approval_id,)).fetchone()
        if row is None:
            raise AuditError(404, "unknown approval")
        return dict(row)'''),
    ('''            clauses.append("status = ?")''', '''            clauses.append("a.status = ?")'''),
    ('''            clauses.append("queue = ?")''', '''            clauses.append("a.queue = ?")'''),
    ('''            rows = conn.execute(f"SELECT * FROM approvals{where} ORDER BY created_ts, id LIMIT ?", (*args, min(max(limit, 1), MAX_LIMIT))).fetchall()''',
     '''            rows = conn.execute("SELECT a.*, (SELECT COUNT(*) FROM approval_merges m WHERE m.approval_id = a.id) AS merged_events "
                                f"FROM approvals a{where} ORDER BY a.created_ts, a.id LIMIT ?", (*args, min(max(limit, 1), MAX_LIMIT))).fetchall()'''),
    ('''            targets = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(analyst_verdict IS NOT NULL), 0) AS a FROM verdicts").fetchone()''',
     '''            targets = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(analyst_verdict IS NOT NULL), 0) AS a FROM verdicts").fetchone()
            merged = conn.execute("SELECT COUNT(*) AS n FROM approval_merges").fetchone()["n"]'''),
    ('''"approvals": approvals, "actions": actions, "cache"''', '''"approvals": approvals, "merged_events": merged, "actions": actions, "cache"'''),
], "def _queue_approval")

patch("backend/app/data/audit.json", [
    ('''  "cache": {"mode": "annotate"''', '''  "dedup": {"enabled": true},
  "cache": {"mode": "annotate"'''),
], '"dedup"')

patch("backend/app/main.py", [('version="0.12.0"', 'version="0.13.0"')], 'version="0.13.0"')

patch("backend/app/security_eval.py", [
    ('''        report.metrics["queue_amplification"] = {"events_for_one_domain": 50, "pending_items": pending}
        report.add("poisoning", "queue_flooding", "Known limit: 50 messages for one domain make 50 review items (measured, not prevented)",
                   pending == 50, f"{pending} items")''',
     '''        merged = flood.status()["merged_events"]
        spread = new_store("spread.db")
        for number in range(50):
            audited(spread, url(f"P12-SPREAD-{number}", f"https://completely-new-company-login-p13-{number}.example", 3), key, config)
        spread_pending = len(spread.list_approvals("pending", "analyst_review", limit=500))
        report.metrics["queue_amplification"] = {"events_for_one_domain": 50, "pending_items": pending, "merged_events": merged,
                                                 "events_for_50_domains": 50, "pending_items_50_domains": spread_pending}
        report.add("poisoning", "queue_flooding", "50 messages for one domain make 1 review item (49 join it); 50 different domains still make 50 (known limit)",
                   pending == 1 and merged == 49 and spread_pending == 50 and flood.verify()["ok"], f"{pending} item + {merged} merged; {spread_pending} items for 50 domains")'''),
], "spread_pending")

patch("backend/app/security_test.py", [
    ("23 evasion variants, 3 normal pages", "28 evasion variants, 4 normal pages"),
    ('len(data["benign"])) == (15, 29, 23, 3))', 'len(data["benign"])) == (15, 29, 28, 4))'),
    ('check("all 121 checks pass", summary["checks"] == 121', 'check("all 127 checks pass", summary["checks"] == 127'),
    ("the checks per suite are 20, 29, 5, 13, 28, 26", "the checks per suite are 20, 29, 5, 13, 28, 32"),
    ("== [20, 29, 5, 13, 28, 26])", "== [20, 29, 5, 13, 28, 32])"),
    ('check("evasion: 21 of 23 found with a domain age, 17 without, 0 of 3 normal pages flagged",',
     'check("evasion: 28 of 28 found with a domain age, 27 without, 0 of 4 normal pages flagged",'),
    ('metrics["evasion"]["benign_flagged"]) == (21, 17, 0))', 'metrics["evasion"]["benign_flagged"]) == (28, 27, 0))'),
    ('check("evasion: the links that are missed in some form are the six known gaps",', 'check("evasion: the only link still missed in some form is the shortener",'),
    ('sorted(metrics["evasion"]["missed_in_some_form"]) == ["cyrillic_o", "data_scheme", "decimal_ip", "hex_ip", "javascript_scheme", "shortener"])',
     'metrics["evasion"]["missed_in_some_form"] == ["shortener"])'),
    ('check("queue flooding is measured: 50 messages for one domain, 50 review items", metrics["queue_amplification"] == {"events_for_one_domain": 50, "pending_items": 50})',
     'check("queue flooding: 50 messages for one domain make 1 review item, 50 different domains still make 50",\n'
     '          metrics["queue_amplification"] == {"events_for_one_domain": 50, "pending_items": 1, "merged_events": 49, "events_for_50_domains": 50, "pending_items_50_domains": 50})'),
], "== [20, 29, 5, 13, 28, 32])")

patch("scripts/validate_phase12.sh", [
    ('test_json "The API reports version 0.12.0"', 'test_json "The API reports version 0.12 or later"'),
    ("""'.info.version == "0.12.0"'""", r"""'.info.version | test("^0\\.1[2-9]\\.")'"""),
    ('[ "$last" = "Passed: 121   Failed: 0" ] && pass "Attack suites: prompt 20, model 29, worst case 5, poisoning 13, robustness 28, evasion 26 (121 checks)"',
     '[ "$last" = "Passed: 127   Failed: 0" ] && pass "Attack suites: prompt 20, model 29, worst case 5, poisoning 13, robustness 28, evasion 32 (127 checks)"'),
    ('test_json "Measured: 21 of 23 disguised links found with a domain age, 17 without, 0 of 3 normal pages flagged"',
     'test_json "Measured: 28 of 28 disguised links found with a domain age, 27 without, 0 of 4 normal pages flagged"'),
    ('found_when_age_known == 21 and .[0].evasion.found_without_age == 17', 'found_when_age_known == 28 and .[0].evasion.found_without_age == 27'),
    ("""test_json "Measured: 50 messages for one domain make 50 review items (known limit)" "[$metrics]" '.[0].queue_amplification.pending_items == 50'""",
     """test_json "Measured: 50 messages for one domain make 1 review item, 50 different domains still make 50" "[$metrics]" \\
  '.[0].queue_amplification.pending_items == 1 and .[0].queue_amplification.pending_items_50_domains == 50'"""),
], "Passed: 127")

print("done")
