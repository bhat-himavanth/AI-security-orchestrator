"""Phase 19b: a sandbox brand rule that asks 'is the brand prominent?', and training data for the text model that is not an old archive.

  backend/app/sandboxd/probe.py      reports brands_prominent: brands named in the title, the site name, the headings or the sign-in box
  backend/app/sandbox.py             brand_login needs a prominent brand (falls back to brands_mentioned for an older sandbox)
  backend/app/sandboxd/selftest.py   three new pages and six new checks (49 in all)
  backend/app/sandbox_test.py        four new checks (173 in all)
  backend/app/textclf.py             features.drop_terms (terms left out of the vocabulary), train --drop-terms, the labels command
  backend/app/textdata.py            the include= and exclude= options of an mbox source (Gmail labels), the label counter
  scripts/validate_phase19.sh        the two counts

Safe to run twice. New files of this phase: backend/app/textlabels_test.py and scripts/validate_phase19b.sh.
"""
from pathlib import Path


def patch(path: str, pairs: list[tuple[str, str]], skip_if_present: str) -> None:
    file = Path(path)
    text = file.read_text()
    if skip_if_present in text:
        print(f"already patched: {path}")
        return
    for old, new in pairs:
        assert text.count(old) == 1, f"{path}: text not found exactly once: {old[:70]!r}"
        text = text.replace(old, new, 1)
    file.write_text(text)
    print(f"patched: {path}")


patch("backend/app/sandboxd/probe.py", [
    ('''  return {visible_password_fields: secret.filter(shown).length, form_actions: forms.map(f => f.action || location.href), words: words,
          iframes: document.querySelectorAll('iframe').length};''',
     '''  // Where a brand counts: the title, the site name, the headings, and the sign-in box itself (its text and the alt text of its images).
  // A brand named elsewhere (a footer, a 'fork me on' ribbon, a 'pay with' button) does not make a page an imitation of it.
  const box = input => { let el = input.closest('form'); if (el) return el;
    el = input.parentElement; for (let i = 0; el && el.parentElement && i < 4; i++, el = el.parentElement) { if ((el.innerText || '').length > 600) break; } return el; };
  const boxes = secret.filter(shown).map(box).filter(Boolean).slice(0, 3);
  const heads = [...document.querySelectorAll('h1, h2')].filter(shown).slice(0, 6).map(h => h.innerText.slice(0, 200));
  const inside = boxes.map(b => (b.innerText || '').slice(0, 600) + ' ' + [...b.querySelectorAll('img[alt]')].map(i => i.alt).join(' '));
  const lead = [document.title, meta.join(' '), heads.join(' '), inside.join(' ')].join(' ').toLowerCase();
  return {visible_password_fields: secret.filter(shown).length, form_actions: forms.map(f => f.action || location.href), words: words, lead: lead,
          iframes: document.querySelectorAll('iframe').length};'''),
    ('"brands_mentioned": [], "iframes": 0,', '"brands_mentioned": [], "brands_prominent": [], "iframes": 0,'),
    ('                        words, form_hosts = "", set()', '                        words, lead, form_hosts = "", "", set()'),
    ('                            words += " " + seen["words"]\n', '                            words += " " + seen["words"]\n                            lead += " " + seen["lead"]\n'),
    ('                        out["brands_mentioned"] = mentioned(words, brands)',
     '                        out["brands_mentioned"] = mentioned(words, brands)\n                        out["brands_prominent"] = mentioned(lead, brands) if out["password_fields"] else []'),
], "brands_prominent")

patch("backend/app/sandbox.py", [
    ('''    brand_login = form and any(name in brands and not belongs(name) for name in observation.get("brands_mentioned", []))''',
     '''    named = observation["brands_prominent"] if "brands_prominent" in observation else observation.get("brands_mentioned", [])  # prominent: title, headings, the sign-in box
    brand_login = form and any(name in brands and not belongs(name) for name in named)'''),
], "brands_prominent")

patch("backend/app/sandboxd/selftest.py", [
    ('PAGES = {\n', '''FORM = "<form method=post action=/collect><input name=u><input type=password name=p><button>Log in</button></form>"
PAGES = {
    "/ribbon": ("text/html", "<html><head><title>Staff portal</title></head><body><a href='/x'><img alt='Fork me on PayPal' width=60 height=20></a><h1>Sign in</h1>" + FORM + "<footer>We accept PayPal</footer></body></html>"),
    "/logo": ("text/html", "<html><head><title>Sign in</title></head><body><form method=post action=/collect><img alt='PayPal' width=80 height=20><input name=u><input type=password name=p></form></body></html>"),
    "/headline": ("text/html", "<html><head><title>Sign in</title></head><body><h1>Apple ID</h1>" + FORM + "</body></html>"),
'''),
    ('    check("A hidden password field is not counted"', '''    check("The brand of the title is prominent", login["brands_prominent"] == ["paypal"])
    check("A page without a password field has no prominent brand", plain["brands_prominent"] == [])
    ribbon = visit("/ribbon")
    check("A brand named only in a ribbon and a footer is mentioned but not prominent", ribbon["password_fields"] == 1 and ribbon["brands_mentioned"] == ["paypal"] and ribbon["brands_prominent"] == [])
    check("A brand named by a logo inside the sign-in box is prominent", visit("/logo")["brands_prominent"] == ["paypal"])
    check("A brand named in the page heading is prominent", visit("/headline")["brands_prominent"] == ["apple"])
    check("A hidden password field is not counted"'''),
    ('''check("A sign-in form inside a frame is found", framed["password_fields"] == 1 and framed["brands_mentioned"] == ["paypal"])''',
     '''check("A sign-in form inside a frame is found", framed["password_fields"] == 1 and framed["brands_mentioned"] == ["paypal"])
    check("... and the brand in its title is prominent", framed["brands_prominent"] == ["paypal"])'''),
], "brands_prominent")

patch("backend/app/sandbox_test.py", [
    ('    check("A word that is not a known brand is ignored"', '''    check("A brand that is mentioned but not prominent is not a brand login", not reduce(seen(password_fields=1, brands_mentioned=["paypal"], brands_prominent=[], final_host="portal.example"))["brand_login"])
    check("A prominent brand on another domain is", reduce(seen(password_fields=1, brands_mentioned=["paypal"], brands_prominent=["paypal"], final_host="portal.example"))["brand_login"])
    check("A prominent brand on its own domain is not", not reduce(seen(password_fields=1, brands_prominent=["paypal"], final_host="www.paypal.com"))["brand_login"])
    check("Only prominent brands count when the field is present", not reduce(seen(password_fields=1, brands_mentioned=["paypal", "apple"], brands_prominent=[], final_host="x.example"))["brand_login"])
    check("A word that is not a known brand is ignored"'''),
], "brands_prominent=[], final_host=\"portal.example\"")

patch("scripts/validate_phase19.sh", [
    ('Passed: 43   Failed: 0" ] && pass "Browser self-test inside the sandbox container: 43 checks"', 'Passed: 49   Failed: 0" ] && pass "Browser self-test inside the sandbox container: 49 checks"'),
    ('Passed: 169   Failed: 0" ] && pass "Sandbox layer unit tests: 169 checks"', 'Passed: 173   Failed: 0" ] && pass "Sandbox layer unit tests: 173 checks"'),
], "Passed: 49   Failed: 0")

patch("backend/app/textclf.py", [
    ('''    kept.sort(key=lambda item: (-item[1], item[0]))
    kept = kept[: features["max_features"]]''',
     '''    dropped = set(features.get("drop_terms", []))  # words that name a corpus rather than phishing (a domain, a first name, a list footer)
    kept = [(term, count) for term, count in kept if not dropped & set(term.split())]
    kept.sort(key=lambda item: (-item[1], item[0]))
    kept = kept[: features["max_features"]]'''),
    ('''    training = found["training"]
    if training["folds"] < 2''',
     '''    drop = features.get("drop_terms", [])
    if not isinstance(drop, list) or len(drop) > 500 or not all(isinstance(word, str) and word == word.lower() and word.strip() and " " not in word for word in drop):
        raise ValueError("features.drop_terms must be a list of at most 500 single words in lower case")
    training = found["training"]
    if training["folds"] < 2'''),
    ('''            "balanced": training["balanced"], "seed": training["seed"], "labels_shuffled": shuffle_seed is not None,''',
     '''            "balanced": training["balanced"], "seed": training["seed"], "labels_shuffled": shuffle_seed is not None,
            "drop_terms": sorted(features.get("drop_terms", [])),'''),
    ('''    sub = commands.add_parser("train")
    sub.add_argument("corpus")
    sub.add_argument("--name")''',
     '''    sub = commands.add_parser("train")
    sub.add_argument("corpus")
    sub.add_argument("--name")
    sub.add_argument("--drop-terms", default="", help="comma-separated words kept out of the vocabulary (a name, a domain, a list footer)")
    sub = commands.add_parser("labels")
    sub.add_argument("file")
    sub.add_argument("--limit", type=int)'''),
    ('''            rows = [row for row in textdata.read_corpus(args.corpus) if row["split"] == "train"]
            data = train(rows, args.corpus, textdata.corpus_digest(args.corpus), config=config)''',
     '''            rows = [row for row in textdata.read_corpus(args.corpus) if row["split"] == "train"]
            dropped = sorted({word.strip().lower() for word in args.drop_terms.split(",") if word.strip()})
            if dropped:
                config = {**config, "features": {**config["features"], "drop_terms": dropped}}
                validate_settings(config)
            data = train(rows, args.corpus, textdata.corpus_digest(args.corpus), config=config)'''),
    ('''        elif args.command == "inspect":
            textdata.inspect_csv(args.file)''',
     '''        elif args.command == "inspect":
            textdata.inspect_csv(args.file)
        elif args.command == "labels":
            textdata.print_labels(args.file, args.limit)'''),
    ('''    python -m app.textclf train CORPUS [--name NAME]\n''', '''    python -m app.textclf train CORPUS [--name NAME] [--drop-terms word,word,...]\n    python -m app.textclf labels FILE.mbox [--limit N]                           (the Gmail labels in a Takeout export, with counts)\n'''),
], "drop_terms")

patch("backend/app/textdata.py", [
    ('''def label_words(value: str) -> set[str]:''',
     '''def gmail_labels(raw: bytes) -> set[str]:
    """The labels Gmail wrote into a message of a Takeout export (header X-Gmail-Labels), in lower case. Empty if there is none."""
    try:
        value = BytesHeaderParser(policy=default_policy).parsebytes(raw[:100_000]).get("X-Gmail-Labels")
    except Exception:
        return set()
    return {part.strip().strip('"').lower() for part in str(value or "").replace("\\n", " ").split(",") if part.strip()}


def print_labels(path: str, limit: int | None = None) -> None:
    """Which labels a Takeout mbox holds and how many messages carry each (one message can carry several)."""
    counts, total, none = Counter(), 0, 0
    for _, raw in iter_messages(path, limit, 1, True):
        total += 1
        found = gmail_labels(raw)
        counts.update(found)
        none += not found
    print(f"{total} messages" + (f" (a sample of {limit})" if limit else ""))
    for label, count in counts.most_common():
        print(f"  {count:>7}  {label}")
    if none:
        print(f"  {none:>7}  (no X-Gmail-Labels header)")


def label_words(value: str) -> set[str]:'''),
    ('''from urllib.parse import parse_qsl
''', '''from email.parser import BytesHeaderParser
from email.policy import default as default_policy
from urllib.parse import parse_qsl
'''),
    ('''    rows, skipped = [], Counter()
    for _, raw in iter_messages(path, int(options["limit"]) if options.get("limit") else None, int(options.get("seed", 1)), mbox):
        try:''',
     '''    rows, skipped = [], Counter()
    include, exclude = label_words(options.get("include", "")), label_words(options.get("exclude", ""))  # Gmail labels, e.g. include=Inbox&exclude=Spam,Trash
    for _, raw in iter_messages(path, int(options["limit"]) if options.get("limit") else None, int(options.get("seed", 1)), mbox):
        if include or exclude:
            found = gmail_labels(raw)
            if (include and not found & include) or found & exclude:
                skipped["label filter"] += 1
                continue
        try:'''),
    ('''    mbox    one file holding many messages:               mbox:app/data/eval/raw/phishing3.mbox?label=phishing&source=nazario\n''',
     '''    mbox    one file holding many messages:               mbox:app/data/eval/raw/phishing3.mbox?label=phishing&source=nazario\n                                                          a Gmail Takeout file: add &include=Inbox&exclude=Spam,Trash (labels; see 'labels')\n'''),
], "gmail_labels")
