"""Build and inspect labelled datasets for the evaluation.

    python -m app.dataset inspect FILE.csv
    python -m app.dataset synth NAME [--n 400] [--seed 1] [--test-fraction 0.3] [--phishing-share 0.5]
    python -m app.dataset build NAME --source SPEC [--source SPEC ...] [--test-fraction 0.3] [--seed 1] [--max-per-label N]
    python -m app.dataset stats NAME
    python -m app.dataset list

A source SPEC is  kind:path?option=value&option=value  (put it in quotes). Kinds:
    csv     columns for the URL and the label:   csv:app/data/eval/raw/urls.csv?url=URL&label=Label&phish=bad&benign=good[&age=Age]
    list    one URL per line, one label:         list:app/data/eval/raw/phish.txt?label=phishing
    mbox    URLs found inside e-mails:           mbox:app/data/eval/raw/phishing.mbox?label=phishing&per=2
    intel   a sample of the downloaded feeds:    intel:popular?n=500   or   intel:bad_urls?n=500[&source=openphish]

Every dataset is a file app/data/eval/datasets/NAME.jsonl (one event per line) plus NAME.meta.json.
The split into train and test is decided by the registered domain, so one domain never sits in both parts.
"""
import argparse
import hashlib
import json
import mailbox
import os
import random
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl

from app.intel.paths import DATA_DIR, db_path
from app.security_modules.utils import load_data, parse_url

URL_IN_TEXT = re.compile(r"""https?://[^\s"'<>\)\]]+""", re.IGNORECASE)
SKIP_HOSTS = ("w3.org", "schemas.microsoft.com")
PHISH_WORDS = "phishing,phish,1,bad,malicious,yes,true"
BENIGN_WORDS = "benign,legitimate,legit,0,good,safe,no,false"


def eval_dir() -> Path:
    return Path(os.getenv("EVAL_DIR") or DATA_DIR / "eval")


def datasets_dir() -> Path:
    return eval_dir() / "datasets"


def dataset_path(name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError("a dataset name may only hold letters, digits, dot, dash and underscore")
    return datasets_dir() / f"{name}.jsonl"


# ---------- reading sources ----------

def parse_spec(spec: str) -> tuple[str, str, dict]:
    if ":" not in spec:
        raise ValueError(f"source '{spec}': use kind:path?option=value")
    kind, rest = spec.split(":", 1)
    path, _, query = rest.partition("?")
    return kind.strip().lower(), path.strip(), dict(parse_qsl(query))


def words(value: str) -> set[str]:
    return {word.strip().lower() for word in value.split(",") if word.strip()}


def read_csv(path: str, options: dict) -> tuple[list[dict], dict]:
    import csv
    url_col, label_col, age_col = options.get("url", "url"), options.get("label", "label"), options.get("age")
    phish, benign = words(options.get("phish", PHISH_WORDS)), words(options.get("benign", BENIGN_WORDS))
    rows, skipped = [], Counter()
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle, delimiter=options.get("delimiter", ","))
        for column in (url_col, label_col):
            if column not in (reader.fieldnames or []):
                raise ValueError(f"column '{column}' not found; the file has {reader.fieldnames}. Use 'inspect' and set url=... and label=...")
        for record in reader:
            url, raw = (record.get(url_col) or "").strip(), (record.get(label_col) or "").strip().lower()
            if not url:
                skipped["no url"] += 1
            elif raw in phish:
                label = "phishing"
            elif raw in benign:
                label = "benign"
            else:
                skipped[f"unknown label '{raw}'"] += 1
                continue
            if not url:
                continue
            row = {"url": url, "label": label}
            if age_col and (record.get(age_col) or "").strip().lstrip("-").isdigit():
                row["domain_age_days"] = int(record[age_col])
            rows.append(row)
    return rows, dict(skipped)


def read_list(path: str, options: dict) -> tuple[list[dict], dict]:
    label = options.get("label")
    if label not in ("phishing", "benign"):
        raise ValueError("list source needs label=phishing or label=benign")
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    return [{"url": line.strip(), "label": label} for line in lines if line.strip() and not line.startswith("#")], {}


def read_mbox(path: str, options: dict) -> tuple[list[dict], dict]:
    label = options.get("label", "phishing")
    per_message = int(options.get("per", 2))
    rows, skipped = [], Counter()
    for message in mailbox.mbox(path):
        found = []
        for part in message.walk():
            if part.get_content_type() not in ("text/plain", "text/html"):
                continue
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            for url in URL_IN_TEXT.findall(text):
                url = url.rstrip(".,;:!?")
                parsed = parse_url(url)
                if parsed is None or any(parsed.host == skip or parsed.host.endswith("." + skip) for skip in SKIP_HOSTS):
                    continue
                if url not in found:
                    found.append(url)
        if not found:
            skipped["message without links"] += 1
        rows.extend({"url": url, "label": label} for url in found[:per_message])
    return rows, dict(skipped)


def hash_key(seed: int, text: str) -> str:
    return hashlib.sha256(f"{seed}:{text}".encode()).hexdigest()


def read_intel(path: str, options: dict) -> tuple[list[dict], dict]:
    database = db_path()
    if not database.exists():
        raise ValueError(f"no feed database at {database}. Run 'python -m app.intel.update' first")
    seed, count = int(options.get("seed", 1)), int(options.get("n", 500))
    conn = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
    try:
        if path == "popular":
            pool = int(options.get("pool", 10000))
            domains = [row[0] for row in conn.execute("SELECT domain FROM popular WHERE rank <= ?", (pool,))]
            chosen = sorted(domains, key=lambda d: hash_key(seed, d))[:count]
            return [{"url": f"https://www.{domain}/", "label": "benign"} for domain in chosen], {}
        if path == "bad_urls":
            if options.get("source"):
                urls = [row[0] for row in conn.execute("SELECT url FROM bad_urls WHERE source = ?", (options["source"],))]
            else:
                urls = [row[0] for row in conn.execute("SELECT url FROM bad_urls")]
            chosen = sorted(set(urls), key=lambda u: hash_key(seed, u))[:count]
            return [{"url": url, "label": "phishing"} for url in chosen], {}
    finally:
        conn.close()
    raise ValueError("intel source must be intel:popular or intel:bad_urls")


READERS = {"csv": read_csv, "list": read_list, "mbox": read_mbox, "intel": read_intel}


def load_source(spec: str) -> tuple[list[dict], dict]:
    kind, path, options = parse_spec(spec)
    if kind not in READERS:
        raise ValueError(f"unknown source kind '{kind}'; use one of {sorted(READERS)}")
    if kind != "intel" and not Path(path).exists():
        raise ValueError(f"file not found: {path}")
    rows, skipped = READERS[kind](path, options)
    for row in rows:
        row["source"] = f"{kind}:{Path(path).name}"
    return rows, skipped


# ---------- splitting and building ----------

def domain_of(url: str) -> str:
    parsed = parse_url(url)
    return parsed.registered_domain if parsed else url.strip().lower()


def split_of(url: str, test_fraction: float, seed: int) -> str:
    """Decided by the registered domain: the same domain always lands on the same side."""
    value = int(hash_key(seed, domain_of(url))[:8], 16) / 0x100000000
    return "test" if value < test_fraction else "train"


def assemble(rows: list[dict], test_fraction: float = 0.3, seed: int = 1, max_per_label: int | None = None) -> tuple[list[dict], dict]:
    """Remove duplicates and contradictions, optionally cap each class, assign ids and the split."""
    by_url: dict[str, list[dict]] = {}
    for row in rows:
        by_url.setdefault(row["url"].strip(), []).append(row)
    unique, duplicates, conflicts = [], 0, 0
    for url, group in by_url.items():
        duplicates += len(group) - 1
        if len({row["label"] for row in group}) > 1:
            conflicts += 1
            continue
        unique.append({**group[0], "url": url})
    rng = random.Random(seed)
    rng.shuffle(unique)
    if max_per_label:
        kept, seen = [], Counter()
        for row in unique:
            if seen[row["label"]] < max_per_label:
                kept.append(row)
                seen[row["label"]] += 1
        unique = kept
    final = []
    for number, row in enumerate(unique, start=1):
        final.append({"event_id": f"E{number:05d}", **row, "split": split_of(row["url"], test_fraction, seed)})
    return final, {"duplicates_removed": duplicates, "conflicting_urls_dropped": conflicts}


def write_dataset(name: str, rows: list[dict], meta: dict) -> Path:
    path = dataset_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    path.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    return path


def read_dataset(name: str) -> list[dict]:
    path = dataset_path(name)
    if not path.exists():
        raise ValueError(f"dataset '{name}' not found at {path}. Build it with 'synth' or 'build'")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def read_meta(name: str) -> dict:
    path = dataset_path(name).with_suffix(".meta.json")
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


# ---------- synthetic data ----------

WORDS = ["acme", "northwind", "bluebird", "greenleaf", "cloudnine", "redwood", "silverline", "brightpath", "stonebridge", "lakeside",
         "harbor", "summit", "pioneer", "evergreen", "oakfield", "riverbend", "sunrise", "goldcrest", "ironwood", "maple",
         "falcon", "meadow", "crystal", "granite", "willow", "beacon", "orchid", "delta", "vertex", "nimbus"]
CREDENTIAL_WORDS = ["login", "secure", "verify", "account", "update", "support", "signin", "billing"]
BAD_TLDS = ["xyz", "top", "click", "info", "online", "site"]
GOOD_TLDS = ["com", "org", "net", "io", "de", "co.uk"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co"]
PATHS = ["", "about", "products", "docs/start", "blog/news", "contact", "pricing", "help/faq"]

PHISHING_KINDS = [  # (kind, weight, hard)
    ("brand_hyphen", 25, False), ("digit_swap", 10, False), ("brand_subdomain", 10, False), ("ip_host", 10, False),
    ("punycode", 5, False), ("credential_query", 10, False), ("shortener", 5, True), ("compromised_site", 25, True),
]
BENIGN_KINDS = [
    ("plain_company", 35, False), ("subdomain_docs", 15, False), ("official_brand", 10, False), ("query_heavy", 10, False),
    ("shortener", 5, True), ("new_startup", 15, True), ("login_page", 10, True),
]


def pick(rng: random.Random, table):
    return rng.choices(table, weights=[entry[1] for entry in table])[0]


def phishing_row(rng: random.Random, brands: list[str], kind: str) -> dict:
    brand, word, other = rng.choice(brands), rng.choice(CREDENTIAL_WORDS), rng.choice(CREDENTIAL_WORDS)
    bad, good = rng.choice(BAD_TLDS), rng.choice(GOOD_TLDS)
    if kind == "brand_hyphen":
        return {"url": f"https://{brand}-{word}-{other}.{bad}/{rng.choice(PATHS)}", "domain_age_days": rng.randint(0, 30)}
    if kind == "digit_swap":
        swapped = brand.replace("o", "0").replace("l", "1") if ("o" in brand or "l" in brand) else brand + "1"
        return {"url": f"https://{swapped}-{word}.{bad}/verify", "domain_age_days": rng.randint(0, 20)}
    if kind == "brand_subdomain":
        return {"url": f"https://{brand}.{word}.{rng.choice(WORDS)}{rng.randint(10, 99)}.{good}/signin", "domain_age_days": rng.randint(0, 60)}
    if kind == "ip_host":
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        return {"url": f"http://{ip}/{brand}/login.php"}
    if kind == "punycode":
        return {"url": f"https://{rng.choice(['xn--pypal-4ve.com', 'xn--80ak6aa92e.com'])}/{word}", "domain_age_days": rng.randint(0, 30)}
    if kind == "credential_query":
        token = "".join(rng.choice("0123456789abcdef") for _ in range(24))
        return {"url": f"https://{rng.choice(WORDS)}{rng.randint(100, 999)}.{bad}/index.php?email=user@mail.com&verify=account&token={token}",
                "domain_age_days": rng.randint(0, 40)}
    if kind == "shortener":
        code = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(7))
        return {"url": f"https://{rng.choice(SHORTENERS)}/{code}", "domain_age_days": rng.randint(3000, 6000)}
    return {"url": f"https://www.{rng.choice(WORDS)}{rng.choice(WORDS)}.{good}/wp-content/{brand}/verify.php", "domain_age_days": rng.randint(800, 4000)}


def benign_row(rng: random.Random, brand_domains: list[str], kind: str) -> dict:
    first, second, good = rng.choice(WORDS), rng.choice(WORDS), rng.choice(GOOD_TLDS)
    if kind == "plain_company":
        return {"url": f"https://www.{first}{second}.{good}/{rng.choice(PATHS)}", "domain_age_days": rng.randint(1000, 9000)}
    if kind == "subdomain_docs":
        return {"url": f"https://docs.{first}{second}.{good}/guide/{rng.randint(1, 40)}", "domain_age_days": rng.randint(1000, 9000)}
    if kind == "official_brand":
        return {"url": f"https://www.{rng.choice(brand_domains)}/{rng.choice(PATHS)}", "domain_age_days": rng.randint(3000, 9000)}
    if kind == "query_heavy":
        return {"url": f"https://www.{first}{second}.{good}/search?q={rng.choice(WORDS)}&page={rng.randint(1, 30)}&sort=new",
                "domain_age_days": rng.randint(500, 6000)}
    if kind == "shortener":
        code = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(7))
        return {"url": f"https://{rng.choice(SHORTENERS)}/{code}", "domain_age_days": rng.randint(3000, 6000)}
    if kind == "new_startup":
        return {"url": f"https://{first}{second}.{rng.choice(['io', 'com', 'app'])}/signup", "domain_age_days": rng.randint(3, 60)}
    return {"url": f"https://accounts.{first}{second}.{good}/login?next=/home", "domain_age_days": rng.randint(1000, 6000)}


def synthetic_rows(count: int, seed: int, phishing_share: float = 0.5) -> list[dict]:
    """Made-up links with a known recipe. They contain easy and hard cases of both classes. This is NOT research data."""
    rng = random.Random(seed)
    brands = list(load_data("brands.json"))
    brand_domains = [domains[0] for domains in load_data("brands.json").values()]
    wanted_phishing = round(count * phishing_share)
    rows, seen = [], set()
    attempts = 0
    while len(rows) < count and attempts < count * 50:
        attempts += 1
        phishing = sum(row["label"] == "phishing" for row in rows) < wanted_phishing
        if phishing:
            kind, _, hard = pick(rng, PHISHING_KINDS)
            made = phishing_row(rng, brands, kind)
        else:
            kind, _, hard = pick(rng, BENIGN_KINDS)
            made = benign_row(rng, brand_domains, kind)
        if made["url"] in seen:
            continue
        seen.add(made["url"])
        rows.append({**made, "label": "phishing" if phishing else "benign", "kind": kind, "hard": hard, "source": "synthetic"})
    return rows


# ---------- checks ----------

def leakage(rows: list[dict]) -> dict | None:
    """How much of the dataset the reputation feeds already know. Those events are too easy: a feed look-up decides them, not the analysis."""
    database = db_path()
    if not database.exists():
        return None
    conn = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
    try:
        phishing = [row for row in rows if row["label"] == "phishing"]
        benign = [row for row in rows if row["label"] == "benign"]
        known_bad = sum(bool(conn.execute("SELECT 1 FROM bad_urls WHERE url = ? LIMIT 1", (row["url"],)).fetchone()) for row in phishing)
        known_good = sum(bool(conn.execute("SELECT 1 FROM popular WHERE domain = ? LIMIT 1", (domain_of(row["url"]),)).fetchone()) for row in benign)
        return {"phishing": len(phishing), "phishing_listed_in_feeds": known_bad, "benign": len(benign), "benign_domain_in_popular_list": known_good}
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def describe(rows: list[dict]) -> dict:
    split_domains: dict[str, set] = {"train": set(), "test": set()}
    for row in rows:
        split_domains[row["split"]].add(domain_of(row["url"]))
    kinds = Counter((row["label"], row["kind"]) for row in rows if row.get("kind"))
    return {
        "events": len(rows),
        "by_label": dict(Counter(row["label"] for row in rows)),
        "by_split": dict(Counter(row["split"] for row in rows)),
        "by_split_and_label": {f"{split}/{label}": count for (split, label), count in sorted(Counter((r["split"], r["label"]) for r in rows).items())},
        "domains": len(split_domains["train"] | split_domains["test"]),
        "domains_in_both_splits": len(split_domains["train"] & split_domains["test"]),
        "with_domain_age": sum("domain_age_days" in row for row in rows),
        "sources": dict(Counter(row.get("source", "?") for row in rows)),
        "kinds": {f"{label}/{kind}": count for (label, kind), count in sorted(kinds.items())},
    }


def print_stats(name: str, rows: list[dict]) -> None:
    info, meta = describe(rows), read_meta(name)
    if meta.get("synthetic"):
        print("WARNING: SYNTHETIC data (made up by a recipe). It tests the tooling and shows how the pipeline treats hard cases. It is not evidence about real phishing.")
    print(f"Dataset {name}: {info['events']} events, {info['domains']} registered domains")
    print(f"  labels: {info['by_label']}")
    print(f"  splits: {info['by_split_and_label']}")
    print(f"  domains that appear in both splits: {info['domains_in_both_splits']} (must be 0)")
    print(f"  events with a domain age: {info['with_domain_age']} of {info['events']}")
    print(f"  sources: {info['sources']}")
    if info["kinds"]:
        print(f"  recipes: {info['kinds']}")
    if meta.get("duplicates_removed") is not None:
        print(f"  duplicates removed: {meta['duplicates_removed']}, contradicting URLs dropped: {meta['conflicting_urls_dropped']}, skipped input rows: {meta.get('skipped', {})}")
    leak = leakage(rows)
    if leak is None:
        print("  feed overlap: not checked (no downloaded feed database here)")
    else:
        print(f"  feed overlap: {leak['phishing_listed_in_feeds']} of {leak['phishing']} phishing URLs are listed in the blocklist feeds; "
              f"{leak['benign_domain_in_popular_list']} of {leak['benign']} benign domains are in the popularity list")
        if leak["phishing_listed_in_feeds"] or leak["benign_domain_in_popular_list"]:
            print("  -> those events are decided by a feed look-up. For an honest measure of the analysis itself, evaluate with --static.")


def inspect_csv(path: str) -> None:
    """Show the columns, the first rows and the values of columns that look like labels, so the source options can be set without guessing."""
    import csv
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle)
        print(f"Columns: {reader.fieldnames}")
        values: dict[str, Counter] = {name: Counter() for name in reader.fieldnames or []}
        for number, record in enumerate(reader):
            if number < 5:
                print(f"  row {number + 1}: " + json.dumps({key: (value or "")[:60] for key, value in record.items() if key}))
            if number < 20000:
                for key in values:
                    values[key][(record.get(key) or "")[:30]] += 1
        for key, counter in values.items():
            if 0 < len(counter) <= 10 and max(len(value) for value in counter) <= 20:
                print(f"  column '{key}' has only these values: {dict(counter)}  <- a label column?")
    print("Then use url=<column> and label=<column> in the source, plus phish=<values> and benign=<values> when the labels are not the usual words.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.dataset", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    one = commands.add_parser("inspect")
    one.add_argument("file")
    synth = commands.add_parser("synth")
    synth.add_argument("name")
    synth.add_argument("--n", type=int, default=400)
    synth.add_argument("--seed", type=int, default=1)
    synth.add_argument("--test-fraction", type=float, default=0.3)
    synth.add_argument("--phishing-share", type=float, default=0.5)
    build = commands.add_parser("build")
    build.add_argument("name")
    build.add_argument("--source", action="append", required=True)
    build.add_argument("--test-fraction", type=float, default=0.3)
    build.add_argument("--seed", type=int, default=1)
    build.add_argument("--max-per-label", type=int)
    stats = commands.add_parser("stats")
    stats.add_argument("name")
    args = parser.parse_args(argv)

    try:
        if args.command == "list":
            for path in sorted(datasets_dir().glob("*.jsonl")) if datasets_dir().exists() else []:
                print(f"{path.stem}  ({sum(1 for _ in path.open())} events)")
        elif args.command == "inspect":
            inspect_csv(args.file)
        elif args.command == "synth":
            if not 0 < args.test_fraction < 1 or not 0 < args.phishing_share < 1:
                raise ValueError("--test-fraction and --phishing-share must be between 0 and 1")
            rows, extra = assemble(synthetic_rows(args.n, args.seed, args.phishing_share), args.test_fraction, args.seed)
            write_dataset(args.name, rows, {"synthetic": True, "seed": args.seed, "test_fraction": args.test_fraction, **extra, "skipped": {}})
            print_stats(args.name, rows)
        elif args.command == "build":
            collected, skipped = [], {}
            for spec in args.source:
                rows, problems = load_source(spec)
                print(f"read {len(rows)} rows from {spec.split('?')[0]}" + (f" (skipped: {problems})" if problems else ""))
                collected.extend(rows)
                skipped[spec.split("?")[0]] = problems
            rows, extra = assemble(collected, args.test_fraction, args.seed, args.max_per_label)
            if not rows:
                raise ValueError("no usable rows were read")
            write_dataset(args.name, rows, {"synthetic": False, "seed": args.seed, "test_fraction": args.test_fraction,
                                            "sources": args.source, **extra, "skipped": skipped})
            print_stats(args.name, rows)
        else:
            print_stats(args.name, read_dataset(args.name))
    except (ValueError, OSError) as error:
        print(f"ERROR: {error}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
