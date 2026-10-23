"""Download the configured open data sources into the local intelligence store.

    docker compose exec api python -m app.intel.update              # every enabled source
    docker compose exec api python -m app.intel.update openphish    # only the named sources
"""
import csv
import fcntl
import io
import json
import os
import shutil
import sqlite3
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.intel import store
from app.intel.paths import db_path, feeds_dir, load_sources
from app.security_modules.utils import load_data, parse_url, split_host

MAX_DOWNLOAD_BYTES = 200_000_000
TIMEOUT_SECONDS = 120

last_result: dict[str, str] = {}


class SourceSkipped(Exception):
    pass


def redact(text: str) -> str:
    for cfg in load_sources().values():
        key = os.getenv(cfg.get("auth_env", ""), "")
        if key:
            text = text.replace(key, "***")
    return text


def describe(error: Exception) -> str:
    if isinstance(error, HTTPError):
        return f"HTTP {error.code}"
    if isinstance(error, URLError):
        return f"network error: {error.reason}"
    return redact(f"{type(error).__name__}: {error}")


def resolve_url(cfg: dict) -> str:
    url = cfg["url"]
    if "{auth_key}" in url:
        env = cfg.get("auth_env", "")
        key = os.getenv(env, "")
        if not key:
            raise SourceSkipped(f"{env} is not set")
        url = url.replace("{auth_key}", key)
    return url


def download(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "ai-security-orchestrator/0.3"})
    with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        data = response.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError("download is larger than the allowed maximum")
    return data


def label_of(domain: str) -> str:
    """'google.com' -> 'google', 'bbc.co.uk' -> 'bbc'."""
    registered, suffix = split_host(domain)
    if registered.endswith("." + suffix):
        return registered[: -len(suffix) - 1]
    return registered


def extract_urls(text: str):
    """Yield URLs from a plain list (one per line) or from a CSV with a URL column."""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith(("http://", "https://")):
            yield line
            continue
        for field in next(csv.reader([line]), []):
            if field.lower().startswith(("http://", "https://")):
                yield field
                break


def load_ranking(conn, name, data, cfg):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        text = archive.read(archive.namelist()[0]).decode("utf-8", "replace")

    keep = cfg.get("keep_top", 100000)
    rows = []
    for line in text.splitlines():
        rank, _, domain = line.partition(",")
        domain = domain.strip().lower()
        if rank.isdigit() and int(rank) <= keep and domain:
            rows.append((domain, int(rank), label_of(domain)))
    if not rows:
        raise ValueError("no rows found in the ranking file")

    conn.execute("DELETE FROM popular")
    conn.executemany("INSERT OR REPLACE INTO popular VALUES (?, ?, ?)", rows)

    note = f"top {keep}"
    if cfg.get("id_url"):
        try:
            list_id = download(cfg["id_url"]).decode("utf-8").strip()
            if 0 < len(list_id) <= 20:
                note += f", list id {list_id}"
        except (OSError, ValueError):
            pass
    return len(rows), note


def load_url_list(conn, name, data, cfg):
    urls, hosts = set(), Counter()
    for raw in extract_urls(data.decode("utf-8", "replace")):
        parsed = parse_url(raw)
        if parsed is None or parsed.normalized_url in urls:
            continue
        urls.add(parsed.normalized_url)
        hosts[parsed.host] += 1
    if not urls:
        raise ValueError("no URLs found in the feed")

    conn.execute("DELETE FROM bad_urls WHERE source = ?", (name,))
    conn.execute("DELETE FROM bad_hosts WHERE source = ?", (name,))
    conn.executemany("INSERT INTO bad_urls VALUES (?, ?)", [(url, name) for url in urls])
    conn.executemany("INSERT INTO bad_hosts VALUES (?, ?, ?)", [(host, name, n) for host, n in hosts.items()])
    return len(urls), ""


def load_suffix_list(conn, name, data, cfg):
    text = data.decode("utf-8")
    if "===BEGIN ICANN DOMAINS===" not in text:
        raise ValueError("this does not look like a Public Suffix List file")
    path = feeds_dir() / "public_suffix_list.dat"
    temp = path.with_suffix(".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)
    return sum(1 for line in text.splitlines() if line and not line.startswith("//")), ""


def load_confusables(conn, name, data, cfg):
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
        if len(source) == 1 and not source.isascii() and 1 <= len(target) <= 3 and target.isascii() \
                and all(char.isalnum() or char == "-" for char in target):
            mapping[source] = target.lower()
    if len(mapping) < cfg.get("min_entries", 100):
        raise ValueError("this does not look like the Unicode confusables table")
    path = feeds_dir() / "confusables.json"
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps({"version": "unicode", "map": mapping}, ensure_ascii=True), encoding="utf-8")
    os.replace(temp, path)
    return len(mapping), ""


LOADERS = {"ranking": load_ranking, "url_list": load_url_list, "public_suffix_list": load_suffix_list, "confusables": load_confusables}


def compute_tld_stats(conn) -> int:
    """Flag TLDs that appear in the malicious feeds far more often than in the popularity list."""
    settings = load_data("heuristics.json")["tld_risk"]
    popular = Counter(d.rsplit(".", 1)[-1] for (d,) in conn.execute("SELECT domain FROM popular"))
    bad = Counter(h.rsplit(".", 1)[-1] for (h,) in conn.execute("SELECT DISTINCT host FROM bad_hosts"))
    bad = Counter({tld: n for tld, n in bad.items() if tld.isalpha()})

    conn.execute("DELETE FROM tld_stats")
    total_popular, total_bad = sum(popular.values()), sum(bad.values())
    if not total_popular or not total_bad:
        return 0

    rows = []
    for tld, count in bad.items():
        lift = (count / total_bad) / ((popular.get(tld, 0) + 1) / (total_popular + 1))
        flagged = count >= settings["min_bad_hosts"] and lift >= settings["min_lift"]
        rows.append((tld, count, lift, int(flagged)))
    conn.executemany("INSERT INTO tld_stats VALUES (?, ?, ?, ?)", rows)
    return sum(row[3] for row in rows)


def run_update(only: list[str] | None = None) -> dict[str, str]:
    feeds_dir().mkdir(parents=True, exist_ok=True)
    with open(feeds_dir() / "update.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"update": "already running"}
        return _update_locked(only)


def _update_locked(only):
    sources = load_sources()
    wanted = [n for n, cfg in sources.items() if cfg.get("enabled", True) and (not only or n in only)]

    target = db_path()
    work = target.with_name("intel.db.new")
    if target.exists():
        shutil.copy2(target, work)
    elif work.exists():
        work.unlink()

    conn = sqlite3.connect(work)
    store.create_schema(conn)
    results = {}

    for name in wanted:
        cfg = sources[name]
        try:
            data = download(resolve_url(cfg))
            records, note = LOADERS[cfg["type"]](conn, name, data, cfg)
            fetched = datetime.now(timezone.utc).isoformat(timespec="seconds")
            conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?, ?, ?)", (name, fetched, records, note))
            conn.commit()
            results[name] = f"ok ({records} records)"
        except SourceSkipped as skipped:
            conn.rollback()
            results[name] = f"skipped: {skipped}"
        except Exception as error:
            conn.rollback()
            results[name] = f"failed: {describe(error)}"

    flagged = compute_tld_stats(conn)
    conn.commit()
    conn.close()
    os.replace(work, target)  # readers see the old file or the new one, never a half-written one

    results["tld_risk"] = f"{flagged} TLDs flagged"
    last_result.clear()
    last_result.update(results)
    return results


if __name__ == "__main__":
    for source, outcome in run_update(sys.argv[1:] or None).items():
        print(f"{source:20} {outcome}")
