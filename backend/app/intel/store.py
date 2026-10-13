import sqlite3
from datetime import datetime, timezone

from app.intel.paths import db_path, intel_enabled, load_sources

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (source TEXT PRIMARY KEY, fetched_at TEXT, records INTEGER, note TEXT);
CREATE TABLE IF NOT EXISTS popular (domain TEXT PRIMARY KEY, rank INTEGER, label TEXT);
CREATE INDEX IF NOT EXISTS popular_rank ON popular (rank);
CREATE TABLE IF NOT EXISTS bad_urls (url TEXT, source TEXT, PRIMARY KEY (url, source));
CREATE TABLE IF NOT EXISTS bad_hosts (host TEXT, source TEXT, urls INTEGER, PRIMARY KEY (host, source));
CREATE TABLE IF NOT EXISTS tld_stats (tld TEXT PRIMARY KEY, bad_hosts INTEGER, lift REAL, flagged INTEGER);
"""

_brand_cache: dict = {"key": None, "rows": []}


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def _rows(sql: str, params: tuple = ()) -> list:
    """Run a read-only query. Returns [] when there is no data yet or intel is switched off."""
    path = db_path()
    if not intel_enabled() or not path.exists():
        return []
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=10)
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def popular_rank(domain: str) -> int | None:
    rows = _rows("SELECT rank FROM popular WHERE domain = ?", (domain,))
    return rows[0][0] if rows else None


def listed_url(url: str) -> list[str]:
    return [row[0] for row in _rows("SELECT source FROM bad_urls WHERE url = ?", (url,))]


def listed_host(host: str) -> list[str]:
    return [row[0] for row in _rows("SELECT source FROM bad_hosts WHERE host = ?", (host,))]


def brand_labels(limit: int) -> list[tuple[str, str, int]]:
    """(label, domain, rank) for the most popular domains. Cached until the database changes."""
    path = db_path()
    stamp = path.stat().st_mtime_ns if path.exists() and intel_enabled() else None
    key = (str(path), stamp, limit)
    if _brand_cache["key"] != key:
        rows = _rows("SELECT label, domain, rank FROM popular WHERE rank <= ? ORDER BY rank", (limit,))
        _brand_cache.update(key=key, rows=rows)
    return _brand_cache["rows"]


def has_tld_stats() -> bool:
    return bool(_rows("SELECT 1 FROM tld_stats LIMIT 1"))


def tld_risk(tld: str) -> dict | None:
    rows = _rows("SELECT bad_hosts, lift, flagged FROM tld_stats WHERE tld = ?", (tld,))
    if not rows:
        return None
    return {"bad_hosts": rows[0][0], "lift": round(rows[0][1], 1), "flagged": bool(rows[0][2])}


def tld_summary() -> dict:
    flagged = [row[0] for row in _rows("SELECT tld FROM tld_stats WHERE flagged = 1 ORDER BY lift DESC LIMIT 25")]
    return {"computed": has_tld_stats(), "flagged": flagged}


def feed_status() -> dict[str, dict]:
    """Per-source freshness, judged against max_age_hours in sources.json."""
    if not intel_enabled():
        return {}
    meta = {row[0]: row for row in _rows("SELECT source, fetched_at, records, note FROM meta")}
    status = {}
    for name, cfg in load_sources().items():
        if not cfg.get("enabled", True):
            continue
        row = meta.get(name)
        if row is None:
            status[name] = {"type": cfg.get("type"), "loaded": False, "stale": True}
            continue
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(row[1])).total_seconds() / 3600
        status[name] = {
            "type": cfg.get("type"),
            "loaded": True,
            "updated": row[1],
            "age_hours": round(age, 1),
            "records": row[2],
            "note": row[3],
            "stale": age > cfg.get("max_age_hours", 48),
        }
    return status
