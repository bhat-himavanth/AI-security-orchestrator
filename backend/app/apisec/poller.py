"""Read new lines of a web server's access log and send them to the API module (Phase 28a).

A source is a log file inside the container (the compose file mounts ./logs read-only at /logs) and a format:
  combined  the nginx and Apache default: 203.0.113.9 - - [20/Nov/2026:10:00:00 +0530] "GET /a?b=1 HTTP/1.1" 200 512 "-" "agent"
  json      one JSON object per line with the fields of an API record (client_ip, method, path, status, ...), as a
            gateway or an application writes them

One pass (poll_once) reads the complete lines written since the last pass, turns them into records, and hands them to
the API module in batches of at most 500. The position in the file is saved after each accepted batch, so a restart
continues where it stopped and a failed batch is read again next time (at least once, never skipped). A log that was
rotated (a new file under the same name) or truncated is read from its start. A line that is not complete yet waits
for the next pass. A line that does not parse is counted and skipped; its content is never stored or printed.

The state file (data/ingest/api-poller.json) holds file ids, positions and counters only. Run one pass:
  POST /apisec/poll                                   all sources, as n8n does every minute
  python -m app.apisec.poller once                    the same from the command line, inside the container
  python -m app.apisec.poller status                  the sources and where each one stands
  python -m app.apisec.poller sample > logs/access.log    simulated traffic as an access log (for a first test)
"""
import argparse
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import ValidationError

from app.apisec.records import MAX_RECORDS, ApiBatch, ApiRecord
from app.intel.paths import DATA_DIR
from app.security_modules.utils import load_data

FORMATS = ("combined", "json")
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Za-z]{1,10}) (?P<target>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?')
_lock = threading.Lock()


class PollError(Exception):
    pass


def settings() -> dict:
    config = load_data("api_poller.json")
    names = [source["name"] for source in config["sources"]]
    if len(names) != len(set(names)) or not all(re.fullmatch(r"[a-z0-9_-]{1,32}", name) for name in names):
        raise PollError("source names must be unique, lower case letters, digits, _ or -")
    for source in config["sources"]:
        if source["format"] not in FORMATS or source.get("start_at", "end") not in ("start", "end"):
            raise PollError(f"{source['name']}: format must be one of {FORMATS} and start_at start or end")
    if not 1 <= config["batch_size"] <= MAX_RECORDS:
        raise PollError(f"batch_size must be between 1 and {MAX_RECORDS}")
    return config


def state_path() -> Path:
    return Path(os.getenv("API_POLLER_STATE") or DATA_DIR / "ingest" / "api-poller.json")


def load_state() -> dict:
    try:
        return json.loads(state_path().read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_state(state: dict) -> None:
    path = state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    temporary.replace(path)  # never half written


# ---------------------------------------------------------------------------------------------
# Lines to records
# ---------------------------------------------------------------------------------------------

def parse_combined(line: str) -> ApiRecord:
    found = COMBINED.match(line)
    if not found:
        raise ValueError("not a combined log line")
    target = urlsplit(found["target"])
    when = datetime.strptime(found["time"], "%d/%b/%Y:%H:%M:%S %z")
    size = found["bytes"]
    return ApiRecord(
        ts=when.timestamp(), client_ip=found["ip"], method=found["method"], path=target.path or "/", query=target.query,
        status=int(found["status"]), user_agent=found["agent"][:512] if found["agent"] not in (None, "-") else "",
        response={"bytes": int(size) if size != "-" else None},
        auth={"subject": found["user"] if found["user"] != "-" else None},
    )


def parse_json(line: str) -> ApiRecord:
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    return ApiRecord(**data)


PARSERS = {"combined": parse_combined, "json": parse_json}


def to_combined(record: dict) -> str:
    """One record as a combined log line (for `sample`). Bodies, headers and tokens have no place in this format."""
    when = datetime.fromtimestamp(record["ts"], timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    target = record["path"] + (f"?{record['query']}" if record.get("query") else "")
    subject = (record.get("auth") or {}).get("subject") or "-"
    return f'{record["client_ip"]} - {subject} [{when}] "{record["method"]} {target} HTTP/1.1" {record["status"]} 0 "-" "{record.get("user_agent") or "-"}"'


# ---------------------------------------------------------------------------------------------
# One pass
# ---------------------------------------------------------------------------------------------

def file_id(stat) -> str:
    return f"{stat.st_dev}:{stat.st_ino}"


def read_lines(handle, offset: int, max_lines: int, max_bytes: int):
    """Complete lines from offset on: yields (line, end offset). A last line without its newline is left for later;
    a line longer than max_bytes is yielded as None, so it is skipped without being read into memory whole."""
    handle.seek(offset)
    taken = 0
    while taken < max_lines:
        start = handle.tell()
        raw = handle.readline(max_bytes + 1)
        if not raw:
            return
        if len(raw) > max_bytes and not raw.endswith(b"\n"):
            while raw and not raw.endswith(b"\n"):  # skip the rest of an overlong line
                raw = handle.readline(max_bytes + 1)
            if not raw:
                handle.seek(start)
                return
            taken += 1
            yield None, handle.tell()
            continue
        if not raw.endswith(b"\n"):
            handle.seek(start)
            return
        taken += 1
        yield raw.decode("utf-8", errors="replace").rstrip("\r\n"), handle.tell()


def poll_source(source: dict, state: dict, send, config: dict) -> dict:
    """Read one source from where it stopped and send its new records. Updates state[name] after each accepted batch."""
    name, path = source["name"], Path(source["path"])
    mine = state.setdefault(name, {"lines": 0, "records": 0, "bad_lines": 0, "batches": 0})
    report = {"source": name, "lines": 0, "records": 0, "bad_lines": 0, "batches": 0, "notable": 0, "ai_calls": 0,
              "by_final_action": {}, "verdicts": [], "note": None}
    try:
        stat = path.stat()
    except FileNotFoundError:
        # remember that the file was missing: when it appears, everything in it is new and is read from its start
        mine.setdefault("file", None)
        mine["last_poll"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        save_state(state)
        report["note"] = "the log file does not exist (yet)"
        return report
    fresh = mine.get("file") != file_id(stat)
    if fresh:
        start = 0 if (source.get("start_at", "end") == "start" or "file" in mine) else stat.st_size
        mine.update({"file": file_id(stat), "offset": start})
        report["note"] = "new file: reading from its start" if start == 0 else "first pass: starting at the end of the file"
    elif stat.st_size < mine["offset"]:
        mine["offset"] = 0
        report["note"] = "the file got shorter (truncated): reading from its start"

    parse = PARSERS[source["format"]]
    pending, end = [], mine["offset"]

    def flush():
        nonlocal pending
        if not pending:
            return
        answer = send(ApiBatch(source=f"poller-{name}", records=pending))
        pending = []
        mine["offset"] = end  # saved only after the batch was accepted
        mine["batches"] += 1
        report["batches"] += 1
        report["notable"] += answer.get("notable", 0)
        report["ai_calls"] += answer.get("ai_calls", 0)
        for action, count in answer.get("by_final_action", {}).items():
            report["by_final_action"][action] = report["by_final_action"].get(action, 0) + count
        report["verdicts"] += answer.get("verdicts", [])
        save_state(state)

    with path.open("rb") as handle:
        for line, end in read_lines(handle, mine["offset"], config["max_lines_per_poll"], config["max_line_bytes"]):
            report["lines"] += 1
            mine["lines"] += 1
            try:
                if line is None or not line.strip():
                    raise ValueError("empty or overlong line")
                pending.append(parse(line))
                report["records"] += 1
                mine["records"] += 1
            except (ValueError, ValidationError, json.JSONDecodeError, TypeError):
                report["bad_lines"] += 1
                mine["bad_lines"] += 1
            if len(pending) >= config["batch_size"]:
                flush()
        if pending:
            flush()
        else:
            mine["offset"] = end  # only bad or empty lines since the last batch
    mine["last_poll"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    save_state(state)
    report["behind_bytes"] = max(path.stat().st_size - mine["offset"], 0)
    return report


def poll_once(send=None, names: list[str] | None = None, mode: str | None = None) -> dict:
    """One pass over the sources (or the ones named). Only one pass runs at a time."""
    if not _lock.acquire(blocking=False):
        raise PollError("a poll is already running")
    try:
        config = settings()
        if send is None:
            from app.apisec import collect
            send = lambda batch: collect.ingest(batch, mode)  # noqa: E731
        state = load_state()
        chosen = [s for s in config["sources"] if not names or s["name"] in names]
        if names and len(chosen) != len(set(names)):
            raise PollError("unknown source name")
        started = time.time()
        reports = []
        for source in chosen:
            try:
                reports.append(poll_source(source, state, send, config))
            except Exception as error:  # one broken source must not stop the others; its position stays at the last good batch
                note = "the log file cannot be read (permissions)" if isinstance(error, PermissionError) else f"stopped: {type(error).__name__}"
                reports.append({"source": source["name"], "note": note, "lines": 0, "records": 0, "bad_lines": 0, "batches": 0,
                                "notable": 0, "ai_calls": 0, "by_final_action": {}, "verdicts": []})
        totals = {key: sum(r[key] for r in reports) for key in ("lines", "records", "bad_lines", "batches", "notable", "ai_calls")}
        return {**totals, "seconds": round(time.time() - started, 2), "sources": reports}
    finally:
        _lock.release()


def status() -> dict:
    config, state = settings(), load_state()
    rows = []
    for source in config["sources"]:
        mine, path = state.get(source["name"], {}), Path(source["path"])
        size = path.stat().st_size if path.exists() else None
        rows.append({"source": source["name"], "path": source["path"], "format": source["format"], "exists": size is not None,
                     "size": size, "offset": mine.get("offset"), "behind_bytes": max(size - mine.get("offset", size), 0) if size is not None else None,
                     **{key: mine.get(key, 0) for key in ("lines", "records", "bad_lines", "batches")}, "last_poll": mine.get("last_poll")})
    return {"sources": rows, "batch_size": config["batch_size"], "max_lines_per_poll": config["max_lines_per_poll"]}


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------

def sample(start: float | None = None) -> list[str]:
    """The simulator's scenarios as combined log lines, in time order: what a first test of the poller reads."""
    from app.apisec import simulate
    names = list(simulate.SCENARIOS)
    at = start or time.time() - 600 * (len(names) + 1)  # the last scenario ends about now
    records = []
    for number, name in enumerate(names):
        records += simulate.build(name, at + number * 600)["records"]
    return [to_combined(record) for record in sorted(records, key=lambda r: r["ts"])]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    once = sub.add_parser("once", help="one pass over the sources")
    once.add_argument("--source", action="append", help="only this source (repeatable)")
    once.add_argument("--mode", choices=["adaptive", "baseline_only"], help="baseline_only: no AI calls in this pass")
    sub.add_parser("status", help="the sources and where each one stands")
    sub.add_parser("sample", help="print the simulated scenarios as combined log lines")
    args = parser.parse_args(argv)
    if args.command == "sample":
        print("\n".join(sample()))
        return 0
    if args.command == "status":
        print(json.dumps(status(), indent=1))
        return 0
    result = poll_once(names=args.source, mode=args.mode)
    for report in result["sources"]:
        print(f"{report['source']}: {report['lines']} lines, {report['records']} records, {report['bad_lines']} bad, "
              f"{report['batches']} batches, {report['notable']} notable, {report['ai_calls']} AI calls"
              + (f"  ({report['note']})" if report["note"] else ""))
        for verdict in report["verdicts"][:10]:
            print(f"  {verdict['client_ref']}  {verdict['final_action']:<10} {', '.join(verdict['signals'][:4])}")
    print(f"total: {result['lines']} lines, {result['records']} records, {result['notable']} notable, {result['seconds']} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
