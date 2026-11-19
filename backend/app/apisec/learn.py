"""Learn an API inventory from normal traffic (Phase 26).

Writing data/api_inventory.json by hand is the best way to describe an API, but many teams have no up-to-date
description. This builds one from requests that are known to be normal: every endpoint seen, its methods, and for each
parameter the narrowest type that fits every value seen (int, number, word, text or any) and the longest value.
With such an inventory the request checker also reports unknown endpoints, undeclared methods and parameters that do
not fit (wrong type, unknown name, far too long), which is how API gateways validate requests against a schema.

Learn only from traffic you trust to be normal: whatever an attacker sent while you learned becomes allowed.

  python -m app.apisec.learn records traffic.jsonl --out app/data/eval/apisec/my-inventory.json
                                      one JSON record per line, the fields of app/apisec/records.py
  python -m app.apisec.learn csic app/data/eval/raw/api/csic_2010 --out app/data/eval/apisec/csic-inventory.json
                                      the normal training file of CSIC 2010 (normalTrafficTraining.txt)
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from app.apisec.datasets import _csic_requests
from app.apisec.inventory import normalize_path
from app.apisec.probe import PARAMETER_TYPES, body_object, form_fields

ID_SEGMENT = re.compile(r"\d+|[0-9a-f]{12,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def template(path: str) -> str:
    """/users/1001/orders/7 -> /users/{id}/orders/{id2}: numbers, long hex and UUIDs become path parameters."""
    parts, number = [], 0
    for segment in normalize_path(path).split("/"):
        if segment and ID_SEGMENT.fullmatch(segment):
            number += 1
            parts.append("{id}" if number == 1 else f"{{id{number}}}")
        else:
            parts.append(segment)
    return "/".join(parts) or "/"


def narrowest(values: list[str]) -> str:
    for kind, pattern in PARAMETER_TYPES.items():
        if all(pattern.fullmatch(value) for value in values):
            return kind
    return "any"


def learn(requests, source: str) -> dict:
    """requests: (method, path, query, raw body) tuples of normal traffic."""
    seen: dict[str, dict] = {}
    count = 0
    for method, path, query, raw in requests:
        count += 1
        endpoint = seen.setdefault(template(path), {"methods": set(), "params": defaultdict(list)})
        endpoint["methods"].add(method.upper())
        for name, value in parse_qsl(query, keep_blank_values=True) + form_fields(raw, body_object(raw)):
            endpoint["params"][name].append(unquote_plus(value))
    endpoints = []
    # fixed paths first: the first template that matches a path wins
    for path in sorted(seen, key=lambda item: ("{" in item, item)):
        endpoint = seen[path]
        entry = {"method": sorted(endpoint["methods"]), "path": path,
                 "params": {name: {"type": narrowest(values), "max": max(len(value) for value in values)} for name, values in sorted(endpoint["params"].items())}}
        if "{id}" in path:
            entry["object"] = "id"
        endpoints.append(entry)
    return {"version": "learned", "note": f"Learned on {date.today()} from {count:,} normal requests of {source}. Check it before use.",
            "endpoints": endpoints}


def from_records(path: str):
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                record = json.loads(line)
                body = record.get("body")
                yield record["method"], record["path"].split("?")[0], record.get("query") or "", body if isinstance(body, str) else json.dumps(body) if body else ""


def from_csic(folder: str):
    text = (Path(folder) / "normalTrafficTraining.txt").read_text(encoding="latin-1")
    for method, url, _, body in _csic_requests(text):
        parts = urlsplit(url)
        yield method, parts.path or "/", parts.query, body


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=["records", "csic"])
    parser.add_argument("path")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    requests = from_records(args.path) if args.kind == "records" else from_csic(args.path)
    inventory = learn(requests, Path(args.path).name)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(inventory, indent=1) + "\n")
    params = sum(len(item["params"]) for item in inventory["endpoints"])
    print(f"{len(inventory['endpoints'])} endpoints, {params} parameters -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
