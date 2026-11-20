"""From a batch of API requests to decisions: one event per client, through the same pipeline as links.

  1. every request is probed (app/apisec/probe.py)
  2. the requests are added to the time windows of their client, account and token, under keyed hashes
  3. per client, the batch counts and the window counts become the event's facts (numbers only)
  4. the event runs through the shared pipeline: API modules, fusion, API rules, routing, policy
  5. a client whose final action is not ALLOW is exported (pseudonymous) and stored in the audit log, which queues
     approvals and runs actions exactly as for links; allowed clients are only counted
  6. one api_batch entry in the audit log records the batch: counts only, no address, path or token

The event payload holds the client address (the export turns it into a keyed hash) and numbers. Paths, bodies,
tokens and response samples stay in this file and are dropped when the batch is done.
"""
import ipaddress
import re
import secrets
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from app.apisec.inventory import load_inventory
from app.apisec.probe import probe
from app.apisec.records import MAX_RECORDS, ApiBatch
from app.apisec.tags import tag_signals
from app.apisec.windows import Windows
from app.audit import get_store
from app.decision import Action
from app.intel.paths import DATA_DIR
from app.policy import analyze_governed
from app.privacy import export_event, get_key, pseudonym
from app.schemas import SecurityEvent
from app.security_modules.utils import load_data

_windows: Windows | None = None
_setup = threading.Lock()


def windows(config: dict) -> Windows:
    global _windows
    with _setup:
        if _windows is None:
            settings = config["window"]
            _windows = Windows(settings["seconds"], settings["max_clients"], settings["max_items_per_key"])
        return _windows


def reset_windows() -> None:
    """Forget all counters (tests, after a change of the window settings, and after a key rotation)."""
    global _windows
    with _setup:
        _windows = None


def expire_windows() -> int:
    """Drop window keys idle for one window length; returns how many. Nothing to do before the first batch."""
    with _setup:
        return _windows.expire() if _windows is not None else 0


def _networks(entries: list[str]) -> list:
    found = []
    for entry in entries:
        try:
            found.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            continue
    return found


def blocklist(config: dict) -> list:
    """The configured networks plus the lines of data/feeds/api_blocklist.txt, when that file exists."""
    entries = list(config["blocklist"]["networks"])
    file = Path(DATA_DIR) / config["blocklist"]["file"]
    if file.exists():
        entries += [line.split("#", 1)[0] for line in file.read_text().splitlines() if line.split("#", 1)[0].strip()]
    return _networks(entries)


def in_networks(address: str, networks: list) -> bool:
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return False
    return any(ip in network for network in networks)


def longest_run(numbers: set[int]) -> int:
    """Length of the longest run of consecutive numbers: 7, 8, 9, 10 is a run of 4."""
    best = 0
    for number in numbers:
        if number - 1 not in numbers:
            length = 1
            while number + length in numbers:
                length += 1
            best = max(best, length)
    return best


def object_key(value: str | None, key) -> int | str | None:
    if value is None:
        return None
    return int(value) if value.isdigit() and len(value) <= 18 else pseudonym("object", value, key)


def window_facts(store: Windows, client_ref: str, inventory_size: int, config: dict) -> dict:
    """What one client did over the window: counts and shares only."""
    items = store.recent("client", client_ref)
    # each item: (ts, status, endpoint, object, flow, flow_limit, login, account_ref, token_ref, attempt)
    requests = len(items)
    times = [item[0] for item in items]
    span = (max(times) - min(times)) if times else 0
    objects = [item for item in items if item[3] is not None]
    numbers = {item[3] for item in objects if isinstance(item[3], int)}
    flows = Counter(item[4] for item in items if item[4])
    limits = {item[4]: item[5] for item in items if item[4] and item[5]}
    logins = [item for item in items if item[6]]
    used_accounts = {item[7] for item in items if item[7] and (item[6] == 2 or (item[6] == 0 and 200 <= item[1] < 300))}
    used_tokens = {item[8] for item in items if item[8] and 200 <= item[1] < 300}
    account_windows = [store.recent("account", ref) for ref in used_accounts]
    endpoints = {item[2] for item in items if item[2] is not None}
    return {
        "requests": requests,
        "span_seconds": round(span, 1),
        "rate_per_minute": round(requests * 60 / max(span, config["window"]["min_span_seconds"]), 1),
        "auth_denied": sum(1 for item in items if item[1] in (401, 403)),
        "not_found": sum(1 for item in items if item[1] == 404),
        "server_errors": sum(1 for item in items if item[1] >= 500),
        "object_requests": len(objects),
        "object_denied": sum(1 for item in objects if item[1] in (401, 403, 404)),
        "distinct_objects": len({item[3] for item in objects}),
        "sequential_run": longest_run(numbers),
        "endpoints": len(endpoints),
        "coverage": round(len(endpoints) / inventory_size, 2) if inventory_size else 0.0,
        "flow_ratio": round(max((count / limits[flow] for flow, count in flows.items() if flow in limits), default=0.0), 2),
        "login_attempts": len(logins),
        "login_failures": sum(1 for item in logins if item[6] == 1),
        "accounts_tried": len({item[7] for item in logins if item[7]}),
        "account_spread": max((len({entry[1] for entry in found}) for found in account_windows), default=0),
        "account_countries": max((len({entry[2] for entry in found if entry[2]}) for found in account_windows), default=0),
        "attempts": sum(1 for item in items if item[9]),
        "token_spread": max((len({entry[1] for entry in store.recent("token", ref)}) for ref in used_tokens), default=0),
    }


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9_.-]+", "_", text.lower()).strip("_")[:32] or "api"


# findings that mark a request as an attempt; a client with many such requests in the window is persistent
ATTEMPTS = ("sql", "script", "traversal", "command", "jndi", "crlf", "serialized", "parameter_mismatch", "sensitive_file", "internal_address")

REQUEST_FACTS = ("sql", "script", "traversal", "command", "jndi", "crlf", "serialized", "parameter_mismatch", "sensitive_file",
                 "internal_address", "unlisted_endpoint",
                 "retired_endpoint", "method_mismatch", "undeclared_fields", "privileged_write", "privileged_write_ok", "role_mismatch",
                 "role_mismatch_ok", "foreign_object", "oversized", "scripted_agent", "scanner_agent")
AUTH_FACTS = ("unsigned_token", "unsigned_token_ok", "expired_token_ok", "token_claims")


def assess(records, mode=None, policy_mode=None, config: dict | None = None, inventory=None, store: Windows | None = None,
           ai_client=None, ai_budget: int | None = None) -> tuple[list[dict], str]:
    """Steps 1 to 4 for a list of records: probe, windows, facts, the shared pipeline. Stores nothing.

    Returns one result per client (in the order the clients first appear) and the batch id. ingest() stores what it
    returns; the evaluation (app/apisec/evaluate.py) calls it with its own windows so live counters are never touched.
    At most ai_budget clients (default: max_ai_calls_per_batch of data/api_routing.json) get an AI call; once the
    budget is spent, the remaining clients are decided by the rules, so one batch never waits on many model calls.
    """
    config = config or load_data("apisec.json")
    inventory = inventory if inventory is not None else load_inventory()
    store = store if store is not None else windows(config)
    key = get_key()
    now = datetime.now(timezone.utc).timestamp()
    blocked, allowed = blocklist(config), _networks(config["allowlist"]["networks"])
    allowed_subjects = set(config["allowlist"]["subjects"])

    # 1-2: probe every request and add it to the windows
    clients: dict[str, dict] = {}
    with store.lock:
        for record in records:
            found = probe(record, inventory, config)
            ts = record.epoch(now)
            address = record.client_ip.strip()
            client_ref = pseudonym("client", address, key)
            account_ref = pseudonym("account", found.account, key) if found.account else None
            token_ref = pseudonym("token", found.token, key) if found.token else None
            store.add("client", client_ref, ts, (record.status, found.endpoint, object_key(found.object_id, key), found.flow,
                                                 found.flow_limit, found.login, account_ref, token_ref,
                                                 any(found.counts.get(name) for name in ATTEMPTS)))
            ok = 200 <= record.status < 300
            if account_ref and (found.login == 2 or (found.login == 0 and ok)):
                store.add("account", account_ref, ts, (client_ref, (record.geo or "").upper() or None))
            if token_ref and ok:
                store.add("token", token_ref, ts, (client_ref,))
            entry = clients.setdefault(address, {"ref": client_ref, "requests": 0, "counts": Counter(), "subjects": set()})
            entry["requests"] += 1
            entry["counts"].update(found.counts)
            if record.auth.subject:
                entry["subjects"].add(record.auth.subject)

        # 3: the facts of each client
        for address, entry in clients.items():
            counts = entry["counts"]
            entry["facts"] = {
                "batch_requests": entry["requests"],
                "inventory_endpoints": len(inventory),
                "request": {name: counts[name] for name in REQUEST_FACTS if counts[name]},
                "auth": {name: counts[name] for name in AUTH_FACTS if counts[name]},
                "response": {"samples": counts["response_sample"], "secret": counts["secret"], "personal_data": counts["personal_data"],
                             "stack_trace": counts["stack_trace"], "database_error": counts["database_error"]},
                "window": window_facts(store, entry["ref"], len(inventory), config),
                "source": {"known_bad": in_networks(address, blocked),
                           "allowlisted": in_networks(address, allowed) or bool(entry["subjects"] & allowed_subjects)},
            }

    # 4: the shared pipeline, one event per client
    routing = load_data("api_routing.json")
    budget = routing.get("max_ai_calls_per_batch", 0) if ai_budget is None else ai_budget
    adaptive = (mode.value if hasattr(mode, "value") else mode or routing["mode"]) == "adaptive"
    batch_id = secrets.token_hex(8)
    results, ai_calls = [], 0
    for number, (address, entry) in enumerate(clients.items(), start=1):
        event = SecurityEvent(event_id=f"api-{batch_id}-{number:03d}", event_type="api", payload={"client": address, "facts": entry["facts"]})
        over_budget = adaptive and ai_calls >= budget
        _, fused, governed = analyze_governed(event, "baseline_only" if over_budget else mode, policy_mode, ai_client)
        ai_calls += governed.outcome.route.ai_called
        results.append({"address": address, "requests": entry["requests"], "event": event, "fused": fused, "governed": governed,
                        "over_ai_budget": over_budget})
    return results, batch_id


def ingest(batch: ApiBatch, mode=None, policy_mode=None, config: dict | None = None, inventory_data: dict | None = None) -> dict:
    config = config or load_data("apisec.json")
    results, batch_id = assess(batch.records, mode, policy_mode, config, load_inventory(inventory_data), windows(config))

    # 5: store the clients that were not allowed
    batch_ref = "ab_" + batch_id
    verdicts, by_action, by_signal = [], Counter(), Counter()
    for item in results:
        event, fused, governed, address = item["event"], item["fused"], item["governed"], item["address"]
        policy = governed.policy
        by_action[policy.final_action.value] += 1
        by_signal.update(fused.risk_signals)
        if policy.final_action == Action.ALLOW:
            continue
        record = export_event(event, fused, governed)
        stored = get_store().record_decision(record)
        tags = tag_signals(fused.risk_signals, config)
        verdicts.append({
            "client": address,  # the caller sent it and needs it to apply the action; it is not stored
            "client_ref": record.target.ref,
            "requests": item["requests"],
            "risk": fused.scores.combined_risk,
            "recommended_action": policy.recommended_action.value,
            "final_action": policy.final_action.value,
            "decided_by": governed.outcome.decision.decided_by,
            "execution": policy.execution,
            "queue": policy.queue,
            "rules": governed.outcome.baseline.rules_fired,
            "signals": fused.risk_signals,
            "correlations": [correlation.id for correlation in fused.correlations],
            "owasp": [tag["id"] for tag in tags["owasp"]],
            "attack": [tag["id"] for tag in tags["attack"]],
            "approval": stored["approval"],
            "action": stored["action"],
            "audit": stored["audit"],
        })

    # 6: one entry for the whole batch
    summary = {"batch_ref": batch_ref, "source": _slug(batch.source), "records": len(batch.records), "clients": len(results),
               "notable": len(verdicts), "ai_calls": sum(item["governed"].outcome.route.ai_called for item in results), "by_final_action": dict(sorted(by_action.items())), "signals": dict(sorted(by_signal.items()))}
    audit = get_store().record_api_batch(summary)
    expire_windows()
    verdicts.sort(key=lambda item: -item["risk"])
    return {**summary, "allowed": by_action.get("ALLOW", 0), "verdicts": verdicts, "audit": audit}


def status(config: dict | None = None) -> dict:
    config = config or load_data("apisec.json")
    from app.security_modules.registry import API_REGISTRY
    return {
        "modules": [{"name": m.name, "description": m.description, "cost": m.cost, "version": m.version} for m in API_REGISTRY.values()],
        "inventory_endpoints": len(load_inventory()),
        "window_seconds": config["window"]["seconds"],
        "window_keys": windows(config).size(),
        "blocklist_entries": len(blocklist(config)),
        "allowlist_entries": len(config["allowlist"]["networks"]) + len(config["allowlist"]["subjects"]),
        "ai_layer": bool(load_data("api_routing.json").get("ai_layer", True)),
        "max_records_per_batch": MAX_RECORDS,
    }
