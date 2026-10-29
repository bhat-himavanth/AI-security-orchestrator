"""Layer 4 inside the API: choose the links worth opening in the sandbox, ask the sandbox, turn what it saw into mail signals.

The sandbox itself (a separate container with a browser) is in app/sandboxd. This module is the policy around it:

  which links      only links the cheaper layers rated ALERT or REVIEW (the grey zone), the more serious first, one per domain,
                   at most 'max_per_message' per message and 'budget_per_hour' per hour. The layer costs seconds and tells the
                   owner of a link that someone looked, so it is used where it can change the answer
  what is sent     the link without its query and fragment (they often carry the recipient's address), and the brand names
  what comes back  facts only (a password field, the hosts of a form, a brand name on the page, a download). They are reduced here
                   to yes/no signals; no address, host or page text is returned, stored or logged
  what it can do   raise a verdict, through mail rules; never lower it, never BLOCK. A clean visit proves nothing: pages can
                   show a harmless face to a sandbox

It is off until SANDBOX_ENABLED=true. If the sandbox is down or busy, the message is judged without it.
"""
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field

from app.decision import Action
from app.ingest import load_config as load_ingest_config
from app.mailsignals import Facts, _brands, judge, load_rules, registered
from app.sandboxd.guard import Refused, allowed_for_tests, check_url
from app.security_modules.utils import load_data

LOCK = threading.Lock()
CALLS: deque = deque()  # when the sandbox was last asked (this process only; a restart starts the count again)
CACHE: dict = {}  # hash of the address -> (time, facts); in memory only
SIGNALS = ("credential_form", "brand_login", "cross_domain_form", "download_executable")


class SandboxError(Exception):
    """The sandbox could not be asked. 'status' is the HTTP status to answer with when this reaches a caller."""

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.message, self.status = message, status


def load_config() -> dict:
    config = load_data("sandbox.json")
    validate_config(config)
    return config


def validate_config(config: dict) -> None:
    verdicts = [action.value for action in Action]
    if not config["detonate_when"] or not set(config["detonate_when"]) <= set(verdicts) - {"ALLOW", "BLOCK"}:
        raise ValueError("detonate_when must list ALERT, REVIEW or QUARANTINE (a link that is allowed or blocked needs no visit)")
    for key in ("max_per_message", "budget_per_hour", "cache_minutes", "connect_seconds", "request_seconds"):
        if not isinstance(config[key], int) or config[key] < 1:
            raise ValueError(f"{key} must be a positive whole number")
    if not isinstance(config["strip_query"], bool):
        raise ValueError("strip_query must be true or false")


def enabled(environ=os.environ) -> bool:
    return environ.get("SANDBOX_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")


def service_url(environ=os.environ) -> str:
    return environ.get("SANDBOX_URL", "http://sandbox:8090").rstrip("/")


def reset() -> None:
    with LOCK:
        CALLS.clear()
        CACHE.clear()


# ---------- which links ----------

def prepare(url: str, config: dict) -> str:
    """The address that is opened: without the fragment, and (by default) without the query."""
    parts = urlsplit(url.strip())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "" if config["strip_query"] else parts.query, ""))


def pick(links: list[str], results: list[dict], config: dict, order: list[str] | None = None) -> list[int]:
    """The positions of the links to open: grey-zone links, the more serious first, one per domain, no more than the limit."""
    order = order or load_ingest_config()["verdict_order"]
    wanted = [(order.index(item["final_action"]), -position, position) for position, item in enumerate(results[:len(links)]) if item["final_action"] in config["detonate_when"]]
    chosen, domains = [], set()
    for _, _, position in sorted(wanted, reverse=True):
        try:
            domain = registered(urlsplit(links[position]).hostname or "")
        except Exception:
            continue
        if domain and domain not in domains:
            domains.add(domain)
            chosen.append(position)
        if len(chosen) == config["max_per_message"]:
            break
    return chosen


# ---------- asking the sandbox ----------

def ask(url: str, brands: list[str], config: dict, environ=os.environ) -> dict:
    """POST the address to the sandbox service. Proxies are not used: the service is on a private network."""
    body = json.dumps({"url": url, "brands": brands}).encode()
    request = urllib.request.Request(service_url(environ) + "/detonate", data=body, headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=config["request_seconds"]) as answer:
            data = json.loads(answer.read(100000))
    except urllib.error.HTTPError as error:
        raise SandboxError("the sandbox is busy" if error.code == 503 else f"the sandbox answered {error.code}", 503 if error.code == 503 else 502)
    except (urllib.error.URLError, OSError, ValueError):
        raise SandboxError("the sandbox cannot be reached", 502)
    if not isinstance(data, dict) or "status" not in data:
        raise SandboxError("the sandbox gave an unreadable answer", 502)
    return data


def reduce(observation: dict, brands: dict, executable: list[str]) -> dict:
    """What the visit means: yes/no facts and counts. The host names the sandbox reported are used here and go no further."""
    status = observation.get("status")
    final = registered(observation["final_host"]) if observation.get("final_host") else None
    form = status == "ok" and int(observation.get("password_fields") or 0) > 0
    host = (observation.get("final_host") or "").lower()
    belongs = lambda name: any(host == domain or host.endswith("." + domain) for domain in brands.get(name, []))
    named = observation["brands_prominent"] if "brands_prominent" in observation else observation.get("brands_mentioned", [])  # prominent: title, headings, the sign-in box
    brand_login = form and any(name in brands and not belongs(name) for name in named)
    other_hosts = form and final is not None and any(registered(item) != final for item in observation.get("form_hosts", []))
    download = bool(observation.get("download")) and (observation.get("download_ext") or "") in executable
    return {"status": status, "reached": status in ("ok", "download"), "credential_form": form, "brand_login": brand_login,
            "cross_domain_form": other_hosts, "download_executable": download, "redirects": int(observation.get("redirects") or 0),
            "blocked": int(observation.get("blocked") or 0)}


def open_link(url: str, config: dict | None = None, call=None, environ=os.environ, now=time.time) -> dict:
    """One link, with every limit applied. Returns the reduced facts, or {'status': 'refused' | 'skipped' | 'unavailable', 'reason': ...}.

    call: replaced in tests; it takes (address, brand names, config) and returns the sandbox's answer.
    """
    config = config or load_config()
    address = prepare(url, config)
    try:
        check_url(address, allow=allowed_for_tests())  # the API refuses what the sandbox would refuse, without any request to the sandbox
    except Refused as refusal:
        return {"status": "refused", "reason": refusal.reason, "reached": False}
    key = hashlib.sha256(address.encode()).hexdigest()
    moment = now()
    with LOCK:
        hit = CACHE.get(key)
        if hit and moment - hit[0] < config["cache_minutes"] * 60:
            return {**hit[1], "cached": True}
        while CALLS and moment - CALLS[0] > 3600:
            CALLS.popleft()
        if len(CALLS) >= config["budget_per_hour"]:
            return {"status": "skipped", "reason": "budget", "reached": False}
        CALLS.append(moment)
    brands = _brands()
    try:
        if call:
            observation = call(address, sorted(brands), config)
        else:
            observation = ask(address, sorted(brands), config, environ)
    except SandboxError as error:
        return {"status": "unavailable", "reason": error.message, "reached": False}
    facts = reduce(observation, brands, load_rules()["attachments"]["executable"])
    with LOCK:
        if len(CACHE) > 2000:
            CACHE.clear()
        CACHE[key] = (moment, facts)
    return facts


def apply(visit: dict, facts: Facts) -> None:
    for name in SIGNALS:
        if visit.get(name):
            facts.signals.add(f"mail.sandbox_{name}")


def sandbox_facts(links: list[str], results: list[dict], facts: Facts, current: str = "ALLOW", config: dict | None = None, call=None, environ=os.environ) -> None:
    """Open the grey-zone links of a message and add what the visits showed to the facts. Does nothing while the layer is off.

    current: the verdict the message already has without the sandbox. A visit can only raise a verdict, so a message that is already
    QUARANTINE (or BLOCK) is not visited: that would cost time and tell the owner of the link for no gain.
    """
    if not enabled(environ):
        return
    config = config or load_config()
    order = load_ingest_config()["verdict_order"]
    decided = order.index(current) >= order.index("QUARANTINE")
    chosen = [] if decided else pick(links, results, config)
    summary = {"enabled": True, "candidates": len(chosen), "opened": 0, "reached": 0, "cached": 0, "refused": 0, "skipped": 0, "unavailable": 0, "blocked_requests": 0}
    if decided:
        summary["already_decided"] = True
    for position in chosen:
        visit = open_link(links[position], config, call, environ)
        status = visit["status"]
        if status in ("refused", "skipped", "unavailable"):
            summary[status] += 1
            continue
        summary["opened"] += 1
        summary["reached"] += 1 if visit["reached"] else 0
        summary["cached"] += 1 if visit.get("cached") else 0
        summary["blocked_requests"] += visit["blocked"]
        apply(visit, facts)
    facts.sandbox = summary


# ---------- the endpoints ----------

class DetonateRequest(BaseModel):
    """One address to open in the sandbox, to see what the layer would say about it."""
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=2048)


def analyze_url(request: DetonateRequest, call=None, environ=os.environ) -> dict:
    """Advisory: open one address and report the signals, the rules and the verdict they alone would give. Decides nothing, stores nothing."""
    if not enabled(environ):
        raise SandboxError("the sandbox is off (set SANDBOX_ENABLED=true)", 409)
    visit = open_link(request.url, load_config(), call, environ)
    if visit["status"] == "refused":
        raise SandboxError(f"this address may not be opened ({visit['reason']})", 422)
    if visit["status"] == "skipped":
        raise SandboxError("the hourly budget of the sandbox is used up", 429)
    if visit["status"] == "unavailable":
        raise SandboxError(visit["reason"], 503)
    facts = Facts()
    apply(visit, facts)
    outcome = judge(load_ingest_config()["verdict_order"][0], facts)
    return {"visit": {key: visit[key] for key in ("status", "reached", "redirects", "blocked") }, "signals": sorted(facts.signals), "rules": outcome["mail"]["rules"],
            "verdict_from_page": outcome["verdict"], "cached": bool(visit.get("cached")),
            "note": "Advisory only. A clean visit proves nothing: a page can look harmless to a sandbox. Nothing of the page or the address is returned."}


def status(environ=os.environ, config: dict | None = None) -> dict:
    config = config or load_config()
    on = enabled(environ)
    reachable = None
    if on:
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(service_url(environ) + "/health", timeout=config["connect_seconds"]) as answer:
                reachable = json.loads(answer.read(1000)).get("ok") is True
        except Exception:
            reachable = False
    with LOCK:
        moment = time.time()
        used = sum(1 for stamp in CALLS if moment - stamp <= 3600)
        cached = len(CACHE)
    return {"enabled": on, "reachable": reachable, "detonate_when": config["detonate_when"], "max_per_message": config["max_per_message"],
            "strip_query": config["strip_query"], "budget": {"per_hour": config["budget_per_hour"], "used": used, "left": max(config["budget_per_hour"] - used, 0)},
            "cached_results": cached}
