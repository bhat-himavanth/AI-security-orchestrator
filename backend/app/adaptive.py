"""Adaptive routing: spend only as much analysis as an event needs.

Stages, cheapest first:
  1. cheap modules   always run
  2. baseline rules  always run (instant)
  3. router          data/routing.json decides whether the rules are decisive
  4. deep modules    only if the router wants a second opinion, the rules ask for more analysis,
                     and deep modules exist; they run in parallel
  5. local AI        only if the router still wants a second opinion; one call at a time

Modes (for ablation runs in Phase 14):
  adaptive       the router decides (default)
  baseline_only  the rules always decide, the AI is never called
  ai_always      every event goes to the AI
"""
import threading
import time
from enum import Enum

from pydantic import BaseModel, Field

from app.ai import STATS as AI_STATS
from app.ai import AiMeta, decide_ai, fallback_decision, ollama_chat
from app.decision import OPERATORS, Decision, decide_baseline, matches
from app.fusion import FusedEvidence, fuse
from app.runner import run_modules
from app.schemas import ModuleResult, SecurityEvent
from app.security_modules.registry import registry_for
from app.security_modules.utils import load_data

ROUTING_VERSION = "1.0"
PATHS = ("rules", "ai")


class Mode(str, Enum):
    ADAPTIVE = "adaptive"
    BASELINE_ONLY = "baseline_only"
    AI_ALWAYS = "ai_always"


class Stage(BaseModel):
    name: str
    ms: float
    note: str = ""


class Route(BaseModel):
    routing_version: str = ROUTING_VERSION
    mode: Mode
    path: str  # "rules" or "ai"
    route_id: str
    why: str
    ai_called: bool
    ai_busy: bool
    deep_modules: list[str] = Field(default_factory=list)
    stages: list[Stage]
    total_ms: float


class AdaptiveOutcome(BaseModel):
    decision: Decision
    baseline: Decision
    route: Route
    ai: AiMeta | None = None


_slot = threading.BoundedSemaphore(1)  # a CPU model handles one request at a time
_lock = threading.Lock()


def _empty_stats() -> dict:
    return {"events": 0, "by_route": {}, "ai_calls": 0, "ai_busy": 0, "ai_avoided": 0, "deep_runs": 0}


STATS = _empty_stats()


def reset_stats() -> None:
    with _lock:
        STATS.clear()
        STATS.update(_empty_stats())


def stats_report() -> dict:
    """Counts since the last reset, and an estimate of the model time that routing saved."""
    config = load_data("routing.json")
    with _lock:
        report = {**STATS, "by_route": dict(STATS["by_route"])}
    mean_ai_ms = AI_STATS["total_ms"] / AI_STATS["calls"] if AI_STATS["calls"] else config["assumed_ai_ms"]
    report["ai_avoided_rate"] = round(report["ai_avoided"] / report["events"], 3) if report["events"] else None
    report["mean_ai_ms_used"] = round(mean_ai_ms, 1)
    report["estimated_ai_ms_saved"] = round(report["ai_avoided"] * mean_ai_ms)
    return report


ROUTING_FILES = {"url": "routing.json", "api": "api_routing.json"}


def validate_routing(config: dict) -> None:
    """Fail loudly on a broken routing file instead of routing wrongly."""
    Mode(config["mode"])
    for key in ("ai_queue_timeout_seconds", "assumed_ai_ms"):
        if not isinstance(config[key], (int, float)) or config[key] <= 0:
            raise ValueError(f"{key} must be a positive number")
    rules = config["rules"]
    if config.get("ai_layer", True):
        if not rules or rules[-1]["when"] != {} or rules[-1]["path"] != "ai":
            raise ValueError("the last routing rule must have an empty 'when' and send the event to the AI")
    else:  # no AI for this kind of event yet: the rules always decide
        if not rules or rules[-1]["when"] != {}:
            raise ValueError("the last routing rule must have an empty 'when'")
        if any(rule["path"] != "rules" for rule in rules):
            raise ValueError("without an AI layer every routing rule must use the path 'rules'")
    seen = set()
    for rule in rules:
        if rule["id"] in seen:
            raise ValueError(f"duplicate routing rule id '{rule['id']}'")
        seen.add(rule["id"])
        if rule["path"] not in PATHS:
            raise ValueError(f"routing rule '{rule['id']}': path must be one of {PATHS}")
        for tests in rule["when"].values():
            for name in tests:
                if name not in OPERATORS:
                    raise ValueError(f"routing rule '{rule['id']}': unknown operator '{name}'")


def _ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


def pick_route(baseline: Decision, fused: FusedEvidence, config: dict) -> dict:
    context = {"baseline": baseline.model_dump(mode="json"), "fused": fused.model_dump(mode="json")}
    return next(rule for rule in config["rules"] if matches(rule["when"], context))


def _route(mode: Mode, baseline: Decision, fused: FusedEvidence, config: dict) -> tuple[str, str, str]:
    """Returns (route id, why, path)."""
    if mode == Mode.AI_ALWAYS and not config.get("ai_layer", True):
        return "mode_ai_always_no_ai_layer", "Mode ai_always, but this kind of event has no AI layer yet: the rules decide.", "rules"
    if mode == Mode.BASELINE_ONLY:
        return "mode_baseline_only", "Mode baseline_only: the rules always decide.", "rules"
    if mode == Mode.AI_ALWAYS:
        return "mode_ai_always", "Mode ai_always: every event goes to the AI.", "ai"
    rule = pick_route(baseline, fused, config)
    return rule["id"], rule["why"], rule["path"]


def _decide(fused, mode, config, ai_client, deepen) -> tuple[AdaptiveOutcome, FusedEvidence]:
    config = config or load_data(ROUTING_FILES[fused.domain])
    validate_routing(config)
    mode = Mode(mode or config["mode"])
    started = time.perf_counter()
    stages: list[Stage] = []
    deep_run: list[str] = []

    step = time.perf_counter()
    baseline = decide_baseline(fused)
    stages.append(Stage(name="baseline_rules", ms=_ms(step)))
    route_id, why, path = _route(mode, baseline, fused, config)

    if path == "ai" and mode == Mode.ADAPTIVE and deepen and baseline.requires_more_analysis:
        step = time.perf_counter()
        deeper = deepen()
        if deeper:
            fused, deep_run = deeper
            baseline = decide_baseline(fused)
            route_id, why, path = _route(mode, baseline, fused, config)
        stages.append(Stage(name="deep_modules", ms=_ms(step), note=", ".join(deep_run) or "none registered"))

    decision, ai_meta, ai_called, busy = baseline, None, False, False
    if path == "ai":
        step = time.perf_counter()
        if _slot.acquire(timeout=config["ai_queue_timeout_seconds"]):
            try:
                outcome = decide_ai(fused, client=ai_client or ollama_chat)
            finally:
                _slot.release()
            decision, ai_meta, ai_called = outcome.decision, outcome.ai, True
            stages.append(Stage(name="local_ai", ms=_ms(step), note=outcome.ai.status))
        else:
            busy = True
            decision = fallback_decision(baseline, "ai_busy")
            stages.append(Stage(name="local_ai", ms=_ms(step), note="skipped: another AI call is still running"))

    route = Route(
        mode=mode, path=path, route_id=route_id, why=why, ai_called=ai_called, ai_busy=busy,
        deep_modules=deep_run, stages=stages, total_ms=_ms(started),
    )
    with _lock:
        STATS["events"] += 1
        STATS["by_route"][route_id] = STATS["by_route"].get(route_id, 0) + 1
        STATS["ai_calls"] += ai_called
        STATS["ai_busy"] += busy
        STATS["deep_runs"] += bool(deep_run)
        STATS["ai_avoided"] += mode == Mode.ADAPTIVE and path == "rules"
    return AdaptiveOutcome(decision=decision, baseline=baseline, route=route, ai=ai_meta), fused


def decide_adaptive(fused: FusedEvidence, mode=None, config: dict | None = None, ai_client=None, deepen=None) -> AdaptiveOutcome:
    """Route an already fused event. `deepen` is an optional function that returns (new fused, module names) or None."""
    return _decide(fused, mode, config, ai_client, deepen)[0]


def analyze_adaptive(event: SecurityEvent, mode=None, config: dict | None = None, ai_client=None) -> tuple[list[ModuleResult], FusedEvidence, AdaptiveOutcome]:
    """Run the cheap modules, then let the router decide what else the event needs."""
    started = time.perf_counter()
    registry = registry_for(event.event_type)
    cheap = [name for name, module in registry.items() if module.cost == "cheap"]
    results = run_modules(event, cheap)
    fused = fuse(event.event_id, results)
    cheap_ms = _ms(started)

    def deepen():
        deep = [name for name, module in registry.items() if module.cost != "cheap"]
        if not deep:
            return None
        results.extend(run_modules(event, deep, parallel=True))
        return fuse(event.event_id, results), deep

    outcome, fused = _decide(fused, mode, config, ai_client, deepen)
    outcome.route.stages.insert(0, Stage(name="cheap_modules", ms=cheap_ms, note=", ".join(cheap)))
    outcome.route.total_ms = _ms(started)
    return results, fused, outcome
