import threading
import time
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException

from app.adaptive import AdaptiveOutcome, Mode, analyze_adaptive, decide_adaptive, reset_stats, stats_report
from app.ai import AiError, AiOutcome, ai_status, decide_ai, unload_model
from app.decision import Decision, decide_baseline
from app.fusion import FusedEvidence, FuseRequest, fuse
from app.intel import store, update
from app.intel.paths import intel_enabled
from app.policy import (
    GovernedOutcome,
    PolicyDecision,
    PolicyMode,
    PolicyRequest,
    analyze_governed,
    decide_governed,
    evaluate_policy,
    policy_summary,
    reset_state,
)
from app.policy import stats_report as policy_stats_report
from app.runner import run_modules
from app.schemas import Evidence, ModuleResult, SecurityEvent
from app.security_modules.registry import REGISTRY
from app.signals import SIGNALS

app = FastAPI(title="AI Security Orchestrator API", version="0.9.0")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/modules")
def list_modules():
    return [
        {"name": m.name, "description": m.description, "cost": m.cost, "version": m.version}
        for m in REGISTRY.values()
    ]


@app.post("/modules/{module_name}/run", response_model=ModuleResult)
def run_single_module(module_name: str, event: SecurityEvent):
    if module_name not in REGISTRY:
        raise HTTPException(status_code=404, detail=f"Unknown module: {module_name}")
    return run_modules(event, [module_name])[0]


@app.post("/analyze")
def analyze(event: SecurityEvent):
    started = time.perf_counter()
    results = run_modules(event)
    fused = fuse(event.event_id, results)
    baseline = decide_baseline(fused)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "payload_keys": list(event.payload.keys()),
        "status": "received",
        "module_results": results,
        "fused": fused,
        "baseline": baseline,
        "processing_time_ms": elapsed_ms,
    }


@app.post("/fuse", response_model=FusedEvidence)
def fuse_evidence(request: FuseRequest):
    return fuse(request.event_id, request.module_results)


@app.post("/decide/baseline", response_model=Decision)
def decide_with_rules(fused: FusedEvidence):
    return decide_baseline(fused)


@app.post("/decide/ai", response_model=AiOutcome)
def decide_with_ai(fused: FusedEvidence):
    return decide_ai(fused)


@app.get("/ai/status")
def ai_state():
    return ai_status()


@app.post("/ai/unload")
def ai_unload():
    try:
        unload_model()
    except AiError as error:
        raise HTTPException(status_code=502, detail=f"Could not unload the model: {error.code}")
    return {"status": "unloaded"}


@app.post("/decide/adaptive", response_model=AdaptiveOutcome)
def decide_with_routing(fused: FusedEvidence, mode: Mode | None = None):
    return decide_adaptive(fused, mode)


@app.post("/analyze/adaptive")
def analyze_with_routing(event: SecurityEvent, mode: Mode | None = None):
    started = time.perf_counter()
    results, fused, outcome = analyze_adaptive(event, mode)
    return {
        "event_id": event.event_id,
        "module_results": results,
        "fused": fused,
        "outcome": outcome,
        "processing_time_ms": round((time.perf_counter() - started) * 1000, 3),
    }


@app.get("/adaptive/stats")
def adaptive_stats():
    return stats_report()


@app.post("/adaptive/stats/reset")
def adaptive_stats_reset():
    reset_stats()
    return {"status": "reset"}


@app.post("/policy/evaluate", response_model=PolicyDecision)
def policy_check(request: PolicyRequest, policy_mode: PolicyMode | None = None):
    return evaluate_policy(request.decision, request.baseline, request.route, policy_mode)


@app.post("/decide/governed", response_model=GovernedOutcome)
def decide_with_policy(fused: FusedEvidence, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    return decide_governed(fused, mode, policy_mode)


@app.post("/analyze/governed")
def analyze_with_policy(event: SecurityEvent, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    started = time.perf_counter()
    results, fused, governed = analyze_governed(event, mode, policy_mode)
    return {
        "event_id": event.event_id,
        "module_results": results,
        "fused": fused,
        "governed": governed,
        "processing_time_ms": round((time.perf_counter() - started) * 1000, 3),
    }


@app.get("/policy")
def policy_info():
    return policy_summary()


@app.get("/policy/stats")
def policy_stats():
    return policy_stats_report()


@app.post("/policy/stats/reset")
def policy_stats_reset():
    reset_state()
    return {"status": "reset"}


@app.get("/signals")
def list_signals():
    return [
        {"id": s.id, "module": s.module, "title": s.title, "direction": s.direction}
        for s in SIGNALS.values()
    ]


@app.get("/schema/evidence")
def evidence_schema():
    return Evidence.model_json_schema()


@app.get("/intel/status")
def intel_status():
    return {
        "enabled": intel_enabled(),
        "feeds": store.feed_status(),
        "tld_risk": store.tld_summary(),
        "last_update": update.last_result,
    }


@app.post("/intel/update")
def intel_update():
    threading.Thread(target=update.run_update, daemon=True).start()
    return {"status": "started", "check": "/intel/status"}
