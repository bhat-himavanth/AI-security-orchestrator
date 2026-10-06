import time
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException

from app.runner import run_modules
from app.schemas import ModuleResult, SecurityEvent
from app.security_modules.registry import REGISTRY

app = FastAPI(title="AI Security Orchestrator API", version="0.2.0")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/modules")
def list_modules():
    return [
        {"name": m.name, "description": m.description, "cost": m.cost}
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
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "payload_keys": list(event.payload.keys()),
        "status": "received",
        "module_results": results,
        "processing_time_ms": elapsed_ms,
    }
