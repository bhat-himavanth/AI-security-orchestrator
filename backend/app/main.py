import time
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="AI Security Orchestrator API", version="0.1.0")


class SecurityEvent(BaseModel):
    event_id: str
    event_type: str = "email"
    payload: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze(event: SecurityEvent):
    started = time.perf_counter()

    # Phase 1: no security logic yet. We only prove the pipe works.
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "payload_keys": list(event.payload.keys()),
        "status": "received",
        "processing_time_ms": elapsed_ms,
    }
