"""Adds the privacy endpoints to main.py and turns on log redaction. Safe to run twice."""
from pathlib import Path


def patch(path: str, pairs: list[tuple[str, str]], skip_if_present: str) -> None:
    file = Path(path)
    text = file.read_text()
    if skip_if_present in text:
        print(f"already patched: {path}")
        return
    for old, new in pairs:
        assert old in text, f"{path}: text not found: {old[:70]!r}"
        text = text.replace(old, new, 1)
    file.write_text(text)
    print(f"patched: {path}")


patch("backend/app/main.py", [
    ('import threading\nimport time\n', 'import logging\nimport threading\nimport time\n'),
    ('app = FastAPI(title="AI Security Orchestrator API", version="0.9.0")\n',
     'app = FastAPI(title="AI Security Orchestrator API", version="0.10.0")\n'
     'install_log_redaction()\n'),
    ('from app.policy import stats_report as policy_stats_report\n',
     'from app.policy import stats_report as policy_stats_report\n'
     'from app.privacy import (\n'
     '    PrivacyError,\n'
     '    PrivacyExport,\n'
     '    RedactRequest,\n'
     '    ScanRequest,\n'
     '    ai_view,\n'
     '    export_event,\n'
     '    install_log_redaction,\n'
     '    privacy_summary,\n'
     '    redact_text,\n'
     '    scan_zone,\n'
     ')\n'
     'from app.privacy import reset_stats as privacy_reset_stats\n'),
    ('@app.get("/signals")\n', '''@app.get("/privacy")
def privacy_info():
    return privacy_summary()


@app.post("/analyze/export", response_model=PrivacyExport)
def analyze_export(event: SecurityEvent, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    """Run the whole pipeline and return only the pseudonymous record. Fails closed if the privacy scan finds anything."""
    _, fused, governed = analyze_governed(event, mode, policy_mode)
    try:
        return export_event(event, fused, governed)
    except PrivacyError:
        raise HTTPException(status_code=500, detail="export blocked by the privacy check")


@app.post("/privacy/scan")
def privacy_scan(request: ScanRequest):
    """Check any JSON against an event and a zone. Reports where something leaked, never what."""
    try:
        return scan_zone(request.event, request.data, request.zone)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))


@app.post("/privacy/ai-view")
def privacy_ai_view(event: SecurityEvent):
    """What the local model would be shown for this event. No model is called."""
    return ai_view(event)


@app.post("/privacy/redact")
def privacy_redact(request: RedactRequest):
    """Self-test of log redaction: the text is logged on purpose, through the real log handlers, and returned redacted."""
    logging.getLogger("uvicorn.error").info("redaction self-test: %s", request.text)
    return {"redacted": redact_text(request.text)}


@app.post("/privacy/stats/reset")
def privacy_stats_reset():
    privacy_reset_stats()
    return {"status": "reset"}


@app.get("/signals")
'''),
], skip_if_present="install_log_redaction")
