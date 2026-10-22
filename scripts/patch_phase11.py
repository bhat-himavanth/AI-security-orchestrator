"""Adds the audit, approval, action, feedback and cache endpoints to main.py. Safe to run twice."""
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
    ('version="0.10.0"', 'version="0.11.0"'),
    ('from fastapi import FastAPI, HTTPException\n',
     'from fastapi import Depends, FastAPI, HTTPException, Request\n'
     'from fastapi.responses import JSONResponse\n'),
    ('from app.ai import AiError, AiOutcome, ai_status, decide_ai, unload_model\n',
     'from app.ai import AiError, AiOutcome, ai_status, decide_ai, unload_model\n'
     'from app.audit import (\n'
     '    AuditError,\n'
     '    DecideRequest,\n'
     '    FeedbackRequest,\n'
     '    LookupRequest,\n'
     '    ReleaseRequest,\n'
     '    api_token,\n'
     '    check_token,\n'
     '    get_store,\n'
     ')\n'
     'from app.audit import load_config as load_audit_config\n'),
    ('@app.get("/signals")\n', '''def require_audit_token(request: Request) -> None:
    """The endpoints that change state (approve, release, feedback, anchor) need the audit token."""
    check_token(request.headers.get(load_audit_config()["auth"]["header"]))


@app.on_event("startup")
def create_audit_token() -> None:
    """Make sure the token file exists as soon as the API runs, so an administrator can read it."""
    api_token()


@app.exception_handler(AuditError)
def audit_error_handler(request: Request, error: AuditError):
    return JSONResponse(status_code=error.status, content={"detail": error.message})


@app.post("/analyze/audited")
def analyze_audited(event: SecurityEvent, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    """Analyze, store the pseudonymous record in the audit log, queue what needs a person, run what may run alone."""
    _, fused, governed = analyze_governed(event, mode, policy_mode)
    try:
        record = export_event(event, fused, governed)
    except PrivacyError:
        raise HTTPException(status_code=500, detail="export blocked by the privacy check")
    return {"export": record, **get_store().record_decision(record)}


@app.get("/audit/status")
def audit_status():
    return get_store().status()


@app.get("/audit/verify")
def audit_verify():
    return get_store().verify()


@app.get("/audit/entries")
def audit_entries(kind: str | None = None, subject: str | None = None, after_seq: int = 0, limit: int = 50):
    return get_store().entries(kind, subject, after_seq, limit)


@app.post("/audit/anchor", dependencies=[Depends(require_audit_token)])
def audit_anchor():
    return get_store().anchor()


@app.post("/audit/lookup")
def audit_lookup(request: LookupRequest):
    return get_store().lookup(request.event_id)


@app.get("/approvals")
def approvals_list(status: str | None = "pending", queue: str | None = None, limit: int = 50):
    return get_store().list_approvals(None if status == "all" else status, queue, limit)


@app.post("/approvals/expire", dependencies=[Depends(require_audit_token)])
def approvals_expire():
    return get_store().expire_approvals()


@app.get("/approvals/{approval_id}")
def approvals_get(approval_id: str):
    return get_store().get_approval(approval_id)


@app.post("/approvals/{approval_id}/decide", dependencies=[Depends(require_audit_token)])
def approvals_decide(approval_id: str, request: DecideRequest):
    return get_store().decide_approval(approval_id, request.decision, request.analyst, request.note)


@app.post("/feedback", dependencies=[Depends(require_audit_token)])
def feedback_submit(request: FeedbackRequest):
    return get_store().submit_feedback(request.record_ref, request.verdict, request.analyst, request.note)


@app.get("/actions")
def actions_list(status: str | None = None, limit: int = 50):
    return get_store().list_actions(status, limit)


@app.get("/actions/{action_id}")
def actions_get(action_id: str):
    return get_store().get_action(action_id)


@app.post("/actions/{action_id}/retry", dependencies=[Depends(require_audit_token)])
def actions_retry(action_id: str):
    return get_store().retry_action(action_id)


@app.post("/actions/{action_id}/release", dependencies=[Depends(require_audit_token)])
def actions_release(action_id: str, request: ReleaseRequest):
    return get_store().release_action(action_id, request.analyst, request.note)


@app.get("/cache/{target_ref}")
def cache_get(target_ref: str):
    return get_store().cache_entry(target_ref)


@app.get("/signals")
'''),
], skip_if_present="analyze/audited")
