import logging
import threading
import time
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import advice, mailllm, mailmodel
from app.apisec import collect as api_collect
from app.apisec import poller as api_poller
from app.apisec.records import ApiBatch
from app.adaptive import AdaptiveOutcome, Mode, analyze_adaptive, decide_adaptive, reset_stats, stats_report
from app.aggregator import AggregatorError, score_event
from app.ai import AiError, AiOutcome, ai_status, decide_ai, unload_model
from app.attack import AttackError, TagRequest, analyze_event as attack_event, audit_summary, overview as attack_overview, tag_request
from app.audit import (
    ANALYST_PATTERN,
    AuditError,
    DecideRequest,
    FeedbackRequest,
    LookupRequest,
    ReleaseRequest,
    analyst_auth_off,
    api_token,
    check_token,
    get_store,
)
from app.audit import load_config as load_audit_config
from app.dashboard import router as dashboard_router
from app.decision import Decision, decide_baseline
from app.fusion import FusedEvidence, FuseRequest, fuse
from app.ingest import IngestError, IngestRequest, assemble, build_events, parse_request, summarize
from app.intel import store, update
from app.mailsignals import MailboxOutcome, TextRequest, analyze_text, facts_from_request, judge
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
from app.privacy import (
    PrivacyError,
    PrivacyExport,
    RedactRequest,
    ScanRequest,
    ai_view,
    export_event,
    install_log_redaction,
    privacy_summary,
    redact_text,
    scan_zone,
)
from app.privacy import message_reference
from app.privacy import reset_stats as privacy_reset_stats
from app.retention import router as retention_router, start_scheduler as start_retention_schedule
from app.runner import run_modules
from app.schemas import MAX_PAYLOAD_CHARS, MAX_PAYLOAD_DEPTH, Evidence, ModuleResult, SecurityEvent
from app.security_eval import SUITES as SECURITY_SUITES
from app.security_eval import corpus as attack_corpus
from app.security_eval import robustness_cases
from app.security_modules.registry import REGISTRY
from app.sandbox import DetonateRequest, SandboxError, analyze_url, sandbox_facts, status as sandbox_status
from app.signals import SIGNALS
from app.textclf import TextError, status as text_status

app = FastAPI(title="AI Security Orchestrator API", version="0.22.0")
app.include_router(dashboard_router)
app.include_router(retention_router)


@app.on_event("startup")
def start_retention() -> None:
    """Key rotation and clean-up run on a schedule only when RETENTION_AUTORUN is true (the compose override sets it)."""
    start_retention_schedule()


@app.on_event("startup")
def start_auto_advice() -> None:
    """Phase 29: AI advice on every newly waiting item, in the background, only when AUTO_ADVICE is on (the compose override sets it)."""
    advice.start_auto()

install_log_redaction()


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


@app.get("/privacy")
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


def require_audit_token(request: Request) -> None:
    """The endpoints that change state (approve, release, feedback, anchor) need the audit token."""
    check_token(request.headers.get(load_audit_config()["auth"]["header"]))


def require_analyst_action(request: Request) -> None:
    """Approve, reject, feedback, release and retry: the token is needed unless ANALYST_AUTH=off. The analyst id is always required."""
    if not analyst_auth_off():
        require_audit_token(request)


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


@app.post("/analyze/learned")
def analyze_learned(event: SecurityEvent, model: str | None = None):
    """Advisory: what a trained aggregator and the hand-set rules each say about one event. It decides nothing and stores nothing."""
    try:
        return score_event(event, model)
    except AggregatorError as error:
        raise HTTPException(status_code=error.status, detail=error.message)


@app.post("/analyze/attack")
def analyze_attack(event: SecurityEvent):
    """Advisory: the ATT&CK techniques the evidence for one event is consistent with. It decides nothing and stores nothing."""
    return attack_event(event)


@app.post("/attack/tag")
def attack_tag(request: TagRequest):
    """Tag findings you already have (signals, correlation rules, mail rules), for example the ones in a mail verdict."""
    try:
        return tag_request(request.signals, request.correlations, request.mail_rules)
    except AttackError as error:
        raise HTTPException(status_code=error.status, detail=error.message)


@app.get("/attack")
def attack_catalog():
    return attack_overview()


@app.get("/attack/summary")
def attack_summary(limit: int = 500):
    """Which techniques the stored decisions and mail verdicts point to. Derived on request; nothing is written."""
    return audit_summary(limit)


@app.exception_handler(TextError)
def text_error_handler(request: Request, error: TextError):
    return JSONResponse(status_code=error.status, content={"detail": error.message})


@app.post("/analyze/text")
def analyze_message_text(request: TextRequest, model: str | None = None):
    """Advisory: what the text model says about the wording of a message. It decides nothing, stores nothing and returns none of the text."""
    return analyze_text(request, model)


@app.get("/text/status")
def text_model_status():
    """Whether the text layer is active: the installed model, its fingerprint and the false-positive targets of its two bands."""
    return text_status()


@app.exception_handler(SandboxError)
def sandbox_error_handler(request: Request, error: SandboxError):
    return JSONResponse(status_code=error.status, content={"detail": error.message})


@app.post("/sandbox/detonate", dependencies=[Depends(require_audit_token)])
def sandbox_detonate(request: DetonateRequest):
    """Advisory: open one address in the sandbox and report the signals and the verdict from the page alone. It makes the server fetch an address, so it needs the audit token."""
    return analyze_url(request)


@app.get("/sandbox/status")
def sandbox_layer_status():
    """Whether the sandbox layer is on and reachable, which links it opens, and how much of the hourly budget is used."""
    return sandbox_status()


@app.exception_handler(RequestValidationError)
def refuse_bad_request(request: Request, error: RequestValidationError):
    """The standard answer repeats the submitted body. For a mail message that would hand the text back, so say only where and why."""
    if request.url.path not in ("/ingest/email", "/analyze/text", "/ingest/api"):
        return JSONResponse(status_code=422, content={"detail": jsonable_encoder(error.errors())})
    return JSONResponse(status_code=422, content={"detail": [{"loc": list(item["loc"]), "msg": item["msg"]} for item in error.errors()]})


@app.post("/ingest/email")
def ingest_email(request: IngestRequest, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    """Take one mail message, analyse every link in it, answer with one verdict. The text is never kept and no link is returned."""
    try:
        parsed = parse_request(request)
    except IngestError as error:
        raise HTTPException(status_code=error.status, detail=error.message)
    results = [summarize(event.event_id, analyze_audited(event, mode, policy_mode)) for event in build_events(parsed)]
    answer = assemble(parsed, results)
    facts = facts_from_request(request)
    sandbox_facts(parsed.links, results, facts, judge(answer["verdict"], facts)["verdict"])  # grey-zone links only, and only when SANDBOX_ENABLED=true
    answer.update(judge(answer["verdict"], facts))
    answer["rules_verdict"], answer["decided_by"] = answer["verdict"], "rules"
    learned = mailmodel.live_decision(results, facts.signals, facts.text, answer["verdict"])  # Phase 29: the meta-model, when it has earned it
    if learned and learned["used"]:
        answer.update(verdict=learned["verdict"], decided_by="learned", learned={key: learned[key] for key in ("probability", "model", "rules_kept")})
        answer["verdict_source"] = "learned" if answer["verdict"] != answer["link_verdict"] else "links"
    elif learned:
        answer["learned"] = {"fallback": learned["reason"]}  # the setting asks for the model but it cannot be used: the rules decide
    settled = mailllm.live_settle(results, facts.signals, facts.text, answer["verdict"])  # Phase 29c: only once question 5 passed
    if settled is not None:
        answer["llm"] = settled
        if settled["settled"]:
            answer.update(verdict="ALERT", decided_by="local_ai", verdict_source="llm")
    if answer["verdict_source"] in ("mail", "learned", "llm"):
        answer["verdict_event"] = None  # the message was raised by what surrounds the links, not by one link
    answer["audit"] = get_store().record_mail({
        "message_ref": message_reference(answer["message_ref"]), "verdict": answer["verdict"], "link_verdict": answer["link_verdict"],
        "source": answer["verdict_source"], "signals": answer["mail"]["signals"], "rules": answer["mail"]["rules"],
        "links_found": answer["links_found"], "links_analyzed": answer["links_analyzed"],
        "decided_by": answer["decided_by"], "rules_verdict": answer["rules_verdict"], **({"probability": learned["probability"]} if learned and learned["used"] else {})})
    return answer


@app.post("/ingest/api")
def ingest_api(batch: ApiBatch, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    """Take a batch of API requests (up to 500), decide per client, store what is not ALLOW. Paths, bodies and tokens are never kept."""
    try:
        return api_collect.ingest(batch, mode, policy_mode)
    except PrivacyError:
        raise HTTPException(status_code=500, detail="export blocked by the privacy check")


class PollRequest(BaseModel):
    sources: list[str] | None = None  # the names in data/api_poller.json; none means all


@app.post("/apisec/poll")
def apisec_poll(request: PollRequest | None = None, mode: Mode | None = None):
    """One pass over the access logs of data/api_poller.json: new complete lines go to the API module (n8n, every minute)."""
    try:
        return api_poller.poll_once(names=(request.sources if request else None), mode=mode)
    except api_poller.PollError as error:
        raise HTTPException(status_code=409 if "already running" in str(error) else 400, detail=str(error))
    except PrivacyError:
        raise HTTPException(status_code=500, detail="export blocked by the privacy check")


@app.get("/apisec/poll/status")
def apisec_poll_status():
    """The log sources, their size, how far each was read, and the counters. No log content."""
    try:
        return api_poller.status()
    except api_poller.PollError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.get("/apisec/status")
def apisec_status():
    """The API modules, the size of the inventory, the time window and how many keys it holds, and the block and allow lists."""
    return api_collect.status()


@app.post("/ingest/outcome", dependencies=[Depends(require_audit_token)])
def ingest_outcome(outcome: MailboxOutcome):
    """The mailbox poller reports a move or a flag, so that the hash-chained log shows what was done to the mail."""
    return get_store().record_mailbox_action(message_reference(outcome.message_ref), outcome.verdict, outcome.action, outcome.done)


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


@app.post("/approvals/{approval_id}/decide", dependencies=[Depends(require_analyst_action)])
def approvals_decide(approval_id: str, request: DecideRequest):
    return get_store().decide_approval(approval_id, request.decision, request.analyst, request.note)


class AdviceRequest(BaseModel):
    analyst: str = Field(pattern=ANALYST_PATTERN)
    refresh: bool = False  # ask again even when advice is stored


@app.get("/ai/advice")
def auto_advice_status():
    """Phase 29: whether the AI's advice is made automatically for waiting items, its hourly budget and the last pass."""
    return advice.auto_status()


@app.get("/mail/decider")
def mail_decider():
    """Phase 29: who decides the verdict of a mail message, the mail rules or the learned meta-model, and how that model was judged."""
    return mailmodel.status()


@app.post("/advice/{record_ref}", dependencies=[Depends(require_analyst_action)])
def advice_ask(record_ref: str, request: AdviceRequest):
    """Phase 28c: the local AI's view of a waiting item (verdict, suggested action, reason, what to check). It never decides.
    Made only when asked, stored in the audit log, and returned from there the next time."""
    if not record_ref.startswith("ev_") or len(record_ref) > 40:
        raise HTTPException(status_code=400, detail="not a record reference")
    try:
        return advice.advise(record_ref, request.analyst, request.refresh)
    except advice.AdviceError as error:
        raise HTTPException(status_code=error.status, detail=error.detail)


@app.get("/advice/{record_ref}")
def advice_get(record_ref: str):
    """The stored advice for one record, if any was made."""
    found = advice.stored(record_ref)
    if not found:
        raise HTTPException(status_code=404, detail="no advice made for this record")
    return found


@app.post("/feedback", dependencies=[Depends(require_analyst_action)])
def feedback_submit(request: FeedbackRequest):
    return get_store().submit_feedback(request.record_ref, request.verdict, request.analyst, request.note)


@app.get("/actions")
def actions_list(status: str | None = None, limit: int = 50):
    return get_store().list_actions(status, limit)


@app.get("/actions/{action_id}")
def actions_get(action_id: str):
    return get_store().get_action(action_id)


@app.post("/actions/{action_id}/retry", dependencies=[Depends(require_analyst_action)])
def actions_retry(action_id: str):
    return get_store().retry_action(action_id)


@app.post("/actions/{action_id}/release", dependencies=[Depends(require_analyst_action)])
def actions_release(action_id: str, request: ReleaseRequest):
    return get_store().release_action(action_id, request.analyst, request.note)


@app.get("/cache/{target_ref}")
def cache_get(target_ref: str):
    return get_store().cache_entry(target_ref)


MAX_BODY_BYTES = 262144


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    """Refuse a request that announces a body larger than 256 KB, before it is read."""
    length = request.headers.get("content-length", "")
    if length.isdigit() and int(length) > MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"detail": "the request body is too large"})
    return await call_next(request)


@app.get("/security")
def security_info():
    """The limits the input gate enforces, the policy rules, and what the attack corpus holds."""
    data = attack_corpus()
    return {
        "limits": {"max_body_bytes": MAX_BODY_BYTES, "max_payload_chars": MAX_PAYLOAD_CHARS, "max_payload_depth": MAX_PAYLOAD_DEPTH, "max_event_type_length": 64},
        "ai_guards": ["guard_unknown_evidence", "guard_inconsistent", "guard_known_malicious", "guard_unsafe_reason"],
        "policy_rules": policy_summary()["rules"],
        "suites": list(SECURITY_SUITES),
        "corpus": {"injection_events": len(data["injection_events"]), "model_outputs": len(data["model_outputs"]),
                   "evasion_variants": len(data["evasion"]), "benign_pages": len(data["benign"]), "robustness_cases": len(robustness_cases())},
    }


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
