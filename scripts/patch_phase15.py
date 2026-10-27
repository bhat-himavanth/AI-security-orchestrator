"""Phase 15 mail ingestion. Safe to run twice; each file is checked and patched on its own.

  main.py             the endpoint POST /ingest/email; a refusal of a badly formed mail request that never repeats the message; version 0.15.0
  validate_phase13.sh the version check accepts 13 or later
  validate_phase14.sh the version check accepts 13 or later
"""
from pathlib import Path

VERSION_CHECK = '(.info.version | split(".") | .[1] | tonumber) >= 13'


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
    ("from fastapi import Depends, FastAPI, HTTPException, Request\nfrom fastapi.responses import JSONResponse\n",
     "from fastapi import Depends, FastAPI, HTTPException, Request\nfrom fastapi.encoders import jsonable_encoder\n"
     "from fastapi.exceptions import RequestValidationError\nfrom fastapi.responses import JSONResponse\n"),
    ("from app.intel import store, update\n",
     "from app.ingest import IngestError, IngestRequest, assemble, build_events, parse_request, summarize\nfrom app.intel import store, update\n"),
    ('version="0.13.0")', 'version="0.15.0")'),
    ('@app.get("/audit/status")\ndef audit_status():', '''@app.exception_handler(RequestValidationError)
def refuse_bad_request(request: Request, error: RequestValidationError):
    """The standard answer repeats the submitted body. For a mail message that would hand the text back, so say only where and why."""
    if request.url.path != "/ingest/email":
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
    return assemble(parsed, results)


@app.get("/audit/status")
def audit_status():'''),
], "/ingest/email")

patch("scripts/validate_phase13.sh", [
    ('test_json "The API reports version 0.13.0" "$(curl -s --max-time 15 "$API/openapi.json")" \'.info.version == "0.13.0"\'',
     'test_json "The API reports version 0.13.0 or later" "$(curl -s --max-time 15 "$API/openapi.json")" \'' + VERSION_CHECK + "'"),
], VERSION_CHECK)

patch("scripts/validate_phase14.sh", [
    ('test_json "The API is unchanged: version 0.13.0" "$(curl -s --max-time 15 "$API/openapi.json")" \'.info.version == "0.13.0"\'',
     'test_json "The API reports version 0.13.0 or later" "$(curl -s --max-time 15 "$API/openapi.json")" \'' + VERSION_CHECK + "'"),
], VERSION_CHECK)
