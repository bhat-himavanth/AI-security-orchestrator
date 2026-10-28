"""Phase 17 MITRE ATT&CK tags. Safe to run twice.

  main.py   POST /analyze/attack (tags for one event), POST /attack/tag (tags for findings you already have),
            GET /attack (the catalog) and GET /attack/summary (tags over the audit log); version 0.17.0
"""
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
    ("from app.audit import (\n", "from app.attack import AttackError, TagRequest, analyze_event as attack_event, audit_summary, overview as attack_overview, tag_request\nfrom app.audit import (\n"),
    ('version="0.16.0"', 'version="0.17.0"'),
    ('''@app.exception_handler(RequestValidationError)
def refuse_bad_request(''', '''@app.post("/analyze/attack")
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


@app.exception_handler(RequestValidationError)
def refuse_bad_request('''),
], "analyze/attack")
