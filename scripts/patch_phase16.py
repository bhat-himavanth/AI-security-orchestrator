"""Phase 16 learned aggregator. Safe to run twice.

  main.py   the endpoint POST /analyze/learned (advisory: what the learned aggregator and the rules each say about one event); version 0.16.0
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
    ("from app.ai import AiError, AiOutcome,", "from app.aggregator import AggregatorError, score_event\nfrom app.ai import AiError, AiOutcome,"),
    ('version="0.15.1"', 'version="0.16.0"'),
    ('''@app.exception_handler(RequestValidationError)
def refuse_bad_request(''', '''@app.post("/analyze/learned")
def analyze_learned(event: SecurityEvent, model: str | None = None):
    """Advisory: what a trained aggregator and the hand-set rules each say about one event. It decides nothing and stores nothing."""
    try:
        return score_event(event, model)
    except AggregatorError as error:
        raise HTTPException(status_code=error.status, detail=error.message)


@app.exception_handler(RequestValidationError)
def refuse_bad_request('''),
], "analyze/learned")
