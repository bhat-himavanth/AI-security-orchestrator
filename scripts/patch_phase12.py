"""Phase 12 hardening and endpoints. Safe to run twice; each file is checked and patched on its own.

  schemas.py            limits on the size and nesting of an event payload and on the event type (a deep payload used to cause a 500)
  ai.py                 the model's reason may not hold e-mail, IP, markup, control or hidden characters
  policy.json           a new rule: an AI answer that lowers a QUARANTINE or BLOCK recommendation goes to a person
  audit.py              analyst notes become plain single-line text
  main.py               body size limit, GET /security, version 0.12.0
  validate_phase9.sh    its list of policy rules now includes the new rule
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


patch("backend/app/schemas.py", [
    ('MAX_TEXT_LENGTH = 200\n', '''MAX_TEXT_LENGTH = 200
MAX_PAYLOAD_CHARS = 65536  # keys and text of a payload, together
MAX_PAYLOAD_DEPTH = 12


def payload_problem(value: Any) -> str | None:
    """Look at a payload without recursion, so a hostile one cannot crash the check itself."""
    stack, total = [(value, 1)], 0
    while stack:
        item, depth = stack.pop()
        if depth > MAX_PAYLOAD_DEPTH:
            return f"payload is nested more than {MAX_PAYLOAD_DEPTH} levels"
        total += 1
        if isinstance(item, dict):
            for key, child in item.items():
                total += len(str(key))
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            total += len(item)
        if total > MAX_PAYLOAD_CHARS:
            return f"payload is larger than {MAX_PAYLOAD_CHARS} characters"
    return None
'''),
    ("    payload: dict[str, Any] = Field(default_factory=dict)\n",
     '''    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("payload")
    @classmethod
    def payload_within_limits(cls, value):
        problem = payload_problem(value)
        if problem:
            raise ValueError(problem)
        return value
'''),
    ('    event_type: str = "email"\n', '    event_type: str = Field(default="email", max_length=64)\n'),
], "payload_problem")

patch("backend/app/ai.py", [
    ("import os\nimport threading\n", "import os\nimport re\nimport threading\n"),
    ('MAX_CONTRIBUTORS = 3', '''# A reason is shown to people and written to logs. It may not carry an address, markup, a link, or hidden characters.
UNSAFE_REASON = re.compile(
    r"[\\x00-\\x1f\\x7f<>`]|\\]\\(|[\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff]"
    r"|[\\w.+-]+@[\\w-]+\\.[\\w.-]+|\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"
)
MAX_CONTRIBUTORS = 3'''),
    ('    if "://" in verdict.reason:\n', '    if "://" in verdict.reason or UNSAFE_REASON.search(verdict.reason):\n'),
], "UNSAFE_REASON")

patch("backend/app/data/policy.json", [
    ('''    {
      "id": "low_confidence_disruptive",''', '''    {
      "id": "ai_downgrade_needs_review",
      "when": {
        "decision.decided_by": {"eq": "local_ai"},
        "decision.recommended_action": {"in": ["ALLOW", "ALERT"]},
        "baseline.recommended_action": {"in": ["QUARANTINE", "BLOCK"]}
      },
      "set_action": "REVIEW",
      "queue": "analyst_review",
      "why": "The AI lowered a QUARANTINE or BLOCK recommendation of the rules. A person looks at that disagreement before the message is released."
    },
    {
      "id": "low_confidence_disruptive",'''),
], "ai_downgrade_needs_review")



patch("backend/app/audit.py", [
    ('    def _note(self, note: str | None) -> str:\n        text = redact_text((note or "").strip())\n',
     '    def _note(self, note: str | None) -> str:\n'
     '        """A note is plain, single-line text: addresses redacted, markup, control and hidden characters removed."""\n'
     '        text = redact_text(" ".join(HIDDEN_CHARS.sub(" ", note or "").replace("<", "").replace(">", "").split()))\n'),
    ('GENESIS_HASH = ', 'HIDDEN_CHARS = re.compile(r"[\\x00-\\x1f\\x7f\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff]")\nGENESIS_HASH = '),
], "HIDDEN_CHARS")

patch("backend/app/main.py", [
    ('version="0.11.0"', 'version="0.12.0"'),
    ('from app.schemas import Evidence, ModuleResult, SecurityEvent\n',
     'from app.schemas import MAX_PAYLOAD_CHARS, MAX_PAYLOAD_DEPTH, Evidence, ModuleResult, SecurityEvent\n'
     'from app.security_eval import SUITES as SECURITY_SUITES\n'
     'from app.security_eval import corpus as attack_corpus\n'
     'from app.security_eval import robustness_cases\n'),
    ('@app.get("/signals")\n', '''MAX_BODY_BYTES = 262144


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
'''),
], "limit_body_size")

patch("scripts/validate_phase9.sh", [
    ('["ai_cannot_block_alone","low_confidence_disruptive"', '["ai_cannot_block_alone","ai_downgrade_needs_review","low_confidence_disruptive"'),
], "ai_downgrade_needs_review")
