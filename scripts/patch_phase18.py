"""Phase 18 text classifier. Safe to run twice.

  main.py                 POST /analyze/text (score a message text, advisory), GET /text/status (the installed model); version 0.18.0
  mailsignals.py          the wording becomes two signals (mail.text_phishing_like, mail.text_phishing_strong); the text request
  data/mailrules.json     two text signals and four rules for the wording
  data/attack.json        the new findings, excused with a reason (a wording score names no ATT&CK technique)
  attack_test.py          the three Phase 17 checks that assumed every mail rule is mapped
  validate_phase17.sh     the coverage line now counts 31 signals (24 mapped, 7 without a technique)
"""
import json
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
    if path.endswith(".json"):
        json.loads(text)  # a patched data file must still be valid
    file.write_text(text)
    print(f"patched: {path}")


patch("backend/app/main.py", [
    ("from app.mailsignals import MailboxOutcome, facts_from_request, judge\n",
     "from app.mailsignals import MailboxOutcome, TextRequest, analyze_text, facts_from_request, judge\n"),
    ("from app.signals import SIGNALS\n", "from app.signals import SIGNALS\nfrom app.textclf import TextError, status as text_status\n"),
    ('version="0.17.0"', 'version="0.18.0"'),
    ('''@app.exception_handler(RequestValidationError)
def refuse_bad_request(''', '''@app.exception_handler(TextError)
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


@app.exception_handler(RequestValidationError)
def refuse_bad_request('''),
    ('if request.url.path != "/ingest/email":', 'if request.url.path not in ("/ingest/email", "/analyze/text"):'),
], "analyze/text")

patch("backend/app/mailsignals.py", [
    ("from pydantic import BaseModel, Field\n\nfrom app.decision import Action\n",
     "from pydantic import BaseModel, ConfigDict, Field, model_validator\n\nfrom app import textclf\nfrom app.decision import Action\n"),
    ('''    counts: dict = field(default_factory=lambda: {"anchors_checked": 0, "link_text_mismatches": 0, "attachments_checked": 0})
''', '''    counts: dict = field(default_factory=lambda: {"anchors_checked": 0, "link_text_mismatches": 0, "attachments_checked": 0})
    text: dict | None = None  # what the text model said (its score and band), or why it said nothing
'''),
    ("# ---------- putting it together ----------\n", '''# ---------- the wording ----------

def text_signals(score: dict, facts: Facts) -> None:
    """The bands of the text model as signals. A strong band is a like band as well, so a rule for 'like' also fires on 'strong'."""
    facts.text = {key: score.get(key) for key in ("scored", "reason", "score", "band", "model")}
    if score.get("band") in ("like", "strong"):
        facts.signals.add("mail.text_phishing_like")
    if score.get("band") == "strong":
        facts.signals.add("mail.text_phishing_strong")


def text_facts(extract, facts: Facts) -> None:
    """Score the words of the message when a model is installed. Without a model, or when the words cannot be read, the other evidence still decides."""
    model, problem = textclf.live_model()
    if model is None:
        facts.text = {"scored": False, "reason": problem, "score": None, "band": None, "model": None}
        return
    try:
        text_signals(textclf.score_extracted(extract(), model), facts)
    except Exception:
        facts.text = {"scored": False, "reason": "unreadable", "score": None, "band": None, "model": model.name}


# ---------- putting it together ----------
'''),
    ("    attachment_signals(message, rules, facts)\n    return facts\n",
     "    attachment_signals(message, rules, facts)\n    text_facts(lambda: textclf.text_of_message(message), facts)\n    return facts\n"),
    ("    link_text_signals([request.html] if request.html else [], rules, load_ingest_config(), _brands(), facts)\n    return facts\n",
     "    link_text_signals([request.html] if request.html else [], rules, load_ingest_config(), _brands(), facts)\n    text_facts(lambda: textclf.parts_text(request.text, request.html), facts)\n    return facts\n"),
    ('''            "mail": {"signals": sorted(facts.signals), "rules": matched, "counts": facts.counts}}
''', '''            "mail": {"signals": sorted(facts.signals), "rules": matched, "counts": facts.counts, **({"text": facts.text} if facts.text is not None else {})}}


class TextRequest(BaseModel):
    """A subject and the text and/or HTML of a message, to be scored by the text model. Nothing of it is kept."""
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(default="", max_length=2000)
    text: str | None = Field(default=None, max_length=2_000_000)
    html: str | None = Field(default=None, max_length=2_000_000)

    @model_validator(mode="after")
    def something_to_read(self):
        if not ((self.text or "").strip() or (self.html or "").strip()):
            raise ValueError("give text or html")
        return self


def analyze_text(request: TextRequest, model_name: str | None = None) -> dict:
    """Advisory: what the text model says about a message, and the verdict the mail rules would give from the words alone."""
    extracted = textclf.compose(request.subject, [request.text] if request.text else [], [request.html] if request.html else [])
    model = textclf.load_model(model_name) if model_name else None
    score = textclf.score_extracted(extracted, model)
    facts = Facts()
    text_signals(score, facts)
    outcome = judge(load_ingest_config()["verdict_order"][0], facts)
    return {"text": {key: score[key] for key in ("scored", "reason", "score", "band", "tokens", "model", "truncated")},
            "signals": sorted(facts.signals), "rules": outcome["mail"]["rules"], "verdict_from_words": outcome["verdict"],
            "note": "Advisory only: this endpoint decides nothing and stores nothing. The text is not returned."}
'''),
], "def text_signals")

patch("backend/app/data/mailrules.json", [
    ('''    "mail.attachment_double_extension": "An attachment has a document extension followed by an active one"
  },''', '''    "mail.attachment_double_extension": "An attachment has a document extension followed by an active one",
    "mail.text_phishing_like": "The wording reads like phishing (a text model; about 2 in 100 legitimate training messages score this high)",
    "mail.text_phishing_strong": "The wording reads strongly like phishing (a text model; about 2 in 1000 legitimate training messages score this high)"
  },'''),
    ('''    {"id": "attachment_html", "all": ["mail.attachment_html"], "action": "REVIEW"}
  ],''', '''    {"id": "attachment_html", "all": ["mail.attachment_html"], "action": "REVIEW"},
    {"id": "text_like", "all": ["mail.text_phishing_like"], "action": "ALERT"},
    {"id": "text_strong", "all": ["mail.text_phishing_strong"], "action": "REVIEW"},
    {"id": "text_like_risky_link", "all": ["mail.text_phishing_like"], "link_at_least": "ALERT", "action": "QUARANTINE"},
    {"id": "text_like_auth_fail", "all": ["mail.text_phishing_like", "mail.auth_fail"], "action": "REVIEW"}
  ],'''),
], "text_phishing_like")

patch("backend/app/data/attack.json", [
    ('''      "mail.reply_to_differs": "Diverted replies are a mail-handling oddity. They reach ATT&CK only together with failed authentication (mail rule auth_fail_reply_to)."
    },
    "correlations": {},
    "mail_rules": {}''', '''      "mail.reply_to_differs": "Diverted replies are a mail-handling oddity. They reach ATT&CK only together with failed authentication (mail rule auth_fail_reply_to).",
      "mail.text_phishing_like": "A score on the wording says the message resembles phishing mail. It does not say how the attacker delivers it or what it asks for, so no technique can be named from it.",
      "mail.text_phishing_strong": "The same wording score at a stricter cut-off. It resembles phishing mail without naming a technique."
    },
    "correlations": {},
    "mail_rules": {
      "text_like": "Raised by the wording score alone; a score names no technique.",
      "text_strong": "Raised by the wording score alone; a score names no technique.",
      "text_like_risky_link": "The risky link is tagged through its own signals; the wording score adds no technique.",
      "text_like_auth_fail": "Failed authentication is tagged through its own signal; the wording score adds no technique."
    }'''),
], "text_phishing_like")

patch("backend/app/attack_test.py", [
    ('''    check("Every correlation rule and every mail rule is mapped", set(KNOWN["correlations"]) == set(FOUND["correlations"]) and set(KNOWN["mail_rules"]) == set(FOUND["mail_rules"]))''',
     '''    check("Every correlation rule and every mail rule is mapped or has a reason for having no technique",
          set(KNOWN["correlations"]) == set(FOUND["correlations"]) | set(FOUND["unmapped"]["correlations"])
          and set(KNOWN["mail_rules"]) == set(FOUND["mail_rules"]) | set(FOUND["unmapped"]["mail_rules"]))'''),
    ('''    check("Every correlation rule and every mail rule alone gives at least one tag",
          all(attack.tag(correlations=[name])["tags"] for name in KNOWN["correlations"]) and all(attack.tag(mail_rules=[name])["tags"] for name in KNOWN["mail_rules"]))''',
     '''    check("Every correlation rule and every mail rule alone gives at least one tag, or is one of the excused rules",
          all(bool(attack.tag(correlations=[name])["tags"]) == (name in FOUND["correlations"]) for name in KNOWN["correlations"])
          and all(bool(attack.tag(mail_rules=[name])["tags"]) == (name in FOUND["mail_rules"]) for name in KNOWN["mail_rules"]))'''),
    ('"signals: 24 mapped, 5 without a technique (of 29)" in text', '"signals: 24 mapped, 7 without a technique (of 31)" in text'),
], "7 without a technique (of 31)")

patch("scripts/validate_phase17.sh", [
    ("24 mapped signals and 5 without a technique", "24 mapped signals and 7 without a technique"),
    (r"signals: 24 mapped, 5 without a technique \(of 29\)", r"signals: 24 mapped, 7 without a technique \(of 31\)"),
], "7 without a technique")
