"""Phase 15b message-level evidence. Safe to run twice; each file is checked and patched on its own.

  main.py     /ingest/email also reads the sender, the text of links and the attachment names, applies the mail rules, and records one
              audit entry per message; the new endpoint POST /ingest/outcome (audit token) records what the poller did; version 0.15.1
  audit.py    two new kinds of entry: mail_verdict and mailbox_action
  ingest.py   the poller reports what it did to the mailbox, so that the audit log shows it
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


patch("backend/app/audit.py", [
    ("    def _queue_approval(self, conn, record_ref: str, target: str | None, queue: str, proposed: str) -> dict:",
     '''    def record_mail(self, payload: dict) -> dict:
        """One entry per analysed message: its verdict and which signals and rules gave it. The guard keeps addresses, links and text out."""
        with self._tx() as conn:
            seq, digest = self._append(conn, "mail_verdict", payload["message_ref"], payload)
        return {"seq": seq, "hash": digest}

    def record_mailbox_action(self, message_ref: str, verdict: str, action: str, done: bool) -> dict:
        """What the mailbox poller did to a message (a move or a flag), so that the log shows it."""
        with self._tx() as conn:
            seq, digest = self._append(conn, "mailbox_action", message_ref, {"verdict": verdict, "action": action, "done": done})
        return {"seq": seq, "hash": digest}

    def _queue_approval(self, conn, record_ref: str, target: str | None, queue: str, proposed: str) -> dict:'''),
], "def record_mail(")

patch("backend/app/main.py", [
    ("from app.intel import store, update\n",
     "from app.intel import store, update\nfrom app.mailsignals import MailboxOutcome, facts_from_request, judge\n"),
    ('version="0.15.0")', 'version="0.15.1")'),
    ('''    try:
        parsed = parse_request(request)
    except IngestError as error:
        raise HTTPException(status_code=error.status, detail=error.message)
    results = [summarize(event.event_id, analyze_audited(event, mode, policy_mode)) for event in build_events(parsed)]
    return assemble(parsed, results)
''', '''    try:
        parsed = parse_request(request)
    except IngestError as error:
        raise HTTPException(status_code=error.status, detail=error.message)
    results = [summarize(event.event_id, analyze_audited(event, mode, policy_mode)) for event in build_events(parsed)]
    answer = assemble(parsed, results)
    answer.update(judge(answer["verdict"], facts_from_request(request)))
    if answer["verdict_source"] == "mail":
        answer["verdict_event"] = None  # the message was raised by what surrounds the links, not by one link
    answer["audit"] = get_store().record_mail({
        "message_ref": answer["message_ref"], "verdict": answer["verdict"], "link_verdict": answer["link_verdict"],
        "source": answer["verdict_source"], "signals": answer["mail"]["signals"], "rules": answer["mail"]["rules"],
        "links_found": answer["links_found"], "links_analyzed": answer["links_analyzed"]})
    return answer


@app.post("/ingest/outcome", dependencies=[Depends(require_audit_token)])
def ingest_outcome(outcome: MailboxOutcome):
    """The mailbox poller reports a move or a flag, so that the hash-chained log shows what was done to the mail."""
    return get_store().record_mailbox_action(outcome.message_ref, outcome.verdict, outcome.action, outcome.done)
'''),
], "/ingest/outcome")

patch("backend/app/ingest.py", [
    ("def settings_from_env(env=os.environ) -> dict:",
     '''def http_report(api_url: str, outcome: dict) -> bool:
    """Tell the service what was done to a message. The audit token is read the same way the service reads it."""
    try:
        from app.audit import api_token, load_config as audit_config
        request = urllib.request.Request(api_url.rstrip("/") + "/ingest/outcome", data=json.dumps(outcome).encode(),
                                         headers={"Content-Type": "application/json", audit_config()["auth"]["header"]: api_token()})
        with urllib.request.urlopen(request, timeout=30):
            return True
    except Exception:
        return False


def settings_from_env(env=os.environ) -> dict:'''),
    ("mode: str | None = None, path: Path | None = None, say=print) -> dict:",
     "mode: str | None = None, path: Path | None = None, say=print, report=None) -> dict:"),
    ('''                        summary["applied"] += int(done)
''', '''                        summary["applied"] += int(done)
                        if report and not report({"message_ref": result["message_ref"], "verdict": verdict, "action": action, "done": bool(done)}):
                            say("  note: the change could not be recorded in the audit log")
'''),
    ("found, settings, args.apply, args.mode)", "found, settings, args.apply, args.mode,\n                                    report=lambda outcome: http_report(args.api, outcome))"),
    ("verdict {verdict}: {note}\"", "verdict {verdict}{' (mail rules)' if result.get('verdict_source') == 'mail' else ''}: {note}\""),
    ('''                      + (" (no links)" if result["reason"] == "no_links" else ""))''',
     '''                      + (" (no links)" if result["reason"] == "no_links" else "")
                      + (f" [raised by the mail rules: {', '.join(result['mail']['rules'])}]" if result.get("verdict_source") == "mail" else ""))'''),
], "def http_report(")

