"""Tests for the assurance scenario: it passes on the real code, and each kind of check fails when the property it guards is broken."""
import sys
from unittest import mock

from app import assurance, audit, main

failures = []


def check(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}")
    if not ok:
        failures.append(name)


def failed_ids(data):
    return sorted(item["id"] for item in data["checks"] if not item["ok"])


base = assurance.run()
check("real code passes every check", base["failed"] == 0 and len(base["checks"]) == 32, f"{base['passed']}/{len(base['checks'])}")
check("every check names requirement and evidence", all(c["requirement"] and c["evidence"] for c in base["checks"]))
check("areas are ordered", [c["area"] for c in base["checks"]] == sorted((c["area"] for c in base["checks"]), key=assurance.AREAS.index))
check("markdown has one row per check", len(assurance.markdown(base)) == len(base["checks"]) + 4)

# a check that cannot fail proves nothing: break one property at a time and see the matching check fail
with mock.patch.object(audit.AuditStore, "verify", lambda self: {"ok": True, "chain_ok": True, "entries": 0, "first_break": None, "state": {"ok": True}, "anchors": {"ok": True}}):
    check("verify that always says ok is caught", {"A4", "A5", "A6", "A7"} <= set(failed_ids(assurance.run())))
main.app.dependency_overrides[main.require_audit_token] = lambda: None
try:
    check("endpoints open to everyone are caught", "H2" in failed_ids(assurance.run()))
finally:
    main.app.dependency_overrides.clear()
with mock.patch("app.privacy.redact_text", lambda text: text):
    check("log redaction switched off is caught", "P8" in failed_ids(assurance.run()))
print("FAILED:" if failures else "all passed", failures)
sys.exit(1 if failures else 0)
