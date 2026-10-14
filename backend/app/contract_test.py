"""Contract test: every module must follow the Evidence schema on every kind of input.

Offline and deterministic. Run it with:
    docker compose exec api python -m app.contract_test
"""
import json
import re
import sys

from pydantic import ValidationError

from app.runner import run_modules
from app.schemas import Direction, Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.registry import REGISTRY
from app.signals import SIGNALS, find_signal

URLS = [
    "https://micros0ft-login.xyz",
    "http://192.168.1.10/login/verify",
    "https://paypal.com@evil.example.xyz/a",
    "http://[bad",
    "https://xn--pple-43d.com",
    "https://bit.ly/abc",
    "https://a.b.c.d.e.example.com/x",
    "https://example.com:8443/",
    "https://www.wikipedia.org",
    "https://login.microsoft.com",
    "https://goggle.com",
    "https://login.malicious-example.test/verify",
    "https://github.com/x",
    "login.example.com/verify",
    "https://secure-account-verify-login-update.example.com/" + "b" * 100,
    "not a url at all",
    "https://user.github.io/",
    "https://example.co.uk/",
    "https://examp1ecorp-login.xyz",
    "",
]
AGES = [None, 2, 20, 60, 4000]

passed = failed = 0


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def contract_problems(event_id: str, results) -> list[str]:
    problems = []
    seen_ids = set()
    for result in results:
        if result.status != "ok":
            problems.append(f"{result.module} failed: {result.error}")
            continue
        if not result.evidence:
            problems.append(f"{result.module} returned no evidence")
        for item in result.evidence:
            signal = SIGNALS.get(item.signal)
            if item.schema_version != "1.0":
                problems.append(f"{item.signal}: wrong schema_version")
            if signal is None or signal.title != item.finding or signal.direction != item.direction:
                problems.append(f"{item.signal}: does not match the catalog")
            if not item.evidence_id or not item.evidence_id.startswith(f"{event_id}/{result.module}/"):
                problems.append(f"{item.signal}: bad evidence_id {item.evidence_id}")
            if item.evidence_id in seen_ids:
                problems.append(f"{item.evidence_id}: duplicated")
            seen_ids.add(item.evidence_id)
            if "://" in json.dumps(item.model_dump(mode="json")):
                problems.append(f"{item.signal}: contains a URL")
        if result.version != REGISTRY[result.module].version or result.cost != REGISTRY[result.module].cost:
            problems.append(f"{result.module}: version or cost missing")
    return problems


def main() -> int:
    print("--- modules follow the contract on varied input")
    exercised = set()
    all_problems = []
    runs = 0
    for url in URLS:
        for age in AGES:
            payload = {"url": url} if age is None else {"url": url, "domain_age_days": age}
            event = SecurityEvent(event_id=f"EVT-C{runs}", payload=payload)
            results = run_modules(event)
            all_problems += [f"{url!r}/{age}: {p}" for p in contract_problems(event.event_id, results)]
            exercised |= {item.signal for r in results for item in r.evidence}
            runs += 1
    for problem in all_problems[:10]:
        print("      ", problem)
    check(f"{runs} events x {len(REGISTRY)} modules produce valid evidence", not all_problems)

    no_url = run_modules(SecurityEvent(event_id="EVT-NOURL", payload={}))
    check("an event without a URL is handled by every module",
          all(r.status == "ok" and r.evidence[0].signal == "event.no_url" for r in no_url))

    print("--- schema rules")
    base = dict(event_id="E1", module="url_analyzer", signal="url.ip_host", finding="Host is an IP address",
                direction=Direction.RISK, severity=Severity.HIGH, confidence=0.9, explanation="x")

    def rejected(**changes) -> bool:
        try:
            Evidence(**{**base, **changes})
        except ValidationError:
            return True
        return False

    check("a valid Evidence is accepted", not rejected())
    check("a URL inside the data is rejected", rejected(evidence={"target": "https://evil.example/path"}))
    check("a URL nested in a list is rejected", rejected(evidence={"items": ["ok", "http://x.test/"]}))
    check("very long text in the data is rejected", rejected(evidence={"note": "a" * 300}))
    check("a URL in the explanation is rejected", rejected(explanation="see https://evil.example"))
    check("an unknown signal is rejected", rejected(signal="url.invented"))
    check("a signal from another module is rejected", rejected(module="reputation"))
    check("a direction that contradicts the catalog is rejected", rejected(direction=Direction.BENIGN))
    check("confidence above 1 is rejected", rejected(confidence=1.5))
    check("an unknown severity is rejected", rejected(severity="SEVERE"))

    print("--- event rules")
    for bad_id in ("bad id!", "", "x" * 65):
        try:
            SecurityEvent(event_id=bad_id)
            check(f"event_id {bad_id[:12]!r} is rejected", False)
        except ValidationError:
            check(f"event_id {bad_id[:12]!r} is rejected", True)

    print("--- signal catalog")
    check("every signal belongs to a real module or 'any'", all(s.module in REGISTRY or s.module == "any" for s in SIGNALS.values()))
    check("signal ids are lowercase dotted names", all(re.fullmatch(r"[a-z]+\.[a-z_]+", s) for s in SIGNALS))
    try:
        find_signal("url_analyzer", "A finding nobody registered")
        check("an unregistered finding is refused", False)
    except KeyError:
        check("an unregistered finding is refused", True)

    class Broken(SecurityModule):
        name = "url_analyzer"
        description = "test"

        def analyze(self, event):
            return [self.make_evidence(event, finding="Invented finding", severity=Severity.LOW,
                                       confidence=0.5, data={}, explanation="x")]

    REGISTRY["broken_test"] = Broken()
    broken = run_modules(SecurityEvent(event_id="EVT-B"), ["broken_test"])[0]
    del REGISTRY["broken_test"]
    check("a module that reports an unregistered finding is isolated as an error",
          broken.status == "error" and "signal catalog" in (broken.error or ""))

    print("--- schema export")
    schema = Evidence.model_json_schema()
    needed = {"schema_version", "event_id", "module", "signal", "finding", "direction", "severity", "confidence", "explanation"}
    check("the JSON Schema lists the core fields", needed <= set(schema["properties"]))
    check("the JSON Schema marks the core fields as required", {"event_id", "module", "signal", "finding", "direction", "severity", "confidence", "explanation"} <= set(schema["required"]))

    missing = sorted(set(SIGNALS) - exercised)
    print(f"\nSignals not triggered by this test set (informational): {', '.join(missing) or 'none'}")
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
