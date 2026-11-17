#!/usr/bin/env bash
# Validates Phase 25: the API module. Run from the repository root after 'docker compose up -d --build'.
# Part 3 sends the 19 simulated scenarios to the running API, so the audit log gains api_batch entries and decisions,
# and the analyst console gains API rows: that is the demo data for API clients. Set SIM=0 to skip it.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
SIM="${SIM:-1}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}
post() { # post <path> <json> -> http code
  curl -s -o /dev/null -w "%{http_code}" --max-time 30 -X POST -H "Content-Type: application/json" -d "$2" "$API$1"
}

echo "--- 1. the files"
for file in backend/app/apisec/__init__.py backend/app/apisec/records.py backend/app/apisec/inventory.py backend/app/apisec/probe.py \
            backend/app/apisec/windows.py backend/app/apisec/collect.py backend/app/apisec/modules.py backend/app/apisec/tags.py \
            backend/app/apisec/simulate.py backend/app/apisec_test.py backend/app/apisec_browser_test.py \
            backend/app/data/apisec.json backend/app/data/api_inventory.json backend/app/data/api_rules.json \
            backend/app/data/api_correlation.json backend/app/data/api_routing.json; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
$RUN python -c "import app.apisec.collect" 2>/dev/null && pass "the running image holds the API module" || fail "the image has the old code (docker compose up -d --build)"

echo "--- 2. offline suites (in the container)"
suite "API module tests" "Passed: 134   Failed: 0" "$RUN python -m app.apisec_test"
suite "Fusion tests unchanged" "Passed: 47   Failed: 0" "$RUN python -m app.fusion_test"
suite "Decision tests unchanged" "Passed: 43   Failed: 0" "$RUN python -m app.decision_test"
suite "Routing tests unchanged" "Passed: 40   Failed: 0" "$RUN python -m app.adaptive_test"
suite "AI tests unchanged" "Passed: 39   Failed: 0" "$RUN python -m app.ai_test"
suite "Policy tests unchanged" "Passed: 68   Failed: 0" "$RUN python -m app.policy_test"
suite "Privacy tests unchanged" "Passed: 129   Failed: 0" "$RUN python -m app.privacy_test"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$RUN python -m app.audit_test"
suite "Contract tests unchanged" "Passed: 21   Failed: 0" "$RUN python -m app.contract_test"
suite "Aggregator tests unchanged" "Passed: 111   Failed: 0" "$RUN python -m app.aggregator_test"
suite "Dashboard tests unchanged" "Passed: 159   Failed: 0" "$RUN python -m app.dashboard_test"
suite "Analyst sign-in tests unchanged" "Passed: 38   Failed: 0" "$RUN python -m app.analyst_auth_test"
last=$($RUN python -m app.apisec_browser_test 2>&1 | tail -1)
case "$last" in
  "Passed: 14   Failed: 0") pass "API browser test (14 checks)" ;;
  skipped*) warn "API browser test skipped: no Playwright in the API image (run it in the venv, guide part C)" ;;
  *) fail "API browser test (got: $last)" ;;
esac

echo "--- 3. the running API"
status=$(curl -s --max-time 20 "$API/apisec/status")
test_json "/apisec/status: 4 API modules, 15 inventory endpoints, a 300 s window, no AI layer yet" "$status" \
  '(.modules | length) == 4 and .inventory_endpoints == 15 and .window_seconds == 300 and .ai_layer == false and .max_records_per_batch == 500'
test_json "/modules still lists only the 4 link modules" "$(curl -s --max-time 20 "$API/modules")" 'length == 4'
link=$(curl -s --max-time 60 -X POST -H "Content-Type: application/json" "$API/analyze/governed?mode=baseline_only" \
  -d '{"event_id":"V25-link","payload":{"url":"https://paypal-secure-login.verify-now.xyz/signin"}}')
test_json "a link still goes through the link modules and rules" "$link" '.fused.domain == "url" and (.module_results | length) == 4 and (.module_results[0].module == "url_analyzer")'
canary="V25CANARY$(date +%s)"
reply=$(curl -s --max-time 20 -X POST -H "Content-Type: application/json" "$API/ingest/api" \
  -d "{\"records\":[{\"client_ip\":\"192.0.2.1\",\"method\":\"GET\",\"path\":\"/$canary\",\"status\":42}]}")
echo "$reply" | grep -q '"detail"' && ! echo "$reply" | grep -q "$canary" && pass "a bad record is refused (422) without echoing it" || fail "a bad record was not refused cleanly"
many=$(python3 -c 'import json; print(json.dumps({"records": [{"client_ip": "192.0.2.1", "method": "GET", "path": "/", "status": 200}] * 501}))')
[ "$(post /ingest/api "$many")" = "422" ] && pass "more than 500 records in one batch are refused" || fail "a batch of 501 records was not refused"

if [ "$SIM" = "1" ]; then
  before=$(curl -s --max-time 20 "$API/audit/status" | jq -r '.entries')
  out=$(cd backend && python3 -m app.apisec.simulate --post "$API" 2>&1)  # standard library only, so the host python3 runs it
  echo "$out" | sed 's/^/      /'
  [ "$(echo "$out" | tail -1)" = "Scenarios: 19   passed: 19   failed: 0" ] && pass "all 19 simulated scenarios raised, no normal user raised" || fail "the simulator reported failures (above)"
  after=$(curl -s --max-time 20 "$API/audit/status" | jq -r '.entries')
  [ "$after" -gt "$before" ] && pass "the audit log grew by $((after - before)) entries (batches, decisions, approvals, actions)" || fail "nothing reached the audit log"
  batches=$(curl -s --max-time 30 "$API/audit/entries?kind=api_batch&limit=500")
  test_json "api_batch entries hold counts only: no address and no path" "$batches" \
    '(length >= 19) and (tostring | test("198\\.51\\.100|203\\.0\\.113|/api/v1/") | not)'
else
  warn "SIM=0: the simulated scenarios were not sent"
fi
  stored=$($RUN python - << 'PY'
import json, re
from app.audit import get_store
from app.apisec.tags import tag_signals
store = get_store()
with store._tx() as conn:
    rows = [r[0] for r in conn.execute("SELECT payload FROM audit_log WHERE kind = 'decision' ORDER BY rowid DESC LIMIT 400")]
    try:
        pending = [r[0] for r in conn.execute("SELECT target_ref FROM approvals WHERE status = 'pending'")]
    except Exception:
        pending = [a["target_ref"] for a in store.list_approvals("pending", None, 100)]
api = [p for p in rows if re.search(r'"kind":\s*"client"', p)]
refs = re.findall(r'"ref":\s*"(cl_[0-9a-f]+)"', " ".join(api))
leak = any(re.search(r"198\.51\.100|203\.0\.113|/api/v1/|AKIA|eyJ", p) for p in api)
signals = sorted(set(re.findall(r'"(api\.[a-z_]+)"', " ".join(api))))
print(json.dumps({"decisions": len(api), "client_refs": len(refs), "leak": leak,
                  "pending_api": sum(1 for r in pending if (r or "").startswith("cl_")),
                  "owasp": len(tag_signals(signals)["owasp"])}))
PY
)
  echo "      stored: $stored"
  test_json "stored API decisions name a keyed client (cl_...) and hold no address, path, key or token" "$stored" \
    '.decisions > 0 and .client_refs > 0 and .leak == false'
  test_json "API items wait in the queues and carry OWASP categories" "$stored" '.pending_api > 0 and .owasp > 0'
test_json "the hash chain still verifies" "$(curl -s --max-time 60 "$API/audit/verify")" '.ok == true'

echo "--- what this script cannot check"
warn "answering an API item from the page (Malicious, Benign, Approve, Reject): guide, part D"
warn "detection quality on real traffic: the simulator proves the plumbing, Phase 26 measures it on public datasets"

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
