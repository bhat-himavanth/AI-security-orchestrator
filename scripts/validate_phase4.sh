#!/usr/bin/env bash
# Validates the Phase 4 evidence schema through the running API.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event"
CONTRACT_CMD="${CONTRACT_CMD:-docker compose exec -T api python -m app.contract_test}"
EVENT='{"event_id":"EVT-P4","event_type":"email","payload":{"url":"https://micros0ft-login.xyz","domain_age_days":2}}'

passed=0
failed=0
warned=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

schema=$(curl -s --max-time 15 "$API/schema/evidence")
signals=$(curl -s --max-time 15 "$API/signals")
modules=$(curl -s --max-time 15 "$API/modules")
out=$(curl -s --max-time 30 -X POST "$API/analyze" -H "Content-Type: application/json" -d "$EVENT")
EVIDENCE='[.module_results[].evidence[]]'

echo "--- published contract"
test_json "JSON Schema describes signal, direction and schema_version" "$schema" \
  '(.properties | has("signal")) and (.properties | has("direction")) and (.properties | has("schema_version"))'
test_json "Signal catalog has at least 30 signals with valid directions" "$signals" \
  'length >= 30 and all(.[]; .direction | IN("risk", "benign", "gap", "neutral"))'
test_json "Every module reports its version and cost" "$modules" 'all(.[]; .version != null and .cost != null)'

echo "--- evidence from a real analysis"
test_json "All four modules ran ok, each with a version and cost" "$out" \
  '([.module_results[] | select(.status == "ok" and .version != null and .cost != null)] | length) == 4'
test_json "Every evidence item carries schema_version 1.0" "$out" "$EVIDENCE | length > 0 and all(.schema_version == \"1.0\")"
catalog_ok=$(echo "$out" | jq -r --argjson s "$signals" "([\$s[].id]) as \$ids | $EVIDENCE | all(.signal as \$x | \$ids | index(\$x) != null)" 2>/dev/null)
[ "$catalog_ok" = "true" ] && pass "Every evidence item uses a signal from the catalog" || fail "Every evidence item uses a signal from the catalog"
test_json "Evidence ids are unique and start with the event id" "$out" \
  "[.module_results[].evidence[].evidence_id] | (length == (unique | length)) and all(startswith(\"EVT-P4/\"))"
test_json "Every item has a valid direction and a sources list" "$out" \
  "$EVIDENCE | all((.direction | IN(\"risk\", \"benign\", \"gap\", \"neutral\")) and (.sources | type == \"array\"))"
test_json "No URL appears anywhere in the response" "$out" '[.. | strings | select(contains("://"))] | length == 0'
test_json "The expected signals fire for the uncertain scenario" "$out" \
  "$EVIDENCE | (any(.signal == \"brand.impersonation\" and .severity == \"HIGH\")) and (any(.signal == \"domain.age_recent\")) and (any(.signal == \"rep.unknown\"))"

echo "--- input rules"
code=$(curl -s --max-time 10 -o /dev/null -w "%{http_code}" -X POST "$API/analyze" -H "Content-Type: application/json" \
  -d '{"event_id":"bad id!","payload":{}}')
[ "$code" = "422" ] && pass "An unsafe event_id is rejected (422)" || fail "An unsafe event_id is rejected (got $code)"

echo "--- through n8n"
via=$(curl -s --max-time 30 -X POST "$N8N" -H "Content-Type: application/json" -d "$EVENT")
if [ -z "$via" ]; then
  warn "n8n webhook did not answer (is the workflow Published?)"
else
  test_json "Evidence arriving through n8n has schema_version 1.0 and signals" "$via" \
    "$EVIDENCE | length > 0 and all(.schema_version == \"1.0\" and (.signal | length > 0))"
fi

echo "--- contract test"
if eval "$CONTRACT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Contract test: every module follows the schema on varied input"
else
  fail "Contract test (run it directly to see details: docker compose exec api python -m app.contract_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
