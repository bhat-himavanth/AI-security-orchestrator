#!/usr/bin/env bash
# Validates Phase 5 evidence fusion: the API, the n8n workflow, and their agreement.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event-fused"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.fusion_test}"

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

event() {
  echo "{\"event_id\":\"$1\",\"payload\":$2}"
}

analyze() {
  curl -s --max-time 30 -X POST "$API/analyze" -H "Content-Type: application/json" -d "$(event "$1" "$2")"
}

# What n8n does: call each module on its own, then send the four results to /fuse
manual_fuse() {
  local id="$1" payload="$2" results="[]" name out
  for name in url_analyzer domain_analyzer typosquatting reputation; do
    out=$(curl -s --max-time 15 -X POST "$API/modules/$name/run" -H "Content-Type: application/json" -d "$(event "$id" "$payload")")
    results=$(jq -c --argjson r "$out" '. + [$r]' <<< "$results")
  done
  curl -s --max-time 15 -X POST "$API/fuse" -H "Content-Type: application/json" \
    -d "$(jq -c -n --arg id "$id" --argjson r "$results" '{event_id: $id, module_results: $r}')"
}

B='{"url":"https://micros0ft-login.xyz","domain_age_days":2}'
A='{"url":"https://login.malicious-example.test/verify"}'
C='{"url":"https://completely-new-company-login.example","domain_age_days":3}'
D='{"url":"https://www.wikipedia.org","domain_age_days":8000}'

echo "--- the unified object"
out=$(analyze EVT-P5B "$B")
fused=$(jq -c '.fused' <<< "$out")
test_json "/analyze returns a fused object next to the module results" "$out" \
  '.fused.fusion_version == "1.0" and (.module_results | length) == 4 and .fused.method == "noisy_or"'
test_json "Fused object has scores, features, signals, conflicts, coverage and evidence references" "$fused" \
  'has("scores") and has("features") and has("risk_signals") and has("gap_signals") and has("conflicts") and has("coverage") and (.evidence | length) > 0'
test_json "No URL appears anywhere in the fused object" "$fused" '[.. | strings | select(contains("://"))] | length == 0'
test_json "Scores stay between 0 and 1" "$fused" \
  '(.scores.combined_risk | . >= 0 and . <= 1) and (.scores.data_uncertainty | . >= 0 and . <= 1)'

echo "--- four scenarios"
test_json "Uncertain event: high risk signals, unknown reputation, real uncertainty" "$fused" \
  '.scores.combined_risk >= 0.8 and .features.reputation == "unknown" and .features.domain_age_days == 2 and .features.impersonated_brand == "microsoft.com" and .scores.data_uncertainty >= 0.25'
test_json "Obviously bad event: blocklisted domain gives very high risk" "$(analyze EVT-P5A "$A" | jq -c .fused)" \
  '.scores.combined_risk >= 0.9 and .features.reputation == "known_malicious" and .max_severity == "CRITICAL"'
test_json "Middle event: new unknown domain lands in the middle with uncertainty" "$(analyze EVT-P5C "$C" | jq -c .fused)" \
  '.scores.combined_risk >= 0.5 and .scores.combined_risk <= 0.8 and .scores.data_uncertainty >= 0.25'
test_json "Clean event: well-known old domain has no risk" "$(analyze EVT-P5D "$D" | jq -c .fused)" \
  '.scores.combined_risk <= 0.05 and (.risk_signals | length) == 0'

echo "--- the /fuse endpoint (what n8n calls)"
manual=$(manual_fuse EVT-P5B "$B")
[ "$manual" = "$fused" ] && pass "Fusing module results separately gives exactly the /analyze result" || fail "Fusing module results separately gives exactly the /analyze result"

partial=$(curl -s --max-time 15 -X POST "$API/fuse" -H "Content-Type: application/json" \
  -d "$(jq -c '{event_id: "EVT-P5B", module_results: [.module_results[] | select(.module != "reputation")]}' <<< "$out")")
test_json "A missing module is reported and counted as uncertainty" "$partial" \
  '.coverage.missing == ["reputation"] and .features.reputation == "unavailable" and .scores.data_uncertainty >= 0.3'

code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/fuse" -H "Content-Type: application/json" \
  -d "$(jq -c '{event_id: "SOMEONE-ELSE", module_results: .module_results}' <<< "$out")")
[ "$code" = "422" ] && pass "Results from a different event are rejected (422)" || fail "Results from a different event are rejected (got $code)"

code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/fuse" -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-X","module_results":[{"module":"url_analyzer","status":"ok","duration_ms":1,"evidence":[{"event_id":"EVT-X","module":"url_analyzer","signal":"url.invented","finding":"x","direction":"risk","severity":"LOW","confidence":0.5,"explanation":"x"}]}]}')
[ "$code" = "422" ] && pass "Evidence that breaks the Phase 4 schema is rejected (422)" || fail "Evidence that breaks the Phase 4 schema is rejected (got $code)"

echo "--- through n8n"
via=$(curl -s --max-time 40 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event EVT-P5B "$B")")
if ! jq -e ".scores" <<< "$via" > /dev/null 2>&1; then
  warn "n8n fusion webhook did not answer (build and Publish the 'Phase5 - Fusion' workflow, see the guide)"
else
  [ "$(jq -n --argjson a "$via" --argjson b "$fused" '$a == $b' 2>/dev/null)" = "true" ] && pass "n8n workflow returns exactly the same fused object" || fail "n8n workflow returns exactly the same fused object"
  test_json "n8n result shows all four modules ran" "$via" '.coverage.ok == ["domain_analyzer","reputation","typosquatting","url_analyzer"] and .coverage.missing == []'
fi

echo "--- unit tests"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Fusion unit tests (math, conflicts, coverage, determinism, validation)"
else
  fail "Fusion unit tests (run directly: docker compose exec api python -m app.fusion_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
