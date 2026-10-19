#!/usr/bin/env bash
# Validates Phase 8: adaptive routing. The rules decide when they are decisive; the AI is asked only when needed.
# Two checks call the real model (about half a minute each on a CPU), so this script runs for a minute or two.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event-adaptive"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.adaptive_test}"

passed=0
failed=0
warned=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
note() { echo "INFO  $1"; }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

event() {
  echo "{\"event_id\":\"$1\",\"payload\":$2}"
}

# adaptive <event id> <payload> [query string such as ?mode=baseline_only]
adaptive() {
  curl -s --max-time 400 -X POST "$API/analyze/adaptive$3" -H "Content-Type: application/json" -d "$(event "$1" "$2")"
}

analyze() {
  curl -s --max-time 30 -X POST "$API/analyze" -H "Content-Type: application/json" -d "$(event "$1" "$2")"
}

WELL_FORMED='.outcome.decision | has("risk") and has("confidence") and has("attack_type") and has("reason") and has("requires_more_analysis") and has("recommended_action") and (.confidence | . >= 0 and . <= 1)'
CONSISTENT='(.outcome.decision.risk as $r | .outcome.decision.recommended_action as $a | ({"CRITICAL":["QUARANTINE","BLOCK"],"HIGH":["REVIEW","QUARANTINE","BLOCK"],"MEDIUM":["ALERT","REVIEW","QUARANTINE"],"LOW":["ALLOW","ALERT","REVIEW"]}[$r]) | index($a) != null)'

B='{"url":"https://micros0ft-login.xyz","domain_age_days":2}'
A='{"url":"https://login.malicious-example.test/verify"}'
C='{"url":"https://completely-new-company-login.example","domain_age_days":3}'
D='{"url":"https://www.wikipedia.org","domain_age_days":8000}'

curl -s --max-time 15 -X POST "$API/adaptive/stats/reset" > /dev/null

echo "--- the rules decide when they are decisive (no AI call)"
outA=$(adaptive EVT-P8A "$A")
test_json "Blocklisted target: route known_threat, BLOCK, decided by the rules, no AI call" "$outA" \
  '.outcome.route.route_id == "known_threat" and .outcome.decision.recommended_action == "BLOCK" and .outcome.decision.decided_by == "baseline_rules" and .outcome.route.ai_called == false'
outB=$(adaptive EVT-P8B "$B")
test_json "Strong agreeing evidence: route strong_risk, QUARANTINE, no AI call" "$outB" \
  '.outcome.route.route_id == "strong_risk" and .outcome.decision.recommended_action == "QUARANTINE" and .outcome.route.ai_called == false'
outD=$(adaptive EVT-P8D "$D")
test_json "Clearly clean target: route clearly_clean, ALLOW, no AI call" "$outD" \
  '.outcome.route.route_id == "clearly_clean" and .outcome.decision.recommended_action == "ALLOW" and .outcome.route.ai_called == false'
test_json "The rules path answers in under one second" "[$outA,$outB,$outD]" 'all(.[]; .outcome.route.total_ms < 1000)'
same=true
for triple in "EVT-P8A|$A|$outA" "EVT-P8B|$B|$outB" "EVT-P8D|$D|$outD"; do
  id="${triple%%|*}"; rest="${triple#*|}"; payload="${rest%%|*}"; routed_out="${rest#*|}"
  base=$(analyze "$id" "$payload" | jq -r '.baseline.recommended_action')
  routed=$(jq -r '.outcome.decision.recommended_action' <<< "$routed_out")
  [ "$base" = "$routed" ] || same=false
done
[ "$same" = "true" ] && pass "On decisive events the routed decision equals the baseline decision" || fail "On decisive events the routed decision equals the baseline decision"
test_json "No URL appears in any routed response" "[$outA,$outB,$outD]" '[.. | strings | select(contains("://"))] | length == 0'

echo "--- the AI is asked only when needed (this is the slow part)"
state=$(curl -s --max-time 20 "$API/ai/status")
if [ "$(jq -r '.reachable and .model_present' <<< "$state")" != "true" ]; then
  echo "      status: $(jq -c '{base_url, reachable, model_present, error}' <<< "$state")"
  fail "Ollama is not ready, so the AI path cannot be checked (see the guide, Part B)"
else
  outC=$(adaptive EVT-P8C "$C")
  test_json "Middle event: route needs_second_opinion and the AI was called" "$outC" \
    '.outcome.route.route_id == "needs_second_opinion" and .outcome.route.ai_called == true'
  test_json "The decision is well formed and its risk and action agree" "$outC" "($WELL_FORMED) and $CONSISTENT"
  note "middle event: final $(jq -r '[.outcome.decision.recommended_action, .outcome.decision.decided_by] | join(" / ")' <<< "$outC"), baseline said $(jq -r '.outcome.baseline.recommended_action' <<< "$outC"), route took $(jq -r '.outcome.route.total_ms' <<< "$outC") ms"

  stats=$(curl -s --max-time 15 "$API/adaptive/stats")
  test_json "Statistics: 4 events, the AI called once and avoided three times" "$stats" \
    '.events == 4 and .ai_calls == 1 and .ai_avoided == 3 and .ai_avoided_rate == 0.75'
  note "estimated model time saved: $(jq -r '.estimated_ai_ms_saved' <<< "$stats") ms (mean AI call $(jq -r '.mean_ai_ms_used' <<< "$stats") ms)"
fi

echo "--- modes"
outOnly=$(adaptive EVT-P8M "$C" "?mode=baseline_only")
test_json "baseline_only: the AI is not called even for the middle event" "$outOnly" \
  '.outcome.route.mode == "baseline_only" and .outcome.route.ai_called == false and .outcome.decision.decided_by == "baseline_rules"'
if [ "$(jq -r '.reachable and .model_present' <<< "$state")" = "true" ]; then
  outAlways=$(adaptive EVT-P8N "$D" "?mode=ai_always")
  test_json "ai_always: even the clean event goes to the AI and the decision is well formed" "$outAlways" \
    ".outcome.route.mode == \"ai_always\" and .outcome.route.ai_called == true and ($WELL_FORMED) and $CONSISTENT"
fi
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/analyze/adaptive?mode=turbo" -H "Content-Type: application/json" -d "$(event EVT-P8X "$D")")
[ "$code" = "422" ] && pass "An unknown mode is rejected (422)" || fail "An unknown mode is rejected (got $code)"

echo "--- fused input and housekeeping"
fusedA=$(analyze EVT-P8F "$A" | jq -c '.fused')
viaFused=$(curl -s --max-time 30 -X POST "$API/decide/adaptive" -H "Content-Type: application/json" -d "$fusedA")
test_json "/decide/adaptive on a fused object gives the same route and action" "$viaFused" \
  '.route.route_id == "known_threat" and .decision.recommended_action == "BLOCK" and .route.ai_called == false'
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/decide/adaptive" -H "Content-Type: application/json" -d '{"event_id":"EVT-X"}')
[ "$code" = "422" ] && pass "A malformed fused object is rejected (422)" || fail "A malformed fused object is rejected (got $code)"
curl -s --max-time 15 -X POST "$API/adaptive/stats/reset" > /dev/null
test_json "The statistics can be reset" "$(curl -s --max-time 15 "$API/adaptive/stats")" '.events == 0'

echo "--- through n8n"
via=$(curl -s --max-time 400 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event EVT-P8W "$B")")
if ! jq -e ".decision.recommended_action" <<< "$via" > /dev/null 2>&1; then
  warn "n8n adaptive webhook did not answer (build and Publish the 'Phase8 - Adaptive' workflow, see the guide)"
else
  test_json "n8n workflow returns the routed outcome (strong_risk, QUARANTINE, no AI call)" "$via" \
    '.route.route_id == "strong_risk" and .decision.recommended_action == "QUARANTINE" and .route.ai_called == false'
fi

echo "--- unit tests"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Adaptive routing unit tests (routing file, routes, modes, busy and failure handling, deep stage, parallel runner, statistics)"
else
  fail "Adaptive routing unit tests (run directly: docker compose exec api python -m app.adaptive_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
