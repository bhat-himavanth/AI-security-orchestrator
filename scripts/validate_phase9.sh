#!/usr/bin/env bash
# Validates Phase 9: the policy engine. The rules and the AI recommend; the policy decides what may actually happen.
# One check calls the real model (about a minute), everything else answers in milliseconds.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event-governed"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.policy_test}"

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

# governed <event id> <payload> [query string such as ?mode=baseline_only&policy_mode=advisory]
governed() {
  curl -s --max-time 400 -X POST "$API/analyze/governed$3" -H "Content-Type: application/json" -d "$(event "$1" "$2")"
}

# decision <action> <confidence> <decided_by> <rules_fired as a JSON array>: a decision to test the policy with
decision() {
  jq -nc --arg a "$1" --argjson c "$2" --arg by "$3" --argjson r "$4" '
    {decision_version: "1.0", decided_by: $by, event_id: "EVT-POL",
     risk: ({"ALLOW":"LOW","ALERT":"LOW","REVIEW":"MEDIUM","QUARANTINE":"HIGH","BLOCK":"CRITICAL"}[$a]),
     confidence: $c, attack_type: "PHISHING", reason: "validation decision", requires_more_analysis: false,
     recommended_action: $a, rules_fired: $r, supporting_evidence: []}'
}

# policy <decision json> [baseline json] [query string]
policy() {
  local body
  if [ -n "$2" ]; then
    body=$(jq -nc --argjson d "$1" --argjson b "$2" '{decision: $d, baseline: $b}')
  else
    body=$(jq -nc --argjson d "$1" '{decision: $d}')
  fi
  curl -s --max-time 15 -X POST "$API/policy/evaluate$3" -H "Content-Type: application/json" -d "$body"
}

B='{"url":"https://micros0ft-login.xyz","domain_age_days":2}'
A='{"url":"https://login.malicious-example.test/verify"}'
C='{"url":"https://completely-new-company-login.example","domain_age_days":3}'
D='{"url":"https://www.wikipedia.org","domain_age_days":8000}'

curl -s --max-time 15 -X POST "$API/policy/stats/reset" > /dev/null

echo "--- the policy rules (crafted decisions, no model needed)"
KNOWN=$(decision BLOCK 0.99 baseline_rules '["known_malicious"]')
out=$(policy "$(decision BLOCK 0.9 local_ai '[]')" "")
test_json "The AI alone cannot BLOCK: the policy limits it to QUARANTINE, which runs because it can be released" "$out" \
  '.recommended_action == "BLOCK" and .final_action == "QUARANTINE" and .changed == true and .rules_fired == ["ai_cannot_block_alone"] and .execution == "automatic" and .reversible == true'
out=$(policy "$KNOWN" "$KNOWN")
test_json "A BLOCK backed by a rule-based known threat stays BLOCK and runs automatically" "$out" \
  '.final_action == "BLOCK" and .changed == false and .execution == "automatic" and .reversible == false'
out=$(policy "$(decision QUARANTINE 0.4 baseline_rules '[]')" "")
test_json "A low-confidence QUARANTINE goes to an analyst first (REVIEW)" "$out" \
  '.final_action == "REVIEW" and .queue == "analyst_review" and .rules_fired == ["low_confidence_disruptive"]'
out=$(policy "$(decision ALLOW 0.3 baseline_rules '[]')" "")
test_json "An unsure ALLOW is raised as an ALERT" "$out" '.final_action == "ALERT" and .changed == true'
out=$(policy "$(decision ALLOW 0.9 baseline_rules '[]')" "")
test_json "A confident ALLOW passes unchanged, with nothing queued" "$out" '.final_action == "ALLOW" and .changed == false and .queue == "none"'
out=$(policy "$(decision QUARANTINE 0.8 baseline_rules '[]')" "" "?policy_mode=advisory")
test_json "advisory mode: QUARANTINE waits in the approval queue" "$out" \
  '.final_action == "QUARANTINE" and .execution == "pending_approval" and .queue == "approval" and .policy_mode == "advisory"'
out=$(policy "$KNOWN" "$KNOWN" "?policy_mode=advisory")
test_json "advisory mode: even a rule-certain BLOCK waits for approval" "$out" '.final_action == "BLOCK" and .execution == "pending_approval"'

echo "--- the circuit breaker"
curl -s --max-time 15 -X POST "$API/policy/stats/reset" > /dev/null
runs=$(for i in $(seq 1 21); do policy "$(decision QUARANTINE 0.8 baseline_rules '[]')" "" | jq -c '{e: .execution, r: .rules_fired}'; done | jq -cs '.')
test_json "20 automatic quarantines run, the 21st waits for approval (circuit breaker)" "$runs" \
  '(.[0:20] | all(.e == "automatic")) and .[20].e == "pending_approval" and (.[20].r | index("circuit_breaker") != null)'
curl -s --max-time 15 -X POST "$API/policy/stats/reset" > /dev/null
out=$(policy "$(decision QUARANTINE 0.8 baseline_rules '[]')" "")
test_json "Resetting the policy state clears the breaker" "$out" '.execution == "automatic"'

echo "--- the whole pipeline (events in, governed decisions out)"
curl -s --max-time 15 -X POST "$API/policy/stats/reset" > /dev/null
outA=$(governed EVT-P9A "$A")
outB=$(governed EVT-P9B "$B")
outD=$(governed EVT-P9D "$D")
outC=$(governed EVT-P9C "$C" "?mode=baseline_only")
test_json "Blocklisted target: BLOCK, decided by the rules, runs automatically" "$outA" \
  '.governed.policy.final_action == "BLOCK" and .governed.policy.execution == "automatic" and .governed.outcome.route.route_id == "known_threat"'
test_json "Strong evidence: QUARANTINE, runs automatically" "$outB" \
  '.governed.policy.final_action == "QUARANTINE" and .governed.policy.execution == "automatic" and .governed.policy.reversible == true'
test_json "Clean target: ALLOW, nothing queued" "$outD" '.governed.policy.final_action == "ALLOW" and .governed.policy.queue == "none"'
test_json "Middle event (rules only): REVIEW lands in the analyst queue" "$outC" \
  '.governed.policy.final_action == "REVIEW" and .governed.policy.queue == "analyst_review"'
test_json "On these events the policy does not change what the rules recommended" "[$outA,$outB,$outD,$outC]" \
  'all(.[]; .governed.policy.changed == false)'
stats=$(curl -s --max-time 15 "$API/policy/stats")
test_json "Statistics: 4 evaluated, none changed, none waiting for approval" "$stats" \
  '.evaluated == 4 and .changed == 0 and .pending_approval == 0 and .by_final_action == {"BLOCK":1,"QUARANTINE":1,"ALLOW":1,"REVIEW":1}'
advA=$(governed EVT-P9X "$A" "?policy_mode=advisory")
advB=$(governed EVT-P9Y "$B" "?policy_mode=advisory")
test_json "advisory mode: the BLOCK and the QUARANTINE both wait for approval" "[$advA,$advB]" \
  'all(.[]; .governed.policy.execution == "pending_approval" and .governed.policy.queue == "approval")'
test_json "No URL appears in any governed response" "[$outA,$outB,$outD,$outC,$advA,$advB]" '[.. | strings | select(contains("://"))] | length == 0'

echo "--- the AI path with the policy on top (this is the slow part)"
state=$(curl -s --max-time 20 "$API/ai/status")
if [ "$(jq -r '.reachable and .model_present' <<< "$state")" != "true" ]; then
  echo "      status: $(jq -c '{base_url, reachable, model_present, error}' <<< "$state")"
  fail "Ollama is not ready, so the AI path cannot be checked (see the Phase 8 guide, Part 0)"
else
  outAi=$(governed EVT-P9M "$C")
  test_json "The AI recommendation is checked by the policy and the result is consistent" "$outAi" \
    '.governed as $g | $g.outcome.route.route_id == "needs_second_opinion"
     and $g.policy.recommended_action == $g.outcome.decision.recommended_action
     and $g.policy.changed == ($g.policy.final_action != $g.policy.recommended_action)
     and (["automatic","pending_approval"] | index($g.policy.execution) != null)'
  note "middle event: AI recommended $(jq -r '.governed.policy.recommended_action' <<< "$outAi"), policy decided $(jq -r '.governed.policy.final_action' <<< "$outAi") ($(jq -r '.governed.policy.execution' <<< "$outAi"), queue $(jq -r '.governed.policy.queue' <<< "$outAi"), rules: $(jq -c '.governed.policy.rules_fired' <<< "$outAi"))"
fi

echo "--- housekeeping"
info=$(curl -s --max-time 15 "$API/policy")
test_json "/policy lists the rules, the modes and the circuit breaker" "$info" \
  '.rules == ["ai_cannot_block_alone","ai_downgrade_needs_review","low_confidence_disruptive","low_confidence_allow","degraded_decision"] and .modes == ["advisory","semi_auto","auto"] and .circuit_breaker.max_disruptive_per_window == 20'
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/policy/evaluate?policy_mode=turbo" -H "Content-Type: application/json" -d "{\"decision\":$KNOWN}")
[ "$code" = "422" ] && pass "An unknown policy mode is rejected (422)" || fail "An unknown policy mode is rejected (got $code)"
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/policy/evaluate" -H "Content-Type: application/json" -d '{"decision":{"event_id":"EVT-X"}}')
[ "$code" = "422" ] && pass "A malformed decision is rejected (422)" || fail "A malformed decision is rejected (got $code)"

echo "--- through n8n"
via=$(curl -s --max-time 400 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event EVT-P9W "$B")")
if ! jq -e ".policy.final_action" <<< "$via" > /dev/null 2>&1; then
  warn "n8n governed webhook did not answer (build and Publish the 'Phase9 - Governed' workflow, see the guide)"
else
  test_json "n8n workflow returns the governed outcome (QUARANTINE, automatic)" "$via" \
    '.policy.final_action == "QUARANTINE" and .policy.execution == "automatic" and .outcome.route.route_id == "strong_risk"'
fi

echo "--- unit tests"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Policy unit tests (policy file, every rule, modes, circuit breaker, invariants, governed pipeline)"
else
  fail "Policy unit tests (run directly: docker compose exec api python -m app.policy_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
