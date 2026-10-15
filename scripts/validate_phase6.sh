#!/usr/bin/env bash
# Validates Phase 6: the baseline decision engine, its endpoint, the n8n workflow and the evaluation harness.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event-baseline"
EVAL_CMD="${EVAL_CMD:-docker compose exec -T api python -m app.evaluate app/data/eval/sample_events.jsonl --static --json}"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.decision_test}"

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

B='{"url":"https://micros0ft-login.xyz","domain_age_days":2}'
A='{"url":"https://login.malicious-example.test/verify"}'
C='{"url":"https://completely-new-company-login.example","domain_age_days":3}'
D='{"url":"https://www.wikipedia.org","domain_age_days":8000}'

echo "--- the decision object"
out=$(analyze EVT-P6B "$B")
decision=$(jq -c '.baseline' <<< "$out")
test_json "/analyze returns a baseline decision with every field" "$decision" \
  'has("decision_version") and .decided_by == "baseline_rules" and has("risk") and has("confidence") and has("attack_type") and has("reason") and has("requires_more_analysis") and has("recommended_action") and (.rules_fired | length) == 1 and (.supporting_evidence | length) > 0'
test_json "Confidence stays between 0 and 1 and the reason holds no URL" "$decision" \
  '(.confidence | . >= 0 and . <= 1) and ([.. | strings | select(contains("://"))] | length == 0)'
test_json "Supporting evidence ids point to real evidence" "$out" \
  '([.fused.evidence[].evidence_id]) as $ids | .baseline.supporting_evidence | all(. as $x | $ids | index($x) != null)'

echo "--- four scenarios"
test_json "Uncertain event: quarantine, and a request for more analysis" "$decision" \
  '.recommended_action == "QUARANTINE" and .risk == "HIGH" and .requires_more_analysis == true'
test_json "Obviously bad event: block with high confidence" "$(analyze EVT-P6A "$A" | jq -c .baseline)" \
  '.recommended_action == "BLOCK" and .risk == "CRITICAL" and .confidence >= 0.95 and .requires_more_analysis == false'
test_json "Middle event: human review, with a request for more analysis" "$(analyze EVT-P6C "$C" | jq -c .baseline)" \
  '.recommended_action == "REVIEW" and .requires_more_analysis == true'
test_json "Clean event: allow" "$(analyze EVT-P6D "$D" | jq -c .baseline)" \
  '.recommended_action == "ALLOW" and .attack_type == "NONE"'

echo "--- the /decide/baseline endpoint (what n8n calls)"
direct=$(curl -s --max-time 15 -X POST "$API/decide/baseline" -H "Content-Type: application/json" -d "$(jq -c '.fused' <<< "$out")")
[ "$(jq -n --argjson a "$direct" --argjson b "$decision" '$a == $b' 2>/dev/null)" = "true" ] \
  && pass "Deciding from a fused object gives the same decision as /analyze" || fail "Deciding from a fused object gives the same decision as /analyze"
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/decide/baseline" -H "Content-Type: application/json" -d '{"event_id":"EVT-X"}')
[ "$code" = "422" ] && pass "A malformed fused object is rejected (422)" || fail "A malformed fused object is rejected (got $code)"

echo "--- through n8n"
via=$(curl -s --max-time 40 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event EVT-P6B "$B")")
if ! jq -e ".recommended_action" <<< "$via" > /dev/null 2>&1; then
  warn "n8n baseline webhook did not answer (build and Publish the 'Phase6 - Baseline' workflow, see the guide)"
else
  [ "$(jq -n --argjson a "$via" --argjson b "$decision" '$a == $b' 2>/dev/null)" = "true" ] \
    && pass "n8n workflow returns the same decision (values compared, not text)" || fail "n8n workflow returns the same decision (values compared, not text)"
fi

echo "--- evaluation harness (static baseline, 16-event sample)"
report=$(eval "$EVAL_CMD" 2>/dev/null)
test_json "The sample run covers 16 events and the counts add up" "$report" \
  '.events == 16 and (.blocking | .tp + .fp + .tn + .fn) == 16 and (.any_alert | .tp + .fp + .tn + .fn) == 16'
test_json "Blocking view: 7 true positives, 0 false positives, 8 true negatives, 1 miss" "$report" \
  '.blocking.tp == 7 and .blocking.fp == 0 and .blocking.tn == 8 and .blocking.fn == 1 and .missed == ["S02"]'
test_json "Any-alert view catches all 8 phishing events with no false alarms" "$report" \
  '.any_alert.tp == 8 and .any_alert.fp == 0 and .any_alert.fn == 0'

echo "--- unit tests"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Decision unit tests (rules, boundaries, rule engine, model, pipeline, metrics)"
else
  fail "Decision unit tests (run directly: docker compose exec api python -m app.decision_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
