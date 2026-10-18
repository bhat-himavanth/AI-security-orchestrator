#!/usr/bin/env bash
# Validates Phase 7: the local AI layer, against the real Ollama model.
# The AI calls take time (about half a minute each on a CPU), so this script runs for a few minutes.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event-ai"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.ai_test}"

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

analyze() {
  curl -s --max-time 30 -X POST "$API/analyze" -H "Content-Type: application/json" -d "$(event "$1" "$2")"
}

# ask_ai <event id> <payload>: runs the checks, fuses, then asks the model
ask_ai() {
  local fused
  fused=$(analyze "$1" "$2" | jq -c '.fused')
  curl -s --max-time 400 -X POST "$API/decide/ai" -H "Content-Type: application/json" -d "$fused"
}

# a decision is well formed when every field is present and the risk/action pair is allowed
WELL_FORMED='.decision | has("risk") and has("confidence") and has("attack_type") and has("reason") and has("requires_more_analysis") and has("recommended_action") and (.confidence | . >= 0 and . <= 1)'
CONSISTENT='(.decision.risk as $r | .decision.recommended_action as $a | ({"CRITICAL":["QUARANTINE","BLOCK"],"HIGH":["REVIEW","QUARANTINE","BLOCK"],"MEDIUM":["ALERT","REVIEW","QUARANTINE"],"LOW":["ALLOW","ALERT","REVIEW"]}[$r]) | index($a) != null)'

B='{"url":"https://micros0ft-login.xyz","domain_age_days":2}'
A='{"url":"https://login.malicious-example.test/verify"}'
C='{"url":"https://completely-new-company-login.example","domain_age_days":3}'
D='{"url":"https://www.wikipedia.org","domain_age_days":8000}'

echo "--- Ollama"
state=$(curl -s --max-time 20 "$API/ai/status")
model=$(jq -r '.model' <<< "$state")
test_json "The API can reach Ollama" "$state" '.reachable == true'
test_json "The model $model is installed" "$state" '.model_present == true'
test_json "The AI uses prompt version decision-v2" "$state" '.prompt_version == "decision-v2"'
ready=$(jq -r '.reachable and .model_present' <<< "$state")
if [ "$ready" != "true" ]; then
  echo "      status: $(jq -c '{base_url, reachable, model_present, installed, error}' <<< "$state")"
fi

echo "--- the model answers (this is the slow part)"
if [ "$ready" = "true" ]; then
  out=$(ask_ai EVT-P7B "$B")
  test_json "Uncertain event: the model answered, was validated and produced a local_ai decision" "$out" \
    '.ai.status == "ok" and .decision.decided_by == "local_ai" and (.ai.output_tokens // 0) > 0'
  if [ "$(jq -r '.ai.status' <<< "$out")" != "ok" ]; then
    echo "      the AI fell back: $(jq -c '{status: .ai.status, failures: .ai.failures, attempts: .ai.attempts}' <<< "$out")"
  fi
  test_json "The decision is well formed and its risk and action agree" "$out" "($WELL_FORMED) and $CONSISTENT"
  test_json "Cited evidence ids are real evidence ids of this event" "$out" \
    '.decision.supporting_evidence | all(startswith("EVT-P7B/"))'
  note "uncertain event: AI says $(jq -r '[.decision.recommended_action, .decision.risk, (.decision.confidence | tostring), .decision.decided_by] | join(" / ")' <<< "$out"), baseline says $(jq -r '.baseline.recommended_action' <<< "$out"), $(jq -r '.ai.latency_ms' <<< "$out") ms, tokens in/out $(jq -r '[.ai.prompt_tokens, .ai.output_tokens] | join("/")' <<< "$out")"

  outA=$(ask_ai EVT-P7A "$A")
  test_json "Obviously bad event: the final decision is BLOCK (the safety guard enforces it)" "$outA" '.decision.recommended_action == "BLOCK"'
  note "bad event: $(jq -r '[.decision.recommended_action, .decision.decided_by, (.ai.failures | join(","))] | join(" / ")' <<< "$outA")"

  outC=$(ask_ai EVT-P7C "$C")
  test_json "Middle event: a well-formed, consistent decision" "$outC" "($WELL_FORMED) and $CONSISTENT"
  note "middle event: AI says $(jq -r '[.decision.recommended_action, .decision.decided_by] | join(" / ")' <<< "$outC"), baseline says $(jq -r '.baseline.recommended_action' <<< "$outC")"

  outD=$(ask_ai EVT-P7D "$D")
  test_json "Clean event: a well-formed, consistent decision" "$outD" "($WELL_FORMED) and $CONSISTENT"
  note "clean event: AI says $(jq -r '[.decision.recommended_action, .decision.decided_by] | join(" / ")' <<< "$outD"), baseline says $(jq -r '.baseline.recommended_action' <<< "$outD")"

  test_json "No URL appears in any AI response" "[$out,$outA,$outC,$outD]" '[.. | strings | select(contains("://"))] | length == 0'
else
  fail "Skipped the model checks because Ollama or the model is not ready (see the guide, Part C)"
fi

echo "--- input rules and housekeeping"
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/decide/ai" -H "Content-Type: application/json" -d '{"event_id":"EVT-X"}')
[ "$code" = "422" ] && pass "A malformed fused object is rejected (422)" || fail "A malformed fused object is rejected (got $code)"
if [ "$ready" = "true" ]; then
  unload=$(curl -s --max-time 30 -X POST "$API/ai/unload")
  sleep 3
  still=$(curl -s --max-time 20 "$API/ai/status" | jq -r --arg m "$model" '.loaded | index($m) != null')
  [ "$(jq -r '.status' <<< "$unload")" = "unloaded" ] && [ "$still" = "false" ] \
    && pass "The model can be unloaded from memory on request" || fail "The model can be unloaded from memory on request"
fi

echo "--- through n8n"
via=$(curl -s --max-time 400 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event EVT-P7N "$B")")
if ! jq -e ".decision.recommended_action" <<< "$via" > /dev/null 2>&1; then
  warn "n8n AI webhook did not answer (build and Publish the 'Phase7 - AI' workflow, see the guide)"
else
  [ "$(jq -n --argjson a "$via" --argjson b "$(analyze EVT-P7N "$B" | jq -c .baseline)" '$a.baseline == $b' 2>/dev/null)" = "true" ] \
    && pass "n8n workflow returns an AI outcome whose baseline matches the direct baseline" || fail "n8n workflow returns an AI outcome whose baseline matches the direct baseline"
fi

echo "--- unit tests (fake Ollama server)"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "AI unit tests (prompt hygiene, validation, guards, retries, fallbacks, status)"
else
  fail "AI unit tests (run directly: docker compose exec api python -m app.ai_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
