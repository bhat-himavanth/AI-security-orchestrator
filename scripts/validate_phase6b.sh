#!/usr/bin/env bash
# Validates Phase 6b: correlation rules, drop-one contributions and the safety checks added to fusion.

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

B='{"url":"https://micros0ft-login.xyz","domain_age_days":2}'
A='{"url":"https://login.malicious-example.test/verify"}'
C='{"url":"https://completely-new-company-login.example","domain_age_days":3}'
D='{"url":"https://www.wikipedia.org","domain_age_days":8000}'

echo "--- the new fields"
out=$(analyze EVT-P6B "$B")
fused=$(jq -c '.fused' <<< "$out")
test_json "Fusion reports version 1.1 with correlations and contributions" "$fused" \
  '.fusion_version == "1.1" and has("correlations") and has("contributions") and .features.correlation_risk == 0.5'
test_json "Three correlation rules fire for the uncertain event" "$fused" \
  '([.correlations[].id] | sort) == ["impersonation_credential_lure","new_domain_credential_lure","new_domain_impersonation"]'
test_json "Only the strongest rule is used: correlation_risk is 0.5" "$fused" '.features.correlation_risk == 0.5'
test_json "The brand look-alike is the strongest contributor" "$fused" '.contributions[0].signal == "brand.impersonation"'
test_json "Every risk signal has a contribution, none is negative" "$fused" \
  '([.contributions[].signal] | sort) == (.risk_signals | sort) and ([.contributions[].delta] | min) >= 0'
test_json "No URL appears anywhere in the fused object" "$fused" '[.. | strings | select(contains("://"))] | length == 0'

echo "--- other scenarios"
test_json "Blocklisted domain: still very high, driven by the blocklist" "$(analyze EVT-P6A "$A" | jq -c .fused)" \
  '.scores.combined_risk >= 0.9 and .contributions[0].signal == "rep.malicious_domain"'
test_json "New unknown domain: the credential-lure rule lifts it but it stays in the middle" "$(analyze EVT-P6C "$C" | jq -c .fused)" \
  '.scores.combined_risk > 0.7 and .scores.combined_risk < 0.85 and ([.correlations[].id] == ["new_domain_credential_lure"])'
test_json "Clean old domain: no rules, no contributions" "$(analyze EVT-P6D "$D" | jq -c .fused)" \
  '.scores.combined_risk <= 0.05 and .correlations == [] and .contributions == []'

echo "--- decisions did not change"
dec() { analyze "$1" "$2" | jq -r '.baseline.recommended_action + " " + (.baseline.rules_fired | join(","))'; }
[ "$(dec EVT-P6B "$B")" = "QUARANTINE strong_evidence" ] && pass "Uncertain event: QUARANTINE by strong_evidence" || fail "Uncertain event: QUARANTINE by strong_evidence (got $(dec EVT-P6B "$B"))"
[ "$(dec EVT-P6A "$A")" = "BLOCK known_malicious" ] && pass "Blocklisted event: BLOCK by known_malicious" || fail "Blocklisted event: BLOCK by known_malicious (got $(dec EVT-P6A "$A"))"
[ "$(dec EVT-P6C "$C")" = "REVIEW moderate_evidence" ] && pass "New unknown domain: REVIEW by moderate_evidence" || fail "New unknown domain: REVIEW by moderate_evidence (got $(dec EVT-P6C "$C"))"
[ "$(dec EVT-P6D "$D")" = "ALLOW no_risk_found" ] && pass "Clean event: ALLOW by no_risk_found" || fail "Clean event: ALLOW by no_risk_found (got $(dec EVT-P6D "$D"))"

echo "--- /fuse and n8n agree with /analyze"
results="[]"
for name in url_analyzer domain_analyzer typosquatting reputation; do
  one=$(curl -s --max-time 15 -X POST "$API/modules/$name/run" -H "Content-Type: application/json" -d "$(event EVT-P6B "$B")")
  results=$(jq -c --argjson r "$one" '. + [$r]' <<< "$results")
done
manual=$(curl -s --max-time 15 -X POST "$API/fuse" -H "Content-Type: application/json" \
  -d "$(jq -c -n --arg id EVT-P6B --argjson r "$results" '{event_id: $id, module_results: $r}')")
[ "$manual" = "$fused" ] && pass "Fusing the module results separately gives exactly the /analyze result" || fail "Fusing the module results separately gives exactly the /analyze result"

via=$(curl -s --max-time 40 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event EVT-P6B "$B")")
if ! jq -e ".scores" <<< "$via" > /dev/null 2>&1; then
  warn "n8n fusion webhook did not answer (open the 'Phase5 - Fusion' workflow and make sure it is Published)"
else
  [ "$(jq -n --argjson a "$via" --argjson b "$fused" '$a == $b' 2>/dev/null)" = "true" ] && pass "n8n returns exactly the same fused object, including the new fields" || fail "n8n returns exactly the same fused object, including the new fields"
fi

echo "--- unit tests"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Fusion unit tests (including correlation, contributions and repeated-signal tests)"
else
  fail "Fusion unit tests (run directly: docker compose exec api python -m app.fusion_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
