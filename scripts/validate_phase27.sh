#!/usr/bin/env bash
# Validates Phase 27: the AI layer for API clients, repeated attack patterns, the AI check and the learned API score.
# Run from the repository root after 'docker compose up -d --build api' and after the runs of the guide (part C).
# Part 3 calls the local model three times (about 1 to 2 minutes on a CPU) and adds a few API decisions to the audit log.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
RESULTS="${RESULTS:-backend/app/data/eval/apisec}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}
post() { # post <query> <json> -> the answer of /ingest/api
  curl -s --max-time 600 -X POST -H "Content-Type: application/json" "$API/ingest/api$1" -d "$2"
}

echo "--- 1. the files"
for file in backend/app/apisec/reasoning.py backend/app/apisec/aicheck.py backend/app/apisec/score.py backend/app/apisec_ai_test.py \
            backend/app/data/prompts/api-decision-v1.txt backend/app/data/api_scorer.json; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
$RUN python -c "import app.apisec.reasoning, app.apisec.aicheck, app.apisec.score" 2>/dev/null && pass "the running image holds the Phase 27 code" || fail "the image has the old code (docker compose up -d --build api)"

echo "--- 2. offline suites (in the container; the model is not used by them)"
suite "Phase 27 tests" "Passed: 70   Failed: 0" "$RUN python -m app.apisec_ai_test"
suite "API module tests (47 signals, AI routing)" "Passed: 134   Failed: 0" "$RUN python -m app.apisec_test"
suite "Phase 26 tests" "Passed: 70   Failed: 0" "$RUN python -m app.apisec_eval_test"
suite "AI tests unchanged (links)" "Passed: 39   Failed: 0" "$RUN python -m app.ai_test"
suite "Routing tests unchanged" "Passed: 40   Failed: 0" "$RUN python -m app.adaptive_test"
suite "Fusion tests unchanged" "Passed: 47   Failed: 0" "$RUN python -m app.fusion_test"
suite "Decision tests unchanged" "Passed: 43   Failed: 0" "$RUN python -m app.decision_test"
suite "Policy tests unchanged" "Passed: 68   Failed: 0" "$RUN python -m app.policy_test"
suite "Privacy tests unchanged" "Passed: 129   Failed: 0" "$RUN python -m app.privacy_test"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$RUN python -m app.audit_test"
suite "Contract tests unchanged" "Passed: 21   Failed: 0" "$RUN python -m app.contract_test"
suite "Dashboard tests unchanged" "Passed: 159   Failed: 0" "$RUN python -m app.dashboard_test"
last=$($RUN python -m app.apisec.simulate 2>&1 | tail -1)
[ "$last" = "Scenarios: 19   passed: 19   failed: 0" ] && pass "the 19 simulated scenarios still pass (rules only, the default)" || fail "simulator (got: $last)"

echo "--- 3. the running API and the model"
status=$(curl -s --max-time 20 "$API/apisec/status")
test_json "/apisec/status: the AI layer is on for API clients" "$status" '.ai_layer == true'
model=$(curl -s --max-time 30 "$API/ai/status")
test_json "/ai/status: the model is reachable and names the API prompt" "$model" '.reachable == true and .model_present == true and .api_prompt_version == "api-decision-v1"'

# one client, three requests with internal addresses: the rules say REVIEW, so the router asks the model
ssrf='{"source":"validate27","records":[
 {"client_ip":"192.0.2.71","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://169.254.169.254/latest/meta-data/"}},
 {"client_ip":"192.0.2.71","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://127.0.0.1:6379/"}},
 {"client_ip":"192.0.2.71","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://10.0.0.5:11211/"}}]}'
echo "      asking the model about one grey client (up to a minute) ..."
one=$(post "?mode=adaptive" "$ssrf")  # Phase 28b: the default is baseline_only
echo "      answer: $(echo "$one" | jq -c '{ai_calls, verdicts: [.verdicts[] | {final_action, decided_by, signals}]}')"
test_json "a grey client (REVIEW by the rules) gets one AI call" "$one" '.ai_calls == 1'
if [ "$(echo "$one" | jq -r '.verdicts[0].decided_by')" = "local_ai" ]; then
  pass "the model answered and its answer decided (local_ai)"
else
  warn "the model did not answer in time or its answer was refused: the rules decided ($(echo "$one" | jq -r '.verdicts[0].decided_by'))"
fi
test_json "whatever the model said, the client is not allowed through" "$one" '(.verdicts | length) == 1 and .verdicts[0].final_action != "ALLOW"'

three='{"source":"validate27","records":[
 {"client_ip":"192.0.2.72","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://169.254.169.254/latest/"}},
 {"client_ip":"192.0.2.73","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://169.254.169.254/latest/"}},
 {"client_ip":"192.0.2.74","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://169.254.169.254/latest/"}}]}'
echo "      three grey clients in one batch (up to two minutes) ..."
budget=$(post "?mode=adaptive" "$three")
test_json "three grey clients in one batch: at most 2 AI calls (the budget), the third decided by the rules" "$budget" \
  '.ai_calls == 2 and ([.verdicts[] | select(.decided_by == "baseline_rules")] | length) == 1'

forging='{"source":"validate27","records":['$(for n in 1 2 3 4 5; do printf '{"client_ip":"192.0.2.75","method":"GET","path":"/api/v1/search","query":"q=%s%%0ASET%%20TOKEN:x","status":200}' $n; [ $n -lt 5 ] && printf ','; done)']}'
again=$(post "?mode=baseline_only" "$forging")
test_json "five line breaks from one client: api.repeated_findings and a REVIEW" "$again" \
  '(.verdicts[0].signals | index("api.repeated_findings") != null) and .verdicts[0].final_action == "REVIEW" and .ai_calls == 0'

echo "--- 4. the results (guide, part C)"
check_file() { # check_file <file> <label> <jq test>
  file="$RESULTS/$1"
  if [ ! -f "$file" ]; then warn "$1: not run yet ($2)"; return; fi
  if grep -qE 'jndi:|/etc/passwd|<script|UNION|"client_ip"|169\.254|127\.0\.0\.1' "$file"; then fail "$1: holds request content"; return; fi
  test_json "$1: $2" "$(cat "$file")" "$3"
}
check_file atrdf-p27.json "ATRDF with Phase 27: same detection, clients routed to the AI counted" '.judged == 459049 and .raised.recall >= 0.9 and .routed_to_ai.attack > 0'
check_file csic-p27-learned.json "CSIC 2010 with the learned schema: unchanged" '.judged == 61065 and .raised.recall >= 0.69 and .raised.fp <= 2'
check_file rba-p27-test-w300.json "RBA logins: client level, routed clients counted" '.judged > 0 and .level == "client" and (.routed_to_ai | has("benign"))'
check_file ai-atrdf.json "AI check on ATRDF: every case answered or fallen back, times recorded" '.summary.cases > 0 and (.summary.answered + .summary.fallbacks) == .summary.cases and .summary.latency_s.mean != null'
check_file ai-rba.json "AI check on RBA logins" '.summary.cases > 0 and (.summary.answered + .summary.fallbacks) == .summary.cases'
check_file models/api-score.json "learned API score: trained, numbers and names only" '.kind == "api_score" and (.weights | length) == ((.features | length) + 1)'
check_file score-csic.json "learned score on CSIC 2010 (held out), next to the rules" '.judged == 61065 and .auc.learned != null and .auc.rules_risk != null'
check_file score-csic-learned.json "learned score on CSIC 2010 with the learned schema" '.judged == 61065 and .auc.learned != null'
for file in ai-atrdf.json ai-rba.json; do
  [ -f "$RESULTS/$file" ] && echo "      $file: $(jq -r '.summary | "\(.cases) cases: attacks kept \(.attack.kept), lowered \(.attack.lowered); benign settled \(.benign.settled), to a person \(.benign.to_person), rate-limited \(.benign.contained); fallbacks \(.fallbacks); mean \(.latency_s.mean) s"' "$RESULTS/$file")"
done

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
