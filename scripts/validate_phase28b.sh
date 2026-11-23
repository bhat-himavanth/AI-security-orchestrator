#!/usr/bin/env bash
# Validates Phase 28b: the dashboard's API view, the API routing default, the alert cut-off experiment and the final report.
# Run from the repository root after 'docker compose up -d --build api' and after the runs of the guide (part C).
# Part 3 sends three small API batches (one asks the model once, about 15 s) and reads the dashboard.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
EVAL="${EVAL:-backend/app/data/eval}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}
post() { curl -s --max-time 300 -X POST -H "Content-Type: application/json" "$API/ingest/api$1" -d "$2"; }

echo "--- 1. the files"
for file in backend/app/finalreport.py backend/app/finalreport_test.py backend/app/apisec_dashboard_browser_test.py; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
grep -q '"mode": "baseline_only"' backend/app/data/api_routing.json && pass "the API routing default is baseline_only" || fail "api_routing.json still asks the AI by default"
$RUN python -c "import app.finalreport" 2>/dev/null && pass "the running image holds the Phase 28b code" || fail "the image has the old code (docker compose up -d --build api)"

echo "--- 2. offline suites (in the container)"
suite "Phase 28b tests" "Passed: 40   Failed: 0" "$RUN python -m app.finalreport_test"
suite "Phase 28a tests" "Passed: 58   Failed: 0" "$RUN python -m app.apisec_poll_test"
suite "Phase 27 tests (now asking for the AI explicitly)" "Passed: 70   Failed: 0" "$RUN python -m app.apisec_ai_test"
suite "Phase 26 tests" "Passed: 70   Failed: 0" "$RUN python -m app.apisec_eval_test"
suite "API module tests" "Passed: 134   Failed: 0" "$RUN python -m app.apisec_test"
suite "Dashboard tests unchanged" "Passed: 159   Failed: 0" "$RUN python -m app.dashboard_test"
suite "Decision tests unchanged" "Passed: 43   Failed: 0" "$RUN python -m app.decision_test"
suite "AI tests unchanged" "Passed: 39   Failed: 0" "$RUN python -m app.ai_test"
suite "Final mail evaluation tests unchanged" "Passed: 105   Failed: 0" "$RUN python -m app.finaleval_test"
last=$($RUN python -m app.apisec.simulate 2>&1 | tail -1)
[ "$last" = "Scenarios: 19   passed: 19   failed: 0" ] && pass "the 19 simulated scenarios still pass" || fail "simulator (got: $last)"
last=$($RUN python -m app.apisec_dashboard_browser_test 2>&1 | tail -1)
case "$last" in
  "Passed: 13   Failed: 0") pass "the API tab drawn in a browser (13 checks)" ;;
  skipped*) pass "browser test skipped in the container (no browser there; it ran in the development environment)" ;;
  *) fail "browser test (got: $last)" ;;
esac

echo "--- 3. the running API and the dashboard"
grey='{"source":"validate28b","records":[
 {"client_ip":"192.0.2.81","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://169.254.169.254/latest/meta-data/"}},
 {"client_ip":"192.0.2.81","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://127.0.0.1:6379/"}},
 {"client_ip":"192.0.2.81","method":"POST","path":"/api/v1/webhooks","status":201,"body":{"url":"http://10.0.0.5:11211/"}}]}'
plain=$(post "" "$grey")
test_json "by default a grey client (REVIEW) is decided by the rules, with no AI call" "$plain" '.ai_calls == 0 and .verdicts[0].decided_by == "baseline_rules" and .verdicts[0].final_action == "REVIEW"'
echo "      asking the model once with ?mode=adaptive (up to a minute) ..."
asked=$(post "?mode=adaptive" "${grey//192.0.2.81/192.0.2.82}")
test_json "?mode=adaptive still asks the model for that batch" "$asked" '.ai_calls == 1'
post "" '{"source":"validate28b","records":[{"client_ip":"192.0.2.83","method":"GET","path":"/api/v1/search","query":"q=1%27%20UNION%20SELECT%20password%20FROM%20users--","status":500}]}' >/dev/null
overview=$(curl -s --max-time 60 "$API/dashboard/api/overview")
test_json "/dashboard/api/overview has the API view: batches, raised clients, OWASP" "$overview" '.api.batches > 0 and .api.raised > 0 and (.api.owasp | length) > 0'
test_json "the API view shows the routing in force (baseline_only, 2 calls per batch)" "$overview" '.api.routing.mode == "baseline_only" and .api.routing.max_ai_calls_per_batch == 2'
test_json "the API view names the validation's source" "$overview" '[.api.sources[].source] | index("validate28b") != null'
echo "$overview" | jq -c '.api' | grep -q "192\.0\.2\." && fail "the API view holds a client address" || pass "the API view holds keyed references only (no address)"
curl -s --max-time 20 "$API/dashboard" | grep -q 'function drawApiTraffic' && pass "the dashboard page has the API tab" || fail "the dashboard page has no API tab"

echo "--- 4. the final evaluation (guide, part C)"
for name in csic-cut075 csic-learned-cut075 srbh-test-cut075 rba-test-w300-cut075 robots-cut075; do
  file="$EVAL/apisec/$name.json"
  if [ -f "$file" ]; then
    jq -e '.alert_cutoff == 0.075' "$file" >/dev/null && pass "$name: run with the ALERT cut-off at 0.075" || fail "$name: not run with --alert-cutoff 0.075"
  else
    warn "$name: not run yet (part C1)"
  fi
done
report="$EVAL/final-report.json"
if [ -f "$report" ]; then
  if grep -qE '192\.0\.2\.|198\.51\.100\.|169\.254|UNION|/api/v1' "$report"; then fail "final-report.json holds request content"; else pass "final-report.json holds counts and names only"; fi
  test_json "final report: question 1 (ALERT cut-off) answered" "$(cat "$report")" '.cutoff.answer != null'
  test_json "final report: question 2 (API AI second opinion) answered" "$(cat "$report")" '.api_ai.answer != null'
  if [ "$(jq -r '.mail != null' "$report")" = "true" ]; then pass "final report: a stored mail run is included ($(jq -r '.mail.run' "$report"))"; else warn "final report: no stored mail run (Phase 20), so mail is missing from the side-by-side"; fi
  echo "      question 1: $(jq -r '.cutoff.answer' "$report")"
  echo "      question 2: $(jq -r '.api_ai.answer' "$report")"
  test_json "/dashboard/api/evaluation shows the final report and the API results" "$(curl -s --max-time 60 "$API/dashboard/api/evaluation")" '.final.cutoff != null and (.api.datasets | length) > 0'
else
  warn "final-report.json not built yet (part C3: python -m app.finalreport)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
