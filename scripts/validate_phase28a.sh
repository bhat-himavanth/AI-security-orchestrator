#!/usr/bin/env bash
# Validates Phase 28a: the access-log poller, its endpoints, the n8n workflow file and retention for the API windows.
# Run from the repository root after 'mkdir -p logs' and 'docker compose up -d --build api'.
# Part 3 appends the simulated traffic (about 2,200 lines) to logs/access.log and reads it with the rules only (no AI
# calls). Keep the n8n workflow inactive while this runs, or it may read the lines first.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
LOGS="${LOGS:-logs}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}

echo "--- 1. the files"
for file in backend/app/apisec/poller.py backend/app/apisec_poll_test.py backend/app/data/api_poller.json "workflows/Phase28 - API log poller.json"; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
FLOW="workflows/Phase28 - API log poller.json"
host_check() { jq -e "$2" "$FLOW" >/dev/null 2>&1 && pass "$1" || fail "$1"; }
host_check "workflow: valid JSON, 7 nodes, imported inactive" '(.nodes | length) == 7 and .active == false'
host_check "workflow: every minute, plus a manual webhook on api-poll" \
  '(.nodes[] | select(.name == "Every minute") | .parameters.rule.interval[0]) == {"field": "minutes", "minutesInterval": 1} and (.nodes[] | select(.name == "Webhook (manual test)") | .parameters.path) == "api-poll"'
host_check "workflow: POST to /apisec/poll, long timeout, a busy pass (409) does not fail it" \
  '.nodes[] | select(.name == "Poll access logs") | .parameters.url == "http://api:8000/apisec/poll" and .parameters.options.timeout >= 120000 and .parameters.options.response.response.neverError == true'
host_check "workflow: one item per client, split on QUARANTINE or BLOCK" \
  '([.nodes[] | select(.name == "Contain now?") | .parameters.conditions.conditions[].rightValue] | sort) == ["BLOCK", "QUARANTINE"] and ([.nodes[] | select(.name == "One item per client") | .parameters.jsCode | contains("flatMap")] | .[0])'
host_check "workflow: keeps no execution data (addresses pass through it), every node connected" \
  '.settings.saveDataSuccessExecution == "none" and .settings.saveManualExecutions == false and ((.connections | keys) + ["Analyst console (REVIEW or ALERT)", "Rate-limit or block at the gateway"] | sort) == ([.nodes[].name] | sort)'
grep -qF '${API_LOG_DIR:-./logs}:/logs:ro' docker-compose.yml && pass "the compose file mounts the log folder read-only at /logs" || fail "the compose file has no read-only /logs mount"
grep -qx 'backend/app/data/ingest/' .gitignore && pass "the poller state folder is ignored by git" || fail "backend/app/data/ingest/ is not in .gitignore"
$RUN python -c "import app.apisec.poller" 2>/dev/null && pass "the running image holds the Phase 28a code" || fail "the image has the old code (docker compose up -d --build api)"

echo "--- 2. offline suites (in the container)"
suite "Phase 28a tests" "Passed: 58   Failed: 0" "$RUN python -m app.apisec_poll_test"
suite "Phase 27 tests" "Passed: 70   Failed: 0" "$RUN python -m app.apisec_ai_test"
suite "API module tests" "Passed: 134   Failed: 0" "$RUN python -m app.apisec_test"
suite "Retention tests unchanged" "Passed: 193   Failed: 0" "$RUN python -m app.retention_test"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$RUN python -m app.audit_test"
suite "Privacy tests unchanged" "Passed: 129   Failed: 0" "$RUN python -m app.privacy_test"
suite "Dashboard tests unchanged" "Passed: 159   Failed: 0" "$RUN python -m app.dashboard_test"
last=$($RUN python -m app.apisec.simulate 2>&1 | tail -1)
[ "$last" = "Scenarios: 19   passed: 19   failed: 0" ] && pass "the 19 simulated scenarios still pass" || fail "simulator (got: $last)"

echo "--- 3. the running API reads the access log"
$RUN test -d /logs && pass "the container sees the log folder at /logs" || fail "no /logs in the container (docker compose up -d after the compose change)"
$RUN sh -c 'touch /logs/.write-test' 2>/dev/null && fail "/logs is writable from the container (it should be read-only)" || pass "/logs is read-only in the container"
status=$(curl -s --max-time 20 "$API/apisec/poll/status")
test_json "/apisec/poll/status lists the web source at /logs/access.log" "$status" '.sources[0].source == "web" and .sources[0].path == "/logs/access.log"'

touch "$LOGS/access.log"
curl -s --max-time 120 -X POST -H "Content-Type: application/json" "$API/apisec/poll?mode=baseline_only" -d '{}' >/dev/null  # sets the position on a first run
$RUN python -m app.apisec.poller sample > /tmp/phase28a-sample.log
lines=$(wc -l < /tmp/phase28a-sample.log)
cat /tmp/phase28a-sample.log >> "$LOGS/access.log"
echo "      appended $lines simulated lines to $LOGS/access.log; one pass with the rules only ..."
poll=$(curl -s --max-time 300 -X POST -H "Content-Type: application/json" "$API/apisec/poll?mode=baseline_only" -d '{}')
echo "      $(echo "$poll" | jq -c '{lines, records, bad_lines, batches, notable, ai_calls, seconds}')"
test_json "one pass read every appended line, in batches of at most 500" "$poll" ".lines == $lines and .records == $lines and .bad_lines == 0 and .batches == ($lines / 500 | ceil)"
test_json "attack clients raised from the plain access log (at least 15)" "$poll" '([.sources[0].verdicts[].client] | unique | length) >= 15'
test_json "no normal user raised" "$poll" '[.sources[0].verdicts[].client | select(startswith("203.0.113."))] | length == 0'
test_json "no AI call in a baseline_only pass" "$poll" '.ai_calls == 0'
echo "      raised: $(echo "$poll" | jq -r '[.sources[0].verdicts[] | .final_action] | group_by(.) | map("\(.[0]) \(length)") | join(", ")')"
again=$(curl -s --max-time 60 -X POST -H "Content-Type: application/json" "$API/apisec/poll?mode=baseline_only" -d '{}')
test_json "the next pass reads nothing twice" "$again" '.lines == 0'
status=$(curl -s --max-time 20 "$API/apisec/poll/status")
test_json "the status shows the log read to its end" "$status" '.sources[0].behind_bytes == 0 and .sources[0].records >= '"$lines"
$RUN sh -c 'grep -c "203.0.113\|/api/v1" app/data/ingest/api-poller.json' 2>/dev/null | grep -qx 0 && pass "the poller state holds no log content" || fail "the poller state file holds log content"
busy=$(curl -s -o /dev/null -w "%{http_code}" --max-time 20 -X POST -H "Content-Type: application/json" "$API/apisec/poll" -d '{"sources":["nope"]}')
[ "$busy" = "400" ] && pass "an unknown source is refused (400)" || fail "unknown source (got HTTP $busy)"
keys=$(curl -s --max-time 20 "$API/apisec/status" | jq -r '.window_keys')
[ "$keys" -gt 0 ] 2>/dev/null && pass "the API windows hold $keys keys after the pass (they expire 5 minutes after their last use)" || fail "window keys (got: $keys)"

echo "--- 4. n8n"
if curl -s --max-time 5 -o /dev/null http://localhost:5678/healthz; then
  pass "n8n is running (import the workflow by hand: guide, part D)"
else
  warn "n8n does not answer on localhost:5678 (docker compose up -d n8n)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
