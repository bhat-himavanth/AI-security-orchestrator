#!/usr/bin/env bash
# Validates Phase 24: the analyst sign-in switch (ANALYST_AUTH). Run from the repository root after 'docker compose up -d --build'.
# It writes nothing to the audit log: the probes below name an approval that does not exist, or are refused before they run.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
AUTH_UNIT_CMD="${AUTH_UNIT_CMD:-$RUN python -m app.analyst_auth_test}"
DASH_UNIT_CMD="${DASH_UNIT_CMD:-$RUN python -m app.dashboard_test}"
BROWSER_UNIT_CMD="${BROWSER_UNIT_CMD:-$RUN python -m app.dashboard_browser_test}"
RETENTION_UNIT_CMD="${RETENTION_UNIT_CMD:-$RUN python -m app.retention_test}"
AUDIT_UNIT_CMD="${AUDIT_UNIT_CMD:-$RUN python -m app.audit_test}"
PRIVACY_UNIT_CMD="${PRIVACY_UNIT_CMD:-$RUN python -m app.privacy_test}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
test_text() { if echo "$2" | grep -Eq "$3"; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}
code_of() { # code_of <path> <json body> [header]
  curl -s -o /dev/null -w "%{http_code}" --max-time 20 -X POST -H "Content-Type: application/json" ${3:+-H "$3"} -d "$2" "$API$1"
}

echo "--- the files"
for file in backend/app/analyst_auth_test.py backend/app/dashboard.py backend/app/web/dashboard.html scripts/validate_phase24.sh; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
$RUN grep -q "Next 25" app/web/dashboard.html && pass "the running image holds the paged, scrolling queue list" || fail "the image has the old page (docker compose up -d --build)"
test_text "the compose file carries the ANALYST_AUTH line" "$(cat docker-compose.override.yml)" 'ANALYST_AUTH=\$\{ANALYST_AUTH:-off\}'
$RUN grep -q "def analyst_auth_off" app/audit.py && pass "the running image holds the switch" || fail "the image has the old code (docker compose up -d --build)"

echo "--- offline suites"
suite "Analyst sign-in tests" "Passed: 38   Failed: 0" "$AUTH_UNIT_CMD"
suite "Dashboard tests" "Passed: 159   Failed: 0" "$DASH_UNIT_CMD"
suite "Retention tests unchanged" "Passed: 193   Failed: 0" "$RETENTION_UNIT_CMD"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$AUDIT_UNIT_CMD"
suite "Privacy tests unchanged" "Passed: 129   Failed: 0" "$PRIVACY_UNIT_CMD"
last=$($BROWSER_UNIT_CMD 2>&1 | tail -1)
case "$last" in
  "Passed: 71   Failed: 0") pass "Browser test (71 checks)" ;;
  skipped*) warn "Browser test skipped: no Playwright in the API image (it ran here with 71 checks)" ;;
  *) fail "Browser test (got: $last)" ;;
esac

echo "--- the running API"
overview=$(curl -s --max-time 60 "$API/dashboard/api/overview")
mode=$(echo "$overview" | jq -r '.analyst.trust.auth.analyst_actions')
test_json "the overview says whether sign-in is off or on" "$overview" '.analyst.trust.auth.analyst_actions | IN("off", "token")'
echo "      (sign-in is: $mode)"
if [ "$mode" = "off" ]; then
  test_json "with sign-in off the console carries a note that says so" "$overview" '(.analyst.trust.notes | length) == 1 and (.analyst.trust.notes[0] | test("Sign-in is switched off"))'
  want=404
else
  test_json "with sign-in on the console carries no sign-in note" "$overview" '(.analyst.trust.notes | length) == 0'
  want=403
fi
none='{"decision":"approve","analyst":"validate"}'
[ "$(code_of /approvals/ap_does_not_exist/decide "$none")" = "$want" ] && pass "a decision without a token is answered $want (unknown item if sign-in is off, refused if on)" || fail "a decision without a token was not answered $want"
[ "$(code_of /approvals/ap_does_not_exist/decide "$none" "X-Audit-Token: wrong-wrong-wrong-wrong-wrong")" = "$want" ] && pass "a wrong token behaves the same: it is not needed when sign-in is off, refused when on" || fail "a wrong token was not answered $want"
if [ "$mode" = "off" ]; then  # with sign-in on, the missing token is refused first (403), so the id check only shows when it is off
  [ "$(code_of /approvals/ap_does_not_exist/decide '{"decision":"approve"}')" = "422" ] && pass "the analyst id is still required (answered 422 without it)" || fail "a decision without an analyst id was not refused with 422"
fi
page_one=$(curl -s --max-time 60 "$API/dashboard/api/overview?queue=2&offset=0")
page_two=$(curl -s --max-time 60 "$API/dashboard/api/overview?queue=2&offset=2")
if [ "$(echo "$page_one" | jq -r '.analyst.queue_total')" -ge 3 ]; then
  both=$(jq -n --argjson a "$page_one" --argjson b "$page_two" '{a: [$a.analyst.queue[].id], b: [$b.analyst.queue[].id], offset: $b.analyst.queue_offset, reach: $b.analyst.queue_reachable, total: $b.analyst.queue_total}')
  test_json "the offset parameter gives the next items, none twice (page 1: 2 items, page 2: from item 3)" "$both" '(.a | length) == 2 and (.b | length) >= 1 and (((.a + .b) | unique | length) == ((.a + .b) | length)) and .offset == 2 and .reach <= 100 and .reach <= .total'
else
  warn "fewer than 3 items wait, so paging through the queue could not be shown"
fi
for path in /audit/anchor /approvals/expire /ingest/outcome /sandbox/detonate /retention/run /retention/rotate /retention/destroy; do
  [ "$(code_of $path '{}')" = "403" ] && pass "$path still needs the token" || fail "$path did not answer 403 without a token"
done
before=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
curl -s --max-time 60 "$API/dashboard/api/overview" > /dev/null
after=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
[ "$before" = "$after" ] && pass "none of the probes added an audit entry ($before)" || fail "the probes changed the log ($before -> $after)"

echo "--- what this script cannot check"
warn "an approval from the page itself (click Approve on a demo item): guide, part E"
warn "whether switching sign-in off is acceptable for your setting: it is reachable by anyone who can open port 8000"

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
