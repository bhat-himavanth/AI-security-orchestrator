#!/usr/bin/env bash
# Validates Phase 23: the Analyst view of the dashboard. Run from the repository root after 'docker compose up -d --build'.
# It reads only: the unit suites, the files, and GET /dashboard/api/overview. It writes nothing to the audit log.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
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

echo "--- the files"
for file in backend/app/dashboard.py backend/app/web/dashboard.html backend/app/dashboard_test.py backend/app/dashboard_browser_test.py scripts/dashboard_backup.sh scripts/dashboard_rollback.sh; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
$RUN grep -q "def analyst_view" app/dashboard.py && pass "the running image holds the analyst code" || fail "the image has the old dashboard (docker compose up -d --build)"
test_text "the page is the analyst console by default and the full dashboard with ?view=full" "$(cat backend/app/web/dashboard.html)" 'tab: FULL \? "overview" : "analyst"'
test_text "the page keeps the Overview view for the full dashboard" "$(cat backend/app/web/dashboard.html)" '\["overview", "Overview"\]'

echo "--- offline suites"
suite "Dashboard tests (64 checks added)" "Passed: 149   Failed: 0" "$DASH_UNIT_CMD"
suite "Retention tests unchanged" "Passed: 193   Failed: 0" "$RETENTION_UNIT_CMD"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$AUDIT_UNIT_CMD"
suite "Privacy tests unchanged" "Passed: 129   Failed: 0" "$PRIVACY_UNIT_CMD"
last=$($BROWSER_UNIT_CMD 2>&1 | tail -1)
case "$last" in
  "Passed: 47   Failed: 0") pass "Browser test (47 checks)" ;;
  skipped*) warn "Browser test skipped: no Playwright in the API image (it ran here with 47 checks; to run it, install Playwright where you run Python)" ;;
  *) fail "Browser test (got: $last)" ;;
esac

echo "--- the running API"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.22.0 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber)) >= 22'
overview=$(curl -s --max-time 60 "$API/dashboard/api/overview")
test_json "the overview carries the analyst block" "$overview" '.analyst | has("trust") and has("queue") and has("queue_total") and has("automatic") and has("by_hand")'
test_json "the trust strip has audit, feeds, ai, breaker, sandbox, key and a list of problems" "$overview" '.analyst.trust | has("audit") and has("feeds") and has("ai") and has("breaker") and has("sandbox") and has("key") and (.problems | type == "array")'
test_json "the lists of actions hold at most 5 each" "$overview" '(.analyst.automatic | length) <= 5 and (.analyst.by_hand | length) <= 5'
test_json "the queue is the pending approvals (same count as the Approvals view)" "$overview" '.analyst.queue_total == .approvals.by_status.pending'
test_json "the queue shows at most 25 and is ordered by time left" "$overview" '(.analyst.queue | length) <= 25 and ([.analyst.queue[].hours_left | select(. != null)] as $h | $h == ($h | sort))'
test_json "the overview lists decided items (newest first, at most 30, no free-text note)" "$overview" '(.analyst.decided | length) <= 30 and all(.analyst.decided[]; has("decided_by") and (has("note") | not)) and ([.analyst.decided[].decided_ts | select(. != null)] as $t | $t == ($t | sort | reverse))'
two=$(curl -s --max-time 60 "$API/dashboard/api/overview?queue=2")
test_json "the queue parameter limits the listed items (queue=2 lists at most 2)" "$two" '(.analyst.queue | length) <= 2 and .analyst.queue_total == '"$(echo "$overview" | jq -r '.analyst.queue_total')"
big=$(curl -s --max-time 60 "$API/dashboard/api/overview?queue=100000")
test_json "the queue parameter is capped at 100" "$big" '(.analyst.queue | length) <= 100'
test_json "every queue item has its record and an evidence entry" "$overview" 'all(.analyst.queue[]; has("evidence") and has("evidence_read") and has("record_ref"))'
test_json "the older views are still in the overview" "$overview" 'has("decisions") and has("mail") and has("approvals") and has("actions") and has("layers") and has("attack")'
if echo "$overview" | grep -Eq '"(key|secret|token)": *"[0-9a-f]{64}"'; then fail "the overview holds a key, secret or token field with 64 hex characters"; else pass "the overview holds no key material (the 64-character values in it are audit-chain hashes)"; fi
if echo "$overview" | grep -Eq '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}'; then fail "the overview holds something that looks like an email address"; else pass "the overview holds no email address"; fi
before=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
curl -s --max-time 60 "$API/dashboard/api/overview" > /dev/null
after=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
[ "$before" = "$after" ] && pass "reading the dashboard added no audit entry ($before)" || fail "reading the dashboard changed the log ($before -> $after)"
page=$(curl -s --max-time 15 "$API/dashboard")
test_text "the page is served with the analyst tab and its status line" "$page" 'note-analyst' 
test_text "the page has the status line and the details toggles" "$page" 'All checks normal'
code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 "$API/dashboard?view=full")
[ "$code" = "200" ] && pass "the full dashboard (?view=full) is served" || fail "the full dashboard answered $code"
test_text "the page keeps its strict content policy" "$(curl -s -D - -o /dev/null --max-time 15 "$API/dashboard")" "default-src 'none'"
queue_n=$(echo "$overview" | jq -r '.analyst.queue_total')
echo "      (queue holds $queue_n item(s); the next one you add with the seed script appears at the top of the Analyst view)"

echo "--- what this script cannot check"
warn "how the page looks and reads needs your eyes: open $API/dashboard (the analyst console), and $API/dashboard?view=full (all views); guide, part E"
warn "whether the order and the evidence are what YOUR analyst needs: show it to your guide"

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
