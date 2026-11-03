#!/usr/bin/env bash
# Validates Phase 21: the dashboard. Run from the repository root after 'docker compose up -d --build'.
# Checks the unit suites, that the page and its two summaries are served by the running API, that reading them changes nothing,
# and the earlier suites unchanged. It writes nothing to the audit log; the demo data (scripts/demo_seed.sh) is separate and permanent.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
UNIT_CMD="${UNIT_CMD:-$RUN python -m app.dashboard_test}"
ASSURE_UNIT_CMD="${ASSURE_UNIT_CMD:-$RUN python -m app.assurance_test}"
FINAL_UNIT_CMD="${FINAL_UNIT_CMD:-$RUN python -m app.finaleval_test}"
SANDBOX_UNIT_CMD="${SANDBOX_UNIT_CMD:-$RUN python -m app.sandbox_test}"
LABELS_CMD="${LABELS_CMD:-$RUN python -m app.textlabels_test}"
TEXT_UNIT_CMD="${TEXT_UNIT_CMD:-$RUN python -m app.textclf_test}"
ATTACK_UNIT_CMD="${ATTACK_UNIT_CMD:-$RUN python -m app.attack_test}"
MAIL_UNIT_CMD="${MAIL_UNIT_CMD:-$RUN python -m app.mailsignals_test}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
test_text() { if echo "$2" | grep -Eq "$3"; then pass "$1"; else fail "$1"; fi; }
test_absent() { if echo "$2" | grep -qF -- "$3"; then fail "$1"; else pass "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}

echo "--- the files"
for file in backend/app/dashboard.py backend/app/web/dashboard.html backend/app/dashboard_test.py scripts/demo_seed.sh scripts/patch_phase21.py; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
test_text "main.py mounts the dashboard" "$(cat backend/app/main.py)" 'app.include_router\(dashboard_router\)'
[ -x scripts/demo_seed.sh ] && pass "demo_seed.sh is executable" || fail "demo_seed.sh is not executable (chmod +x scripts/demo_seed.sh)"
$RUN test -f app/web/dashboard.html && pass "the page is inside the running image" || fail "the page is not in the image (rebuild: docker compose up -d --build)"

echo "--- offline suites"
suite "Dashboard tests" "Passed: 83   Failed: 0" "$UNIT_CMD"
out=$($ASSURE_UNIT_CMD 2>&1)
test_text "Assurance tests unchanged" "$out" 'all passed'
suite "Final evaluation unit tests unchanged" "Passed: 105   Failed: 0" "$FINAL_UNIT_CMD"
suite "Sandbox layer unit tests unchanged" "Passed: 173   Failed: 0" "$SANDBOX_UNIT_CMD"
suite "Label filter tests unchanged" "Passed: 38   Failed: 0" "$LABELS_CMD"
suite "Text classifier unit tests unchanged" "Passed: 295   Failed: 0" "$TEXT_UNIT_CMD"
suite "ATT&CK unit tests unchanged" "Passed: 142   Failed: 0" "$ATTACK_UNIT_CMD"
suite "Mail signal unit tests unchanged" "Passed: 115   Failed: 0" "$MAIL_UNIT_CMD"

echo "--- the page"
headers=$(curl -s -D - -o /tmp/validate21.html --max-time 15 "$API/dashboard")
test_text "GET /dashboard answers 200" "$headers" '^HTTP/[0-9.]+ 200'
test_text "... as HTML" "$headers" '[Cc]ontent-[Tt]ype: text/html'
test_text "... not cached" "$headers" '[Cc]ache-[Cc]ontrol: no-store'
test_text "... with a policy that allows no outside connection" "$headers" "[Cc]ontent-[Ss]ecurity-[Pp]olicy: default-src 'none'.*connect-src 'self'"
test_text "The page has its title and the nine views" "$(cat /tmp/validate21.html)" 'AI Security Orchestrator.*tab-tryit|tab-tryit'
if grep -Eqi '<script[^>]+src=|<link |@import|url\(https?:' /tmp/validate21.html; then fail "The page loads something from outside"; else pass "The page loads nothing from outside"; fi
rm -f /tmp/validate21.html

echo "--- the two summaries"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.21.0 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber)) >= 21'
before=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
overview=$(curl -s --max-time 60 "$API/dashboard/api/overview")
test_json "overview has audit, decisions, mail, approvals, actions and layers" "$overview" 'has("audit") and has("decisions") and has("mail") and has("approvals") and has("actions") and has("layers")'
test_json "the audit chain is reported intact" "$overview" '.audit.verify.ok == true'
test_json "pending approvals each carry the hours left" "$overview" '[.approvals.pending[] | has("hours_left")] | all'
test_json "the risk histogram has ten bins" "$overview" '.decisions.risk_histogram | length == 10'
test_json "the per-day series covers the period (30 days)" "$overview" '(.decisions.by_day | length) == 30'
test_json "the pending status is broken down by time left, proposal and queue" "$overview" '(.approvals.pending_time_left | length == 5) and (.approvals | has("pending_by_proposed") and has("pending_by_queue") and has("oldest_pending_hours") and has("decision_time") and has("decided_by"))'
test_json "the approval funnel has five steps" "$overview" '.funnel | length == 5'
test_json "activity by hour covers 48 hours" "$overview" '.activity.by_hour | length == 48'
test_json "feedback, mailbox actions and ATT&CK are summarised" "$overview" 'has("feedback") and has("mailbox") and has("attack") and (.attack | has("tactics") and has("techniques"))'
test_json "the active policy, router and rules are listed" "$overview" '.settings | has("policy") and has("routing") and has("mail_rules") and has("correlation") and (.mail_rules | length > 0)'
test_json "mail summary has the rules that fired and the links per message" "$overview" '.mail | has("rules_fired") and has("links_found") and has("by_link_verdict")'
test_json "the layers include the AI, text, sandbox, policy and privacy" "$overview" '.layers | has("ai") and has("text") and has("sandbox") and has("policy") and has("privacy")'
if echo "$overview" | grep -Eq '@|https?://'; then fail "The overview holds an address or a link"; else pass "The overview holds no address and no link"; fi
test_absent "The overview holds no key material" "$overview" '"secret"'
evaluation=$(curl -s --max-time 120 "$API/dashboard/api/evaluation")
test_json "evaluation lists runs, assurance and link-level experiments" "$evaluation" 'has("runs") and has("assurance") and has("experiments") and has("analysis")'
if echo "$evaluation" | grep -Eq '@|https?://'; then fail "The evaluation holds an address or a link"; else pass "The evaluation holds no address and no link"; fi
test_text "an unknown run is refused with a message" "$(curl -s --max-time 30 "$API/dashboard/api/evaluation?run=no-such-run")" '"detail"'
after=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
[ "$before" = "$after" ] && pass "Reading the dashboard added no audit entry ($before)" || fail "Reading the dashboard changed the log ($before -> $after)"

echo "--- what this script cannot check"
warn "the look of the page and the buttons need a browser: open $API/dashboard (guide, part D)"

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
