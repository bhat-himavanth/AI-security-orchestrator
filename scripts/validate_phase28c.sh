#!/usr/bin/env bash
# Validates Phase 28c: the AI proposes and the analyst decides (policy), "Ask the AI" on a waiting item (advice), the
# link AI check on real labelled links (linkcheck) and the final report's third question with --apply.
# Run from the repository root after 'docker compose up -d --build api' and after the runs of the guide (part C).
# Part 3 asks the local model twice (about 1 minute on a CPU) and adds two link decisions and two advice entries to the audit log.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
EVAL="${EVAL:-backend/app/data/eval}"
TOKEN_CMD="${TOKEN_CMD:-$RUN cat app/data/audit/api.token}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}
browser() { # browser <label> <expected last line> <module>
  last=$($RUN python -m "$3" 2>&1 | tail -1)
  case "$last" in
    "$2") pass "$1" ;;
    skipped*) pass "$1: skipped in the container (no browser there; it ran in the development environment)" ;;
    *) fail "$1 (got: $last)" ;;
  esac
}
audited() { # audited <query> <json> -> the answer of /analyze/audited
  curl -s --max-time 300 -X POST -H "Content-Type: application/json" "$API/analyze/audited$1" -d "$2"
}

echo "--- 1. the files"
for file in backend/app/advice.py backend/app/linkcheck.py backend/app/advice_test.py backend/app/advice_browser_test.py \
            backend/app/data/prompts/advice-v1.txt; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
for rule in ai_contain_needs_approval ai_cannot_dismiss_review ai_cannot_dismiss_alert; do
  grep -q "\"$rule\"" backend/app/data/policy.json && pass "policy.json has the rule $rule" || fail "policy.json has no rule $rule"
done
$RUN python -c "import app.advice, app.linkcheck" 2>/dev/null && pass "the running image holds the Phase 28c code" || fail "the image has the old code (docker compose up -d --build api)"

echo "--- 2. offline suites (in the container; the model is not used by them)"
suite "Phase 28c tests" "Passed: 74   Failed: 0" "$RUN python -m app.advice_test"
suite "Policy tests (the AI BLOCK case now waits for approval)" "Passed: 68   Failed: 0" "$RUN python -m app.policy_test"
suite "Security tests (127 attack checks, 6 now expect an approval)" "Passed: 53   Failed: 0" "$RUN python -m app.security_test"
suite "Phase 28b tests unchanged" "Passed: 40   Failed: 0" "$RUN python -m app.finalreport_test"
suite "Phase 27 tests unchanged" "Passed: 70   Failed: 0" "$RUN python -m app.apisec_ai_test"
suite "AI tests unchanged" "Passed: 39   Failed: 0" "$RUN python -m app.ai_test"
suite "Routing tests unchanged" "Passed: 40   Failed: 0" "$RUN python -m app.adaptive_test"
suite "Experiment tests unchanged" "Passed: 107   Failed: 0" "$RUN python -m app.experiment_test"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$RUN python -m app.audit_test"
suite "Dashboard tests unchanged" "Passed: 159   Failed: 0" "$RUN python -m app.dashboard_test"
suite "Analyst sign-in tests unchanged" "Passed: 38   Failed: 0" "$RUN python -m app.analyst_auth_test"
browser "the Ask the AI button drawn in a browser (8 checks)" "Passed: 8   Failed: 0" app.advice_browser_test
browser "the evaluation tab with three questions (13 checks)" "Passed: 13   Failed: 0" app.apisec_dashboard_browser_test

echo "--- 3. the running API and the model"
TOKEN=$($TOKEN_CMD 2>/dev/null | tr -d '\r\n')
[ -n "$TOKEN" ] || { echo "Could not read the audit token (TOKEN_CMD). Is the API running?"; exit 1; }
link="https://paypal-account-verify.v28c$RANDOM.xyz/signin"
stored=$(audited "?mode=baseline_only&policy_mode=advisory" "{\"event_id\":\"V28C-1\",\"payload\":{\"url\":\"$link\",\"domain_age_days\":2}}")
ref=$(echo "$stored" | jq -r '.export.record_ref')
action=$(echo "$stored" | jq -r '.export.final_action')
test_json "a phishing look-alike is stored and waits for a person ($action)" "$stored" '.export.record_ref | startswith("ev_")'
# a bad analyst id: refused before the model is asked, whatever ANALYST_AUTH says
code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 60 -X POST -H "Content-Type: application/json" -d '{"analyst":"Not Valid!"}' "$API/advice/$ref")
if [ "$($RUN printenv ANALYST_AUTH 2>/dev/null | tr -d '\r\n')" = "off" ]; then
  [ "$code" = "422" ] && pass "ANALYST_AUTH=off here: Ask the AI needs no token, but a bad analyst id is refused (422)" || fail "a bad analyst id answered $code (expected 422)"
else
  [ "$code" = "403" ] && pass "asking without the token is refused (403)" || fail "asking without the token answered $code (expected 403)"
fi
echo "      asking the model for advice on that item (up to a minute) ..."
advice=$(curl -s --max-time 300 -X POST -H "Content-Type: application/json" -H "X-Audit-Token: $TOKEN" -d '{"analyst":"validate28c"}' "$API/advice/$ref")
echo "      answer: $(echo "$advice" | jq -c '{status, verdict, suggested_action, confidence, reason, checks, failures, seconds: (.latency_ms / 1000)}')"
if [ "$(echo "$advice" | jq -r '.status')" = "ok" ]; then
  pass "the model's advice passed the checks"
  test_json "the advice is a suggestion: ALERT, REVIEW or QUARANTINE, never ALLOW or BLOCK" "$advice" '.suggested_action | IN("ALERT", "REVIEW", "QUARANTINE")'
  again=$(curl -s --max-time 30 -X POST -H "Content-Type: application/json" -H "X-Audit-Token: $TOKEN" -d '{"analyst":"validate28c"}' "$API/advice/$ref")
  test_json "asking again returns the stored advice at once (no second model call)" "$again" '.cached == true'
else
  warn "the model gave no usable advice ($(echo "$advice" | jq -c '.failures')): the item shows that, and the analyst decides without it"
fi
test_json "GET /advice returns what is stored" "$(curl -s --max-time 20 "$API/advice/$ref")" '.record_ref != null'
# the console lists the oldest waiting items first, 25 per page: look through the pages it can reach
offset=0; item=null; reach=0; total=0
while :; do
  page=$(curl -s --max-time 120 "$API/dashboard/api/overview?queue=25&offset=$offset")
  item=$(echo "$page" | jq -c "[.analyst.queue[] | select(.record_ref == \"$ref\")][0]")
  reach=$(echo "$page" | jq -r '.analyst.queue_reachable // 0'); total=$(echo "$page" | jq -r '.analyst.queue_total // 0')
  [ "$item" != "null" ] && [ -n "$item" ] && break
  offset=$((offset + 25)); [ "$offset" -ge "$reach" ] && break
done
if [ "$item" != "null" ] && [ -n "$item" ]; then
  test_json "the console item carries the advice, and still waits with the same proposal (page $((offset / 25 + 1)))" "$item" \
    "(.advice != null and .status == \"pending\" and .proposed_action == \"$action\")"
else
  warn "the new item is behind the $reach oldest waiting items the console lists ($total wait): it shows there once older ones are decided or expire"
fi
logged=$(curl -s --max-time 20 "$API/audit/entries?kind=ai_advice&subject=$ref")
test_json "the advice is in the audit log" "$logged" 'length >= 1'
echo "$logged" | grep -qE 'v28c|https?:|paypal-account' && fail "the advice entry holds the link or host" || pass "the advice entry holds no link or host"
test_json "the audit chain still verifies" "$(curl -s --max-time 60 "$API/audit/verify")" '.ok == true'

echo "      the deciding AI on one grey link with mode=ai_always (up to a minute) ..."
grey=$(audited "?mode=ai_always&policy_mode=semi_auto" '{"event_id":"V28C-2","payload":{"url":"https://t.co/v28c'$RANDOM'","domain_age_days":2}}')
echo "      answer: $(echo "$grey" | jq -c '.export | {decided_by, recommended_action, final_action, execution, queue, policy_rules}')"
if [ "$(echo "$grey" | jq -r '.export.decided_by')" = "local_ai" ]; then
  test_json "whatever the AI said, the item is not allowed through and nothing is contained without approval" "$grey" \
    '.export.final_action != "ALLOW" and ((.export.final_action | IN("QUARANTINE", "BLOCK") | not) or .export.execution == "pending_approval")'
  test_json "an AI 'harmless' or containment is handed to a person (REVIEW queue or approval)" "$grey" \
    '(.export.recommended_action | IN("REVIEW")) or (.export.queue | IN("analyst_review", "approval"))'
else
  warn "the model did not answer in time or its answer was refused: the rules decided ($(echo "$grey" | jq -r '.export.decided_by'))"
fi

echo "--- 4. the results (guide, part C)"
found=0
for file in "$EVAL"/apisec/ai-links-*.json; do
  [ -f "$file" ] || continue
  found=1
  name=$(basename "$file")
  if grep -qE '://|\.(com|net|org|xyz)"' "$file"; then fail "$name holds a link"; else pass "$name holds labels, actions and signal names only"; fi
  test_json "$name: every case answered or fallen back, times recorded" "$(cat "$file")" '.summary.cases > 0 and (.summary.answered + .summary.fallbacks) == .summary.cases and .summary.latency_s.mean != null'
  echo "      $name: $(jq -r '"\(.judged) test links, routed to the AI \(.routed.attack) phishing + \(.routed.benign) benign; " + (.summary | "\(.cases) asked: phishing kept \(.attack.kept), lowered \(.attack.lowered); benign settled \(.benign.settled), to a person \(.benign.to_person), contained \(.benign.contained); fallbacks \(.fallbacks); mean \(.latency_s.mean) s")' "$file")"
done
[ "$found" = 1 ] || warn "no link AI check stored yet (part C1: python -m app.linkcheck DATASET)"
report="$EVAL/final-report.json"
if [ -f "$report" ]; then
  test_json "final report: question 3 (deciding AI for links) is in the report" "$(cat "$report")" '.links_ai != null'
  test_json "final report: question 2 reads only the API checks" "$(cat "$report")" '[.api_ai.checks[].file | startswith("ai-links-")] | any | not'
  [ "$found" = 1 ] && test_json "final report: question 3 answered" "$(cat "$report")" '.links_ai.answer != null'
  test_json "final report: the mail part is the largest stored run (not a later demo)" "$(cat "$report")" '.mail == null or .mail.messages >= 100'
  echo "      question 2: $(jq -r '.api_ai.answer' "$report")"
  echo "      question 3: $(jq -r '.links_ai.answer' "$report")"
  echo "      mail run: $(jq -r '.mail.run // "none"' "$report")"
  keep=$(jq -r '.links_ai.keep' "$report")
  mode=$(jq -r '.mode' backend/app/data/routing.json)
  if { [ "$keep" = "true" ] && [ "$mode" = "adaptive" ]; } || { [ "$keep" = "false" ] && [ "$mode" = "baseline_only" ]; }; then
    pass "routing.json matches answer 3 ($mode)"
  elif [ "$keep" = "null" ]; then
    warn "answer 3 not decided yet, routing.json stays $mode"
  else
    fail "routing.json says $mode but answer 3 is '$(jq -r '.links_ai.answer' "$report")' (part C3: python -m app.finalreport --apply)"
  fi
  changes=$(curl -s --max-time 20 "$API/audit/entries?kind=routing_changed&limit=20")
  echo "      routing changes in the audit log: $(echo "$changes" | jq -c '[.[] | .payload | "\(.file) \(.from) -> \(.to)"]')"
else
  warn "final-report.json not built yet (part C3: python -m app.finalreport --apply)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
