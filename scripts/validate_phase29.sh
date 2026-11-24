#!/usr/bin/env bash
# Validates Phase 29: the learned meta-model that combines every layer into the verdict of a mail message, and the AI's
# advice made automatically for every item that enters the analyst's queues.
# Run from the repository root after 'docker compose up -d --build api' and after the runs of the guide (part C).
# Part 3 sends one sample message through /ingest/email, and one grey link whose advice the background sweep makes (one model call).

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

echo "--- 1. the files"
for file in backend/app/mailmodel.py backend/app/mailmodel_test.py backend/app/data/mailmodel.json backend/app/autoadvice_test.py backend/app/data/advice.json; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
grep -q "learned meta-model" README.md && pass "the README describes the meta-model and the LLM as an assistant" || fail "the README still has the old description"
$RUN python -c "import app.mailmodel" 2>/dev/null && pass "the running image holds the Phase 29 code" || fail "the image has the old code (docker compose up -d --build api)"

echo "--- 2. offline suites (in the container)"
suite "Phase 29 tests" "Passed: 58   Failed: 0" "$RUN python -m app.mailmodel_test"
suite "Automatic advice tests" "Passed: 25   Failed: 0" "$RUN python -m app.autoadvice_test"
suite "Final report tests unchanged" "Passed: 40   Failed: 0" "$RUN python -m app.finalreport_test"
suite "Phase 28c tests unchanged" "Passed: 74   Failed: 0" "$RUN python -m app.advice_test"
suite "Final mail evaluation tests unchanged" "Passed: 105   Failed: 0" "$RUN python -m app.finaleval_test"
suite "Phase 16 aggregator tests unchanged" "Passed: 111   Failed: 0" "$RUN python -m app.aggregator_test"
suite "Mail intake tests unchanged" "Passed: 120   Failed: 0" "$RUN python -m app.ingest_test"
suite "Mail signal tests unchanged" "Passed: 115   Failed: 0" "$RUN python -m app.mailsignals_test"
suite "Dashboard tests unchanged" "Passed: 159   Failed: 0" "$RUN python -m app.dashboard_test"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$RUN python -m app.audit_test"
suite "Policy tests unchanged" "Passed: 68   Failed: 0" "$RUN python -m app.policy_test"

echo "--- 3. the running API"
status=$(curl -s --max-time 20 "$API/mail/decider")
echo "      who decides mail: $(echo "$status" | jq -c '{decider, model, usable, problem, text_model}')"
test_json "GET /mail/decider answers" "$status" '.decider | IN("rules", "learned")'
sample=$(jq -Rs '{raw: .}' backend/app/data/mail_samples/phish_login.eml)
answer=$(curl -s --max-time 120 -X POST -H "Content-Type: application/json" "$API/ingest/email?policy_mode=advisory" -d "$sample")
echo "      sample message: $(echo "$answer" | jq -c '{verdict, rules_verdict, decided_by, verdict_source, learned}')"
test_json "the answer says who decided and keeps the rules' verdict beside it" "$answer" '(.decided_by | IN("rules", "learned")) and .rules_verdict != null'
if [ "$(echo "$status" | jq -r '.decider')" = "learned" ]; then
  if [ "$(echo "$answer" | jq -r '.decided_by')" = "learned" ]; then
    pass "the meta-model decided the sample message (probability $(echo "$answer" | jq -r '.learned.probability'))"
  else
    warn "the setting asks for the meta-model but the rules decided: $(echo "$answer" | jq -r '.learned.fallback // "no reason given"')"
  fi
else
  test_json "with the rules deciding, the verdict is the rules' verdict" "$answer" '.decided_by == "rules" and .verdict == .rules_verdict'
fi
echo "$answer" | grep -qE 'https?://|@' && fail "the answer holds a link or an address" || pass "the answer holds no link or address"
auto=$(curl -s --max-time 20 "$API/ai/advice")
echo "      automatic advice: $(echo "$auto" | jq -c '{automatic, running, max_per_hour, last_sweep}')"
if [ "$(echo "$auto" | jq -r '.running')" = "true" ]; then
  pass "the AI's advice is made automatically for waiting items (AUTO_ADVICE=on)"
  grey=$(curl -s --max-time 60 -X POST -H "Content-Type: application/json" "$API/analyze/audited?mode=baseline_only&policy_mode=advisory" \
    -d "{\"event_id\":\"V29-AUTO\",\"payload\":{\"url\":\"https://paypal-account-check.v29$RANDOM.xyz/signin\",\"domain_age_days\":2}}")
  ref=$(echo "$grey" | jq -r '.export.record_ref')
  echo "      waiting for the background advice on a new grey item (up to 4 minutes) ..."
  made=""
  for second in $(seq 1 48); do
    made=$(curl -s --max-time 10 "$API/advice/$ref")
    [ "$(echo "$made" | jq -r '.asked_by // empty' 2>/dev/null)" = "auto" ] && break
    sleep 5
  done
  if [ "$(echo "$made" | jq -r '.asked_by // empty' 2>/dev/null)" = "auto" ]; then
    echo "      advice: $(echo "$made" | jq -c '{status, verdict, suggested_action, confidence, reason, failures, seconds: (.latency_ms / 1000)}')"
    if [ "$(echo "$made" | jq -r '.status')" = "ok" ]; then
      pass "the new grey item got its advice by itself, with no click"
    else
      warn "the sweep asked the model by itself, but no usable answer came ($(echo "$made" | jq -c '.failures')); it tries again in 30 minutes"
    fi
  else
    warn "no automatic advice within 4 minutes (the model may be busy with older waiting items: $(echo "$auto" | jq -c '.last_sweep'))"
  fi
else
  warn "automatic advice is not running (AUTO_ADVICE is not on; the compose override sets it)"
fi
test_json "the audit chain still verifies" "$(curl -s --max-time 60 "$API/audit/verify")" '.ok == true'

echo "--- 4. the results (guide, part C)"
found=0
for file in "$EVAL"/mailmodel-*.json; do
  [ -f "$file" ] || continue
  found=1
  name=$(basename "$file")
  if grep -qE '://|@|Subject' "$file"; then fail "$name holds message content"; else pass "$name holds numbers and names only"; fi
  test_json "$name: rules and model compared on held-out messages, with a control" "$(cat "$file")" \
    '.test.messages > 0 and (.points | has("review_or_higher")) and .control.gain != null and .gate.decide != null'
  echo "      $name: $(jq -r '"held-out \(.test.messages) messages (\(.test.phishing) phishing), AUC \(.test.auc); review_or_higher: rules recall \(.points.review_or_higher.rules.recall) false alarms \(.points.review_or_higher.rules.false_positive_rate), model recall \(.points.review_or_higher.learned.recall) false alarms \(.points.review_or_higher.learned.false_positive_rate), McNemar p \(.points.review_or_higher.phishing_test.p_value); decide: \(.gate.decide)"' "$file")"
done
[ "$found" = 1 ] || warn "no meta-model trained yet (part C1: python -m app.mailmodel train RUN)"
report="$EVAL/final-report.json"
if [ -f "$report" ] && [ "$(jq -r '.mail_model != null' "$report")" = "true" ]; then
  test_json "final report: question 4 (the meta-model deciding mail) is answered" "$(cat "$report")" '.mail_model.answer != null or .mail_model.model == null'
  echo "      question 4: $(jq -r '.mail_model.answer' "$report")"
  keep=$(jq -r '.mail_model.keep' "$report"); model=$(jq -r '.mail_model.model' "$report")
  decider=$(jq -r '.decider' backend/app/data/mailmodel.json); installed=$(jq -r '.model' backend/app/data/mailmodel.json)
  if { [ "$keep" = "true" ] && [ "$decider" = "learned" ] && [ "$installed" = "$model" ]; } || { [ "$keep" = "false" ] && [ "$decider" = "rules" ]; }; then
    pass "mailmodel.json matches answer 4 ($decider${installed:+ $installed})"
  elif [ "$keep" = "null" ]; then
    warn "answer 4 not decided yet; mailmodel.json stays $decider"
  else
    fail "mailmodel.json says $decider but answer 4 is '$(jq -r '.mail_model.answer' "$report")' (part C2: python -m app.finalreport --apply)"
  fi
else
  warn "the final report has no question 4 yet (part C2: python -m app.finalreport --apply)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
