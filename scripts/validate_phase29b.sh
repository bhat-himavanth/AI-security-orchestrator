#!/usr/bin/env bash
# Validates Phase 29b: thresholds matched after the rules' limits, and the cross-source test of the mail meta-model
# (trained on mailfinal, judged on mailfresh: later phishing, another phishing source, a second account, SpamAssassin).
# Run from the repository root after 'docker compose up -d --build api' and after the runs of the guide (part C).

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
EVAL="${EVAL:-backend/app/data/eval}"
FRESH="${FRESH:-mailfresh}"
TRAINED="${TRAINED:-mailfinal}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}

echo "--- 1. the files and the setting written before the run"
for file in backend/app/crosssource_test.py backend/app/mailmodel.py backend/app/data/mailmodel.json; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
test_json "mailmodel.json matches thresholds after the limits and names the robustness check" "$(cat backend/app/data/mailmodel.json)" \
  '.threshold_matching == "after_limits" and .robustness_drop == ["link.count", "text.unscored"]'
test_json "the rule for question 4 is unchanged from Phase 29" "$(cat backend/app/data/mailmodel.json)" \
  '.gate == {"points": ["alert_or_higher", "review_or_higher"], "max_false_alarm_rise": 0.005, "significance": 0.05, "control_max_log_loss_gain": 0.02, "min_test_phishing": 30}'
$RUN python -c "from app.mailmodel import matched_after_limits" 2>/dev/null && pass "the running image holds the Phase 29b code" || fail "the image has the old code (docker compose up -d --build api)"

echo "--- 2. offline suites (in the container)"
suite "Phase 29b tests" "Passed: 26   Failed: 0" "$RUN python -m app.crosssource_test"
suite "Phase 29 tests unchanged" "Passed: 58   Failed: 0" "$RUN python -m app.mailmodel_test"
suite "Final report tests unchanged" "Passed: 40   Failed: 0" "$RUN python -m app.finalreport_test"
suite "Automatic advice tests unchanged" "Passed: 25   Failed: 0" "$RUN python -m app.autoadvice_test"

echo "--- 3. the fresh run and the cross-source result (guide, part C)"
runs=$($RUN python -m app.finaleval runs 2>/dev/null)
echo "$runs" | sed 's/^/      /'
fresh_line=$(echo "$runs" | grep "^$FRESH ")
trained_line=$(echo "$runs" | grep "^$TRAINED ")
if [ -z "$fresh_line" ]; then
  fail "no run $FRESH (part C1: finaleval collect $FRESH ...)"
else
  [ "$(echo "$fresh_line" | awk '{print $NF}')" = "$(echo "$trained_line" | awk '{print $NF}')" ] \
    && pass "$FRESH was collected with the text model of $TRAINED" || fail "$FRESH and $TRAINED name different text models"
  echo "$fresh_line" | grep -q "feeds off" && pass "$FRESH was collected with feeds off, like $TRAINED" || fail "$FRESH was not collected with feeds off"
fi
file="$EVAL/mailmodel-meta-$TRAINED-on-$FRESH.json"
if [ ! -f "$file" ]; then
  fail "no cross-source result $file (part C2: mailmodel train $TRAINED --test-run $FRESH)"
else
  if grep -qE '://|@|Subject' "$file"; then fail "the result holds message content"; else pass "the result holds numbers and names only"; fi
  result=$(cat "$file")
  test_json "trained on $TRAINED, judged on $FRESH after the limits, shared messages left out" "$result" \
    ".run == \"$TRAINED\" and .test_run == \"$FRESH\" and .threshold_matching == \"after_limits\" and (.test.shared_with_training_left_out | type) == \"number\""
  test_json "results by source: at least two phishing and two benign sources" "$result" \
    '([.by_source[] | select(.label == "phishing")] | length) >= 2 and ([.by_source[] | select(.label == "benign")] | length) >= 2'
  test_json "the robustness model and the control were computed" "$result" '.robustness.without == ["link.count", "text.unscored"] and .control.gain != null'
  echo "      held out: $(echo "$result" | jq -r '"\(.test.messages) messages (\(.test.phishing) phishing, \(.test.benign) benign), \(.test.shared_with_training_left_out) shared with the training run left out, AUC \(.test.auc)"')"
  echo "$result" | jq -r '.points | to_entries[] | "      \(.key): rules recall \(.value.rules.recall) false alarms \(.value.rules.false_positive_rate) | model recall \(.value.learned.recall) false alarms \(.value.learned.false_positive_rate) | McNemar phishing p \(.value.phishing_test.p_value), benign p \(.value.benign_test.p_value)"'
  echo "$result" | jq -r '.by_source | to_entries[] | "      \(.key) (\(.value.label), \(.value.messages)): review_or_higher rules \(.value.review_or_higher.rules) model \(.value.review_or_higher.learned)"'
  echo "      robustness: $(echo "$result" | jq -c '.robustness.points.review_or_higher')"
  echo "      may it decide mail? $(echo "$result" | jq -r '.gate.decide'): $(echo "$result" | jq -r '.gate.why')"
fi

echo "--- 4. question 4 and the setting"
report="$EVAL/final-report.json"
if [ -f "$report" ] && [ "$(jq -r '.mail_model.test_run' "$report")" = "$FRESH" ]; then
  pass "final report: question 4 reads the cross-source result"
  keep=$(jq -r '.mail_model.keep' "$report"); model=$(jq -r '.mail_model.model' "$report")
  decider=$(jq -r '.decider' backend/app/data/mailmodel.json); installed=$(jq -r '.model' backend/app/data/mailmodel.json)
  if { [ "$keep" = "true" ] && [ "$decider" = "learned" ] && [ "$installed" = "$model" ]; } || { [ "$keep" = "false" ] && [ "$decider" = "rules" ]; }; then
    pass "mailmodel.json matches answer 4 ($decider${installed:+ $installed})"
  else
    fail "mailmodel.json says $decider but answer 4 is '$(jq -r '.mail_model.answer' "$report")' (part C3: finalreport --apply)"
  fi
  status=$(curl -s --max-time 20 "$API/mail/decider")
  echo "      who decides mail: $(echo "$status" | jq -c '{decider, model, usable, text_model}')"
  if [ "$decider" = "learned" ]; then
    test_json "the model is usable live with the matching text model" "$status" '.usable == true and .text_model.matches == true'
    sample=$(jq -Rs '{raw: .}' backend/app/data/mail_samples/phish_login.eml)
    answer=$(curl -s --max-time 120 -X POST -H "Content-Type: application/json" "$API/ingest/email?policy_mode=advisory" -d "$sample")
    echo "      sample message: $(echo "$answer" | jq -c '{verdict, rules_verdict, decided_by, learned}')"
    test_json "a live message is decided by the meta-model, with the rules' verdict beside it" "$answer" '.decided_by == "learned" and .rules_verdict != null'
  else
    test_json "the rules decide mail live" "$status" '.decider == "rules"'
  fi
else
  fail "the final report does not read the cross-source result yet (part C3: finalreport --apply)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
