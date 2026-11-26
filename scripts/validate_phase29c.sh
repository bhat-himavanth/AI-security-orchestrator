#!/usr/bin/env bash
# Validates Phase 29c: the meta-model's second design judged on a third run (mailthird), and question 5 (may the local
# LLM settle grey mail?) with its live use in /ingest/email.
# Run from the repository root after 'docker compose up -d --build api' and after the runs of the guide (part C).

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
EVAL="${EVAL:-backend/app/data/eval}"
THIRD="${THIRD:-mailthird}"
TRAINED="${TRAINED:-mailfinal+mailfresh}"
LABEL="${TRAINED//+/-and-}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}

echo "--- 1. the files and the design written before the run"
for file in backend/app/mailllm.py backend/app/phase29c_test.py backend/app/data/llmsettle.json; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
test_json "mailmodel.json: two features left out, the model decides REVIEW and above, thresholds after the limits" "$(cat backend/app/data/mailmodel.json)" \
  '.features_drop == ["link.count", "text.unscored"] and .decide_from == "REVIEW" and .threshold_matching == "after_limits"'
test_json "the rule for question 4 is the one of Phase 29" "$(cat backend/app/data/mailmodel.json)" \
  '.gate == {"points": ["alert_or_higher", "review_or_higher"], "max_false_alarm_rise": 0.005, "significance": 0.05, "control_max_log_loss_gain": 0.02, "min_test_phishing": 30}'
test_json "llmsettle.json: the rule for question 5 as written before the run" "$(cat backend/app/data/llmsettle.json)" \
  '.gate == {"min_settled_share": 0.25, "max_lowered": 0, "min_benign_cases": 5}'
grep -qx "app/data/eval/raw/" backend/.dockerignore && pass "the raw mail and datasets stay out of the image" || fail "backend/.dockerignore does not leave out app/data/eval/raw/"
$RUN python -c "import app.mailllm" 2>/dev/null && pass "the running image holds the Phase 29c code" || fail "the image has the old code (docker compose up -d --build api)"

echo "--- 2. offline suites (in the container)"
suite "Phase 29c tests" "Passed: 45   Failed: 0" "$RUN python -m app.phase29c_test"
suite "Phase 29b tests unchanged" "Passed: 26   Failed: 0" "$RUN python -m app.crosssource_test"
suite "Phase 29 tests unchanged" "Passed: 58   Failed: 0" "$RUN python -m app.mailmodel_test"
suite "Final report tests unchanged" "Passed: 40   Failed: 0" "$RUN python -m app.finalreport_test"
suite "Automatic advice tests unchanged" "Passed: 25   Failed: 0" "$RUN python -m app.autoadvice_test"
suite "Phase 28c tests unchanged" "Passed: 74   Failed: 0" "$RUN python -m app.advice_test"

echo "--- 3. the third run and question 4"
runs=$($RUN python -m app.finaleval runs 2>/dev/null)
echo "$runs" | sed 's/^/      /'
line=$(echo "$runs" | grep "^$THIRD ")
if [ -z "$line" ]; then fail "no run $THIRD (part C1)"; else
  echo "$line" | grep -q "feeds off  model real2.text" && pass "$THIRD was collected like mailfinal and mailfresh (feeds off, real2.text)" || fail "$THIRD: $line"
fi
file="$EVAL/mailmodel-meta-$LABEL-on-$THIRD.json"
if [ ! -f "$file" ]; then fail "no result $file (part C2)"; else
  result=$(cat "$file")
  if grep -qE '://|@|Subject' "$file"; then fail "the result holds message content"; else pass "the result holds numbers and names only"; fi
  test_json "trained on $TRAINED, judged on $THIRD, with the design written before the run" "$result" \
    ".run == \"$TRAINED\" and .test_run == \"$THIRD\" and .threshold_matching == \"after_limits\""
  model_file="$EVAL/models/meta-$LABEL-on-$THIRD.json"
  [ -f "$model_file" ] && test_json "the model left out the two features and decides REVIEW and above" "$(cat "$model_file")" \
    '.dropped == ["link.count", "text.unscored"] and .decide_from == "REVIEW"'
  echo "      held out: $(echo "$result" | jq -r '"\(.test.messages) messages (\(.test.phishing) phishing, \(.test.benign) benign), \(.test.shared_with_training_left_out) shared with the training runs left out, AUC \(.test.auc)"')"
  echo "$result" | jq -r '.points | to_entries[] | "      \(.key): rules recall \(.value.rules.recall) false alarms \(.value.rules.false_positive_rate) | model recall \(.value.learned.recall) false alarms \(.value.learned.false_positive_rate) | McNemar phishing p \(.value.phishing_test.p_value)"'
  echo "$result" | jq -r '.by_source | to_entries[] | "      \(.key) (\(.value.label), \(.value.messages)): alert rules \(.value.alert_or_higher.rules) model \(.value.alert_or_higher.learned); review rules \(.value.review_or_higher.rules) model \(.value.review_or_higher.learned)"'
  echo "      may it decide mail? $(echo "$result" | jq -r '.gate.decide'): $(echo "$result" | jq -r '.gate.why')"
fi

echo "--- 4. question 5: may the LLM settle grey mail?"
settle=$(ls -t "$EVAL"/mailllm-*"$THIRD"*.json 2>/dev/null | head -1)   # the third run alone, or all three runs joined (the fallback in llmsettle.json)
if [ -z "$settle" ]; then fail "no check on $THIRD (part C3: python -m app.mailllm $THIRD)"; else
  echo "      check: $(jq -r .run "$settle")"
  if grep -qE '://|@|Subject' "$settle"; then fail "the check holds message content"; else pass "the check holds labels, actions and times only"; fi
  test_json "every asked message answered or recorded as no usable answer" "$(cat "$settle")" '.summary.cases > 0 and .summary.seconds.mean != null'
  echo "      $(jq -r '.summary | "\(.cases) grey messages asked: benign settled \(.benign.settled) of \(.benign_cases), phishing let through \(.phishing.lowered) of \(.phishing_cases), no usable answer \(.fallbacks), mean \(.seconds.mean) s"' "$settle")"
  echo "      may the LLM settle grey mail? $(jq -r '.gate.settle' "$settle"): $(jq -r '.gate.why' "$settle")"
fi

echo "--- 5. the final report and the settings"
report="$EVAL/final-report.json"
if [ -f "$report" ]; then
  test_json "question 4 reads the third run" "$(cat "$report")" ".mail_model.test_run == \"$THIRD\""
  test_json "question 5 reads a check that holds the third run" "$(cat "$report")" "(.llm_settle.run // \"\" | split(\"+\") | index(\"$THIRD\")) != null"
  keep=$(jq -r '.mail_model.keep' "$report"); model=$(jq -r '.mail_model.model' "$report")
  decider=$(jq -r '.decider' backend/app/data/mailmodel.json); installed=$(jq -r '.model' backend/app/data/mailmodel.json)
  if { [ "$keep" = "true" ] && [ "$decider" = "learned" ] && [ "$installed" = "$model" ]; } || { [ "$keep" = "false" ] && [ "$decider" = "rules" ]; }; then
    pass "mailmodel.json matches answer 4 ($decider${installed:+ $installed})"
  else fail "mailmodel.json says $decider but answer 4 is '$(jq -r '.mail_model.answer' "$report")' (part C4: finalreport --apply)"; fi
  settles=$(jq -r '.llm_settle.keep' "$report"); flag=$(jq -r '.llm_may_settle' backend/app/data/llmsettle.json)
  if [ "$settles" = "null" ] || [ "$settles" = "$flag" ]; then pass "llmsettle.json matches answer 5 (llm_may_settle $flag)"
  else fail "llmsettle.json says $flag but answer 5 is $settles (part C4: finalreport --apply)"; fi
  echo "      question 4: $(jq -r '.mail_model.answer' "$report")"
  echo "      question 5: $(jq -r '.llm_settle.answer // ("not decided: " + .llm_settle.why)' "$report")"
else fail "no final report (part C4: finalreport --apply)"; fi

echo "--- 6. the running API"
status=$(curl -s --max-time 20 "$API/mail/decider")
echo "      who decides mail: $(echo "$status" | jq -c '{decider, model, usable, text_model}')"
sample=$(jq -Rs '{raw: .}' backend/app/data/mail_samples/auth_fail.eml)
answer=$(curl -s --max-time 180 -X POST -H "Content-Type: application/json" "$API/ingest/email?policy_mode=advisory" -d "$sample")
echo "      sample message: $(echo "$answer" | jq -c '{verdict, rules_verdict, decided_by, verdict_source, llm: (.llm | if . then {settled, verdict, suggested_action, seconds} else null end)}')"
if [ "$(jq -r '.llm_may_settle' backend/app/data/llmsettle.json)" = "true" ]; then
  test_json "with question 5 passed, a REVIEW message is put to the LLM" "$answer" '.llm != null or .verdict != "REVIEW"'
else
  test_json "with question 5 not passed, the LLM is not asked to settle mail" "$answer" '.llm == null'
fi
if [ "$decider" = "learned" ]; then
  test_json "the meta-model decides live, with the matching text model" "$status" '.usable == true and .text_model.matches == true'
fi
test_json "the audit chain still verifies" "$(curl -s --max-time 60 "$API/audit/verify")" '.ok == true'

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
