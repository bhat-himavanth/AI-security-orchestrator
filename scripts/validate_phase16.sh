#!/usr/bin/env bash
# Validates Phase 16: the learned aggregator. Builds a small synthetic dataset, trains a model on its train split, judges it on the
# test split next to the hand-set rules, runs the label-shuffle control, and checks the advisory endpoint /analyze/learned.
# The synthetic data only proves the tooling; these checks say nothing about how good the model is on real phishing.
# Run it from the repository root.

API="http://localhost:8000"
AGG_CMD="${AGG_CMD:-docker compose exec -T api python -m app.aggregator}"
DATA_CMD="${DATA_CMD:-docker compose exec -T api python -m app.dataset}"
EXP_CMD="${EXP_CMD:-docker compose exec -T api python -m app.experiment}"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.aggregator_test}"
MODEL_CMD="${MODEL_CMD:-docker compose exec -T api cat app/data/eval/models/validate16.logistic.json}"
DATASET_CMD="${DATASET_CMD:-docker compose exec -T api cat app/data/eval/datasets/validate16.jsonl}"
LOGS_CMD="${LOGS_CMD:-docker compose logs --since 10m api}"

passed=0
failed=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

# test_text <description> <text> <extended regex that must match>
test_text() {
  if echo "$2" | grep -Eq "$3"; then pass "$1"; else fail "$1"; fi
}

J="Content-Type: application/json"
learned() { curl -s --max-time 30 -X POST "$API/analyze/learned$1" -H "$J" -d "$2"; }
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 30 -X POST "$API/analyze/learned$1" -H "$J" -d "$2"; }

echo "--- what runs"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.16.0 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber)) >= 16'
test_json "The API offers POST /analyze/learned" "$spec" '.paths | has("/analyze/learned")'

echo "--- the dataset and the features"
out=$($DATA_CMD synth validate16 --n 600 --seed 5 2>&1)
test_text "A synthetic dataset of 600 events was built and is marked synthetic" "$out" "WARNING: SYNTHETIC|600 events"
test_text "No registered domain is in both splits" "$out" "appear in both splits: 0 \(must be 0\)"
feat=$($AGG_CMD features 2>&1)
test_text "The model uses 34 features" "$feat" "^34 features"
test_json "The reputation module is not among the features" "$(echo "$feat" | jq -R -s .)" 'contains("rep.") | not'

echo "--- training"
train=$($AGG_CMD train validate16 2>&1)
test_text "A model was trained and saved" "$train" "Saved validate16.logistic.json"
test_text "The output warns that the data is synthetic" "$train" "trained on SYNTHETIC data"
auc=$(echo "$train" | sed -n 's/.*out-of-fold AUC \([0-9.]*\).*/\1/p' | head -1)
test_json "The out-of-fold AUC is above 0.9" "{\"auc\": ${auc:-0}}" '.auc > 0.9'
model=$($MODEL_CMD 2>/dev/null)
dataset=$($DATASET_CMD 2>/dev/null)
train_rows=$(echo "$dataset" | jq -s '[.[] | select(.split == "train")] | length')
test_json "The model has one weight per feature plus an intercept" "$model" '(.weights | length) == ((.features | length) + 1)'
test_json "The model was trained on exactly the train events" "$model" ".training.rows == $train_rows and .training.split == \"train\""
test_json "The thresholds rise from ALERT to REVIEW to QUARANTINE" "$model" '.thresholds.ALERT <= .thresholds.REVIEW and .thresholds.REVIEW <= .thresholds.QUARANTINE'
test_json "The model file holds no URL" "$model" 'tostring | contains("://") | not'
test_json "The model records its dataset digest and that feeds were off" "$model" '(.training.dataset_sha256 | length) == 16 and .static == true and .training.labels_shuffled == false'
shown=$($AGG_CMD show validate16.logistic 2>&1)
test_text "The model can be shown again" "$shown" "Model validate16.logistic: [0-9]+ training events"
test_text "The models list includes it" "$($AGG_CMD models 2>&1)" "validate16.logistic"

echo "--- judging on the test split, next to the rules"
ev=$($AGG_CMD evaluate validate16.logistic validate16 --run validate16 2>&1)
test_text "Three runs were saved" "$ev" "three runs"
rep=$($EXP_CMD report validate16.rules validate16.rules_tuned validate16.learned --json --reps 100 2>&1)
test_json "All runs hold only test events, and the same number" "$rep" "(.[0].metrics.events == .[1].metrics.events) and (.[1].metrics.events == .[2].metrics.events) and (.[0].metrics.events == $(echo "$dataset" | jq -s '[.[] | select(.split == "test")] | length'))"
test_json "The runs are labelled: rules, tuned rules, learned" "$rep" '.[2].config == "learned:validate16.logistic" and .[1].config == "rules_tuned" and .[0].config == "baseline_only"'
test_json "The tuned rules use the same score as the hand-set rules (same AUC)" "$rep" '.[0].metrics.auc == .[1].metrics.auc'
test_json "The learned score ranks the test events at least as well as the rules (AUC)" "$rep" '.[2].metrics.auc >= (.[0].metrics.auc - 0.01)'
test_json "The learned run never calls the model" "$rep" '.[2].metrics.cost.ai_calls == 0'
cmp=$($EXP_CMD compare validate16.rules_tuned validate16.learned --json --reps 100 2>&1)
test_json "The tuned rules and the learned model can be compared on the same events" "$cmp" '.events > 0 and .only_in_first == 0 and .only_in_second == 0'
refused=$($AGG_CMD evaluate validate16.logistic validate16 --split train 2>&1); code=$?
test_text "The training split is refused without the flag" "$refused" "only the test split"
test_json "The refusal is an error exit" "{\"code\": $code}" '.code != 0'
test_text "Another dataset needs --other" "$($AGG_CMD evaluate validate16.logistic no-such 2>&1)" "was trained on 'validate16'"

echo "--- the control"
ctl=$($AGG_CMD control validate16 2>&1)
mean=$(echo "$ctl" | sed -n 's/.*mean out-of-fold AUC \([0-9.]*\).*/\1/p' | head -1)
test_json "With shuffled labels the mean out-of-fold AUC is near 0.5" "{\"mean\": ${mean:-0}}" '.mean > 0.4 and .mean < 0.6'
test_text "The control says what the test AUCs mean" "$ctl" "random direction"

echo "--- the advisory endpoint"
head_before=$(curl -s --max-time 15 "$API/audit/verify" | jq -r '.head.seq')
bad='{"event_id":"v16-bad","payload":{"url":"http://secure-paypal-login.xyz/verify/account","domain_age_days":2}}'
good='{"event_id":"v16-good","payload":{"url":"https://www.wikipedia.org/","domain_age_days":8000}}'
a=$(learned "?model=validate16.logistic" "$bad")
b=$(learned "?model=validate16.logistic" "$good")
test_json "A phishing link is QUARANTINE by the learned aggregator" "$a" '.learned.action == "QUARANTINE" and .learned.probability > 0.9'
test_json "An established site is ALLOW and scores low" "$b" '.learned.action == "ALLOW" and .learned.probability < 0.1'
test_json "The answer shows the rule decision next to it" "$a" '.rules.action != null and (.rules.risk | type) == "number" and (.agree | type) == "boolean"'
test_json "The answer explains with feature names and pushes" "$a" '(.learned.top_features | length) >= 1 and (.learned.top_features | length) <= 5 and all(.learned.top_features[]; has("feature") and has("push"))'
test_json "The answer holds no URL or host" "$(jq -s . <<< "$a$b")" 'tostring | (contains("paypal") or contains("wikipedia") or contains("://")) | not'
test_json "The answer says it is advisory" "$a" '.note | contains("decides nothing")'
test_json "The audit log was not written to" "{\"before\": $head_before, \"after\": $(curl -s --max-time 15 "$API/audit/verify" | jq -r '.head.seq')}" '.before == .after'
test_text "An unknown model gives 404" "$(status '?model=no-such-model' "$bad")" "^404$"
test_text "A model name with a path gives 422" "$(status '?model=../../x' "$bad")" "^422$"
test_text "No model and no default gives 422" "$(status '' "$bad")" "^422$"
test_text "A malformed event gives 422" "$(status '?model=validate16.logistic' '{"event_id":"bad id!","payload":{}}')" "^422$"

echo "--- offline suites and the server"
last=$($UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 111   Failed: 0" ] && pass "Aggregator unit tests: 111 checks" || fail "Aggregator unit tests (got: $last)"
if $LOGS_CMD 2>/dev/null | grep -Eq "Traceback|Internal Server Error"; then fail "Server errors in the recent API log"; else pass "No server error and no traceback in the recent API log"; fi

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
