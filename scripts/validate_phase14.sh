#!/usr/bin/env bash
# Validates Phase 14: the dataset builder, the statistics and the experiment runner.
# Everything runs inside the API container with the downloaded feeds switched off, so the numbers are the same on every machine.
# No model is called (the AI path is tested with a stand-in answer). Run it from the repository root.

PY="${PY:-docker compose exec -T -e INTEL_ENABLED=false api python -m}"
DS_CMD="${DS_CMD:-$PY app.dataset}"
EXP_CMD="${EXP_CMD:-$PY app.experiment}"
STATS_CMD="${STATS_CMD:-$PY app.stats_test}"
UNIT_CMD="${UNIT_CMD:-$PY app.experiment_test}"
EVAL_CMD="${EVAL_CMD:-$PY app.security_eval run}"
OLD_EVAL_CMD="${OLD_EVAL_CMD:-$PY app.evaluate app/data/eval/sample_events.jsonl --static}"
HASH_CMD="${HASH_CMD:-docker compose exec -T api sha256sum}"
CLEAN_CMD="${CLEAN_CMD:-docker compose exec -T api sh -c 'rm -rf app/data/eval/runs/validate14* app/data/eval/datasets/validate14*'}"
CSV_CMD="${CSV_CMD:-docker compose exec -T api sh -c 'cat > /tmp/v14.csv'}"
CSV_PATH="${CSV_PATH:-/tmp/v14.csv}"
DATA_PREFIX="${DATA_PREFIX:-app/data/eval}"
LOGS_CMD="${LOGS_CMD:-docker compose logs --since 10m api}"
API="http://localhost:8000"

passed=0
failed=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

# has <description> <text> <fixed text that must be in it>
has() {
  if grep -qF -- "$3" <<< "$2"; then pass "$1"; else fail "$1 (missing: $3)"; fi
}

# show <run> <operating point>: the stored run as JSON, no bootstrap (fast and repeatable)
show() { eval "$EXP_CMD show $1 --point $2 --json --reps 0" 2>/dev/null; }
# run_config <config>: run the config on the test part of the dataset
run_config() { eval "$EXP_CMD run validate14 $1 --reps 0" > /dev/null 2>&1; }
hash_of() { eval "$HASH_CMD $DATA_PREFIX/datasets/$1.jsonl" 2>/dev/null | cut -d' ' -f1; }

eval "$CLEAN_CMD" > /dev/null 2>&1

echo "--- the tests"
last=$(eval "$STATS_CMD" 2>/dev/null | tail -1)
[ "$last" = "Passed: 41   Failed: 0" ] && pass "Statistics tests: 41 checks against textbook values" || fail "Statistics tests (got: $last)"
last=$(eval "$UNIT_CMD" 2>/dev/null | tail -1)
[ "$last" = "Passed: 107   Failed: 0" ] && pass "Dataset and experiment tests: 107 checks" || fail "Dataset and experiment tests (got: $last)"

echo "--- building a dataset"
out=$(eval "$DS_CMD synth validate14 --n 400 --seed 1" 2>&1)
has "The synthetic dataset has 400 events" "$out" "Dataset validate14: 400 events"
has "It is balanced: 200 phishing, 200 benign" "$out" "labels: {'benign': 200, 'phishing': 200}"
has "The split is 122 test events (55 phishing, 67 benign) and 278 train events" "$out" "splits: {'test/benign': 67, 'test/phishing': 55, 'train/benign': 133, 'train/phishing': 145}"
has "No domain is in both the train and the test part" "$out" "domains that appear in both splits: 0 (must be 0)"
has "The data is clearly marked as synthetic" "$out" "WARNING: SYNTHETIC data"
eval "$DS_CMD synth validate14b --n 400 --seed 1" > /dev/null 2>&1
eval "$DS_CMD synth validate14c --n 400 --seed 2" > /dev/null 2>&1
a=$(hash_of validate14); b=$(hash_of validate14b); c=$(hash_of validate14c)
if [ -n "$a" ] && [ "$a" = "$b" ]; then pass "The same seed builds the identical file"; else fail "The same seed builds the identical file"; fi
if [ -n "$c" ] && [ "$a" != "$c" ]; then pass "Another seed builds a different file"; else fail "Another seed builds a different file"; fi

printf 'URL,Label,Age\nhttps://good-one.example/a,good,4000\nhttps://good-two.example/b,good,5000\nhttps://bad-one.example/login,bad,3\nhttps://bad-two.example/verify,bad,\nhttps://bad-two.example/verify,bad,\nhttps://odd.example/x,maybe,\n' | eval "$CSV_CMD"
out=$(eval "$DS_CMD inspect $CSV_PATH" 2>&1)
has "Inspect shows the columns" "$out" "Columns: ['URL', 'Label', 'Age']"
has "Inspect points at the label column and its words" "$out" "column 'Label' has only these values: {'good': 2, 'bad': 3, 'maybe': 1}"
SPEC="csv:$CSV_PATH?url=URL&label=Label&phish=bad&benign=good&age=Age"
out=$(eval "$DS_CMD build validate14csv --source '$SPEC'" 2>&1)
has "A CSV source is read: 5 usable rows, the unknown label skipped" "$out" "read 5 rows from csv:$CSV_PATH (skipped: {\"unknown label 'maybe'\": 1})"
has "The duplicate row is removed, leaving 4 events (2 phishing, 2 benign)" "$out" "duplicates removed: 1"
has "The domain age column is kept for 3 of the 4 events" "$out" "events with a domain age: 3 of 4"
out=$(eval "$DS_CMD build bad --source 'csv:$CSV_PATH?url=Nope&label=Label'" 2>&1)
has "A wrong column name ends with a clear message" "$out" "column 'Nope' not found"

echo "--- running the rules on the test part (feeds off, 122 events: 55 phishing, 67 benign)"
for config in static no_correlation no_age drop_url_analyzer drop_typosquatting drop_reputation policy_advisory policy_semi_auto policy_auto; do run_config "$config"; done
s=$(show validate14.static.test blocked)
test_json "Static rules, blocked: 21 of 55 phishing quarantined, 0 of 67 benign, 34 missed" "$s" '.metrics | [.tp, .fp, .tn, .fn] == [21, 0, 67, 34]'
test_json "Static rules, blocked: recall 38.2 %, false positive rate 0 % with an upper limit of 5.4 %" "$s" '.metrics | .recall == 0.3818 and .false_positive_rate == 0 and .false_positive_rate_ci[1] == 0.0542'
test_json "The ranking quality of the risk score: AUC 0.9167, average precision 0.8972" "$s" '.metrics.auc == 0.9167 and .metrics.average_precision == 0.8972'
test_json "Calibration: Brier 0.1659, ECE 0.1849" "$s" '.metrics.brier == 0.1659 and .metrics.ece == 0.1849'
test_json "The recipes are reported: compromised sites and shortener phishing are never found by a link-only analysis" "$s" '.metrics.slices | .["phishing/compromised_site"].flagged == 0 and .["phishing/shortener"].flagged == 0 and .["phishing/brand_hyphen"].flagged_rate == 1'
f=$(show validate14.static.test flagged)
test_json "A looser operating point finds more: flagged 27 of 55, still 0 false alarms" "$f" '.metrics | [.tp, .fp, .fn] == [27, 0, 28]'
a=$(show validate14.static.test any)
test_json "The loosest point (any alert) finds at least as many" "$a" '.metrics.tp >= 27 and .metrics.fp >= 0'
test_json "The reference run holds no AI call" "$s" '.metrics.cost.ai_calls == 0 and .stub_ai == false'

echo "--- ablations (what each part contributes, blocked point)"
test_json "Without the correlation rules only 3 of 55 are quarantined (21 before)" "$(show validate14.no_correlation.test blocked)" '.metrics | .tp == 3 and .fp == 0'
test_json "Without the domain age only 9 of 55 are quarantined" "$(show validate14.no_age.test blocked)" '.metrics.tp == 9'
test_json "Without the typosquatting module none are quarantined" "$(show validate14.drop_typosquatting.test blocked)" '.metrics.tp == 0'
test_json "Without the URL analyzer the ranking collapses: AUC 0.7039" "$(show validate14.drop_url_analyzer.test blocked)" '.metrics.auc == 0.7039'
test_json "Without the reputation module nothing changes here, because the feeds are off" "$(show validate14.drop_reputation.test blocked)" '.metrics | [.tp, .fp, .auc] == [21, 0, 0.9167]'
out=$(eval "$EXP_CMD compare validate14.static.test validate14.no_age.test --json --reps 300" 2>/dev/null)
test_json "Static against no-age: the 12 quarantines lost are all phishing, p = 0.000488 (McNemar), none gained" "$out" '.mcnemar_phishing | [.b, .c, .p_value] == [12, 0, 0.000488]'
test_json "The recall difference is 21.8 points and its 95 % interval stays above zero" "$out" '.recall_difference.value == 0.2182 and .recall_difference.ci[0] > 0'
test_json "No benign event differs between the two" "$out" '.mcnemar_benign | [.b, .c, .p_value] == [0, 0, 1]'

echo "--- policy modes and human workload"
test_json "Advisory: 21 detections wait for approval, 27 events in the human queue" "$(show validate14.policy_advisory.test blocked)" '.metrics.workload | .detections_waiting_for_approval == 21 and .events_in_human_queue == 27'
test_json "Semi-auto: nothing waits, 6 events in the human queue" "$(show validate14.policy_semi_auto.test blocked)" '.metrics.workload | .detections_waiting_for_approval == 0 and .events_in_human_queue == 6'
test_json "Auto gives the same as semi-auto here (no BLOCK recommendation occurs without a blocklist hit)" "$(show validate14.policy_auto.test blocked)" '.metrics.workload | .detections_waiting_for_approval == 0 and .events_in_human_queue == 6'
test_json "The policy does not change what is detected, only who acts" "$(show validate14.policy_advisory.test blocked)" '.metrics | [.tp, .fp] == [21, 0]'
test_json "Without the correlation rules the queue is four times as long (24 events instead of 6)" "$(show validate14.no_correlation.test flagged)" '.metrics.workload.events_in_human_queue == 24'

echo "--- the AI path with a stand-in answer"
out=$(eval "$EXP_CMD run validate14 adaptive --stub-ai --limit 20 --repeat 2 --reps 0" 2>&1)
has "A stand-in run says so loudly" "$out" "STAND-IN AI"
has "A stand-in run says the data is synthetic" "$out" "SYNTHETIC dataset"
has "20 events twice are stored: 40 predictions" "$out" "Saved 40 predictions (20 events x 2)"
t=$(show validate14.adaptive.test.n20.stub blocked)
test_json "Two repeats are reported with a spread, and the router called the AI for 4 of the 20" "$t" '.repeats == 2 and .repeat_summary.ai_calls.mean == 4 and .metrics.cost.ai_calls == 4 and .stub_ai == true'
out=$(eval "$EXP_CMD run validate14 adaptive --split all --reps 0" 2>&1)
has "A model run on all 400 events without a sample is refused (a CPU model needs --limit)" "$out" "--limit"
out=$(eval "$EXP_CMD run validate14 nonsense" 2>&1)
has "An unknown config ends with a clear message" "$out" "unknown config"
out=$(eval "$EXP_CMD runs" 2>&1)
has "The stored runs are listed and the synthetic ones marked" "$out" "[synthetic]"

echo "--- nothing else changed"
out=$(eval "$OLD_EVAL_CMD" 2>&1)
has "The Phase 6 evaluation tool still works on its sample" "$out" "Events: 16"
last=$(eval "$EVAL_CMD" 2>/dev/null | tail -1)
[ "$last" = "Passed: 127   Failed: 0" ] && pass "Attack suites unchanged: 127 checks" || fail "Attack suites (got: $last)"
test_json "The API reports version 0.13.0 or later" "$(curl -s --max-time 15 "$API/openapi.json")" '(.info.version | split(".") | .[1] | tonumber) >= 13'
logs=$(eval "$LOGS_CMD" 2>&1)
errors=$(grep -c "Traceback\|500 Internal Server Error" <<< "$logs")
[ "$errors" = "0" ] && pass "No server error and no traceback in the recent API log" || fail "$errors server error(s) in the recent API log"

eval "$CLEAN_CMD" > /dev/null 2>&1

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
