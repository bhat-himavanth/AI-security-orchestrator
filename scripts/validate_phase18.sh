#!/usr/bin/env bash
# Validates Phase 18: the message-text classifier. Checks the layer while it is off, an invented corpus, training and judging a model,
# the named-model endpoint, the layer inside mail ingestion (verdicts, privacy, audit, ATT&CK) and the offline unit suites.
# The corpus used here is INVENTED: it proves the code works and says nothing about real phishing (the guide, Part G, uses real corpora).
# If no live text model is installed, the script installs a demo model under the live name for a few seconds and removes it at the end.
# Run this from the repository root, after restarting the API.

API="http://localhost:8000"
SAMPLES="${SAMPLES:-backend/app/data/mail_samples}"
TEXT_CMD="${TEXT_CMD:-docker compose exec -T api python -m app.textclf}"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.textclf_test}"
ATTACK_UNIT_CMD="${ATTACK_UNIT_CMD:-docker compose exec -T api python -m app.attack_test}"
MAIL_UNIT_CMD="${MAIL_UNIT_CMD:-docker compose exec -T api python -m app.mailsignals_test}"
LIVE_RM_CMD="${LIVE_RM_CMD:-docker compose exec -T api rm -f}"
MODELS_DIR="${MODELS_DIR:-app/data/eval/textmodels}"
LOGS_CMD="${LOGS_CMD:-docker compose logs --since 10m api}"
MARKER="ZZ-TEXT-9317"

passed=0
failed=0
warned=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

# test_text <description> <text> <extended regex that must match>
test_text() {
  if echo "$2" | grep -Eq "$3"; then pass "$1"; else fail "$1"; fi
}

# test_absent <description> <text> <fixed string that must NOT occur>
test_absent() {
  if echo "$2" | grep -qF -- "$3"; then fail "$1"; else pass "$1"; fi
}

J="Content-Type: application/json"
post() { curl -s --max-time 60 -X POST "$API$1" -H "$J" -d "$2"; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X POST "$API$1" -H "$J" -d "$2"; }
head_seq() { curl -s --max-time 15 "$API/audit/verify" | jq -r '.head.seq'; }

# ingest <sample name>: posts one .eml file as the raw message (rules only, no model)
ingest() {
  jq -n --rawfile raw "$SAMPLES/$1.eml" '{raw: $raw}' \
    | curl -s --max-time 120 -X POST "$API/ingest/email?mode=baseline_only" -H "$J" -d @-
}

[ -d "$SAMPLES" ] || { echo "Cannot find $SAMPLES. Run this from the repository root."; exit 1; }
for name in text_lure text_bec text_benign text_lure_link; do
  [ -f "$SAMPLES/$name.eml" ] || { echo "Missing sample $SAMPLES/$name.eml (guide, step C5)"; exit 1; }
done

status0=$(curl -s --max-time 15 "$API/text/status")
LIVE_NAME=$(echo "$status0" | jq -r '.model_name // "mail"')
HAD_LIVE=$(echo "$status0" | jq -r '.available')
CREATED_LIVE=0
cleanup() {
  if [ "$CREATED_LIVE" = "1" ]; then $LIVE_RM_CMD "$MODELS_DIR/$LIVE_NAME.json" > /dev/null 2>&1; CREATED_LIVE=0; fi
}
trap cleanup EXIT

echo "--- what runs"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.18.0 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber)) >= 18'
test_json "The API offers the two text endpoints" "$spec" '.paths | has("/analyze/text") and has("/text/status")'
test_json "The status endpoint answers with the live model name and what is installed" "$status0" 'has("model_name") and has("available") and (.installed | type) == "array"'

if [ "$HAD_LIVE" = "false" ]; then
  echo "--- the layer is off while no model is installed"
  test_json "The status says there is no live model" "$status0" '.available == false and .problem == "no_model" and .enabled == true and .digest == null'
  off=$(ingest text_lure)
  test_json "A message of pure wording is judged by its links alone (ALLOW, nothing to analyse)" "$off" '.verdict == "ALLOW" and .verdict_source == "links" and .links_found == 0'
  test_json "The answer says why the words were not scored" "$off" '.mail.text.scored == false and .mail.text.reason == "no_model"'
  test_json "There is no text signal and no text rule" "$off" '[.mail.signals[], .mail.rules[]] | map(select(startswith("mail.text_") or startswith("text_"))) | length == 0'
  idle=$(post /analyze/text '{"text":"Your account will be suspended unless you verify your identity today. Reply with your password and billing details."}')
  test_json "The text endpoint without a model scores nothing and says why" "$idle" '.text.scored == false and .text.reason == "no_model" and .verdict_from_words == "ALLOW"'
else
  echo "--- the layer is off while no model is installed"
  warn "A live text model ($LIVE_NAME) is already installed, so the 'no model' checks are skipped; the live checks further down are skipped too"
fi

echo "--- an invented corpus, a model, and an honest judgement"
out=$($TEXT_CMD synth validate18 --n 900 --seed 5 2>&1)
test_text "An invented corpus was built" "$out" "corpus validate18: [0-9]+ messages"
test_text "It has both classes in both splits" "$out" "phishing/test +[0-9]+"
out=$($TEXT_CMD train validate18 2>&1)
test_text "A model was trained and saved" "$out" "Saved validate18.text.json"
test_text "Cross-validation gave an out-of-fold AUC above 0.95" "$out" "out-of-fold AUC (0\.9[5-9][0-9]*|1\.0)"
test_text "The 'like' band is printed with its target of 2% of legitimate mail" "$out" "band like +cut-off .*target: 2\.0%"
test_text "The 'strong' band is printed with its target of 0.2%" "$out" "band strong +cut-off .*target: 0\.2%"
shown=$($TEXT_CMD show validate18.text --top 5 2>&1)
test_text "show lists the terms that push towards each side" "$shown" "terms pushing towards phishing.*terms pushing towards legitimate|terms pushing towards phishing"
ev=$($TEXT_CMD evaluate validate18.text validate18 --json 2>&1)
test_json "On held-out invented mail the AUC is above 0.97" "$ev" '.auc > 0.97'
test_json "The 'like' band found most of the phishing and flagged little legitimate mail" "$ev" '.bands.like.recall > 0.9 and .bands.like.false_positive_rate < 0.08'
test_json "The 'strong' band is stricter: it flags no more legitimate mail than 'like'" "$ev" '.bands.strong.false <= .bands.like.false and .bands.strong.found <= .bands.like.found'
test_json "The result is not marked optimistic and counts near copies of training mail" "$ev" '.optimistic == false and .novelty.near_copies >= 0 and .novelty.sampled == .messages'
test_json "Rates come with intervals" "$ev" '(.bands.like.recall_ci | length) == 2 and (.auc_ci | length) == 2'
refused=$($TEXT_CMD evaluate validate18.text validate18 --split train 2>&1; echo "exit:$?")
test_text "Judging the model on its training messages is refused (exit code 2)" "$refused" "ERROR: only the test split is an honest measure"
test_text "... with exit code 2" "$refused" "exit:2"
ctl=$($TEXT_CMD control validate18 --repeats 2 2>&1)
test_text "Models trained on shuffled labels learn nothing (mean out-of-fold AUC 0.4 to 0.6)" "$ctl" "Mean out-of-fold AUC 0\.[456][0-9]*"
probe=$($TEXT_CMD probe validate18.text validate18 --limit 150 --json 2>&1)
test_json "Padding hidden from the reader changes nothing" "$probe" '(.cases["hidden padding (invisible to the reader)"].like.recall - .cases["unchanged"].like.recall | fabs) <= 0.02'
test_json "Look-alike letters and zero-width characters change little" "$probe" '.cases["look-alike letters (Cyrillic)"].like.recall >= .cases["unchanged"].like.recall - 0.05 and .cases["zero-width characters inside words"].like.recall >= .cases["unchanged"].like.recall - 0.05'
test_json "Visible legitimate padding (3 messages) lowers the recall by more than 20 points: a known weakness, measured" "$probe" '.cases["visible legitimate text added (3 messages)"].like.recall < .cases["unchanged"].like.recall - 0.2'
comp=$($TEXT_CMD complement validate18.text validate18 --json 2>&1)
test_json "Words and links together never find less than links alone" "$comp" '.levels["ALERT or higher"]["links and words"].found >= .levels["ALERT or higher"]["links only"].found'
test_json "On invented mail the words find phishing that the links miss" "$comp" '.phishing_found_by["words only"] > 0'
test_json "Who found the phishing adds up to all of it" "$comp" '(.phishing_found_by | add) == .phishing'

echo "--- the endpoint with a named model"
lure_json=$(jq -n --arg subject "$MARKER Urgent: verify your account" '{subject: $subject, text: "Dear customer, we detected unusual activity on your account. Your account will be suspended unless you verify your identity today. Reply with your password and billing details to restore full access. Failure to respond will result in permanent closure of your account."}')
note_json=$(jq -n --arg subject "$MARKER Photos" '{subject: $subject, text: "Thanks for helping me move last weekend. I owe you a coffee. Sending you the photos from the trip. The beach was lovely and the food was great."}')
hit=$(post "/analyze/text?model=validate18.text" "$lure_json")
test_json "A lure is in the strong band and the words alone would give REVIEW" "$hit" '.text.band == "strong" and .text.score > 0.9 and .verdict_from_words == "REVIEW" and (.rules | index("text_strong") != null)'
test_json "The answer names the model and counts words, not more" "$hit" '.text.model == "validate18.text" and .text.tokens > 20 and (.text | keys | sort) == ["band","model","reason","score","scored","tokens","truncated"]'
test_absent "The answer repeats none of the text (the marker in the subject is absent)" "$hit" "$MARKER"
test_absent "... nor a word of the body" "$hit" "suspended"
miss=$(post "/analyze/text?model=validate18.text" "$note_json")
test_json "An ordinary note is in no band and the words alone give ALLOW" "$miss" '.text.band == null and .verdict_from_words == "ALLOW" and .rules == []'
test_json "A text that is too short is not scored" "$(post '/analyze/text?model=validate18.text' '{"text":"verify account"}')" '.text.scored == false and .text.reason == "too_short"'
[ "$(code '/analyze/text?model=no.such.model' "$lure_json")" = "404" ] && pass "An unknown model name gives 404" || fail "An unknown model name gives 404"
[ "$(code '/analyze/text?model=../x' "$lure_json")" = "422" ] && pass "A model name that tries to leave the models folder gives 422" || fail "A model name that tries to leave the models folder gives 422"
[ "$(code /analyze/text '{"text":"   "}')" = "422" ] && pass "A request without text gives 422" || fail "A request without text gives 422"
bad=$(post /analyze/text '{"text":"ZZ-ECHO-5521 some words","surprise":1}')
[ "$(code /analyze/text '{"text":"ZZ-ECHO-5521 some words","surprise":1}')" = "422" ] && pass "A request with an unknown field gives 422" || fail "A request with an unknown field gives 422"
test_absent "... and the refusal does not repeat the text that was sent" "$bad" "ZZ-ECHO-5521"
test_json "The status lists the demo model among the installed models" "$(curl -s --max-time 15 "$API/text/status")" '.installed | index("validate18.text") != null'

if [ "$HAD_LIVE" = "false" ]; then
  echo "--- the layer inside mail ingestion (a demo model is installed as '$LIVE_NAME' until the end of this script)"
  $TEXT_CMD train validate18 --name "$LIVE_NAME" > /dev/null 2>&1
  CREATED_LIVE=1
  live=$(curl -s --max-time 15 "$API/text/status")
  test_json "The status now shows an active model trained on the invented corpus" "$live" '.available == true and .problem == null and .trained_on == "validate18" and (.digest | test("^[0-9a-f]{16}$")) and .bands.like == 0.02 and .bands.strong == 0.002'
  before=$(head_seq)
  lure=$(ingest text_lure)
  bec=$(ingest text_bec)
  calm=$(ingest text_benign)
  both=$(ingest text_lure_link)
  test_json "A lure with no link at all is REVIEW because of its wording alone" "$lure" '.verdict == "REVIEW" and .verdict_source == "mail" and .links_found == 0 and (.mail.rules | index("text_strong") != null)'
  test_json "A request for gift cards from a boss, also without a link, is REVIEW" "$bec" '.verdict == "REVIEW" and .verdict_source == "mail" and .mail.text.band == "strong"'
  test_json "An ordinary meeting note is ALLOW and raises no text signal" "$calm" '.verdict == "ALLOW" and ([.mail.signals[] | select(startswith("mail.text_"))] | length) == 0 and .mail.text.scored == true'
  test_json "A lure with a link the rules already distrust is QUARANTINE (text_like_risky_link)" "$both" '.verdict == "QUARANTINE" and .link_verdict != "ALLOW" and (.mail.rules | index("text_like_risky_link") != null)'
  test_json "The verdict is never lower than the one the links gave" "$both" '.verdict as $v | .link_verdict as $l | ["ALLOW","ALERT","REVIEW","QUARANTINE","BLOCK"] | (index($v) >= index($l))'
  test_json "The answer carries the score, the band and the model, and no text" "$lure" '.mail.text.model == "'"$LIVE_NAME"'" and .mail.text.score > 0.9 and (.mail.text | has("tokens") | not)'
  test_json "A text rule never gives BLOCK" "[$lure,$bec,$both]" 'all(.[]; .verdict != "BLOCK")'
  earlier=$(ingest auth_fail)
  test_json "Earlier samples are judged as before (failed authentication: REVIEW)" "$earlier" '.verdict == "REVIEW" and .mail.rules == ["auth_fail","auth_fail_reply_to"]'
  test_json "... and a message too short to read is reported as not scored" "$earlier" '.mail.text.scored == false and .mail.text.reason == "too_short"'
  spoof=$(ingest display_spoof)
  test_json "... a spoofed display name is still QUARANTINE" "$spoof" '.verdict == "QUARANTINE" and (.mail.rules | index("display_brand_auth_fail") != null)'
  all="$lure$bec$calm$both$earlier$spoof"
  test_absent "None of the answers repeats a word of the subjects (marker $MARKER)" "$all" "$MARKER"
  after=$(head_seq)
  entries=$(curl -s --max-time 30 "$API/audit/entries?kind=mail_verdict&after_seq=$before&limit=50")
  test_json "Each message left one mail_verdict entry in the audit log" "$entries" 'length == 6'
  test_json "The entry of the lure records the text signals and rules by name" "$entries" 'map(select(.payload.rules | index("text_strong") != null)) | length >= 2 and all(.[]; .payload.signals | index("mail.text_phishing_like") != null)'
  test_absent "The audit log holds none of the text (marker $MARKER)" "$entries" "$MARKER"
  test_json "The hash chain is still intact" "$(curl -s --max-time 15 "$API/audit/verify")" '.ok == true'
  tags=$(post /attack/tag "$(echo "$lure" | jq -c '{signals: .mail.signals, mail_rules: .mail.rules}')")
  test_json "ATT&CK tagging accepts the new findings and reports them as seen but without a technique" "$tags" '.tags == [] and (.unmapped | index("mail.text_phishing_like") != null) and .unknown == []'
  mixed=$(post /attack/tag "$(echo "$spoof" | jq -c '{signals: .mail.signals, mail_rules: .mail.rules}')")
  test_json "... and the older findings still get their technique" "$mixed" '.tags | map(.technique) | index("T1684.001") != null'
  sum=$(curl -s --max-time 30 "$API/attack/summary")
  test_json "The ATT&CK summary still adds up" "$sum" '.tagged + .risk_without_tag + .clean == .entries'
  cleanup
  gone=$(curl -s --max-time 15 "$API/text/status")
  test_json "After the demo model is removed the layer is off again" "$gone" '.available == false and .problem == "no_model"'
  again=$(ingest text_lure)
  test_json "... and the same lure is judged by its links alone (ALLOW)" "$again" '.verdict == "ALLOW" and .mail.text.reason == "no_model"'
else
  echo "--- the layer inside mail ingestion"
  warn "Skipped: the live model $LIVE_NAME was installed before this script ran (its numbers are not the demo model's)"
fi

echo "--- offline suites and the server"
last=$($UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 295   Failed: 0" ] && pass "Text classifier unit tests: 295 checks" || fail "Text classifier unit tests (got: $last)"
last=$($ATTACK_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 142   Failed: 0" ] && pass "ATT&CK unit tests still pass: 142 checks (the catalog accepted the new findings)" || fail "ATT&CK unit tests (got: $last)"
last=$($MAIL_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 115   Failed: 0" ] && pass "Mail signal unit tests still pass: 115 checks" || fail "Mail signal unit tests (got: $last)"
if $LOGS_CMD 2>/dev/null | grep -Eq "Traceback|Internal Server Error"; then fail "Server errors in the recent API log"; else pass "No server error and no traceback in the recent API log"; fi
if $LOGS_CMD 2>/dev/null | grep -qF "$MARKER"; then fail "The API log holds a word of a subject (marker $MARKER)"; else pass "The API log holds none of the text (marker $MARKER)"; fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
