#!/usr/bin/env bash
# Validates Phase 17: MITRE ATT&CK tags. Checks the catalog, the four endpoints, the tags of a link and of a mail message, the audit log
# summary, the report on a labelled dataset, the Navigator layer file, and the comparison with the official ATT&CK data.
# The dataset used here is synthetic: it proves the tooling works and says nothing about real phishing.
# Download the official ATT&CK file first (guide, step E4). Run this from the repository root.

API="http://localhost:8000"
SAMPLES="${SAMPLES:-backend/app/data/mail_samples}"
ATT_CMD="${ATT_CMD:-docker compose exec -T api python -m app.attack}"
DATA_CMD="${DATA_CMD:-docker compose exec -T api python -m app.dataset}"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.attack_test}"
LAYER_CMD="${LAYER_CMD:-docker compose exec -T api cat app/data/eval/raw/validate17.layer.json}"
STIX_FILE="${STIX_FILE:-app/data/eval/raw/enterprise-attack-20.0.json}"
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
post() { curl -s --max-time 60 -X POST "$API$1" -H "$J" -d "$2"; }
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X POST "$API$1" -H "$J" -d "$2"; }
head_seq() { curl -s --max-time 15 "$API/audit/verify" | jq -r '.head.seq'; }
seen() { curl -s --max-time 30 "$API/attack/summary" | jq -r "[.techniques[] | select(.technique == \"$1\") | .entries] | add // 0"; }

# ingest <sample name>: posts one .eml file as the raw message (rules only)
ingest() {
  jq -n --rawfile raw "$SAMPLES/$1.eml" '{raw: $raw}' \
    | curl -s --max-time 120 -X POST "$API/ingest/email?mode=baseline_only" -H "$J" -d @-
}

[ -d "$SAMPLES" ] || { echo "Cannot find $SAMPLES. Run this from the repository root."; exit 1; }

echo "--- what runs"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.17.0 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber)) >= 17'
test_json "The API offers the four ATT&CK endpoints" "$spec" '.paths | has("/analyze/attack") and has("/attack/tag") and has("/attack") and has("/attack/summary")'

echo "--- the catalog"
cat=$(curl -s --max-time 15 "$API/attack")
test_json "The catalog is written for ATT&CK 20.0, enterprise" "$cat" '.attack.version == "20.0" and .attack.domain == "enterprise-attack"'
test_json "It holds 10 techniques, each with a link to attack.mitre.org" "$cat" '(.techniques | length) == 10 and all(.techniques[]; .url | startswith("https://attack.mitre.org/techniques/T"))'
test_json "The retired IDs T1656 and T1672 are not in it (ATT&CK 20 moved them under T1684)" "$cat" '[.techniques[].technique] | (index("T1656") == null) and (index("T1672") == null) and (index("T1684.001") != null)'
test_json "It lists the findings that have no technique, with a reason" "$cat" '.unmapped.signals | has("url.long") and has("url.not_https") and has("mail.reply_to_differs")'
test_text "catalog (command line) lists Stealth with the impersonation technique" "$($ATT_CMD catalog 2>&1)" "Stealth \(TA0005\)"
test_text "coverage (command line) counts 28 mapped signals and 7 without a technique" "$($ATT_CMD coverage 2>&1)" "signals: 28 mapped, 7 without a technique \(of 35\)"
test_text "explain says why a double file extension is a direct signal" "$($ATT_CMD explain T1036.007 2>&1)" "mail.attachment_double_extension \(direct\)"

echo "--- the comparison with the official ATT&CK data"
ver=$($ATT_CMD verify "$STIX_FILE" 2>&1); code=$?
test_text "The official file was read (ATT&CK 20.0)" "$ver" "against ATT&CK 20\.0"
test_text "Every technique and tactic of the catalog matches the official data" "$ver" "Catalog matches the official data\."
test_json "verify exits 0" "{\"code\": $code}" '.code == 0'

echo "--- one link"
bad='{"event_id":"v17-bad","payload":{"url":"http://secure-paypal-login.xyz/verify/account","domain_age_days":2}}'
good='{"event_id":"v17-good","payload":{"url":"https://www.wikipedia.org/","domain_age_days":8000}}'
a=$(post /analyze/attack "$bad")
b=$(post /analyze/attack "$good")
test_json "A phishing-style link is tagged with impersonation, domain registration and the credential lure" "$a" '[.tags[].technique] | (index("T1684.001") != null) and (index("T1583.001") != null) and (index("T1598.003") != null)'
test_json "Link features alone are suspected, never observed" "$a" 'all(.tags[]; .status == "suspected")'
test_json "Each tag names its tactic and the findings behind it" "$a" 'all(.tags[]; (.tactics | length) >= 1 and ((.signals + .correlations + .mail_rules) | length) >= 1)'
test_json "The tags come in the order of the attack: reconnaissance, resource development, then stealth" "$a" '[.tactics[].id] == ["TA0043", "TA0042", "TA0005"]'
test_json "The plain-HTTP finding is reported as seen but without a technique" "$a" '.unmapped | index("url.not_https") != null'
test_json "The answer holds neither the link nor the host" "$(jq -s . <<< "$a$b")" 'tostring | (contains("paypal") or contains("wikipedia") or contains("secure-login") or contains("verify/account")) | not'
test_json "The answer says it is advisory" "$a" '.note | contains("decides nothing")'
test_json "An established site gets no tags" "$b" '.tags == [] and .tactics == []'

echo "--- findings you already have (a message)"
t=$(post /attack/tag '{"signals":["mail.attachment_double_extension","mail.auth_fail"],"mail_rules":["attachment_double_extension"]}')
test_json "A double file extension is observed (T1036.007) and the rest is suspected" "$t" '([.tags[] | select(.status == "observed") | .technique] == ["T1036.007"]) and ([.tags[] | select(.status == "suspected") | .technique] | sort == ["T1204.002", "T1566.001", "T1684.002"])'
test_text "An unknown signal gives 422" "$(status /attack/tag '{"signals":["no.such_signal"]}')" "^422$"
test_text "A name with a space gives 422" "$(status /attack/tag '{"signals":["bad name"]}')" "^422$"
test_text "An unknown field gives 422" "$(status /attack/tag '{"urls":["http://x.test/"]}')" "^422$"
test_json "No findings give no tags" "$(post /attack/tag '{}')" '.tags == []'

echo "--- a mail message"
spoof=$(ingest display_spoof)
mail_signals=$(echo "$spoof" | jq -c '.mail.signals')
mail_rules=$(echo "$spoof" | jq -c '.mail.rules')
m=$(post /attack/tag "{\"signals\": $mail_signals, \"mail_rules\": $mail_rules}")
test_json "A display name that claims a brand is an observed impersonation (T1684.001)" "$m" '[.tags[] | select(.status == "observed") | .technique] | index("T1684.001") != null'

echo "--- the audit log summary"
before_imp=$(seen T1684.001)
before_dom=$(seen T1583.001)
post "/analyze/audited?mode=baseline_only" "$bad" > /dev/null
ingest display_spoof > /dev/null
after_imp=$(seen T1684.001)
after_dom=$(seen T1583.001)
test_json "A stored decision and a stored mail verdict raise the impersonation count by at least 2" "{\"d\": $((after_imp - before_imp))}" '.d >= 2'
test_json "The stored decision raises the domain-registration count by at least 1" "{\"d\": $((after_dom - before_dom))}" '.d >= 1'
sum=$(curl -s --max-time 30 "$API/attack/summary")
test_json "The summary adds up: tagged + findings without a technique + clean = entries" "$sum" '.tagged + .risk_without_tag + .clean == .entries'
test_json "The summary says nothing is written back" "$sum" '.note | contains("Nothing is written back")'
head_before=$(head_seq)
post /analyze/attack "$bad" > /dev/null
post /attack/tag '{"signals":["url.shortener"]}' > /dev/null
curl -s --max-time 15 "$API/attack" > /dev/null
curl -s --max-time 30 "$API/attack/summary" > /dev/null
test_json "The four ATT&CK endpoints wrote nothing to the audit log" "{\"before\": $head_before, \"after\": $(head_seq)}" '.before == .after'

echo "--- a labelled dataset and the Navigator layer"
out=$($DATA_CMD synth validate17 --n 600 --seed 5 2>&1)
test_text "A synthetic dataset was built" "$out" "WARNING: SYNTHETIC|600 events"
rep=$($ATT_CMD dataset validate17 --layer app/data/eval/raw/validate17.layer.json 2>&1)
test_text "The report says the data is synthetic" "$rep" "WARNING: SYNTHETIC"
test_text "The report gives the share of phishing events with a tag" "$rep" "Phishing events with at least one tag: [0-9]+ of [0-9]+ \([0-9.]+%, 95% interval"
test_text "The report has one row per technique with precision and shares" "$rep" "T1598.003 .*[0-9.]+%.*[0-9.]+%"
layer=$($LAYER_CMD 2>/dev/null)
test_json "The layer follows Navigator format 4.5 for ATT&CK 20" "$layer" '.versions.layer == "4.5" and .versions.attack == "20" and .domain == "enterprise-attack"'
test_json "Every layer technique is in the catalog and scores 0 to 100" "$layer" "([.techniques[].techniqueID] - $(echo "$cat" | jq -c '[.techniques[].technique]') | length) == 0 and all(.techniques[]; .score >= 0 and .score <= 100)"
test_json "The layer has a gradient with two colours" "$layer" '(.gradient.colors | length) == 2 and .gradient.maxValue > .gradient.minValue'

echo "--- offline suites and the server"
last=$($UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 142   Failed: 0" ] && pass "ATT&CK unit tests: 142 checks" || fail "ATT&CK unit tests (got: $last)"
if $LOGS_CMD 2>/dev/null | grep -Eq "Traceback|Internal Server Error"; then fail "Server errors in the recent API log"; else pass "No server error and no traceback in the recent API log"; fi

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
