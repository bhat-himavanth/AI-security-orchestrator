#!/usr/bin/env bash
# Validates Phase 15: a mail message becomes events, the links are analysed, and one verdict comes back.
# Live checks through the API with the committed sample messages (rules only, no model), then the offline suite and the earlier suites' version check.
# Run it from the repository root.

API="http://localhost:8000"
SAMPLES="backend/app/data/mail_samples"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.ingest_test}"
LOGS_CMD="${LOGS_CMD:-docker compose logs --since 10m api}"

passed=0
failed=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

J="Content-Type: application/json"

# ingest <sample name> [query]: posts one .eml file as the raw message (rules only unless the query says otherwise)
ingest() {
  jq -n --rawfile raw "$SAMPLES/$1.eml" '{raw: $raw}' \
    | curl -s --max-time 120 -X POST "$API/ingest/email?mode=baseline_only${2:+&$2}" -H "$J" -d @-
}

[ -d "$SAMPLES" ] || { echo "Cannot find $SAMPLES. Run this from the repository root."; exit 1; }

echo "--- what runs"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.15.0 or later" "$spec" '(.info.version | split(".") | .[1] | tonumber) >= 15'
test_json "The API offers POST /ingest/email" "$spec" '.paths | has("/ingest/email")'

echo "--- a phishing message"
phish=$(ingest phish_login)
test_json "Two links found, two analysed" "$phish" '.links_found == 2 and .links_analyzed == 2'
test_json "The verdict is QUARANTINE" "$phish" '.verdict == "QUARANTINE"'
test_json "The verdict names the first link as the cause" "$phish" '.verdict_event == .results[0].event_id'
test_json "The harmless footer link is ALLOW" "$phish" '.results[1].final_action == "ALLOW"'
test_json "The repeated link in the text part was counted once" "$phish" '.skipped.duplicates == 1'
test_json "The event ids are m<reference>-<number>" "$phish" '.results[0].event_id == ("m" + .message_ref + "-1")'

echo "--- a phishing link behind a Microsoft Safe Links address"
wrapped=$(ingest safelink_wrapped)
test_json "The verdict is QUARANTINE" "$wrapped" '.verdict == "QUARANTINE"'
test_json "One wrapper was removed" "$wrapped" '.skipped.unwrapped == 1'

echo "--- other messages"
news=$(ingest benign_newsletter)
test_json "A newsletter is ALLOW or ALERT" "$news" '.verdict == "ALLOW" or .verdict == "ALERT"'
test_json "Its mailto link was skipped and counted" "$news" '.skipped.scheme_skipped == 1 and .links_analyzed == 2'
none=$(ingest no_links)
test_json "A message without links is ALLOW with the reason no_links" "$none" '.verdict == "ALLOW" and .reason == "no_links" and .links_analyzed == 0'
many=$(ingest many_links)
test_json "Fifteen links: ten analysed, five not" "$many" '.links_found == 15 and .links_analyzed == 10 and .links_not_analyzed == 5'
ip=$(ingest ip_link)
test_json "A numeric IP link is REVIEW" "$ip" '.verdict == "REVIEW"'
test_json "It waits in the analyst queue" "$ip" '.results[0].queue == "analyst_review"'

echo "--- the same message twice"
again=$(ingest phish_login)
test_json "Same verdict and same event ids" "$again" ".verdict == \"QUARANTINE\" and ([.results[].event_id] == $(echo "$phish" | jq -c '[.results[].event_id]'))"

echo "--- the other input forms"
html_only=$(jq -n '{html: "<a href=\"https://en.wikipedia.org/wiki/Phishing\">x</a>", message_id: "<validate15@example>"}' | curl -s --max-time 60 -X POST "$API/ingest/email?mode=baseline_only" -H "$J" -d @-)
test_json "Pre-split html is accepted" "$html_only" '.links_found == 1 and .links_analyzed == 1'
b64=$(base64 -w0 "$SAMPLES/phish_login.eml" | jq -Rn '{raw_base64: input}' | curl -s --max-time 60 -X POST "$API/ingest/email?mode=baseline_only" -H "$J" -d @-)
test_json "Base64 gives the same message reference as raw text" "$b64" ".message_ref == \"$(echo "$phish" | jq -r .message_ref)\""

echo "--- refusals"
code=$(jq -n '{raw: "   "}' | curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/ingest/email" -H "$J" -d @-)
[ "$code" = "422" ] && pass "An empty message gives 422" || fail "An empty message gives 422 (got $code)"
code=$(jq -n '{raw: "a", text: "b"}' | curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/ingest/email" -H "$J" -d @-)
[ "$code" = "422" ] && pass "Raw and text together give 422" || fail "Raw and text together give 422 (got $code)"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/ingest/email" -H "$J" -d '{}')
[ "$code" = "422" ] && pass "A request with no message gives 422" || fail "A request with no message gives 422 (got $code)"
detail=$(jq -n '{raw_base64: "!!not base64!!"}' | curl -s --max-time 15 -X POST "$API/ingest/email" -H "$J" -d @-)
test_json "Bad base64 is refused and the answer does not repeat the input" "$detail" '(.detail | type == "string") and ((.detail | contains("not base64")) | not)'

echoed=$(jq -n '{raw: "ZZ-ECHO-5530", text: "b"}' | curl -s --max-time 15 -X POST "$API/ingest/email" -H "$J" -d @-)
test_json "A refused request does not repeat the message" "$echoed" '(.detail | type == "array") and ((tostring | contains("ZZ-ECHO-5530")) | not)'
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/analyze/audited" -H "$J" -d '{}')
[ "$code" = "422" ] && pass "Other endpoints still refuse a bad request with 422" || fail "Other endpoints refuse a bad request with 422 (got $code)"

echo "--- privacy"
head_seq=$(curl -s --max-time 30 "$API/audit/verify" | jq -r '.head.seq')
entries=$(curl -s --max-time 30 "$API/audit/entries?after_seq=$((head_seq - 100))&limit=200")   # the newest entries, which include the ones just made
answers="$phish$wrapped$many$ip"
leaks=0
for word in ZZ-MARKER-7431 ZZ-SENDER-5521 "Account Team" victim@mail.example xn--micrsoft wikipedia.org "Your account will be closed"; do
  grep -qF -- "$word" <<< "$answers" && leaks=$((leaks + 1))
  grep -qF -- "$word" <<< "$entries" && leaks=$((leaks + 1))
done
[ "$leaks" = "0" ] && pass "No subject, sender, text or link in the answers or in the audit log" || fail "$leaks leak(s) of the message into an answer or the audit log"
grep -q "ZZ-MARKER-7431" "$SAMPLES/phish_login.eml" && pass "The sample does carry the marker the check looks for" || fail "The marker is missing from the sample"
test_json "The audit log holds decisions from these messages" "$entries" "length >= 10"
verify=$(curl -s --max-time 60 "$API/audit/verify")
test_json "The audit chain still verifies" "$verify" '.ok == true and .chain_ok == true'

echo "--- the offline suite"
last=$(eval "$UNIT_CMD" 2>/dev/null | tail -1)
[ "$last" = "Passed: 120   Failed: 0" ] && pass "Ingestion unit tests: 120 checks" || fail "Ingestion unit tests (got: $last)"

echo "--- the command line tool"
out=$(docker compose exec -T api python -m app.ingest links app/data/mail_samples/safelink_wrapped.eml 2>&1)
grep -q "1 links found" <<< "$out" && grep -q "unwrapped" <<< "$out" && pass "The links command shows the unwrapped destination count" || fail "The links command (got: $out)"
out=$(docker compose exec -T api python -m app.ingest eml app/data/mail_samples/no_links.eml 2>&1)
grep -q "verdict ALLOW (no links)" <<< "$out" && pass "The eml command prints the verdict" || fail "The eml command (got: $out)"
out=$(docker compose exec -T -e IMAP_HOST= api python -m app.ingest poll 2>&1)
grep -q "IMAP_HOST" <<< "$out" && pass "The poller names the missing settings and prints no secret" || fail "The poller without settings (got: $out)"

echo "--- the server stayed healthy"
logs=$(eval "$LOGS_CMD" 2>&1)
errors=$(grep -c "Traceback\|500 Internal Server Error" <<< "$logs")
[ "$errors" = "0" ] && pass "No server error and no traceback in the recent API log" || fail "$errors server error(s) in the recent API log"

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
