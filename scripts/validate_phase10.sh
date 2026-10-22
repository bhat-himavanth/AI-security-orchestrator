#!/usr/bin/env bash
# Validates Phase 10: privacy. What leaves each part of the system, the pseudonymous export, the leak scanner,
# log redaction and failing closed. No model is called, so this takes seconds.
# Run it from the repository root.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event-private"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.privacy_test}"
CLI_CMD="${CLI_CMD:-docker compose exec -T api python -m app.privacy export app/data/eval/sample_events.jsonl app/data/exports/sample-export.jsonl}"
LOGS_CMD="${LOGS_CMD:-docker compose logs --since 15m api}"
N8N_ENV_CMD="${N8N_ENV_CMD:-docker compose exec -T n8n printenv EXECUTIONS_DATA_SAVE_ON_SUCCESS}"

passed=0
failed=0
warned=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
note() { echo "INFO  $1"; }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

event() {
  echo "{\"event_id\":\"$1\",\"payload\":$2}"
}

# export_of <event id> <payload> [query string]
export_of() {
  curl -s --max-time 60 -X POST "$API/analyze/export$3" -H "Content-Type: application/json" -d "$(event "$1" "$2")"
}

# scan <event id> <payload> <zone> <file with the JSON to scan>
scan() {
  jq -nc --argjson e "$(event "$1" "$2")" --slurpfile d "$4" --arg z "$3" '{event: $e, data: $d[0], zone: $z}' \
    | curl -s --max-time 30 -X POST "$API/privacy/scan" -H "Content-Type: application/json" -d @-
}

# Values from the hostile event that must never appear in anything stored, shared or logged.
BAD='["micros0ft","bob","s3cretpw","8443","verify/account","alice","victim-corp","abcd1234","inv-77231","mail-p10","://","@"]'
# clean_of_bad <json>: does the text contain none of the values above? (an independent check, not the server's scanner)
clean_of_bad() {
  echo "$1" | jq --argjson bad "$BAD" -r 'tostring | ascii_downcase | . as $t | [$bad[] | select(. as $b | $t | contains($b))] | length == 0'
}

H='{"url":"https://bob:s3cretpw@Micros0ft-login.xyz:8443/Verify/Account?email=alice.smith@victim-corp.example&token=ABCD1234efgh#frag","domain_age_days":2,"subject":"Invoice INV-77231 is overdue"}'
SAME='{"url":"http://login.micros0ft-login.xyz/other/path","domain_age_days":2}'
OTHER='{"url":"https://another-new-domain.xyz","domain_age_days":2}'
IP='{"url":"http://203.0.113.77/owa/auth?user=carol"}'
NOLINK='{"note":"no link in this event"}'
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

curl -s --max-time 15 -X POST "$API/privacy/stats/reset" > /dev/null

echo "--- what the system says about its own privacy settings"
info=$(curl -s --max-time 15 "$API/privacy")
test_json "/privacy: pseudonymous profile, keyed hash, a key fingerprint, six zones, log redaction installed" "$info" \
  '.profile == "pseudonymous" and .hash.algorithm == "hmac-sha256" and .hash.length_hex == 16 and (.key.key_id | test("^[0-9a-f]{8}$")) and (.zones | length) == 6 and .redaction.installed == true'
test_json "/privacy never shows the key itself" "$info" '[.. | strings | select(test("^[0-9a-f]{64}$"))] | length == 0'
note "key source: $(jq -r '.key.source' <<< "$info") (file means it survives restarts; ephemeral means it does not)"

echo "--- the pseudonymous export"
a=$(export_of mail-P10 "$H" "?mode=baseline_only")
test_json "The export of a hostile link has a keyed event reference, a domain reference, a suffix and an age bucket" "$a" \
  '.export_version == "1.0" and (.record_ref | test("^ev_[0-9a-f]{16}$")) and .target.kind == "domain" and (.target.ref | test("^dm_[0-9a-f]{16}$")) and .target.suffix == "xyz" and .target.age_bucket == "lt_7d" and .target.has_userinfo == true and .final_action == "QUARANTINE"'
test_json "None of the hostile values (host, user, password, port, path, e-mail, token, subject, event id) is in the export" "[$(clean_of_bad "$a")]" '.[0] == true'
b=$(export_of mail-P10 "$H" "?mode=baseline_only")
test_json "The same event gives the same references (so duplicates can be counted)" "[$a,$b]" '.[0].record_ref == .[1].record_ref and .[0].target.ref == .[1].target.ref'
c=$(export_of mail-P11 "$SAME" "?mode=baseline_only")
test_json "Another event on the same domain: same domain reference, different event reference" "[$a,$c]" '.[0].target.ref == .[1].target.ref and .[0].record_ref != .[1].record_ref'
d=$(export_of mail-P12 "$OTHER" "?mode=baseline_only")
test_json "A different domain gives a different domain reference" "[$a,$d]" '.[0].target.ref != .[1].target.ref'
e=$(export_of mail-P13 "$IP" "?mode=baseline_only")
test_json "An IP address target is hashed as an IP, with no suffix" "$e" '.target.kind == "ip" and (.target.ref | test("^ip_[0-9a-f]{16}$")) and .target.suffix == null'
f=$(export_of mail-P14 "$NOLINK" "?mode=baseline_only")
test_json "An event without a link has an unknown target and no reference" "$f" '.target.kind == "unknown" and .target.ref == null'
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/analyze/export" -H "Content-Type: application/json" -d '{"event_id":"bad id with spaces","payload":{}}')
[ "$code" = "422" ] && pass "A malformed event is rejected (422)" || fail "A malformed event is rejected (got $code)"

echo "--- the zones: what each part of the pipeline may hold"
curl -s --max-time 60 -X POST "$API/analyze/governed?mode=baseline_only" -H "Content-Type: application/json" -d "$(event mail-P10 "$H")" > "$WORK/full.json"
jq '.module_results' "$WORK/full.json" > "$WORK/modules.json"
jq '.fused' "$WORK/full.json" > "$WORK/fused.json"
jq '.governed' "$WORK/full.json" > "$WORK/governed.json"
echo "$a" > "$WORK/export.json"
raw=$(scan mail-P10 "$H" export "$WORK/modules.json")
test_json "Positive control: the raw module results DO contain the host, and the scanner finds it" "$raw" \
  '.clean == false and ([.findings[].kind] | index("host") != null)'
test_json "The scanner reports where, never what (the leaked values are not in its answer)" "[$(clean_of_bad "$raw")]" '.[0] == true'
test_json "Fusion holds no host, domain or URL (only the event id, which is allowed there)" "$(scan mail-P10 "$H" fusion "$WORK/fused.json")" '.clean == true'
test_json "Decisions, route and policy outcome hold no host, domain or URL" "$(scan mail-P10 "$H" decision "$WORK/governed.json")" '.clean == true'
test_json "The export is clean, and it does not even hold the event id" "$(scan mail-P10 "$H" export "$WORK/export.json")" '.clean == true'
test_json "The fused object WOULD fail the export rule, because it carries the event id" "$(scan mail-P10 "$H" export "$WORK/fused.json")" '.clean == false and ([.findings[].kind] | index("event_id") != null)'
view=$(curl -s --max-time 30 -X POST "$API/privacy/ai-view" -H "Content-Type: application/json" -d "$(event mail-P10 "$H")")
test_json "What the local model would see is numbers and signal names only, and its scan is clean" "$view" \
  '.scan.clean == true and .scan.zone == "ai_view" and (.view.scores.combined_risk | type) == "number" and (.view.signals | length) > 0'
test_json "The model's view holds none of the hostile values" "[$(clean_of_bad "$(jq -c '.view' <<< "$view")")]" '.[0] == true'
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/privacy/scan" -H "Content-Type: application/json" -d "{\"event\":$(event mail-P10 "$H"),\"data\":[],\"zone\":\"nowhere\"}")
[ "$code" = "422" ] && pass "An unknown zone is rejected (422)" || fail "An unknown zone is rejected (got $code)"
code=$(curl -s --max-time 15 -o /dev/null -w "%{http_code}" -X POST "$API/privacy/scan" -H "Content-Type: application/json" -d "{\"event\":$(event mail-P10 "$H"),\"data\":[],\"zone\":\"ingest\"}")
[ "$code" = "422" ] && pass "A raw zone (ingest) cannot be scanned, by design (422)" || fail "A raw zone cannot be scanned (got $code)"
stats=$(curl -s --max-time 15 "$API/privacy" | jq -c '.stats')
test_json "Statistics: 6 exports made, none blocked, 6 scans" "$stats" \
  '.exports == 6 and .blocked == 0 and .scans == 6 and .scan_findings > 0'

echo "--- log redaction (through the real log handlers of the API)"
marker="https://bob:s3cretpw@Micros0ft-login.xyz:8443/Verify/Account?email=alice.smith@victim-corp.example from 203.0.113.77"
out=$(curl -s --max-time 15 -X POST "$API/privacy/redact" -H "Content-Type: application/json" -d "$(jq -nc --arg t "log test $marker" '{text: $t}')")
test_json "The redaction self-test returns the text with the URL, e-mail and IP removed" "$out" \
  '.redacted == "log test [url] from [ip]"'
sleep 1
logged=$(eval "$LOGS_CMD" 2>&1 | grep "redaction self-test")
if [ -z "$logged" ]; then
  fail "The API log shows the redaction self-test line (nothing found: check LOGS_CMD)"
else
  test_json "The line in the API log has the URL removed" "[\"$(echo "$logged" | tail -1 | sed 's/"/\\"/g')\"]" \
    '.[0] | (contains("[url]")) and (contains("s3cretpw") | not) and (contains("alice") | not) and (contains("victim-corp") | not) and (contains("203.0.113.77") | not)'
fi
leaks=$(eval "$LOGS_CMD" 2>&1 | grep -ciE "micros0ft|s3cretpw|alice\.smith|victim-corp|abcd1234|inv-77231")
[ "$leaks" = "0" ] && pass "None of the hostile values appears anywhere in the recent API log" || fail "Hostile values found in the API log ($leaks lines)"

echo "--- through n8n"
via=$(curl -s --max-time 400 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event mail-P10 "$H")")
if ! jq -e ".record_ref" <<< "$via" > /dev/null 2>&1; then
  warn "n8n private-export webhook did not answer (import and Publish the 'Phase10 - Private Export' workflow, see the guide)"
else
  test_json "n8n returns the pseudonymous export, with the same references as the direct call" "[$via,$a]" \
    '.[0].record_ref == .[1].record_ref and .[0].target.ref == .[1].target.ref and (.[0].route | type) == "string"'
  test_json "Nothing from the hostile event is in what n8n returned" "[$(clean_of_bad "$via")]" '.[0] == true'
fi
saved=$(eval "$N8N_ENV_CMD" 2>/dev/null | tr -d '\r\n ')
if [ "$saved" = "none" ]; then
  pass "n8n is set not to store execution data (EXECUTIONS_DATA_SAVE_ON_SUCCESS=none)"
else
  warn "n8n still stores execution data, including event payloads (apply docker-compose.override.yml, see the guide)"
fi

echo "--- files and the key"
if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
  if git check-ignore -q backend/app/data/privacy.key && git check-ignore -q backend/app/data/exports/x.jsonl; then
    pass "Git ignores the key file and the exports folder"
  else
    fail "Git does not ignore the key file or the exports folder (see step C1 of the guide)"
  fi
else
  warn "not inside a git repository, so the ignore rules were not checked"
fi
cli=$(eval "$CLI_CMD" 2>&1)
if grep -q "wrote 16 records" <<< "$cli" && grep -q "written file: 0" <<< "$cli"; then
  pass "Exporting the 16 sample events to a file: 16 records, 0 leaks in the independent re-check"
else
  fail "Exporting the sample events to a file (output: $(echo "$cli" | tr '\n' ' '))"
fi

echo "--- unit tests"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Privacy unit tests (configuration, keys, pseudonyms, scanner, redaction, export model, zones across the pipeline, fail closed)"
else
  fail "Privacy unit tests (run directly: docker compose exec api python -m app.privacy_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
