#!/usr/bin/env bash
# Validates Phase 11: the audit database. A tamper-evident log of pseudonymous records, the approval queue,
# actions and their release, analyst feedback and the cache. No model is called, so this takes seconds.
# Run it from the repository root.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event-audited"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.audit_test}"
CLI_CMD="${CLI_CMD:-docker compose exec -T api python -m app.audit}"
TOKEN_CMD="${TOKEN_CMD:-docker compose exec -T api cat app/data/audit/api.token}"
DB_CAT_CMD="${DB_CAT_CMD:-docker compose exec -T api sh -c 'cat app/data/audit/audit.db app/data/audit/audit.db-wal 2>/dev/null'}"
MODE_CMD="${MODE_CMD:-docker compose exec -T api stat -c %a app/data/audit/api.token}"
HEADER="X-Audit-Token"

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

# expect_code <description> <expected code> <actual code>
expect_code() {
  [ "$3" = "$2" ] && pass "$1" || fail "$1 (got $3)"
}

event() { echo "{\"event_id\":\"$1\",\"payload\":$2}"; }

# audited <event id> <payload> [query string]
audited() {
  curl -s --max-time 60 -X POST "$API/analyze/audited$3" -H "Content-Type: application/json" -d "$(event "$1" "$2")"
}

# send <method> <path> <token or -> [json body]: prints the body, then the HTTP code on its own last line
send() {
  local headers=(-H "Content-Type: application/json")
  [ "$3" != "-" ] && headers+=(-H "$HEADER: $3")
  if [ -n "$4" ]; then
    curl -s --max-time 30 -w "\n%{http_code}" -X "$1" "$API$2" "${headers[@]}" -d "$4"
  else
    curl -s --max-time 30 -w "\n%{http_code}" -X "$1" "$API$2" "${headers[@]}"
  fi
}
body_of() { sed '$d' <<< "$1"; }
code_of() { tail -n 1 <<< "$1"; }

BAD='["micros0ft","bob","s3cretpw","verify/account","alice","victim-corp","abcd1234","inv-77231","mail-p11","://","@"]'
clean_of_bad() {
  echo "$1" | jq --argjson bad "$BAD" -r 'tostring | ascii_downcase | . as $t | [$bad[] | select(. as $b | $t | contains($b))] | length == 0'
}

RUN=$(date +%s)
TOKEN=$(eval "$TOKEN_CMD" 2>/dev/null | tr -d '\r\n ')
[ -n "$TOKEN" ] || { echo "Could not read the audit token (TOKEN_CMD). Is the API running?"; exit 1; }

curl -s --max-time 15 -X POST "$API/policy/stats/reset" > /dev/null   # the policy circuit breaker counts per hour; start clean

S1="{\"url\":\"https://micros0ft-login-r$RUN.xyz/a\",\"domain_age_days\":2}"
S2="{\"url\":\"http://login.MICROS0FT-login-r$RUN.xyz:8080/b?x=1\",\"domain_age_days\":2}"
S3="{\"url\":\"https://micros0ft-login-r$RUN.xyz/c\",\"domain_age_days\":2}"
ADV="{\"url\":\"https://micros0ft-login-adv$RUN.xyz/a\",\"domain_age_days\":2}"
MID="{\"url\":\"https://completely-new-company-login-r$RUN.example\",\"domain_age_days\":3}"
CLEAN='{"url":"https://www.wikipedia.org","domain_age_days":8000}'
KNOWN='{"url":"https://login.malicious-example.test/verify"}'
H='{"url":"https://bob:s3cretpw@Micros0ft-login.xyz:8443/Verify/Account?email=alice.smith@victim-corp.example&token=ABCD1234efgh#frag","domain_age_days":2,"subject":"Invoice INV-77231 is overdue"}'

echo "--- the audit database at the start"
status=$(curl -s --max-time 15 "$API/audit/status")
test_json "/audit/status: a log with a head hash, the simulated executor, working tables" "$status" \
  '.entries >= 1 and (.head.hash | test("^[0-9a-f]{64}$")) and .executor == "simulated" and (.approvals | type) == "object" and (.actions | type) == "object"'
test_json "The chain, the anchors and the working tables verify" "$(curl -s --max-time 30 "$API/audit/verify")" '.ok == true and .chain_ok == true and .state.ok == true'

echo "--- decisions are stored and acted on"
r1=$(audited "v11-$RUN-a" "$S1" "?mode=baseline_only")
test_json "Strong evidence: stored, QUARANTINE executed on its own (simulated), nothing queued" "$r1" \
  '(.export.record_ref | test("^ev_[0-9a-f]{16}$")) and .audit.seq > 1 and .action.action == "QUARANTINE" and .action.status == "executed" and .action.reversible == true and .approval == null and .history.seen_before == false'
ref1=$(jq -r '.export.record_ref' <<< "$r1"); target=$(jq -r '.export.target.ref' <<< "$r1"); act1=$(jq -r '.action.id' <<< "$r1")
r2=$(audited "v11-$RUN-b" "$S2" "?mode=baseline_only")
test_json "The same domain under another subdomain, port and case is recognized, and the decision is not changed" "$r2" \
  '.history.seen_before == true and .history.repeat_count == 1 and .history.last_final_action == "QUARANTINE" and .export.final_action == "QUARANTINE" and .export.target.ref == "'"$target"'"'
rc=$(audited "v11-$RUN-clean" "$CLEAN" "?mode=baseline_only")
test_json "Clean target: ALLOW, no action, nothing queued" "$rc" '.export.final_action == "ALLOW" and .action == null and .approval == null'
rk=$(audited "v11-$RUN-known" "$KNOWN" "?mode=baseline_only")
test_json "Known threat: BLOCK executed, and marked as not reversible" "$rk" '.action.action == "BLOCK" and .action.status == "executed" and .action.reversible == false'
act_block=$(jq -r '.action.id' <<< "$rk")
rm_=$(audited "v11-$RUN-mid" "$MID" "?mode=baseline_only")
test_json "Unsure event (rules only): REVIEW lands in the analyst queue, no action runs" "$rm_" \
  '.export.final_action == "REVIEW" and .approval.queue == "analyst_review" and .approval.status == "pending" and .action == null'
ap_mid=$(jq -r '.approval.id' <<< "$rm_")
ra=$(audited "v11-$RUN-adv" "$ADV" "?mode=baseline_only&policy_mode=advisory")
test_json "advisory mode: the QUARANTINE waits in the approval queue and does not run" "$ra" \
  '.approval.queue == "approval" and .approval.proposed_action == "QUARANTINE" and .action == null and .export.execution == "pending_approval"'
ap_adv=$(jq -r '.approval.id' <<< "$ra")
rh=$(audited "mail-P11-$RUN" "$H" "?mode=baseline_only")
test_json "A hostile link: nothing from it (host, password, e-mail, token, subject, event id) is in the response" "[$(clean_of_bad "$rh")]" '.[0] == true'
entries=$(curl -s --max-time 15 "$API/audit/entries?subject=$ref1")
test_json "The log shows decision, action planned, action executed for the first event, in order" "$entries" \
  '[.[].kind] == ["decision","action_planned","action_executed"]'
all=$(curl -s --max-time 15 "$API/audit/entries?subject=$(jq -r '.export.record_ref' <<< "$rh")&limit=200")
test_json "The log entries of the hostile link hold none of its values" "[$(clean_of_bad "$all")]" '.[0] == true'
look=$(curl -s --max-time 15 -X POST "$API/audit/lookup" -H "Content-Type: application/json" -d "{\"event_id\":\"v11-$RUN-a\"}")
test_json "An event id leads to its stored entries through the keyed reference" "$look" '.found == true and .record_ref == "'"$ref1"'" and (.entries | length) == 3'
test_json "An unknown event id finds nothing" "$(curl -s --max-time 15 -X POST "$API/audit/lookup" -H "Content-Type: application/json" -d '{"event_id":"never-seen-event"}')" '.found == false'

echo "--- the approval queue (changes need the token)"
pending=$(curl -s --max-time 15 "$API/approvals?status=pending&limit=200")
test_json "Both waiting items are in the pending list" "$pending" '[.[].id] | (index("'"$ap_adv"'") != null) and (index("'"$ap_mid"'") != null)'
out=$(send POST "/approvals/$ap_adv/decide" - '{"decision":"approve","analyst":"ana"}')
expect_code "Deciding without a token is refused (403)" 403 "$(code_of "$out")"
out=$(send POST "/approvals/$ap_adv/decide" "wrong-token-wrong-token" '{"decision":"approve","analyst":"ana"}')
expect_code "Deciding with a wrong token is refused (403)" 403 "$(code_of "$out")"
out=$(send POST "/approvals/$ap_mid/decide" "$TOKEN" '{"decision":"approve","analyst":"ana"}')
expect_code "An analyst-review item cannot be approved, it needs a verdict (422)" 422 "$(code_of "$out")"
out=$(send POST "/approvals/$ap_adv/decide" "$TOKEN" '{"decision":"approve","analyst":"ana.one","note":"checked, see https://example.org/x"}')
test_json "Approving runs the proposed action, and the note is stored with the URL removed" "$(body_of "$out")" \
  '.approval.status == "approved" and .approval.note == "checked, see [url]" and .action.action == "QUARANTINE" and .action.status == "executed" and .action.source == "approval"'
out=$(send POST "/approvals/$ap_adv/decide" "$TOKEN" '{"decision":"reject","analyst":"ana"}')
expect_code "An item that is already decided cannot be decided again (409)" 409 "$(code_of "$out")"
out=$(send POST "/approvals/$ap_mid/decide" "$TOKEN" '{"decision":"phishing","analyst":"ana"}')
test_json "A verdict resolves an analyst-review item" "$(body_of "$out")" '.approval.status == "resolved" and .approval.decision == "phishing" and .action == null'
out=$(send POST "/approvals/ap_nothing/decide" "$TOKEN" '{"decision":"approve","analyst":"ana"}')
expect_code "An unknown approval is 404" 404 "$(code_of "$out")"
out=$(send POST "/approvals/$ap_adv/decide" "$TOKEN" '{"decision":"approve","analyst":"Not A Slug!"}')
expect_code "A bad analyst name is refused (422)" 422 "$(code_of "$out")"

echo "--- feedback and the cache (they annotate, they never decide)"
out=$(send POST "/feedback" "$TOKEN" "{\"record_ref\":\"$ref1\",\"verdict\":\"benign\",\"analyst\":\"ana\",\"note\":\"a customer site\"}")
test_json "Feedback on a stored record is accepted" "$(body_of "$out")" '.verdict == "benign" and .target_ref == "'"$target"'"'
r3=$(audited "v11-$RUN-c" "$S3" "?mode=baseline_only")
test_json "The next decision on that domain shows the analyst verdict as history, and is still the system's own decision" "$r3" \
  '.history.analyst_verdict == "benign" and .history.repeat_count == 2 and .export.final_action == "QUARANTINE" and .action.action == "QUARANTINE"'
test_json "The cache entry counts the three sightings and keeps the verdict" "$(curl -s --max-time 15 "$API/cache/$target")" '.hits == 3 and .analyst_verdict == "benign"'
out=$(send POST "/feedback" "$TOKEN" '{"record_ref":"ev_0000000000000000","verdict":"benign","analyst":"ana"}')
expect_code "Feedback for an unknown record is 404" 404 "$(code_of "$out")"

echo "--- releasing actions"
out=$(send POST "/actions/$act1/release" "$TOKEN" '{"analyst":"ana","note":"false alarm"}')
test_json "A quarantine can be released" "$(body_of "$out")" '.status == "released" and .reversible == true'
out=$(send POST "/actions/$act1/release" "$TOKEN" '{"analyst":"ana"}')
expect_code "A released action cannot be released again (409)" 409 "$(code_of "$out")"
out=$(send POST "/actions/$act_block/release" "$TOKEN" '{"analyst":"ana"}')
expect_code "A BLOCK cannot be released (409)" 409 "$(code_of "$out")"
out=$(send POST "/actions/$act1/release" - '{"analyst":"ana"}')
expect_code "Releasing without a token is refused (403)" 403 "$(code_of "$out")"
test_json "The released action is in the list" "$(curl -s --max-time 15 "$API/actions?status=released&limit=200")" '[.[].id] | index("'"$act1"'") != null'
out=$(send POST "/approvals/expire" "$TOKEN")
test_json "Expiring old approvals runs (nothing is old enough yet)" "$(body_of "$out")" '.expired == 0'

echo "--- tamper evidence"
out=$(send POST "/audit/anchor" -)
expect_code "Anchoring without a token is refused (403)" 403 "$(code_of "$out")"
out=$(send POST "/audit/anchor" "$TOKEN")
test_json "An anchor records the current head in a separate file" "$(body_of "$out")" '.seq > 1 and (.hash | test("^[0-9a-f]{64}$"))'
final=$(curl -s --max-time 30 "$API/audit/verify")
test_json "After everything: the chain, the anchor and the working tables all agree" "$final" '.ok == true and .anchors.checked >= 1 and .anchors.ok == true and .state.ok == true'
demo=$(eval "$CLI_CMD demo" 2>&1)
if grep -q "tamper detected: yes" <<< "$demo" && grep -q "original: AUDIT OK" <<< "$demo"; then
  pass "Tamper demonstration: an entry changed in a copy is found, the original is intact"
else
  fail "Tamper demonstration (output: $(echo "$demo" | tr '\n' ' '))"
fi

echo "--- privacy of the stored data"
dbleaks=$(eval "$DB_CAT_CMD" 2>/dev/null | grep -a -ciE "micros0ft|s3cretpw|alice|victim-corp|abcd1234|inv-77231|mail-p11|v11-$RUN|completely-new-company|malicious-example|wikipedia")
[ "$dbleaks" = "0" ] && pass "The database file holds no host, domain, credential, e-mail or event id from any event used here" || fail "Sensitive values found in the database file ($dbleaks lines)"
mode=$(eval "$MODE_CMD" 2>/dev/null | tr -d '\r\n ')
[ "$mode" = "600" ] && pass "The token file is readable only by its owner (mode 600)" || fail "Token file mode is '$mode', expected 600"
if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
  if git check-ignore -q backend/app/data/audit/audit.db && git check-ignore -q backend/app/data/audit/api.token && git check-ignore -q backend/app/data/audit/audit.db.anchors.jsonl; then
    pass "Git ignores the database, the token and the anchors"
  else
    fail "Git does not ignore the audit folder (see step C1 of the guide)"
  fi
else
  warn "not inside a git repository, so the ignore rules were not checked"
fi

echo "--- through n8n"
via=$(curl -s --max-time 120 -X POST "$N8N" -H "Content-Type: application/json" -d "$(event "v11-$RUN-n8n" "$S1" )")
if ! jq -e ".audit.seq" <<< "$via" > /dev/null 2>&1; then
  warn "n8n audited webhook did not answer (import and Publish the 'Phase11 - Audited' workflow, see the guide)"
else
  test_json "n8n returns the stored record with its audit sequence number and the action" "$via" \
    '.export.final_action == "QUARANTINE" and .audit.seq > 1 and .action.status == "executed" and .history.seen_before == true'
fi

echo "--- unit tests"
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Failed: 0"; then
  pass "Audit unit tests (chain, tamper evidence, decisions, approvals, actions, executors, cache, privacy, concurrency)"
else
  fail "Audit unit tests (run directly: docker compose exec api python -m app.audit_test)"
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
