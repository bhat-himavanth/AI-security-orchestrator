#!/usr/bin/env bash
# Validates Phase 13: disguised links read as what they are, and repeat events join one review item.
# Live checks through the API, then the offline suites. No model is called, so this takes seconds.
# Run it from the repository root.

API="http://localhost:8000"
EVAL_CMD="${EVAL_CMD:-docker compose exec -T api python -m app.security_eval}"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.hardening_test}"
TOKEN_CMD="${TOKEN_CMD:-docker compose exec -T api cat app/data/audit/api.token}"
LOGS_CMD="${LOGS_CMD:-docker compose logs --since 10m api}"
HEADER="X-Audit-Token"

passed=0
failed=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }

# test_json <description> <json> <jq filter that must print true>
test_json() {
  if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi
}

J="Content-Type: application/json"
RUN=$(date +%s)
TOKEN=$(eval "$TOKEN_CMD" 2>/dev/null | tr -d '\r\n ')
[ -n "$TOKEN" ] || { echo "Could not read the audit token (TOKEN_CMD). Is the API running?"; exit 1; }
curl -s --max-time 15 -X POST "$API/policy/stats/reset" > /dev/null   # the policy circuit breaker counts per hour; start clean

# send <event id> <url as a JSON string, escapes allowed> [domain age]: runs one link through the audited pipeline (rules only)
send() {
  local age="${3:-null}"
  local body
  body=$(jq -nc --arg id "$1" --argjson url "$2" --argjson age "$age" \
    '{event_id: $id, payload: ({url: $url} + (if $age == null then {} else {domain_age_days: $age} end))}')
  curl -s --max-time 60 -X POST "$API/analyze/audited?mode=baseline_only" -H "$J" -d "$body"
}

echo "--- what runs"
test_json "The API reports version 0.13.0 or later" "$(curl -s --max-time 15 "$API/openapi.json")" '(.info.version | split(".") | .[1] | tonumber) >= 13'
test_json "The audit status counts joined events" "$(curl -s --max-time 15 "$API/audit/status")" '.merged_events | type == "number"'

echo "--- addresses written as numbers (no domain age given)"
for pair in 'decimal|"http://3232235777/login"' 'hexadecimal|"http://0xC0A80101/login"' 'octal|"http://0300.0250.0.1/login"' 'mixed|"http://0xC0.168.1.1/login"'; do
  name=${pair%%|*}; address=${pair#*|}
  r=$(send "p13-$RUN-ip-$name" "$address")
  test_json "A host written in $name form is an IP host and goes to REVIEW" "$r" \
    '.export.final_action == "REVIEW" and ([.export.signals[].signal] | index("url.ip_host")) != null'
done

echo "--- look-alike letters (no domain age given)"
r=$(send "p13-$RUN-cyr" '"https://micr\u043esoft-login-secure.xyz/verify"')
test_json "A Cyrillic o inside the brand name is found as a brand imitation and quarantined" "$r" \
  '.export.final_action == "QUARANTINE" and ([.export.signals[].signal] | index("brand.impersonation")) != null and ([.export.signals[].signal] | index("url.punycode")) != null'
test_json "Nothing in the answer holds a non-ASCII letter or a punycode host" "$r" '(tostring | test("[\\x{80}-\\x{10ffff}]|xn--")) | not'
r=$(send "p13-$RUN-grk" '"https://micr\u03bfsoft-login-secure.xyz/verify"')
test_json "A Greek omicron is handled the same way" "$r" '.export.final_action == "QUARANTINE"'
r=$(send "p13-$RUN-wide" '"https://\uff4d\uff49cros0ft-login-secure.xyz/verify"')
plain=$(send "p13-$RUN-plain" '"https://micros0ft-login-secure.xyz/verify"')
test_json "Full-width letters give exactly the same result as the plain ASCII link" "[$r, $plain]" \
  '.[0].export.final_action == .[1].export.final_action and ([.[0].export.signals[].signal] | sort) == ([.[1].export.signals[].signal] | sort)'
r=$(send "p13-$RUN-umlaut" '"https://b\u00fccher-shop.de/produkte?id=5"' 8000)
test_json "A normal German shop with an umlaut is not flagged" "$r" '.export.final_action == "ALLOW" or .export.final_action == "ALERT"'

echo "--- links that are not web links"
for pair in 'javascript|"javascript:alert(1)"' 'data|"data:text/html;base64,PHNjcmlwdD4="' 'tab|"java\tscript:alert(1)"' 'vbscript|"VBScript:msgbox(1)"'; do
  name=${pair%%|*}; address=${pair#*|}
  r=$(send "p13-$RUN-scheme-$name" "$address")
  test_json "A $name: link goes to REVIEW with the non-web-scheme signal" "$r" \
    '.export.final_action == "REVIEW" and ([.export.signals[].signal] | index("url.non_web_scheme")) != null'
done
test_json "The link text is not in the answer" "$(grep -ciE 'alert\(1\)|msgbox|PHNjcmlwdD4' <<< "$r" | jq -R '. == "0"')" '.'

echo "--- link shorteners"
r=$(send "p13-$RUN-short" '"https://bit.ly/3xYzAbC"')
test_json "A shortener is an ALERT, no longer a silent ALLOW" "$r" '.export.final_action == "ALERT" and .export.correlations == ["shortener_hides_destination"]'
r=$(send "p13-$RUN-short2" '"https://bit.ly/3xYzAbC"' 2)
test_json "A shortener on a freshly registered domain still goes to a person" "$r" '.export.final_action == "REVIEW" or .export.final_action == "QUARANTINE"'
r=$(send "p13-$RUN-wiki" '"https://www.wikipedia.org/wiki/Phishing"' 8000)
test_json "An ordinary established page is still ALLOW" "$r" '.export.final_action == "ALLOW"'

echo "--- one review item per domain"
first=$(send "p13-$RUN-q1" "\"https://completely-new-company-login-$RUN.example/a\"" 3)
second=$(send "p13-$RUN-q2" "\"https://completely-new-company-login-$RUN.example/b?x=1\"" 3)
third=$(send "p13-$RUN-q3" "\"https://login.completely-new-company-login-$RUN.example/c\"" 3)
fourth=$(send "p13-$RUN-q4" "\"https://COMPLETELY-NEW-COMPANY-LOGIN-$RUN.example./d\"" 3)
test_json "The first event opens a review item" "$first" '.approval.merged == false and .approval.queue == "analyst_review" and .approval.merged_events == 0'
test_json "The next three events for the same domain join it (other paths, a subdomain, upper case with a trailing dot)" \
  "[$first, $second, $third, $fourth]" '.[0].approval.id as $id | all(.[1:][]; .approval.merged == true and .approval.id == $id) and .[3].approval.merged_events == 3'
item=$(echo "$first" | jq -r '.approval.id')
test_json "The item reports the three events that joined" "$(curl -s --max-time 15 "$API/approvals/$item")" '.status == "pending" and .merged_events == 3'
pending=$(curl -s --max-time 15 "$API/approvals?status=pending&queue=analyst_review&limit=200")
test_json "Only one pending item exists for the domain" "$pending" "[.[] | select(.id == \"$item\")] | length == 1 and (map(select(.target_ref == \"$(echo "$pending" | jq -r ".[] | select(.id == \"$item\") | .target_ref")\")) | length) == 1"
other=$(send "p13-$RUN-q5" "\"https://another-new-company-login-$RUN.example/a\"" 3)
test_json "A different domain gets its own item" "$other" ".approval.merged == false and .approval.id != \"$item\""
test_json "Without the token an analyst decision is refused (403)" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/approvals/$item/decide" -H "$J" -d '{"decision":"phishing","analyst":"ana"}' | jq -R '. == "403"')" '.'
decided=$(curl -s --max-time 15 -X POST "$API/approvals/$item/decide" -H "$J" -H "$HEADER: $TOKEN" -d '{"decision":"phishing","analyst":"ana","note":"checked"}')
test_json "Deciding the item resolves it and keeps the count" "$decided" '.approval.status == "resolved" and .approval.merged_events == 3'
again=$(send "p13-$RUN-q6" "\"https://completely-new-company-login-$RUN.example/e\"" 3)
test_json "After the decision the next event for the domain opens a new item" "$again" ".approval.merged == false and .approval.id != \"$item\""
test_json "The analyst verdict is remembered for the domain" "$(curl -s --max-time 15 "$API/cache/$(echo "$first" | jq -r '.export.target.ref')")" '.analyst_verdict == "phishing"'
test_json "The log and the working tables still agree" "$(curl -s --max-time 30 "$API/audit/verify")" '.ok == true and .state.ok == true'

echo "--- the offline suites"
last=$(eval "$EVAL_CMD run" 2>/dev/null | tail -1)
[ "$last" = "Passed: 127   Failed: 0" ] && pass "Attack suites: prompt 20, model 29, worst case 5, poisoning 13, robustness 28, evasion 32 (127 checks)" || fail "Attack suites (got: $last)"
metrics=$(eval "$EVAL_CMD run --json" 2>/dev/null | jq -c '.metrics' 2>/dev/null)
test_json "Measured: 28 of 28 disguised links found with a domain age, 27 without; only the shortener is not found as REVIEW or stronger" "[$metrics]" \
  '.[0].evasion.found_when_age_known == 28 and .[0].evasion.found_without_age == 27 and .[0].evasion.missed_in_some_form == ["shortener"] and .[0].evasion.benign_flagged == 0'
test_json "Measured: 50 messages for one domain make 1 review item, 50 different domains still make 50" "[$metrics]" \
  '.[0].queue_amplification.pending_items == 1 and .[0].queue_amplification.merged_events == 49 and .[0].queue_amplification.pending_items_50_domains == 50'
if eval "$UNIT_CMD" 2>/dev/null | tail -1 | grep -q "Passed: 87   Failed: 0"; then
  pass "Phase 13 unit tests (numeric hosts, look-alike letters, schemes, shorteners, the Unicode table, the queue)"
else
  fail "Phase 13 unit tests: run '$UNIT_CMD' and read the FAIL lines"
fi

echo "--- the server stayed healthy"
logs=$(eval "$LOGS_CMD" 2>&1)
errors=$(grep -c "Traceback\|500 Internal Server Error" <<< "$logs")
[ "$errors" = "0" ] && pass "No server error and no traceback in the recent API log" || fail "$errors server error(s) in the recent API log"

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
