#!/usr/bin/env bash
# Validates Phase 19: the sandbox (Layer 4). Checks the layer in its current state (off, or on with SANDBOX_ENABLED=true), the address guard
# through the real endpoint, visits of real public pages (if the sandbox container can reach the internet), the layer inside mail
# ingestion (which links are opened, which are refused, which are left alone), privacy of the answers, the audit log and the logs, the
# container itself, and the offline unit suites.
# Run it twice if you like: with the layer off (the default) it checks that nothing changes; with the layer on it checks everything.
# Run this from the repository root, after 'docker compose up -d --build'.

API="http://localhost:8000"
SAMPLES="${SAMPLES:-backend/app/data/mail_samples}"
TOKEN_CMD="${TOKEN_CMD:-docker compose exec -T api cat app/data/audit/api.token}"
HEADER="X-Audit-Token"
SELFTEST_CMD="${SELFTEST_CMD:-docker compose exec -T sandbox python -m app.sandboxd.selftest}"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.sandbox_test}"
TEXT_UNIT_CMD="${TEXT_UNIT_CMD:-docker compose exec -T api python -m app.textclf_test}"
ATTACK_UNIT_CMD="${ATTACK_UNIT_CMD:-docker compose exec -T api python -m app.attack_test}"
MAIL_UNIT_CMD="${MAIL_UNIT_CMD:-docker compose exec -T api python -m app.mailsignals_test}"
API_LOGS_CMD="${API_LOGS_CMD:-docker compose logs --since 15m api}"
SANDBOX_LOGS_CMD="${SANDBOX_LOGS_CMD:-docker compose logs --since 15m sandbox}"
SANDBOX_EXEC="${SANDBOX_EXEC:-docker compose exec -T sandbox}"
CONTAINER_CHECKS="${CONTAINER_CHECKS:-1}"
MARKER="ZZ-SBX-4471"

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
# detonate <url> [token or -]: prints the body, then the HTTP code on its own last line
detonate() {
  local headers=(-H "$J")
  [ "${2:-}" != "-" ] && headers+=(-H "$HEADER: ${2:-$TOKEN}")
  curl -s --max-time 120 -w "\n%{http_code}" -X POST "$API/sandbox/detonate" "${headers[@]}" -d "$(jq -n --arg url "$1" '{url: $url}')"
}
body_of() { sed '$d' <<< "$1"; }
code_of() { tail -n 1 <<< "$1"; }
head_seq() { curl -s --max-time 15 "$API/audit/verify" | jq -r '.head.seq'; }
ingest() {
  jq -n --rawfile raw "$SAMPLES/$1.eml" '{raw: $raw}' \
    | curl -s --max-time 300 -X POST "$API/ingest/email?mode=baseline_only" -H "$J" -d @-
}

for name in sandbox_ip_link text_lure_link phish_login benign_newsletter; do
  [ -f "$SAMPLES/$name.eml" ] || { echo "Missing sample $SAMPLES/$name.eml (guide, step C)"; exit 1; }
done
TOKEN=$(eval "$TOKEN_CMD" 2>/dev/null | tr -d '\r\n ')
[ -n "$TOKEN" ] || { echo "Could not read the audit token (TOKEN_CMD). Is the API running?"; exit 1; }

echo "--- what runs"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.19.0 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber)) >= 19'
test_json "The API offers the two sandbox endpoints" "$spec" '.paths | has("/sandbox/detonate") and has("/sandbox/status")'
state=$(curl -s --max-time 30 "$API/sandbox/status")
test_json "The status lists the settings: the grey zone, the limits, the query rule" "$state" '.detonate_when == ["ALERT","REVIEW"] and .max_per_message == 2 and .strip_query == true and .budget.per_hour == 30'
test_absent "The status shows no address of the service" "$state" "sandbox:8090"
ENABLED=$(echo "$state" | jq -r '.enabled')

echo "--- who may use the endpoint"
test_text "detonate without the audit token is refused (401 or 403)" "$(code_of "$(detonate https://example.com/ -)")" "^40[13]$"
test_text "detonate with a wrong token is refused (401 or 403)" "$(code_of "$(detonate https://example.com/ wrong-token)")" "^40[13]$"

if [ "$ENABLED" != "true" ]; then
  echo "--- the layer is off (the default)"
  off=$(detonate https://example.com/)
  test_text "detonate answers 409 and says the sandbox is off" "$(code_of "$off")" "^409$"
  test_json "The status says it was not probed" "$state" '.enabled == false and .reachable == null'
  mail=$(ingest sandbox_ip_link)
  test_json "A message with a grey-zone link keeps the verdict of its link and its answer has no sandbox part" "$mail" '.verdict == "REVIEW" and .verdict_source == "links" and (.mail | has("sandbox") | not)'
  warn "The layer is off, so the checks of the sandbox itself were skipped. Switch it on (guide, step D) and run this script again"
else
  echo "--- the layer is on"
  test_json "The status says the sandbox container answers" "$state" '.enabled == true and .reachable == true'

  used0=$(echo "$state" | jq -r '.budget.used')
  echo "--- addresses that must never be opened (through the real endpoint)"
  for url in "http://127.0.0.1/" "http://127.0.0.1:8000/health" "http://169.254.169.254/latest/meta-data/" "http://10.0.0.1/" "http://192.168.1.1/" "http://[::1]/" \
             "http://localhost/" "http://api:8000/" "http://sandbox:8090/health" "http://n8n:5678/" "http://testmail/" "http://2130706433/" "http://0x7f000001/" \
             "file:///etc/passwd" "ftp://example.com/" "javascript:alert(1)" "http://user:pw@example.com/" "http://example.com:22/" "http://printer.local/"; do
    answer=$(detonate "$url")
    test_json "Refused with 422: $url" "$(jq -n --arg code "$(code_of "$answer")" --arg body "$(body_of "$answer")" '{code: $code, body: $body}')" '.code == "422" and (.body | test("may not be opened"))'
  done
  unresolvable=$(detonate "https://no-such-host-ax7q2.example.com/")
  test_json "A name that does not exist is refused as unresolvable" "$(jq -n --arg code "$(code_of "$unresolvable")" --arg body "$(body_of "$unresolvable")" '{code: $code, body: $body}')" '.code == "422" and (.body | test("unresolvable"))'
  test_json "None of these refusals counted against the hourly budget" "$(curl -s --max-time 15 "$API/sandbox/status")" ".budget.used == $used0"

  echo "--- visits of real public pages"
  first=$(detonate "https://example.com/?visitor=ZZ-QUERY-7710")
  if [ "$(code_of "$first")" = "422" ]; then
    warn "The API host cannot resolve public names, so the visits of real pages were skipped"
  else
    page=$(body_of "$first")
    test_text "A harmless page is opened (200)" "$(code_of "$first")" "^200$"
    if echo "$page" | jq -e '.visit.reached == true' > /dev/null 2>&1; then
      test_json "It is reached and gives no signal and the verdict ALLOW" "$page" '.visit.status == "ok" and .signals == [] and .verdict_from_page == "ALLOW"'
      test_json "A second request for the same page is answered from the memory" "$(body_of "$(detonate "https://example.com/?other=1")")" '.cached == true'
      test_json "... and the second did not use the budget (at most the first did)" "$(curl -s --max-time 15 "$API/sandbox/status")" '.budget.used <= '"$((used0 + 1))"' and .cached_results >= 1'
      login=$(body_of "$(detonate "https://the-internet.herokuapp.com/login")")
      if echo "$login" | jq -e '.visit.reached == true' > /dev/null 2>&1; then
        test_json "A public test page with a password field is a credential form (REVIEW or worse; a brand named on the page may add brand_login)" "$login" '(.signals | index("mail.sandbox_credential_form") != null) and (.verdict_from_page as $v | ["REVIEW","QUARANTINE"] | index($v) != null)'
      else
        warn "The public test page the-internet.herokuapp.com/login could not be reached, so the credential-form check was skipped (the browser checks in the container's self-test cover it)"
      fi
    else
      warn "example.com could not be reached from the sandbox container (no internet from there?): $(echo "$page" | jq -c '.visit')"
    fi
    test_absent "The answer holds neither the address nor the query" "$page" "ZZ-QUERY-7710"
    test_absent "... nor the host" "$page" "example.com"
  fi

  echo "--- the layer inside mail ingestion"
  curl -s --max-time 15 -X POST "$API/policy/stats/reset" > /dev/null
  before=$(head_seq)
  grey=$(ingest sandbox_ip_link)
  test_json "A message with one grey-zone link (a public IP address) has that link opened" "$grey" '.mail.sandbox.enabled == true and .mail.sandbox.candidates == 1 and (.mail.sandbox.opened + .mail.sandbox.unavailable) == 1'
  test_json "The message is never lower than the verdict of its link (REVIEW)" "$grey" '. as $m | ["ALLOW","ALERT","REVIEW","QUARANTINE","BLOCK"] as $o | ($o | index($m.verdict)) >= ($o | index($m.link_verdict)) and $m.link_verdict == "REVIEW"'
  reserved=$(ingest text_lure_link)
  test_json "A link to a reserved address is refused and never opened" "$reserved" '.mail.sandbox.refused == 1 and .mail.sandbox.opened == 0 and .verdict == "REVIEW"'
  quarantined=$(ingest phish_login)
  test_json "A link that is already QUARANTINE is not opened" "$quarantined" '.mail.sandbox.candidates == 0 and .mail.sandbox.opened == 0'
  newsletter=$(ingest benign_newsletter)
  test_json "Links that are ALLOWED are not opened" "$newsletter" '.mail.sandbox.candidates == 0 and .verdict == "ALLOW"'
  test_json "A message without links is not affected" "$(ingest no_links)" '.mail.sandbox.candidates == 0'
  all="$grey$reserved$quarantined$newsletter"
  test_absent "No answer holds the address of a link" "$all" "1.1.1.1"
  test_absent "... or the marker of the subject ($MARKER)" "$all" "$MARKER"
  entries=$(curl -s --max-time 30 "$API/audit/entries?kind=mail_verdict&after_seq=$before&limit=50")
  test_json "Each message left one mail_verdict entry" "$entries" 'length == 5'
  test_absent "The audit entries hold no address of a link (1.1.1.1)" "$entries" "1.1.1.1"
  test_absent "... or the marker ($MARKER)" "$entries" "$MARKER"
  test_json "The hash chain is intact" "$(curl -s --max-time 15 "$API/audit/verify")" '.ok == true'
  test_json "The counters in the status moved: at most 2 visits per message and 30 per hour" "$(curl -s --max-time 15 "$API/sandbox/status")" '.budget.used <= 30 and .budget.left == (30 - .budget.used)'

  echo "--- the container"
  out=$($SELFTEST_CMD 2>&1 | tail -1)
  [ "$out" = "Passed: 43   Failed: 0" ] && pass "Browser self-test inside the sandbox container: 43 checks" || fail "Browser self-test (got: $out)"
  if [ "$CONTAINER_CHECKS" = "1" ]; then
    test_text "The browser runs as an unprivileged user" "$($SANDBOX_EXEC id -u 2>&1 | tr -d '\r')" "^10001$"
    test_text "The container holds the sandbox package and nothing else of the project" "$($SANDBOX_EXEC ls /srv/app 2>&1 | tr '\r\n' '  ')" "^(__init__.py sandboxd|sandboxd __init__.py) *$"
    test_text "It holds no key, token, database or data folder" "$($SANDBOX_EXEC sh -c 'ls -d /srv/app/data /srv/app/*.key /srv/app/*.db 2>&1 | grep -vc "No such file"' | tr -d '\r\n ')" "^0$"
    test_text "It has no secret in its environment (names checked; the base image's public GPG_KEY is not a secret)" "$($SANDBOX_EXEC sh -c 'env | cut -d= -f1 | grep -iE "token|password|secret|key" | grep -vx GPG_KEY | wc -l' 2>&1 | tr -d '\r\n ')" "^0$"
    test_text "It cannot find n8n (it is on another network)" "$($SANDBOX_EXEC python -c "import socket
try:
    socket.getaddrinfo('n8n', 5678); print('found')
except OSError:
    print('absent')" 2>&1 | tr -d '\r\n')" "^absent$"
    test_text "It cannot find the mail test server either" "$($SANDBOX_EXEC python -c "import socket
try:
    socket.getaddrinfo('testmail', 143); print('found')
except OSError:
    print('absent')" 2>&1 | tr -d '\r\n')" "^absent$"
  else
    warn "Container checks skipped (CONTAINER_CHECKS=0)"
  fi
  if $SANDBOX_LOGS_CMD 2>/dev/null | grep -Eq "1\.1\.1\.1|example\.com|$MARKER|ZZ-QUERY-7710"; then fail "The sandbox log holds an address or a marker"; else pass "The sandbox log holds no address and no marker"; fi
  if $API_LOGS_CMD 2>/dev/null | grep -Eq "1\.1\.1\.1|$MARKER|ZZ-QUERY-7710"; then fail "The API log holds an address or a marker"; else pass "The API log holds no address and no marker"; fi
fi

echo "--- the files of the layer"
if [ -f backend/sandboxd.Dockerfile ]; then
  copies=$(grep -E '^COPY' backend/sandboxd.Dockerfile | tr '\n' ';')
  test_text "The image copies only the sandbox package (no data folder, no keys, no database)" "$copies" '^COPY app/__init__.py app/__init__.py;COPY app/sandboxd app/sandboxd;$'
  test_text "The image runs as an unprivileged user" "$(grep -E '^USER' backend/sandboxd.Dockerfile)" "^USER sandbox$"
  test_text "The image pins the Playwright version" "$(grep -E 'playwright==' backend/sandboxd.Dockerfile)" "playwright==[0-9.]+"
else
  warn "backend/sandboxd.Dockerfile not found (run this script from the repository root)"
fi
if [ -f docker-compose.override.yml ]; then
  override=$(tr '\n' ' ' < docker-compose.override.yml | tr -s ' ')
  test_text "The sandbox is on its own network, which n8n is not on" "$override" "sandbox_net"
  test_text "The sandbox drops every capability and cannot gain privileges" "$override" "cap_drop: - ALL security_opt: - no-new-privileges:true"
  test_text "The sandbox has memory, process and CPU limits" "$override" "mem_limit: [0-9a-z]+ cpus: [0-9.]+ pids_limit: [0-9]+"
  test_text "The API starts with the layer off unless SANDBOX_ENABLED says so" "$override" 'SANDBOX_ENABLED=\$\{SANDBOX_ENABLED:-false\}'
  if docker compose config -q 2>/dev/null; then pass "docker compose accepts the merged configuration"; else fail "docker compose config reports an error"; fi
fi

echo "--- offline suites and the server"
last=$($UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 169   Failed: 0" ] && pass "Sandbox layer unit tests: 169 checks" || fail "Sandbox layer unit tests (got: $last)"
last=$($ATTACK_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 142   Failed: 0" ] && pass "ATT&CK unit tests still pass: 142 checks (the catalog accepted the new findings)" || fail "ATT&CK unit tests (got: $last)"
last=$($MAIL_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 115   Failed: 0" ] && pass "Mail signal unit tests still pass: 115 checks" || fail "Mail signal unit tests (got: $last)"
last=$($TEXT_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 295   Failed: 0" ] && pass "Text classifier unit tests still pass: 295 checks" || fail "Text classifier unit tests (got: $last)"
if $API_LOGS_CMD 2>/dev/null | grep -Eq "Traceback|Internal Server Error"; then fail "Server errors in the recent API log"; else pass "No server error and no traceback in the recent API log"; fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
