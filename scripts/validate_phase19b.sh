#!/usr/bin/env bash
# Validates Phase 19b: the prominent-brand rule of the sandbox and the label filter / dropped terms of the text trainer.
# Run from the repository root after 'docker compose up -d --build' (the sandbox image changed). With the layer off the live page
# checks are skipped; with SANDBOX_ENABLED=true (in .env) they run and need internet access from the sandbox container.

API="http://localhost:8000"
TOKEN_CMD="${TOKEN_CMD:-docker compose exec -T api cat app/data/audit/api.token}"
SELFTEST_CMD="${SELFTEST_CMD:-docker compose exec -T sandbox python -m app.sandboxd.selftest}"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.sandbox_test}"
LABELS_CMD="${LABELS_CMD:-docker compose exec -T api python -m app.textlabels_test}"
TEXT_UNIT_CMD="${TEXT_UNIT_CMD:-docker compose exec -T api python -m app.textclf_test}"
ATTACK_UNIT_CMD="${ATTACK_UNIT_CMD:-docker compose exec -T api python -m app.attack_test}"
MAIL_UNIT_CMD="${MAIL_UNIT_CMD:-docker compose exec -T api python -m app.mailsignals_test}"
HELP_CMD="${HELP_CMD:-docker compose exec -T api python -m app.textclf --help}"

passed=0
failed=0
warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_text() { if echo "$2" | grep -Eq "$3"; then pass "$1"; else fail "$1"; fi; }
J="Content-Type: application/json"

echo "--- the files"
for file in backend/app/textlabels_test.py scripts/patch_phase19b.py; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
test_text "The probe reports the prominent brands" "$(grep -c brands_prominent backend/app/sandboxd/probe.py)" '^[1-9]'
test_text "The trainer knows --drop-terms and the labels command" "$($HELP_CMD 2>&1)" 'drop-terms'
test_text "... and labels" "$($HELP_CMD 2>&1)" 'labels'

echo "--- offline suites"
last=$($UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 173   Failed: 0" ] && pass "Sandbox layer unit tests: 173 checks" || fail "Sandbox layer unit tests (got: $last)"
last=$($LABELS_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 38   Failed: 0" ] && pass "Label filter and dropped terms tests: 38 checks" || fail "Label filter and dropped terms tests (got: $last)"
last=$($TEXT_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 295   Failed: 0" ] && pass "Text classifier unit tests unchanged: 295 checks" || fail "Text classifier unit tests (got: $last)"
last=$($ATTACK_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 142   Failed: 0" ] && pass "ATT&CK unit tests unchanged: 142 checks" || fail "ATT&CK unit tests (got: $last)"
last=$($MAIL_UNIT_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 115   Failed: 0" ] && pass "Mail signal unit tests unchanged: 115 checks" || fail "Mail signal unit tests (got: $last)"

echo "--- the browser, inside the sandbox container"
state=$(curl -s --max-time 30 "$API/sandbox/status")
last=$($SELFTEST_CMD 2>&1 | tail -1)
[ "$last" = "Passed: 49   Failed: 0" ] && pass "Browser self-test: 49 checks (a ribbon and a footer do not make a brand prominent; a title, a heading or a logo in the sign-in box do)" || fail "Browser self-test (got: $last; was the image rebuilt?)"

echo "--- a real page"
if [ "$(echo "$state" | jq -r '.enabled')" != "true" ]; then
  warn "The sandbox layer is off, so the live page check was skipped (put SANDBOX_ENABLED=true in .env and run: docker compose up -d api)"
else
  TOKEN=$(eval "$TOKEN_CMD" 2>/dev/null | tr -d '\r\n ')
  answer=$(curl -s --max-time 120 -X POST "$API/sandbox/detonate" -H "$J" -H "X-Audit-Token: $TOKEN" -d '{"url":"https://the-internet.herokuapp.com/login"}')
  if [ "$(echo "$answer" | jq -r '.visit.reached')" != "true" ]; then
    warn "the-internet.herokuapp.com/login could not be reached: $(echo "$answer" | jq -c '.visit')"
  else
    echo "      signals: $(echo "$answer" | jq -c '.signals')  verdict from the page: $(echo "$answer" | jq -r '.verdict_from_page')"
    if [ "$(echo "$answer" | jq -r '.signals | index("mail.sandbox_credential_form") != null')" = "true" ]; then pass "The practice login page is still seen as a credential form"; else fail "The practice login page is not seen as a credential form"; fi
    if [ "$(echo "$answer" | jq -r '.signals | index("mail.sandbox_brand_login") == null')" = "true" ]; then
      pass "It no longer counts as a brand login (the brand it names is outside its sign-in box)"
    else
      warn "It is still a brand login: a brand is named in its title, heading or sign-in box. Paste the signals line above"
    fi
  fi
fi

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
