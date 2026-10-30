#!/usr/bin/env bash
# Validates Phase 20: the final evaluation tool and the assurance checks. Run from the repository root after 'docker compose up -d --build'.
# Offline: the unit suites, the assurance scenario (own temporary database), a collect/show/report round trip on the sample mail,
# and the earlier suites unchanged. The runs on your own mail and the AI timing are in the guide, not here.

UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.finaleval_test}"
ASSURE_UNIT_CMD="${ASSURE_UNIT_CMD:-docker compose exec -T api python -m app.assurance_test}"
ASSURE_CMD="${ASSURE_CMD:-docker compose exec -T api python -m app.assurance}"
FINAL_CMD="${FINAL_CMD:-docker compose exec -T api python -m app.finaleval}"
SANDBOX_UNIT_CMD="${SANDBOX_UNIT_CMD:-docker compose exec -T api python -m app.sandbox_test}"
LABELS_CMD="${LABELS_CMD:-docker compose exec -T api python -m app.textlabels_test}"
TEXT_UNIT_CMD="${TEXT_UNIT_CMD:-docker compose exec -T api python -m app.textclf_test}"
ATTACK_UNIT_CMD="${ATTACK_UNIT_CMD:-docker compose exec -T api python -m app.attack_test}"
MAIL_UNIT_CMD="${MAIL_UNIT_CMD:-docker compose exec -T api python -m app.mailsignals_test}"
NAME="validate20"
RUN="${RUN:-docker compose exec -T api}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_text() { if echo "$2" | grep -Eq "$3"; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)"  || fail "$1 (got: $last)"
}

echo "--- the files"
for file in backend/app/finaleval.py backend/app/finaleval_test.py backend/app/assurance.py backend/app/assurance_test.py backend/app/data/finaleval.json scripts/patch_phase20.py; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
test_text ".gitignore keeps the stored records out of git" "$(cat .gitignore)" 'data/eval/final/'

echo "--- offline suites"
suite "Final evaluation unit tests" "Passed: 105   Failed: 0" "$UNIT_CMD"
suite "Sandbox layer unit tests unchanged" "Passed: 173   Failed: 0" "$SANDBOX_UNIT_CMD"
suite "Label filter tests unchanged" "Passed: 38   Failed: 0" "$LABELS_CMD"
suite "Text classifier unit tests unchanged" "Passed: 295   Failed: 0" "$TEXT_UNIT_CMD"
suite "ATT&CK unit tests unchanged" "Passed: 142   Failed: 0" "$ATTACK_UNIT_CMD"
suite "Mail signal unit tests unchanged" "Passed: 115   Failed: 0" "$MAIL_UNIT_CMD"
out=$($ASSURE_UNIT_CMD 2>&1)
test_text "Assurance tests: the checks pass on the real code and fail when a protection is broken" "$out" 'all passed'

echo "--- the assurance scenario"
out=$($ASSURE_CMD 2>&1)
echo "$out" | grep -E '^(FAIL|Passed)' 
test_text "Every assurance check passes" "$out" 'Passed: 32   Failed: 0'
for area in Privacy "Human override" Fail-safe Audit; do test_text "Area '$area' is reported" "$out" "== $area"; done

echo "--- a round trip on the sample mail"
$RUN sh -c 'rm -rf /tmp/v20 && mkdir -p /tmp/v20/ph /tmp/v20/be && cd app/data/mail_samples &&
  cp attachment_exe.eml attachment_html.eml auth_fail.eml display_spoof.eml ip_link.eml phish_login.eml text_lure.eml text_mismatch.eml /tmp/v20/ph/ &&
  cp auth_pass.eml benign_newsletter.eml no_links.eml text_benign.eml safelink_wrapped.eml /tmp/v20/be/' >/dev/null 2>&1
out=$($FINAL_CMD collect $NAME --source "folder:/tmp/v20/ph?label=phishing&source=ph" --source "folder:/tmp/v20/be?label=benign&source=be" 2>&1)
test_text "collect stores the records" "$out" 'Saved 13 records'
out=$($FINAL_CMD show $NAME --reps 50 2>&1)
test_text "show prints the ablation table" "$out" 'configuration +recall'
test_text "... the paired comparison" "$out" 'full vs links_only'
test_text "... the time per message" "$out" 'Time per message'
test_text "... how often AI and sandbox run" "$out" 'sandbox visits per 1000'
out=$($FINAL_CMD report $NAME --assurance --reps 50 2>&1)
test_text "report gives Markdown with the assurance table" "$out" '\| Area \| Check \|'
stored=$($RUN sh -c "cat \${EVAL_DIR:-app/data/eval}/final/$NAME.records.jsonl" 2>&1)
if echo "$stored" | grep -Eqi 'https?://|@[a-z0-9-]+\.[a-z]'; then fail "The stored records hold a link or an address"; else pass "The stored records hold no link and no address"; fi
$RUN sh -c "rm -f \${EVAL_DIR:-app/data/eval}/final/$NAME.* && rm -rf /tmp/v20" >/dev/null 2>&1

echo "--- what this script cannot check"
warn "AI latency, the sandbox timing and the runs on your own mail are measured in the guide (they need Ollama, the sandbox and your mail)"

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
