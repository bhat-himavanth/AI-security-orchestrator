#!/usr/bin/env bash
# Validates Phase 22: retention. Run from the repository root after 'docker compose up -d --build'.
# Runs the unit suites, checks the retention endpoints on the running API, and runs the demonstration of a key's whole life
# (in a throw-away folder). It changes nothing real: the only call that could change state (a pass) is made as a dry run.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
TOKEN_CMD="${TOKEN_CMD:-$RUN cat app/data/audit/api.token}"
UNIT_CMD="${UNIT_CMD:-$RUN python -m app.retention_test}"
DEMO_CMD="${DEMO_CMD:-$RUN python -m app.retention demo}"
PRIVACY_UNIT_CMD="${PRIVACY_UNIT_CMD:-$RUN python -m app.privacy_test}"
AUDIT_UNIT_CMD="${AUDIT_UNIT_CMD:-$RUN python -m app.audit_test}"
INGEST_UNIT_CMD="${INGEST_UNIT_CMD:-$RUN python -m app.ingest_test}"
MAIL_UNIT_CMD="${MAIL_UNIT_CMD:-$RUN python -m app.mailsignals_test}"
DASH_UNIT_CMD="${DASH_UNIT_CMD:-$RUN python -m app.dashboard_test}"
ASSURE_UNIT_CMD="${ASSURE_UNIT_CMD:-$RUN python -m app.assurance_test}"
FINAL_UNIT_CMD="${FINAL_UNIT_CMD:-$RUN python -m app.finaleval_test}"
SANDBOX_UNIT_CMD="${SANDBOX_UNIT_CMD:-$RUN python -m app.sandbox_test}"
KEYMODE_CMD="${KEYMODE_CMD:-$RUN stat -c %a app/data/privacy.key}"
CONTAINER="${CONTAINER:-orchestrator-api}"
BAKED_CMD="${BAKED_CMD:-}"

passed=0; failed=0; warned=0
pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }
test_json() { if [ "$(echo "$2" | jq -r "$3" 2>/dev/null)" = "true" ]; then pass "$1"; else fail "$1"; fi; }
test_text() { if echo "$2" | grep -Eq "$3"; then pass "$1"; else fail "$1"; fi; }
suite() { # suite <label> <expected last line> <command>
  last=$($3 2>&1 | tail -1)
  [ "$last" = "$2" ] && pass "$1 ($(echo "$2" | grep -o "[0-9]*" | head -1) checks)" || fail "$1 (got: $last)"
}

echo "--- the files"
for file in backend/app/retention.py backend/app/data/retention.json backend/app/retention_test.py scripts/patch_phase22.py; do
  [ -f "$file" ] && pass "$file exists" || fail "$file is missing"
done
test_text "main.py mounts the retention endpoints" "$(cat backend/app/main.py)" 'app.include_router\(retention_router\)'
test_text "main.py stores the mail reference as a keyed hash" "$(cat backend/app/main.py)" 'message_reference\(answer'
test_text "the compose override starts the schedule" "$(cat docker-compose.override.yml)" 'RETENTION_AUTORUN'
test_text "git ignores the key file and its temporary copy" "$(cat .gitignore)" 'privacy\.key\*'
test_text "backend/.dockerignore keeps the key out of the image" "$(cat backend/.dockerignore 2>/dev/null)" 'app/data/privacy\.key\*'
$RUN test -f app/retention.py && pass "retention.py is inside the running image" || fail "retention.py is not in the image (rebuild: docker compose up -d --build)"

echo "--- offline suites"
suite "Retention tests" "Passed: 193   Failed: 0" "$UNIT_CMD"
suite "Privacy tests unchanged" "Passed: 129   Failed: 0" "$PRIVACY_UNIT_CMD"
suite "Audit tests unchanged" "Passed: 149   Failed: 0" "$AUDIT_UNIT_CMD"
suite "Ingest tests unchanged" "Passed: 120   Failed: 0" "$INGEST_UNIT_CMD"
suite "Mail signal tests (one line changed for the keyed reference)" "Passed: 115   Failed: 0" "$MAIL_UNIT_CMD"
suite "Dashboard tests (two checks added)" "Passed: 85   Failed: 0" "$DASH_UNIT_CMD"
out=$($ASSURE_UNIT_CMD 2>&1)
test_text "Assurance tests unchanged" "$out" 'all passed'
suite "Final evaluation unit tests unchanged" "Passed: 105   Failed: 0" "$FINAL_UNIT_CMD"
suite "Sandbox layer unit tests unchanged" "Passed: 173   Failed: 0" "$SANDBOX_UNIT_CMD"

echo "--- the demonstration (a throw-away folder; nothing real is touched)"
demo=$($DEMO_CMD 2>&1)
test_text "the record is found with two keys and not after the destruction" "$demo" '2 record\(s\) found with 2 key\(s\) tried'
test_text "the old reference cannot be reproduced after the destruction" "$demo" 'reproduces the old reference: False'
test_text "the audit check passes" "$demo" 'AUDIT OK'
test_text "the demonstration passes" "$demo" 'demonstration passed'

echo "--- the running API"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.22.0 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber)) >= 22'
status=$(curl -s --max-time 15 "$API/retention/status")
test_json "the status gives the limits" "$status" '.rotate_days == 30 and .destroy_after_days == 7 and .confirmable_days_at_most == 37 and (.tables_days | length == 5)'
test_json "the status names the current key" "$status" '.current.key_id | test("^[0-9a-f]{8}$")'
if echo "$status" | grep -Eq '[0-9a-f]{64}'; then fail "The status holds a 64-character hex string (key material?)"; else pass "The status holds no key material"; fi
test_json "the status key is the key the privacy layer reports" "$(jq -n --argjson a "$status" --argjson b "$(curl -s --max-time 15 "$API/privacy")" '{ok: ($a.current.key_id == $b.key.key_id)}')" '.ok'
if [ "$(echo "$status" | jq -r '.rotation_possible')" = "true" ]; then pass "the key is a key file, so it can be rotated"; else warn "the key comes from PRIVACY_KEY (or is temporary): the program cannot rotate it"; fi
if [ "$(echo "$status" | jq -r '.scheduler.running')" = "true" ]; then pass "the schedule is running"; else warn "the schedule is not running: rotation and clean-up only happen when you run them (RETENTION_AUTORUN=true in the override file, then docker compose up -d)"; fi
mode=$($KEYMODE_CMD 2>&1 | tr -d '\r')
[ "$mode" = "600" ] && pass "the key file is readable only by its owner" || warn "the key file mode is '$mode' (expected 600; if you set PRIVACY_KEY_FILE elsewhere this check looks at the wrong file)"
case "$(echo "$status" | jq -r '.key_file_on_mounted_folder')" in
  true) pass "the key file is on a mounted folder, so a rotated key survives a rebuild" ;;
  false) warn "the key file is NOT on a mounted folder: 'docker compose up --build' would bring back the key from the image (guide, part B6)" ;;
  *) warn "could not tell whether the key file is on a mounted folder" ;;
esac
if [ -z "$BAKED_CMD" ]; then
  image=$(docker inspect --format '{{.Image}}' "$CONTAINER" 2>/dev/null)
  [ -n "$image" ] && BAKED_CMD="docker run --rm --entrypoint sh $image -c 'ls /code/app/data/privacy.key* 2>/dev/null; exit 0'"
fi
if [ -z "$BAKED_CMD" ]; then
  warn "could not find the running image, so I could not check that the key is not inside it (guide, part B6)"
else
  baked=$(eval "$BAKED_CMD" 2>/dev/null | tr -d '\r')
  [ -z "$baked" ] && pass "the key file is not inside the image" || fail "the key file is inside the image ($baked): a destroyed key would live on in its layers (guide, part B6)"
fi
TOKEN=$($TOKEN_CMD 2>/dev/null | tr -d '\r\n')
[ -n "$TOKEN" ] || { echo "Could not read the audit token (TOKEN_CMD). Is the API running?"; exit 1; }
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST --max-time 15 "$API/retention/run")
[ "$code" = "403" ] && pass "a pass without the token is refused (403)" || fail "a pass without the token answered $code"
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST --max-time 15 "$API/retention/rotate")
[ "$code" = "403" ] && pass "a rotation without the token is refused (403)" || fail "a rotation without the token answered $code"
before=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
dry=$(curl -s --max-time 60 -X POST -H "X-Audit-Token: $TOKEN" -H 'Content-Type: application/json' -d '{"dry_run": true}' "$API/retention/run")
test_json "a dry pass answers and says it was a dry run" "$dry" '.dry_run == true and (.pruned.deleted | has("approvals") and has("records") and has("verdicts"))'
after=$(curl -s --max-time 15 "$API/audit/status" | jq -r '.entries')
[ "$before" = "$after" ] && pass "the dry pass added no audit entry ($before)" || fail "the dry pass changed the log ($before -> $after)"
verify=$(curl -s --max-time 60 "$API/audit/verify")
test_json "the audit chain and the tables agree" "$verify" '.ok == true and .chain_ok == true and .state.ok == true'
overview=$(curl -s --max-time 60 "$API/dashboard/api/overview")
test_json "the dashboard carries the retention state" "$overview" '(.layers.retention.current.key_id | test("^[0-9a-f]{8}$")) and (.layers.retention | has("tables_days"))'
lookup=$(curl -s --max-time 15 -X POST -H 'Content-Type: application/json' -d '{"event_id": "VALIDATE22-never-seen"}' "$API/audit/lookup")
test_json "a lookup reports how many keys it tried" "$lookup" '.found == false and (.keys_tried >= 1)'

echo "--- what this script cannot check"
warn "the Retention card on the dashboard needs a browser: open $API/dashboard, tab Layers (guide, part F)"
warn "a real rotation after $(echo "$status" | jq -r '.rotate_days') days cannot be waited for here: the unit tests and the demonstration move a clock forward instead"

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
