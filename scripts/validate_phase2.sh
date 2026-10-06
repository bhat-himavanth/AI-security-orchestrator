#!/usr/bin/env bash
# Validates the Phase 2 module framework.

API="http://localhost:8000"
EVENT='{"event_id":"EVT-P2","event_type":"email","payload":{"url":"https://micros0ft-login.xyz"}}'
EXPECTED="domain_analyzer reputation typosquatting url_analyzer"

passed=0
failed=0

report() {
  if [ "$2" = "yes" ]; then
    echo "PASS  $1"; passed=$((passed + 1))
  else
    echo "FAIL  $1"; failed=$((failed + 1))
  fi
}

# 1. Registry lists exactly the four modules
names=$(curl -s --max-time 10 "$API/modules" | jq -r '.[].name' | sort | tr '\n' ' ' | sed 's/ $//')
[ "$names" = "$EXPECTED" ] && report "Registry lists the 4 modules" yes || report "Registry lists the 4 modules (got: $names)" no

# 2. Each module runs on its own endpoint and returns matching evidence
for name in $EXPECTED; do
  out=$(curl -s --max-time 10 -X POST "$API/modules/$name/run" -H "Content-Type: application/json" -d "$EVENT")
  ok=$(echo "$out" | jq -r --arg n "$name" 'select(.status=="ok" and .evidence[0].module==$n and .evidence[0].event_id=="EVT-P2") | "yes"')
  [ "$ok" = "yes" ] && report "Module $name returns valid evidence" yes || report "Module $name returns valid evidence" no
done

# 3. /analyze runs all modules
out=$(curl -s --max-time 10 -X POST "$API/analyze" -H "Content-Type: application/json" -d "$EVENT")
count=$(echo "$out" | jq '[.module_results[] | select(.status=="ok")] | length')
[ "$count" = "4" ] && report "/analyze runs all 4 modules" yes || report "/analyze runs all 4 modules (got $count)" no

# 4. Phase 1 response fields are preserved (no regression)
status=$(echo "$out" | jq -r '.status')
[ "$status" = "received" ] && report "Phase 1 response fields preserved" yes || report "Phase 1 response fields preserved" no

# 5. Unknown module returns 404
code=$(curl -s --max-time 10 -o /dev/null -w "%{http_code}" -X POST "$API/modules/nope/run" -H "Content-Type: application/json" -d "$EVENT")
[ "$code" = "404" ] && report "Unknown module returns 404" yes || report "Unknown module returns 404 (got $code)" no

# 6. Invalid input still returns 422
code=$(curl -s --max-time 10 -o /dev/null -w "%{http_code}" -X POST "$API/modules/url_analyzer/run" -H "Content-Type: application/json" -d '{"bad":1}')
[ "$code" = "422" ] && report "Invalid input rejected (422)" yes || report "Invalid input rejected (got $code)" no

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
