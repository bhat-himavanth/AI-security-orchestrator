#!/usr/bin/env bash
# Validates the Phase 1 pipeline: n8n -> FastAPI.

API="http://localhost:8000"
N8N="http://localhost:5678/webhook/security-event"
EVENT='{"event_id":"EVT-VALIDATE","event_type":"email","payload":{"url":"https://micros0ft-login.xyz"}}'

passed=0
failed=0

report() {
  if [ "$2" = "yes" ]; then
    echo "PASS  $1"
    passed=$((passed + 1))
  else
    echo "FAIL  $1"
    failed=$((failed + 1))
  fi
}

# 1. Both containers are running
running=$(docker compose ps --status running --services | wc -l)
[ "$running" -eq 2 ] && report "Both containers running" yes || report "Both containers running (found $running)" no

# 2. API health endpoint
health=$(curl -s --max-time 10 "$API/health")
[[ "$health" == *'"ok"'* ]] && report "API /health responds" yes || report "API /health responds" no

# 3. API analyze endpoint, called directly
direct=$(curl -s --max-time 10 -X POST "$API/analyze" -H "Content-Type: application/json" -d "$EVENT")
[[ "$direct" == *'"received"'* && "$direct" == *"EVT-VALIDATE"* ]] \
  && report "API /analyze works directly" yes || report "API /analyze works directly" no

# 4. Full pipeline through n8n (workflow must be published)
via_n8n=$(curl -s --max-time 20 -X POST "$N8N" -H "Content-Type: application/json" -d "$EVENT")
[[ "$via_n8n" == *'"received"'* && "$via_n8n" == *"EVT-VALIDATE"* ]] \
  && report "n8n -> API pipeline works" yes || report "n8n -> API pipeline works" no

# 5. Malformed input is rejected with HTTP 422
code=$(curl -s --max-time 10 -o /dev/null -w "%{http_code}" -X POST "$API/analyze" \
  -H "Content-Type: application/json" -d '{"bad":1}')
[ "$code" = "422" ] && report "Invalid input rejected (422)" yes || report "Invalid input rejected (got $code)" no

# 6. Ports are bound to localhost only
api_port=$(docker port orchestrator-api 2>/dev/null)
n8n_port=$(docker port orchestrator-n8n 2>/dev/null)
[[ "$api_port" == *"127.0.0.1"* && "$n8n_port" == *"127.0.0.1"* ]] \
  && report "Ports bound to 127.0.0.1 only" yes || report "Ports bound to 127.0.0.1 only" no

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
