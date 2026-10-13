#!/usr/bin/env bash
# Live check of the Phase 3b data-source layer. Run it AFTER the first successful feed update:
#   docker compose exec api python -m app.intel.update
# For the offline logic tests run:  docker compose exec api python -m app.intel.selftest

API="http://localhost:8000"
SAMPLES_CMD="${SAMPLES_CMD:-docker compose exec -T api python -m app.intel.samples}"
MIN_TRANCO="${MIN_TRANCO:-50000}"
passed=0
failed=0
warned=0

pass() { echo "PASS  $1"; passed=$((passed + 1)); }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
warn() { echo "WARN  $1"; warned=$((warned + 1)); }

event() {
  echo "{\"event_id\":\"EVT-P3B\",\"payload\":{\"url\":\"$1\"}}"
}

# check <description> <module> <url> <jq filter that must print true>
check() {
  local out
  out=$(curl -s --max-time 15 -X POST "$API/modules/$2/run" -H "Content-Type: application/json" -d "$(event "$3")")
  if [ "$(echo "$out" | jq -r "$4" 2>/dev/null)" = "true" ]; then
    pass "$1"
  else
    fail "$1"
    echo "      got: $(echo "$out" | jq -c '[.evidence[]? | {finding, severity}]' 2>/dev/null)"
  fi
}

status=$(curl -s --max-time 15 "$API/intel/status")
feed() { echo "$status" | jq -r ".feeds.$1.$2 | tostring"; }

echo "--- data sources"
[ "$(feed public_suffix_list loaded)" = "true" ] && pass "Public Suffix List loaded" || fail "Public Suffix List loaded"
[ "$(feed tranco loaded)" = "true" ] && [ "$(feed tranco stale)" = "false" ] && pass "Tranco loaded and fresh" || fail "Tranco loaded and fresh"
[ "$(feed tranco records)" -ge "$MIN_TRANCO" ] 2>/dev/null && pass "Tranco has at least $MIN_TRANCO domains" || fail "Tranco has at least $MIN_TRANCO domains (got: $(feed tranco records))"
[ "$(feed openphish loaded)" = "true" ] && pass "OpenPhish loaded" || warn "OpenPhish not loaded (needs network access to openphish.com)"
[ "$(feed urlhaus loaded)" = "true" ] && pass "URLhaus loaded" || warn "URLhaus not loaded (needs ABUSECH_AUTH_KEY in .env, see the guide)"
[ "$(echo "$status" | jq -r '.tld_risk.computed')" = "true" ] && pass "TLD risk computed from feeds" || warn "TLD risk not computed (needs a threat feed and Tranco)"

samples=$(eval "$SAMPLES_CMD" 2>/dev/null)

echo "--- reputation on real feed data"
bad_url=$(echo "$samples" | jq -r '.bad_url.url // empty')
if [ -n "$bad_url" ]; then
  check "A URL taken from the feeds is flagged CRITICAL" reputation "$bad_url" \
    'any(.evidence[]; .finding == "Known malicious URL" and .severity == "CRITICAL" and (.evidence.sources | length) > 0)'
else
  warn "No feed URLs stored yet, skipped the feed lookup check"
fi
check "A popular site is not flagged" reputation "https://www.wikipedia.org/" \
  'any(.evidence[]; .finding == "Known safe domain" or .finding == "Popular domain")'

echo "--- typosquatting with dynamic brands"
check "Curated brand look-alike is HIGH" typosquatting "https://g00gle-login.xyz" \
  'any(.evidence[]; .finding == "Possible brand impersonation" and .severity == "HIGH" and .evidence.reference == "google.com")'
check "Official domain is trusted" typosquatting "https://accounts.google.com/" \
  'any(.evidence[]; .finding == "Trusted brand domain")'
mutated=$(echo "$samples" | jq -r '.brand.mutated // empty')
reference=$(echo "$samples" | jq -r '.brand.domain // empty')
if [ -n "$mutated" ]; then
  check "A brand found only in the ranking ($reference) is caught as $mutated" typosquatting "https://$mutated-login.xyz" \
    "any(.evidence[]; .finding == \"Possible brand impersonation\" and .severity == \"HIGH\" and .evidence.reference == \"$reference\" and .evidence.brand_source == \"tranco\")"
else
  warn "No ranking brand available for the dynamic brand check"
fi

echo "--- whole pipeline"
out=$(curl -s --max-time 30 -X POST "$API/analyze" -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-P3B","payload":{"url":"https://micros0ft-login.xyz","domain_age_days":2}}')
[ "$(echo "$out" | jq '[.module_results[] | select(.status == "ok")] | length')" = "4" ] \
  && pass "/analyze runs all 4 modules" || fail "/analyze runs all 4 modules"

echo
echo "Passed: $passed   Failed: $failed   Warnings: $warned"
[ "$failed" -eq 0 ]
