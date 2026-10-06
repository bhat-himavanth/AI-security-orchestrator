#!/usr/bin/env bash
# Validates the Phase 3 security checks.
# Expects the default setup: live domain lookups (ENABLE_RDAP_LOOKUP) switched off.

API="http://localhost:8000"
passed=0
failed=0

event() {
  echo "{\"event_id\":\"EVT-P3\",\"payload\":$1}"
}

# check <description> <api path> <event json> <jq filter that must print true>
check() {
  local out
  out=$(curl -s --max-time 15 -X POST "$API$2" -H "Content-Type: application/json" -d "$3")
  if [ "$(echo "$out" | jq -r "$4" 2>/dev/null)" = "true" ]; then
    echo "PASS  $1"
    passed=$((passed + 1))
  else
    echo "FAIL  $1"
    echo "      got: $(echo "$out" | jq -c '[.evidence[]? | {finding, severity}]' 2>/dev/null)"
    failed=$((failed + 1))
  fi
}

NOTHING_ABOVE_INFO='([.evidence[] | select(.severity != "INFO")] | length) == 0'

echo "--- url_analyzer"
check "IP-based URL is flagged HIGH" /modules/url_analyzer/run \
  "$(event '{"url":"http://192.168.1.10/login/verify"}')" \
  'any(.evidence[]; .finding == "Host is an IP address" and .severity == "HIGH")'
check "Clean URL raises nothing above INFO" /modules/url_analyzer/run \
  "$(event '{"url":"https://www.wikipedia.org/wiki/Main_Page"}')" \
  "$NOTHING_ABOVE_INFO"
check "@ trick is flagged HIGH" /modules/url_analyzer/run \
  "$(event '{"url":"https://paypal.com@evil.example.xyz/a"}')" \
  'any(.evidence[]; .finding == "URL contains an @ sign" and .severity == "HIGH")'
check "Malformed URL is flagged" /modules/url_analyzer/run \
  "$(event '{"url":"http://[bad"}')" \
  'any(.evidence[]; .finding == "Malformed URL")'
check "Event without a URL is handled" /modules/url_analyzer/run \
  "$(event '{}')" \
  'any(.evidence[]; .finding == "No usable URL in event")'

echo "--- domain_analyzer"
check "2-day-old .xyz domain: HIGH age + suspicious TLD" /modules/domain_analyzer/run \
  "$(event '{"url":"https://micros0ft-login.xyz","domain_age_days":2}')" \
  'any(.evidence[]; .finding == "Recently registered domain" and .severity == "HIGH") and any(.evidence[]; .finding == "Suspicious top-level domain")'
check "Old .com domain raises nothing above INFO" /modules/domain_analyzer/run \
  "$(event '{"url":"https://example.com","domain_age_days":4000}')" \
  "$NOTHING_ABOVE_INFO and any(.evidence[]; .finding == \"Established domain\")"
check "Missing age is reported as unavailable" /modules/domain_analyzer/run \
  "$(event '{"url":"https://nonexistent-host.invalid"}')" \
  'any(.evidence[]; .finding == "Domain age unavailable")'

echo "--- typosquatting"
check "micros0ft-login.xyz imitates microsoft.com" /modules/typosquatting/run \
  "$(event '{"url":"https://micros0ft-login.xyz"}')" \
  'any(.evidence[]; .finding == "Possible brand impersonation" and .severity == "HIGH" and .evidence.reference == "microsoft.com" and .evidence.technique == "character substitution")'
check "microsoft.com.evil.xyz subdomain trick is HIGH" /modules/typosquatting/run \
  "$(event '{"url":"https://microsoft.com.evil.xyz/login"}')" \
  'any(.evidence[]; .finding == "Possible brand impersonation" and .severity == "HIGH")'
check "goggle.com is MEDIUM" /modules/typosquatting/run \
  "$(event '{"url":"https://goggle.com"}')" \
  'any(.evidence[]; .finding == "Possible brand impersonation" and .severity == "MEDIUM")'
check "login.microsoft.com is a trusted brand domain" /modules/typosquatting/run \
  "$(event '{"url":"https://login.microsoft.com/"}')" \
  'any(.evidence[]; .finding == "Trusted brand domain")'
check "wikipedia.org shows no impersonation" /modules/typosquatting/run \
  "$(event '{"url":"https://www.wikipedia.org"}')" \
  'any(.evidence[]; .finding == "No brand impersonation detected")'

echo "--- reputation"
check "Blocklisted domain is CRITICAL" /modules/reputation/run \
  "$(event '{"url":"https://login.malicious-example.test/verify"}')" \
  'any(.evidence[]; .finding == "Known malicious domain" and .severity == "CRITICAL")'
check "Allowlisted domain is known safe" /modules/reputation/run \
  "$(event '{"url":"https://www.github.com/x"}')" \
  'any(.evidence[]; .finding == "Known safe domain")'
check "Unlisted domain is unknown" /modules/reputation/run \
  "$(event '{"url":"https://micros0ft-login.xyz"}')" \
  'any(.evidence[]; .evidence.reputation == "unknown")'

echo "--- full pipeline"
check "/analyze: 4 modules ok and at least 2 HIGH findings" /analyze \
  "$(event '{"url":"https://micros0ft-login.xyz","domain_age_days":2}')" \
  '([.module_results[] | select(.status == "ok")] | length) == 4 and ([.module_results[].evidence[] | select(.severity == "HIGH")] | length) >= 2'

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
