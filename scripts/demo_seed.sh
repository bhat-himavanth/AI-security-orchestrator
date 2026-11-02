#!/usr/bin/env bash
# Fills the audit log with demonstration records so that the dashboard has something to show: a mix of links (benign, grey, phishing) in the
# three policy modes, and the sample messages of the repository. Run from the repository root with the API up.
# The audit log is append-only, so these records stay in it. Run this only in a demonstration environment.

API="${API:-http://localhost:8000}"
SAMPLES="${SAMPLES:-backend/app/data/mail_samples}"
J="Content-Type: application/json"

link() { # link <policy mode> <url> <domain age in days>
  curl -s -o /dev/null -X POST "$API/analyze/audited?mode=baseline_only&policy_mode=$1" -H "$J" \
    -d "$(jq -n --arg id "SEED-$RANDOM$RANDOM" --arg url "$2" --argjson age "$3" '{event_id: $id, payload: {url: $url, domain_age_days: $age}}')"
}

echo "links in advisory mode"
link advisory "https://www.wikipedia.org/" 9000
link advisory "https://github.com/anthropics" 6000
link advisory "https://docs.python.org/3/library/json.html" 9000
link advisory "https://www.deltabeacon.net/pricing" 200
link advisory "https://paypal-secure-login.verify-account.xyz/signin" 3
link advisory "https://amazon-support-billing.site/help" 5
link advisory "https://1inkedin-update.xyz/verify?e=1" 2
link advisory "http://198.51.100.7/login" 1
link advisory "https://t.co/q2phh6b" 2
link advisory "https://bit.ly/3xYzAbc" 10

echo "links in semi_auto mode"
link semi_auto "https://www.microsoft.com/en-us/security" 9000
link semi_auto "https://netflix-account-verify.top/login" 4
link semi_auto "https://secure-chase-online.verify-id.xyz/auth" 2
link semi_auto "https://xn--pypal-4ve.com/secure" 3
link semi_auto "https://malicious-example.test/pay" 1

echo "links in auto mode"
link auto "https://apple-id-locked.support-center.xyz/unlock" 2
link auto "https://dropbox-share-doc.site/view" 3
link auto "https://www.nytimes.com/" 9000

echo "sample messages"
for file in "$SAMPLES"/*.eml; do
  jq -n --rawfile raw "$file" '{raw: $raw}' | curl -s -o /dev/null --max-time 120 -X POST "$API/ingest/email?mode=baseline_only&policy_mode=advisory" -H "$J" -d @-
done

echo "done:"
curl -s "$API/audit/status" | jq -c '{entries, by_kind, approvals}'
