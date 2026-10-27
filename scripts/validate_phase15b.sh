#!/usr/bin/env bash
# Validates Phase 15b: evidence about the message as a whole (link text, sender, authentication results, attachment names),
# the mail rules that may raise a verdict, and the audit entries for every message and every mailbox change.
# Live checks through the API with the committed sample messages (rules only, no model), then the offline suites.
# Run it from the repository root.

API="http://localhost:8000"
SAMPLES="backend/app/data/mail_samples"
UNIT_CMD="${UNIT_CMD:-docker compose exec -T api python -m app.mailsignals_test}"
INGEST_CMD="${INGEST_CMD:-docker compose exec -T api python -m app.ingest_test}"
CLI_CMD="${CLI_CMD:-docker compose exec -T api python -m app.ingest eml app/data/mail_samples/auth_fail.eml --mode baseline_only}"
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

# ingest <sample name>: posts one .eml file as the raw message (rules only)
ingest() {
  jq -n --rawfile raw "$SAMPLES/$1.eml" '{raw: $raw}' \
    | curl -s --max-time 120 -X POST "$API/ingest/email?mode=baseline_only" -H "$J" -d @-
}

[ -d "$SAMPLES" ] || { echo "Cannot find $SAMPLES. Run this from the repository root."; exit 1; }
TOKEN=$(eval "$TOKEN_CMD" 2>/dev/null | tr -d '\r\n ')
[ -n "$TOKEN" ] || { echo "Could not read the audit token (TOKEN_CMD). Is the API running?"; exit 1; }

echo "--- what runs"
spec=$(curl -s --max-time 15 "$API/openapi.json")
test_json "The API reports version 0.15.1 or later" "$spec" '(.info.version | split(".") | (.[1] | tonumber) * 100 + (.[2] | tonumber)) >= 1501'
test_json "The API offers POST /ingest/outcome" "$spec" '.paths | has("/ingest/outcome")'

echo "--- the link text"
a=$(ingest text_mismatch)
test_json "A link that shows paypal.com and leads elsewhere: raised by the mail rules (REVIEW, or QUARANTINE when the links alone are already ALERT)" "$a" '.verdict_source == "mail" and ((.link_verdict == "ALLOW" and .verdict == "REVIEW") or (.link_verdict == "ALERT" and .verdict == "QUARANTINE" and (.mail.rules | index("text_mismatch_risky_link") != null)))'
test_json "Both link-text signals are named" "$a" '.mail.signals == ["mail.link_text_brand_mismatch", "mail.link_text_mismatch"]'
test_json "No single link is named as the cause" "$a" '.verdict_event == null'
test_json "The counts say one link was checked and differed" "$a" '.mail.counts.anchors_checked == 1 and .mail.counts.link_text_mismatches == 1'

echo "--- the sender and the servers' verdict"
b=$(ingest auth_fail)
test_json "A failed SPF and DMARC check with a Reply-To elsewhere: REVIEW" "$b" '.verdict == "REVIEW" and .verdict_source == "mail" and .mail.rules == ["auth_fail", "auth_fail_reply_to"]'
c=$(ingest auth_pass)
test_json "Checks that pass change nothing: ALLOW from the links" "$c" '.verdict == "ALLOW" and .verdict_source == "links" and .mail.signals == []'
d=$(ingest display_spoof)
test_json "A display name PayPal on a foreign domain with failed checks: QUARANTINE" "$d" '.verdict == "QUARANTINE" and .verdict_source == "mail" and (.mail.signals | index("mail.display_name_brand") != null)'
test_json "The message had no links at all" "$d" '.reason == "no_links" and .links_analyzed == 0'

echo "--- attachments"
e=$(ingest attachment_exe)
test_json "invoice.pdf.exe: QUARANTINE, executable and double extension" "$e" '.verdict == "QUARANTINE" and .mail.signals == ["mail.attachment_double_extension", "mail.attachment_executable"]'
f=$(ingest attachment_html)
test_json "A .html attachment: REVIEW" "$f" '.verdict == "REVIEW" and .mail.signals == ["mail.attachment_html"]'

echo "--- the earlier samples are unchanged"
g=$(ingest phish_login)
test_json "The phishing message is still QUARANTINE decided by its link" "$g" '.verdict == "QUARANTINE" and .verdict_source == "links" and .verdict_event == .results[0].event_id'
h=$(ingest safelink_wrapped)
test_json "The wrapped link is still QUARANTINE" "$h" '.verdict == "QUARANTINE" and .verdict_source == "links"'
i=$(ingest benign_newsletter)
test_json "The newsletter is still ALLOW or ALERT with no mail signal" "$i" '(.verdict == "ALLOW" or .verdict == "ALERT") and .mail.signals == []'
j=$(ingest ip_link)
test_json "The numeric IP link is still REVIEW" "$j" '.verdict == "REVIEW" and .verdict_source == "links"'

echo "--- one audit entry for every message"
head_seq=$(curl -s --max-time 30 "$API/audit/verify" | jq -r '.head.seq')
mails=$(curl -s --max-time 30 "$API/audit/entries?kind=mail_verdict&after_seq=$((head_seq - 150))&limit=100")
test_json "The answers carry their audit position" "$(jq -s . <<< "$a$b$d$e")" 'all(.[]; .audit.seq != null)'
test_json "The newest mail_verdict entries hold the verdicts, signals and rules" "$mails" 'map(select(.payload.source == "mail")) | length >= 5 and all(.[]; (.payload | has("signals") and has("rules") and has("verdict") and has("link_verdict")))'
test_json "The entry of the spoofed message names its rules" "$mails" 'any(.[]; .payload.rules == ["auth_fail", "display_brand", "display_brand_auth_fail"])'

echo "--- the mailbox report needs the audit token"
body='{"message_ref":"0123456789abcdef","verdict":"QUARANTINE","action":"move","done":true}'
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/ingest/outcome" -H "$J" -d "$body")
[ "$code" = "403" ] && pass "Without the token the report is refused (403)" || fail "Without the token the report is refused (got $code)"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/ingest/outcome" -H "$J" -H "$HEADER: wrong-token-value-0123456789" -d "$body")
[ "$code" = "403" ] && pass "A wrong token is refused (403)" || fail "A wrong token is refused (got $code)"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/ingest/outcome" -H "$J" -H "$HEADER: $TOKEN" -d '{"message_ref":"short","verdict":"ALLOW","action":"move","done":true}')
[ "$code" = "422" ] && pass "A malformed report is refused (422)" || fail "A malformed report is refused (got $code)"
ok=$(curl -s --max-time 15 -X POST "$API/ingest/outcome" -H "$J" -H "$HEADER: $TOKEN" -d "$body")
test_json "A report with the token is recorded" "$ok" '.seq != null and (.hash | length == 64)'
head_seq=$(curl -s --max-time 30 "$API/audit/verify" | jq -r '.head.seq')
moved=$(curl -s --max-time 30 "$API/audit/entries?kind=mailbox_action&after_seq=$((head_seq - 5))&limit=10")
test_json "The log shows the move under the message reference" "$moved" 'any(.[]; .subject == "0123456789abcdef" and .payload == {"verdict": "QUARANTINE", "action": "move", "done": true})'
test_json "The audit chain still verifies" "$(curl -s --max-time 60 "$API/audit/verify")" '.ok == true and .chain_ok == true'

echo "--- privacy"
entries=$(curl -s --max-time 30 "$API/audit/entries?after_seq=$((head_seq - 120))&limit=200")
answers="$a$b$c$d$e$f$g$h$i$j"
leaks=0
for word in ZZ-MARKER-8842 ZZ-SENDER-8842 ZZ-ATTACH-8842 invoice.pdf.exe statement.html "PayPal Support" mailer-notes shipments-update tracker-example other-domain; do
  grep -qF -- "$word" <<< "$answers" && leaks=$((leaks + 1))
  grep -qF -- "$word" <<< "$entries" && leaks=$((leaks + 1))
done
[ "$leaks" = "0" ] && pass "No subject, sender, display name, file name, link text or domain in the answers or in the audit log" || fail "$leaks leak(s) into an answer or the audit log"
grep -q "ZZ-ATTACH-8842" "$SAMPLES/attachment_exe.eml" && grep -q "ZZ-SENDER-8842" "$SAMPLES/display_spoof.eml" && pass "The samples do carry the markers the check looks for" || fail "A marker is missing from a sample"

echo "--- the offline suites"
last=$(eval "$UNIT_CMD" 2>/dev/null | tail -1)
[ "$last" = "Passed: 115   Failed: 0" ] && pass "Mail evidence unit tests: 115 checks" || fail "Mail evidence unit tests (got: $last)"
last=$(eval "$INGEST_CMD" 2>/dev/null | tail -1)
[ "$last" = "Passed: 120   Failed: 0" ] && pass "Ingestion unit tests unchanged: 120 checks" || fail "Ingestion unit tests (got: $last)"

echo "--- the command line tool"
out=$(eval "$CLI_CMD" 2>&1)
grep -q "verdict REVIEW \[raised by the mail rules: auth_fail, auth_fail_reply_to\]" <<< "$out" && pass "The eml command says when the mail rules raised the verdict" || fail "The eml command (got: $out)"

echo "--- the server stayed healthy"
logs=$(eval "$LOGS_CMD" 2>&1)
errors=$(grep -c "Traceback\|500 Internal Server Error" <<< "$logs")
[ "$errors" = "0" ] && pass "No server error and no traceback in the recent API log" || fail "$errors server error(s) in the recent API log"

echo
echo "Passed: $passed   Failed: $failed"
[ "$failed" -eq 0 ]
