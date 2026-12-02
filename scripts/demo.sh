#!/usr/bin/env bash
# A guided demonstration of the orchestrator: both use cases (phishing mail and links, API traffic), the analyst's side,
# privacy, the audit log and the evaluation answers. Run from the repository root with the stack up:
#
#   docker compose up -d
#   bash scripts/demo.sh            # pauses after each step; press Enter to go on
#   PAUSE=0 bash scripts/demo.sh    # runs straight through (a rehearsal)
#
# It writes demo events into the real audit log, as any traffic would. Nothing is sent outside this machine.

API="${API:-http://localhost:8000}"
RUN="${RUN:-docker compose exec -T api}"
SAMPLES="${SAMPLES:-backend/app/data/mail_samples}"
PAUSE="${PAUSE:-1}"
SIM_URL="${SIM_URL:-http://localhost:8000}"   # the API as the container sees it

bold=$(tput bold 2>/dev/null); dim=$(tput dim 2>/dev/null); plain=$(tput sgr0 2>/dev/null)

step() {
  echo
  echo "${bold}==== $1 ====${plain}"
  [ -n "$2" ] && echo "${dim}$2${plain}"
}

wait_for_enter() {
  [ "$PAUSE" = "1" ] && read -r -p "  [Enter] " _
  return 0
}

post() {  # post <path> <json>
  curl -s --max-time 120 -X POST -H "Content-Type: application/json" "$API$1" -d "$2"
}

mail() {  # mail <sample name>: send one message from the samples and show what the system decided
  local answer
  answer=$(jq -Rs '{raw: .}' "$SAMPLES/$1.eml" | curl -s --max-time 120 -X POST -H "Content-Type: application/json" "$API/ingest/email?policy_mode=advisory" -d @-)
  printf "  %-18s %-11s links %-2s  message signals: %s\n" "$1" "$(echo "$answer" | jq -r .verdict)" \
    "$(echo "$answer" | jq -r .links_found)" "$(echo "$answer" | jq -r '(.mail.signals // []) | if length == 0 then "-" else join(", ") end')"
}

# ---------------------------------------------------------------------------------------------------------------
step "0. Is everything running?" "The API, the audit log, the local language model, and who decides mail."
curl -s --max-time 10 "$API/health" | jq -c . || { echo "The API is not answering on $API: run docker compose up -d"; exit 1; }
curl -s "$API/audit/verify" | jq -c '{chain_intact: .chain_ok, entries}'
curl -s "$API/ai/status" | jq -c '{local_model: .model, reachable, model_present}'
curl -s "$API/mail/decider" | jq -c '{mail_decided_by: .decider}'
curl -s "$API/ai/advice" | jq -c '{ai_advice_made_automatically: .automatic, max_per_hour}'
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "1. Use case 1, one link: cheap checks, fusion, rules, policy" "A brand look-alike on a cheap domain, then a well-known site."
for url in "https://paypal-secure-login.verify-now.xyz/signin" "https://www.wikipedia.org/"; do
  echo "  $url"
  post /analyze/audited "{\"event_id\":\"demo-$RANDOM\",\"payload\":{\"url\":\"$url\"}}" | jq -c '.export | {
      risk: .combined_risk, uncertainty: .data_uncertainty,
      signals: [.signals[] | select(.direction == "risk") | .signal], correlations,
      action: .final_action, decided_by, route, stored_as: .target.ref}'
done
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "2. Use case 1, whole e-mails: links plus the message itself" "Each message gets one verdict from all its layers (advisory mode: containments wait for a person)."
for sample in benign_newsletter phish_login auth_fail display_spoof attachment_exe text_lure_link; do
  mail "$sample"
done
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "3. Privacy: what was stored" "The log keeps keyed hashes and signal names, never the address, the message or its text."
entries=$(curl -s "$API/audit/entries?limit=200")
echo "  times 'verify-now' (the phishing domain) appears in the last 200 log entries: $(echo "$entries" | grep -o 'verify-now' | wc -l)"
echo "  the stored decision on that link, as it is in the log:"
echo "$entries" | jq -c '[.[] | select(.kind == "decision" and .payload.export.target.brand == "paypal")] | last | .payload.export | {record_ref, target: .target.ref, brand: .target.brand, signals: [.signals[].signal], final_action}'
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "4. Use case 2, one API batch" "A normal shopper and a client sending SQL injection that the database answers with errors."
batch='{"source": "demo", "records": [
  {"client_ip": "203.0.113.20", "method": "GET", "path": "/api/v1/products", "status": 200, "user_agent": "Mozilla/5.0"},
  {"client_ip": "203.0.113.20", "method": "GET", "path": "/api/v1/products/42", "status": 200, "user_agent": "Mozilla/5.0"},
  {"client_ip": "198.51.100.66", "method": "GET", "path": "/api/v1/search", "query": "q=1'"'"' OR '"'"'1'"'"'='"'"'1", "status": 500,
   "user_agent": "sqlmap/1.8", "response": {"sample": "You have an error in your SQL syntax"}},
  {"client_ip": "198.51.100.66", "method": "GET", "path": "/api/v1/search", "query": "q=1 UNION SELECT username,password FROM users--",
   "status": 500, "user_agent": "sqlmap/1.8"}]}'
post /ingest/api "$batch" | jq -c '{requests: .records, clients, allowed, raised: [.verdicts[] | {client_ref, action: .final_action, signals, correlations, owasp, attack, executed: .action.status}]}'
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "5. Use case 2, nineteen attack scenarios" "Labelled simulated traffic: each batch mixes normal users with one OWASP API Top 10 attack."
$RUN python -m app.apisec.simulate --post "$SIM_URL"
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "6. The analyst's side" "Open the console in the browser now."
echo "  analyst console:  $API/dashboard"
echo "  full dashboard:   $API/dashboard?view=full   (Overview, Approvals, Mail, API, Layers, Audit, Evaluation, Policy, Try it)"
curl -s "$API/approvals?status=pending" | jq -c '{waiting_for_a_person: length, by_proposed_action: (group_by(.proposed_action) | map({(.[0].proposed_action): length}) | add)}'
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "7. The audit log is tamper-evident" "Every decision, approval, AI answer and setting change is one link in a hash chain."
curl -s "$API/audit/verify" | jq -c '{chain_intact: .chain_ok, entries, first_break, head: .head.hash[0:16]}'
wait_for_enter

# ---------------------------------------------------------------------------------------------------------------
step "8. Who decides, and why: the five answers from held-out data" "Each rule was written before its data was seen; finalreport --apply set the system from them."
$RUN python -m app.finalreport 2>/dev/null | grep -E "^QUESTION|^  answer:"
echo
echo "${bold}End of the demonstration.${plain}"
