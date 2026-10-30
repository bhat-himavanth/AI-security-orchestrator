# Final evaluation: mailfinal

Created 2026-10-30T05:14:27+00:00. 1236 messages (262 phishing, 974 benign) used of 3991 read; skipped: {'copy': 116, 'in the training split of the text model': 2625, 'label filter': 14}.
Operating point `review_or_higher`: a detection is a verdict in REVIEW, QUARANTINE, BLOCK.

## Data

| Source | Class | Messages |
|---|---|---|
| my-inbox | benign | 974 |
| phish-archive | phishing | 262 |

Text model: `real2.text` (c9c2f731ef6fb099), trained on `real2`; its training messages are excluded. Threat feeds: off.

Notes:

- The threat feeds were off (offline rules only). Old mail would be judged against today's lists, which is not a fair test of the feeds; run with --feeds on only to see what they add.
- Every source holds one class, so a difference between classes can be a difference between sources (see Phase 18). The false-positive rate of your own mail is the figure least affected by this.
- Link verdicts are the rules' own (baseline); what the AI and the policy would change is not replayed here.

## Ablation by layer

| Configuration | Recall (95% CI) | False positive rate (95% CI) | Benign flagged per 1000 |
|---|---|---|---|
| links_only | 0.8% [0.2-2.7] | 0.0% [0.0-0.4] | 0.0 |
| links+link_text | 3.4% [1.8-6.4] | 1.3% [0.8-2.3] | 13.3 |
| links+authentication | 6.1% [3.8-9.7] | 0.0% [0.0-0.4] | 0.0 |
| links+sender | 5.3% [3.2-8.8] | 0.6% [0.3-1.3] | 6.2 |
| links+attachments | 7.6% [5.0-11.5] | 0.0% [0.0-0.4] | 0.0 |
| links+text | 70.2% [64.4-75.4] | 0.2% [0.1-0.8] | 2.1 |
| full | 79.4% [74.1-83.9] | 2.2% [1.4-3.3] | 21.6 |
| no_links | 76.7% [71.2-81.4] | 0.6% [0.3-1.3] | 6.2 |
| full-link_text | 79.0% [73.7-83.5] | 0.8% [0.4-1.6] | 8.2 |
| full-authentication | 76.7% [71.2-81.4] | 2.2% [1.4-3.3] | 21.6 |
| full-sender | 77.5% [72.0-82.1] | 1.5% [0.9-2.5] | 15.4 |
| full-attachments | 75.2% [69.6-80.0] | 2.2% [1.4-3.3] | 21.6 |
| full-text | 19.5% [15.1-24.7] | 1.9% [1.2-3.0] | 19.5 |
| link_text_only | 1.1% [0.4-3.3] | 0.0% [0.0-0.4] | 0.0 |
| authentication_only | 0.0% [0.0-1.5] | 0.0% [0.0-0.4] | 0.0 |
| sender_only | 5.0% [2.9-8.3] | 0.6% [0.3-1.3] | 6.2 |
| attachments_only | 6.9% [4.4-10.6] | 0.0% [0.0-0.4] | 0.0 |
| text_only | 67.9% [62.1-73.3] | 0.0% [0.0-0.4] | 0.0 |

Paired differences (first minus second, percentage points, with a 95% bootstrap interval):

| Comparison | Recall | False positive rate | McNemar p |
|---|---|---|---|
| full vs links_only | +78.6 [+74.0, +83.3] | +2.2 [+1.2, +3.1] | 2.33e-39 |
| full-link_text vs full | -0.4 [-1.2, +0.0] | -1.3 [-2.1, -0.6] | 0.00183 |
| full-authentication vs full | -2.7 [-4.9, -1.1] | +0.0 [+0.0, +0.0] | 0.0156 |
| full-sender vs full | -1.9 [-4.2, -0.4] | -0.6 [-1.1, -0.2] | 1.0 |
| full-attachments vs full | -4.2 [-6.6, -1.9] | +0.0 [+0.0, +0.0] | 0.000977 |
| full-text vs full | -59.9 [-65.3, -54.1] | -0.2 [-0.5, +0.0] | 3.48e-44 |
| links+link_text vs links_only | +2.7 [+0.8, +5.0] | +1.3 [+0.6, +2.1] | 0.263 |
| links+authentication vs links_only | +5.3 [+2.6, +8.1] | +0.0 [+0.0, +0.0] | 0.000122 |
| links+sender vs links_only | +4.6 [+2.3, +7.4] | +0.6 [+0.2, +1.1] | 0.238 |
| links+attachments vs links_only | +6.9 [+3.8, +10.3] | +0.0 [+0.0, +0.0] | 7.63e-06 |
| links+text vs links_only | +69.5 [+63.9, +74.3] | +0.2 [+0.0, +0.5] | 1.39e-51 |

## False positives by source

| Source | Class | Messages | Flagged, all layers (95% CI) | Flagged, links only (95% CI) |
|---|---|---|---|---|
| phish-archive | phishing | 262 | 79.4% [74.1-83.9] | 0.8% [0.2-2.7] |
| my-inbox | benign | 974 | 2.2% [1.4-3.3] | 0.0% [0.0-0.4] |

## Cost and frequency

Time per message on the machine that collected (milliseconds):

| Part | Mean | Median | 95th percentile |
|---|---|---|---|
| links | 16.383 | 16.983 | 34.936 |
| link_text | 4.085 | 4.271 | 9.603 |
| authentication | 0.198 | 0.171 | 0.387 |
| sender | 0.459 | 0.384 | 0.87 |
| attachments | 0.329 | 0.313 | 0.665 |
| text | 8.618 | 7.324 | 20.65 |
| all | 30.071 | 30.655 | 64.735 |

| Class | Messages | Links sent to the AI | AI calls per 1000 messages | Messages with an AI call | Already QUARANTINE or more | Messages for the sandbox | Sandbox visits per 1000 messages |
|---|---|---|---|---|---|---|---|
| phishing | 262 | 20.0% | 358.8 | 25.6% | 66 | 1.5% | 15.3 |
| benign | 974 | 2.3% | 210.5 | 5.1% | 15 | 3.6% | 37.0 |

The AI call counts come from the routing rules (`routing.json`) applied to each link; the model was not called. One call is taken to last 24.0 s (measured, given with --ai-ms). The sandbox opens at most 2 links per message and 30 per hour; whether a page is dangerous cannot be replayed from stored mail.

## URL-level run `p20-baseline_only`

Config `baseline_only`, 151 events (76 phishing, 75 benign), operating point `blocked`.

| Recall (95% CI) | False positive rate (95% CI) | AUC | AI calls | Mean ms |
|---|---|---|---|---|
| 55.3% [44.1-65.9] | 0.0% [0.0-4.9] | 0.946 | 0 (0.0%) | 6.9 |

## URL-level run `p20-no_correlation`

Config `no_correlation`, 151 events (76 phishing, 75 benign), operating point `blocked`.

| Recall (95% CI) | False positive rate (95% CI) | AUC | AI calls | Mean ms |
|---|---|---|---|---|
| 15.8% [9.3-25.6] | 0.0% [0.0-4.9] | 0.946 | 0 (0.0%) | 6.6 |

## URL-level run `p20-small-rules`

Config `baseline_only`, 60 events (30 phishing, 30 benign), operating point `blocked`.

| Recall (95% CI) | False positive rate (95% CI) | AUC | AI calls | Mean ms |
|---|---|---|---|---|
| 60.0% [42.3-75.4] | 0.0% [0.0-11.3] | 0.972 | 0 (0.0%) | 10.6 |

## URL-level run `p20-small-adaptive`

Config `adaptive`, 60 events (30 phishing, 30 benign), operating point `blocked`.

| Recall (95% CI) | False positive rate (95% CI) | AUC | AI calls | Mean ms |
|---|---|---|---|---|
| 33.3% [19.2-51.2] | 0.0% [0.0-11.3] | 0.972 | 15 (25.0%) | 6400.5 |

## Assurance (privacy, audit, human override)

Run 2026-10-30T05:25:11+00:00: **32 of 32 checks passed**. The scenario used a temporary database, token and key, invented mail with a canary in every sensitive place, and the real application through a test client.

| Area | Check | Requirement | Result | Evidence |
|---|---|---|---|---|
| Privacy | P0 | The scan used below can find a canary (a check that cannot fail proves nothing) | pass | a planted canary is found, and a file without one is not |
| Privacy | P1 | A message is analysed and answered without its text, addresses or links in the answer | pass | 10 messages with canaries in the sender, recipient, subject, text and link: 10 answered, 0 answers contain a canary |
| Privacy | P2 | The audit database holds no address, text or link of a message | pass | 1 database files, 86016 bytes searched: 0 canaries |
| Privacy | P3 | What the read endpoints return (log, status, approvals, actions) holds no canary | pass | 22976 characters searched |
| Privacy | P4 | No entry of the log contains a link or an e-mail address, whatever its content | pass | 35 entries scanned, 0 with '://' or an address |
| Privacy | P5 | What the local model is shown holds nothing from the event (no link, host, query or address) | pass | 1088 characters, 0 findings by the leak scanner |
| Privacy | P6 | The pseudonymous export record holds nothing from the event | pass | 0 findings by the leak scanner |
| Privacy | P7 | A refused message is not echoed back | pass | HTTP 422, answer 94 characters, canaries 0 |
| Privacy | P8 | Log lines are redacted, and the log of this scenario holds no canary | pass | 2 log lines, including one that tried to log a canary link on purpose |
| Privacy | P9 | The token and the pseudonymisation key are readable by their owner only | pass | api.token 0o600, privacy.key 0o600 |
| Human override | H1 | In advisory mode nothing disruptive happens by itself: a BLOCK or QUARANTINE waits for a person | pass | 3 of 3 wait in the queue 'approval'; 0 actions exist for them |
| Human override | H2 | Only a holder of the audit token can approve, reject, give feedback, anchor, expire or report; nothing changes without it | pass | 6 calls without a token: [403]; a wrong token: 403; the approval is still 'pending' |
| Human override | H3 | An approval by a person runs the action, and the log says who decided | pass | approval 'approved', action QUARANTINE 'executed', the log names 'ana.lyst' |
| Human override | H4 | A rejected proposal never runs | pass | approval 'rejected', no action for the record |
| Human override | H5 | A decided approval cannot be decided again | pass | HTTP 409 |
| Human override | H6 | A quarantine can be undone by a person; a block, which cannot be undone, says so; nothing is released twice | pass | release of a quarantine 200 ('released'), a second release 409, release of a BLOCK 409 |
| Human override | H7 | A person's verdict 'benign' is remembered and shown with the next decision for the same domain, but does not silently change the decision | pass | first decision REVIEW, after the verdict the history says 'benign' and the decision is REVIEW |
| Human override | H8 | Many events about one domain make one item for the person, not a flood | pass | 5 events for one domain: 1 open item, 4 of 4 later events joined it |
| Human override | H9 | If too many disruptive actions run in an hour (a bad feed or rule), the rest wait for a person (circuit breaker) | pass | 25 distinct quarantine-rated domains in auto mode: 20 ran by themselves (limit 20), 5 wait for approval |
| Human override | H10 | A proposal nobody answers expires after its time limit and is never run | pass | after 73 hours: 1 expired, status 'expired', 0 actions run |
| Fail-safe | F1 | If the local AI cannot answer, the rules decide and the answer says so | pass | the router sent the event to the AI (ai_called True), the AI was unreachable ('fallback'), the decision is 'baseline_fallback': REVIEW |
| Fail-safe | F2 | A message is still judged when the AI is down, with the same verdict as by the rules alone | pass | verdict with the AI unreachable: ALERT; by the rules alone: ALERT |
| Fail-safe | F3 | If the sandbox cannot be used, the message keeps its verdict from the other layers | pass | layer on but unreachable: 1 candidate, 0 opened, 1 not visited; verdict ALERT |
| Fail-safe | F4 | An oversized request is refused before it is read | pass | HTTP 413 for a 300 KB body |
| Audit | A1 | The log is a hash chain that verifies, and the working tables agree with it | pass | 147 entries, chain ok True, tables agree with the log True |
| Audit | A2 | Every decision and every message is in the log (nothing analysed is unlogged) | pass | 49 decisions analysed, 49 logged; 13 messages analysed, 13 logged |
| Audit | A3 | The database itself refuses to edit or delete a log entry | pass | update refused: True, delete refused: True |
| Audit | A4 | Someone with the file who drops the protection and edits an entry is caught, at the entry they changed | pass | entry 73 edited in a copy: {'seq': 73, 'reason': 'entry content does not match its hash'} |
| Audit | A5 | A deleted entry is caught | pass | entry 73 deleted in a copy: {'seq': 74, 'reason': 'sequence is not continuous'} |
| Audit | A6 | A log cut short at the end is caught by the anchor kept in a separate file | pass | the last 3 entries removed from a copy: chain ok True (it is a valid shorter chain), anchor ok False |
| Audit | A7 | A forged row in the working tables (an 'executed' BLOCK that the log never saw) is caught | pass | chain ok True, tables agree with the log False |
| Audit | A8 | The real log was not changed by any of these checks | pass | verify on the original after the five copies were damaged |

