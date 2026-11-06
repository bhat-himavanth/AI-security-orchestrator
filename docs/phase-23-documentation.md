# Phase 23: Analyst console (a separate screen for the person on duty, with lookup, decided list and queue tools)

**Status:** done; unit tests and validation verified on your machine (final version). The browser test ran in my sandbox only; the pages in your browser are not yet seen by me (see section 6). Tag: `phase-23`. Follows Phase 22. API version unchanged (0.22.0).

## 1. Why

Your guide asked for the dashboard to show what an analyst requires, instead of visualising everything. You asked to keep everything built so far (it helps your understanding and the demo) and to add the analyst's own view. Looking at the dashboard as the analyst would, the old Approvals list showed an item's id, proposal and time but not why it was proposed, so the analyst had to leave the list and look up the record.

## 2. What it does

The page now has two screens:

| Address | What it is |
|---|---|
| `/dashboard` | **Analyst console**: one view, no tab strip, a link to the full dashboard. No Export or Print buttons. |
| `/dashboard?view=full` | **Full dashboard**: the nine earlier views (Overview, Approvals, Actions, Mail, Layers, Audit, Evaluation, Policy, Try it), a link back to the console. Unchanged. |

The console shows:

| Part | Content |
|---|---|
| Status line | "All checks normal", or a red line per problem: audit log does not verify (with the entry where it breaks), threat feeds stale (only when feeds are on), local AI not reachable or model missing, circuit breaker full. The five check tiles are behind "the checks". |
| Needs a decision | The 25 items that expire first (72 h limit), with the time left. Per row: proposal, risk, one reason line (brand imitated and how, domain age, ending), the three top signals with "+N more", the number of events an item stands for, and Approve / Reject (or Phishing / Benign for review items). One note box. "details" per row: uncertainty, who decided, further signals, signals that argue against, combined patterns, ATT&CK techniques. If more than 25 wait, the page says how many and where the rest are. |
| Queue tools | A filter box (brand, signal name, ATT&CK id), a proposal filter, a sort (soonest to expire, or highest risk first), tick boxes with "select all shown", and a bulk bar: Approve / Reject (approval items) or Phishing / Benign (review items) for the ticked items. The first click reads "Confirm: Approve N" and sends nothing; the second sends one decision per item with the analyst id, token and note. Items of the two queues cannot be answered together. Picking anything else cancels the confirmation. "Load 25 more" asks the server for 25 more items, up to 100 (`GET /dashboard/api/overview?queue=N`, N clamped to 1..100). |
| Recently done | The last 5 actions, automatic or by a person, with Release / Retry. |
| Decided | The last 30 answered items, newest first: when, item (with "N events" when merged), answer, who. A tick box "only mine" uses the analyst id from the header. Free-text notes are not listed. |
| Look up an event | Event id box at the bottom; same lookup as the Audit tab (the id is hashed with the key; nothing is stored in clear). |

Decisions need the analyst id and the audit token typed in the header (kept in page memory only), exactly as in the Approvals tab. The page opens details and keeps them open across the 30-second redraw. Everything shown comes from the pseudonymous export in the log: signal names, brand from the public list, domain ending and age class; no address, link or message text. Reading the page adds no audit entry.

Backend (`dashboard.py`): `evidence_of` (evidence of one item from its stored record), `queue_view` (waiting items, expiring first, evidence read for the first 25), `trust_strip` (the five checks plus a `problems` list), `decided_view` (answered items, newest first, capped at 30, fixed field list without notes), `analyst_view` (queue capped by the `queue` parameter, default 25, total waiting, decided list, last 5 automatic and 5 by-hand actions). The overview gains an `analyst` block and a `queue` parameter; a failure in it leaves the other views intact.

## 3. Findings and corrections

1. **First design put "Analyst" as a tab next to nine others.** You said that did not look professional. Now separate screens (section 2).
2. **First version showed too much** (five large tiles, explanation paragraphs, lookup box, ten actions, every signal and chip on every row). Cut to the lean console; the detail moved behind "details" and "the checks".
3. **Your first run found a design error.** The queue check failed because your queue held 88 items: the code read evidence for the first 25 but listed all 88, so 63 rows had no reason. The console now lists the 25 that expire first and says how many more wait.
4. A stray word "null" appeared under the queue table (a missing value was appended as text).
5. A record without an export made the ATT&CK step raise `KeyError`, which would have taken the queue down. Guarded: that item shows no techniques.
6. On a phone the note and lookup boxes were wider than the screen (59 px and 36 px of sideways scroll). Fixed.
7. The `hidden` attribute lost to the `nav` style, so the tab strip stayed visible in the console. Added a `[hidden]` rule.
8. My browser test compared the first Approve button with the first queue item, which is only right if that item is an `approval`. Fixed.
9. `validate_phase23.sh` flagged any 64-hex string in the overview as key material; those are audit-chain hashes. It now looks for a key, secret or token field.
10. **After you asked for lookup, decided list and queue tools:** my browser test seeded its decisions by position, but waiting items created in the same second come back in random order, so two checks failed intermittently. The seed now picks the items by brand.
11. A mutation check showed the bulk path was only tested with "approve": a version that always sent approve passed. A bulk-reject check was added. One other mutant changed nothing (its edit kept the original condition) and one guards a case the page already prevents by cancelling the confirmation on any pick; both were reviewed and left.
12. The two `ZeroDivisionError` lines in the `dashboard_test` output are expected: one test breaks the analyst view on purpose to prove the other views survive.

## 4. Files

| File | Change |
|---|---|
| `backend/app/dashboard.py` | analyst code above; `ACTIONS_SHOWN = 5`, `QUEUE_SHOWN = 25`, `QUEUE_MAX = 100`, `DECIDED_SHOWN = 30` |
| `backend/app/web/dashboard.html` | two screens, status line, rows with details, `FULL` mode, filter / sort / bulk / load more, decided list, lookup |
| `backend/app/dashboard_test.py` | 149 checks (was 85) |
| `backend/app/dashboard_browser_test.py` | new, 47 checks; needs Playwright (skips in the API image) |
| `scripts/validate_phase23.sh` | new; also checks the decided list and the `queue` parameter |
| `scripts/dashboard_backup.sh`, `scripts/dashboard_rollback.sh` | new: save the dashboard files and put them back, with a checksum check and a test-count comparison |

## 5. Verification

**On your machine (output you pasted for the final version):**

| What | Result |
|---|---|
| `dashboard_test` | **149 passed, 0 failed** (the two `ZeroDivisionError` lines above it are expected, see section 3 point 12) |
| `privacy_test`, `audit_test`, `retention_test` (inside `validate_phase23.sh`) | 129, 149, 193 passed, 0 failed (unchanged) |
| `dashboard_browser_test` | skipped (the API image has no Playwright), as expected |
| `validate_phase23.sh` | **31 passed, 0 failed, 3 warnings** (the browser test is skipped; two warnings are judgements a script cannot make) |
| New checks on your data | the overview lists decided items newest first, at most 30, with no note field; `queue=2` lists at most 2; `queue=100000` is capped at 100 |
| Queue check | your queue held **86 waiting items**; "the queue shows at most 25 and is ordered by time left" passed |
| Other checks | analyst block present; trust strip has the five checks and `problems`; action lists at most 5; queue count equals the Approvals count; every item has record and evidence; older views still in the overview; no key material or email address; reading the dashboard added no audit entry (2131 before and after); `/dashboard` and `/dashboard?view=full` served; content policy intact |
| Earlier runs | first version: 27 passed, 1 failed (the 88-item queue), fixed; second version: 140 tests, 28 passed, 0 failed |

**In my sandbox:**

| What | Result |
|---|---|
| `dashboard_browser_test` (Chromium, both screens, API answered from a real overview) | 47 passed, 0 failed |
| All 24 test files | every one passes (with `RETENTION_AUTORUN=true`) |
| Deliberate breaks of the code | 66 in three rounds (full view, lean view, two screens plus the cap) and 18 more on the queue tools, lookup and decided list; every round some slipped through at first, I added tests, and all are now caught (two of the 18 reviewed and left, see section 3 point 11) |
| Backup and rollback scripts | run on a throwaway copy: Phase 22 files restored byte for byte, new files removed, damaged backup refused |

## 6. Not verified

- **How the two pages look in your browser on your data.** I have only seen them in headless Chromium on seeded events; no screenshot from you yet. In particular I do not know whether the Approve / Reject buttons and the Decide column are fully visible at your window width.
- The browser test on your machine (Playwright is not in the API image).
- **Bulk answers against your real server.** The browser test answers the requests with a stand-in, so it proves what the page sends (decision, analyst, token, note, one request per item), not how your server behaves with many. The single-item endpoint is the one the Approvals tab uses.
- Your own use of the filter, bulk bar, decided list and lookup: you ran the tests and the script, not (yet) the clicks in Part E.
- The backup and rollback scripts on your machine: your pasted output shows that the files exist, not that you ran them. They ran here on a throwaway copy with a local API, not with `docker compose`.
- That the console shows what **your** analyst needs. I read "what an analyst requires" as a duty screen; it has not been shown to your guide.

## 7. Limits

- The console lists 25 items by default (the ones that expire first), loadable up to 100. Filter and sort work on the loaded items only. With a queue of 86 the rest need "Load 25 more".
- Bulk answers send one request per item, one after another; a failure on one item is reported in the message and the rest still go.
- Not built: the original mail context (it is not kept in the log), an AI explanation of a proposal, a feedback form on the console (the API has `/feedback`), assignment or handover between analysts, admin tasks (key rotation, retention, sandbox, anchoring).
- No dashboard login: anyone who can reach port 8000 can read it, and decide with the token.
- A rollback restores the dashboard files only. Decisions made while the new dashboard was running stay in the append-only log.

## 8. Open

1. A login for the dashboard.
2. Decide which of the not-built analyst needs matter (mail context, AI explanation, feedback form, handover).
3. Optional collapsed "Context" section on the console with the threat-picture cards.
4. Pruning the exports folder; Phase 20 items (`flagged` report for PhiUSIIL, the AI on real data, a second phishing source, `show mailfeeds`, the `validate_phase19.sh` warning).
5. The LLM adaptation experiment, if you go ahead.

## 9. Reproduce

```
./scripts/dashboard_backup.sh          # first, to be able to go back
docker compose up -d --build
docker compose exec -T api python -m app.dashboard_test | tail -1     # Passed: 149   Failed: 0
./scripts/validate_phase23.sh | tail -3
# open http://localhost:8000/dashboard and http://localhost:8000/dashboard?view=full
```
