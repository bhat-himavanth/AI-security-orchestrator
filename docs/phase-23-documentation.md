# Phase 23: Analyst console (a separate screen for the person on duty)

**Status:** done; tests and validation verified on your machine. Not yet seen by me: the pages in your browser (see section 6). Tag: `phase-23`. Follows Phase 22. API version unchanged (0.22.0).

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
| Recently done | The last 5 actions, automatic or by a person, with Release / Retry. |

Decisions need the analyst id and the audit token typed in the header (kept in page memory only), exactly as in the Approvals tab. The page opens details and keeps them open across the 30-second redraw. Everything shown comes from the pseudonymous export in the log: signal names, brand from the public list, domain ending and age class; no address, link or message text. Reading the page adds no audit entry.

Backend (`dashboard.py`): `evidence_of` (evidence of one item from its stored record), `queue_view` (waiting items, expiring first, evidence read for the first 25), `trust_strip` (the five checks plus a `problems` list), `analyst_view` (queue capped at 25, total waiting, last 5 automatic and 5 by-hand actions). The overview gains an `analyst` block; a failure in it leaves the other views intact.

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
10. The two `ZeroDivisionError` lines in the `dashboard_test` output are expected: one test breaks the analyst view on purpose to prove the other views survive.

## 4. Files

| File | Change |
|---|---|
| `backend/app/dashboard.py` | analyst code above; `ACTIONS_SHOWN = 5` |
| `backend/app/web/dashboard.html` | two screens, status line, rows with details, `FULL` mode |
| `backend/app/dashboard_test.py` | 140 checks (was 85) |
| `backend/app/dashboard_browser_test.py` | new, 28 checks; needs Playwright (skips in the API image) |
| `scripts/validate_phase23.sh` | new |
| `scripts/dashboard_backup.sh`, `scripts/dashboard_rollback.sh` | new: save the dashboard files and put them back, with a checksum check and a test-count comparison |

## 5. Verification

**On your machine (output you pasted, final version, after `docker compose up -d --build`; the API answered 200):**

| What | Result |
|---|---|
| `dashboard_test` | **140 passed, 0 failed** (the two `ZeroDivisionError` lines above it are expected, see section 3 point 10) |
| `privacy_test`, `audit_test`, `retention_test` | 129, 149, 193 passed, 0 failed (unchanged) |
| `validate_phase23.sh` | **28 passed, 0 failed, 3 warnings** (the browser test is skipped because the API image has no Playwright; two warnings are judgements a script cannot make) |
| Queue check | the queue held **88 waiting items** and the check "the queue shows at most 25 and is ordered by time left" passed: the cap works on your real data |
| Other checks | overview carries the analyst block; trust strip has the five checks and a `problems` list; each action list at most 5; queue count equals the Approvals count; every item has its record and evidence; the older views are still in the overview; no key material and no email address in the overview; reading the dashboard added no audit entry (2033 entries before and after); both `/dashboard` and `/dashboard?view=full` are served; the content policy is intact |
| Earlier first run | with the first version, the same script gave 27 passed and 1 failed (the 88-item queue); fixed, see section 3 point 3 |

**In my sandbox:**

| What | Result |
|---|---|
| `dashboard_browser_test` (Chromium, both screens, API answered from a real overview) | 28 passed, 0 failed |
| All 24 test files | every one passes (with `RETENTION_AUTORUN=true`) |
| Deliberate breaks of the code | 66 in three rounds (full view, lean view, two screens plus the cap); 9 slipped through at first (3, 5 and 1), I added tests, and all are now caught |
| Backup and rollback scripts | run on a throwaway copy: Phase 22 files restored byte for byte, new files removed, damaged backup refused |

## 6. Not verified

- **How the two pages look in your browser on your data.** I have only seen them in headless Chromium on seeded events; no screenshot from you yet. In particular I do not know whether the Approve / Reject buttons and the Decide column are fully visible at your window width.
- The browser test on your machine (Playwright is not in the API image).
- The backup and rollback scripts on your machine: your pasted output shows that the files exist, not that you ran them. They ran here on a throwaway copy with a local API, not with `docker compose`.
- That the console shows what **your** analyst needs. I read "what an analyst requires" as a duty screen; it has not been shown to your guide.

## 7. Limits

- The console lists the 25 items that expire first; the rest are in Approvals in the full dashboard. Order is by time left, not by risk.
- Not on the console: the event lookup (Audit tab), the decisions already made (Approvals tab), a feedback form for records outside the review queue (the API has `/feedback`), and admin tasks (key rotation, retention, sandbox, anchoring).
- No dashboard login: anyone who can reach port 8000 can read it, and decide with the token.
- A rollback restores the dashboard files only. Decisions made while the new dashboard was running stay in the append-only log.

## 8. Open

1. Add an event lookup box and a "my recent decisions" list to the console (the two gaps I found when you asked what an analyst does).
2. A login for the dashboard.
3. Update the Demo Script (Act 3b should show the console first, then `?view=full`).
4. Pruning the exports folder; Phase 20 items (`flagged` report for PhiUSIIL, the AI on real data, a second phishing source, `show mailfeeds`, the `validate_phase19.sh` warning).
5. The LLM adaptation experiment, if you go ahead.

## 9. Reproduce

```
./scripts/dashboard_backup.sh          # first, to be able to go back
docker compose up -d --build
docker compose exec -T api python -m app.dashboard_test | tail -1     # Passed: 140   Failed: 0
./scripts/validate_phase23.sh | tail -3
# open http://localhost:8000/dashboard and http://localhost:8000/dashboard?view=full
```
