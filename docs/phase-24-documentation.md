# Phase 24: Analyst sign-in switched off for now (ANALYST_AUTH), a paged scrolling queue, and a review of the dashboard

**Status:** done; unit tests and the validation script verified on your machine. The browser test (71 checks) and the full regression ran in my sandbox only; the console in your browser, with the arrows and the scrolling box, is not yet seen by me (section 6). Tag: `phase-24`. Follows Phase 23b. API version unchanged (0.22.0).

## 1. Why

After you presented the dashboard, your guide asked for three things.

1. **Remove the audit token for now**, authentication to be added later.
2. **Let any security analyst see the whole thing** and say whether it is good and what to improve.
3. (Afterwards, from you and your guide.) The waiting list made the console very long. The list should scroll in a box and show the first 25, with a forward arrow for the next 25.

## 2. What it does

### 2.1 The sign-in switch

A setting, `ANALYST_AUTH`, with two values. Unset, the API behaves as before (`token`). `docker-compose.override.yml` now sets it to `off` unless you override it (put `ANALYST_AUTH=token` in `.env` and run `docker compose up -d`).

| Action | `token` | `off` |
|---|---|---|
| Approve or reject (`/approvals/{id}/decide`), feedback (`/feedback`), release or retry an action | token + analyst id | **analyst id only** |
| Anchor the log, expire approvals, ingest outcomes, sandbox, retention run / rotate / destroy | token | **token (unchanged)** |

Why only the analyst actions: the token also guards `/retention/destroy`, which destroys privacy keys. That cannot be undone and is not part of the analyst's daily work. If your guide wants the administrative token removed too, that is a separate, conscious change.

What the console does with the switch: the overview carries `analyst.trust.auth.analyst_actions` ("off" or "token") and a note; with sign-in off, the **Audit token box disappears** from the header and an **amber note** says: "Sign-in is switched off: anyone who can open this page can approve and reject. The analyst id is recorded but not verified." The page sends the token header only if a token was typed. The analyst id stays mandatory (page and server).

### 2.2 The queue: 25 per page, in a scrolling box, with arrows

| Part | What it does |
|---|---|
| Scrolling box | The list sits in a box at most 62 % of the window high (and 36 rem); the column names stay on top while scrolling. Bulk bar, filters and note box stay above it. |
| Arrows | "Previous 25" and "Next 25" under the box, with "Items 26-50 of 86, page 2 of 4". The back arrow is disabled on page 1, the forward arrow on the last page. |
| Server paging | New `offset` parameter next to `queue` on `/dashboard/api/overview` (`queue` = page size, 1 to 100; `offset` 0 to 100). Evidence is read from the log only for the items of the page asked for. The overview reports `queue_offset`, `queue_page`, `queue_reachable`. |
| Ticks and confirmation | Turning the page clears the ticks and any bulk confirmation, so a bulk answer cannot reach items that are out of sight. |
| Emptied page | If the page you are on empties (the items were answered), the console steps back to the last page that still has items. |
| Filter, proposal filter, sort | Work on the page being shown ("on this page"). |
| Replaced | "Load 25 more" and "Back to 25" are gone. |

The earlier steps of this phase had a "Load more" button; it was replaced after your request for arrows.

### 2.3 The review

The guide holds my own review of the dashboard as an analyst would read it (Part E of the Phase 24 guide), and a separate review pack for real analysts (`analyst-review-pack.md`: 25-minute walkthrough, 8 tasks, 8 rated statements, open questions). Verdict in one line: a strong prototype of the idea, not yet a tool to run a shift on. Main weaknesses, ranked: who acted is not verified (no individual identity, no second approver); the analyst cannot check the evidence (no link, sender or message by design); reasons are shown as codes; nothing alerts anyone that an item is waiting; no live quality figures from the analysts' own decisions; campaigns grouped only by domain; untested at scale and on phones. Proposed order of work: authentication and roles, plain-language reasons, waiting alerts, live quality figures, a logged reveal of the original, keyboard triage and a batch endpoint.

## 3. Findings and corrections

1. The sandbox work and your guide's questions led to one design change: the switch covers the analyst actions only (section 2.1), not every token check.
2. The analyst id check showed a difference between modes: with sign-in on, a request without token **and** without analyst id is refused 403 first; with sign-in off the same request is refused 422. The validation script checks the 422 only in off mode.
3. The first version of the scrolling queue had "Load 25 more" and "Back to 25". Your request replaced it with true paging, which needed an `offset` on the server; otherwise the earlier pages would have been read again.
4. Mutation checks on the paging code: 18 deliberate faults; 15 were caught at once. Three were missed: the note about items beyond reach (a test was added, now caught), the evidence flag of earlier pages (a unit test was added, now caught), and the page change keeping a waiting bulk confirmation. The third is not caught because ticking an item already clears the confirmation, so the fault changes nothing a person can do; it was left, and a test now shows that a confirmation waiting on one page does not carry over to the same ticks on another page.
5. The two `ZeroDivisionError` lines above the dashboard test are expected (two tests feed the dashboard a failing function to check that it reports it).
6. The review pack was written before you chose "my own review"; both exist.

## 4. Files

| File | Change |
|---|---|
| `backend/app/audit.py` | `analyst_auth_off()` |
| `backend/app/main.py` | `require_analyst_action` on decide, feedback, release, retry |
| `backend/app/assurance.py` | `ANALYST_AUTH` cleared in isolated test runs |
| `docker-compose.override.yml` | `ANALYST_AUTH=${ANALYST_AUTH:-off}` |
| `backend/app/dashboard.py` | trust `auth` and `notes`; `offset`, `queue_offset`, `queue_page`, `queue_reachable`; per-page evidence |
| `backend/app/web/dashboard.html` | token box hides when sign-in is off, amber note; scrolling, paged queue |
| `backend/app/analyst_auth_test.py` | new, 38 checks |
| `backend/app/dashboard_test.py` | 159 checks (was 149) |
| `backend/app/dashboard_browser_test.py` | 71 checks (was 47); needs Playwright |
| `scripts/patch_phase24.py` | applies the four edits to existing files; safe to run twice |
| `scripts/validate_phase24.sh` | new |

## 5. Verification

**On your machine (output you pasted):**

| What | Result |
|---|---|
| `analyst_auth_test` | 38 passed, 0 failed |
| `dashboard_test` | 159 passed, 0 failed (the two `ZeroDivisionError` lines are expected) |
| `dashboard_browser_test` | skipped (no Playwright in the API image), as expected |
| `validate_phase24.sh` | **26 passed, 0 failed, 3 warnings** (the browser test is skipped; two warnings are judgements a script cannot make) |
| Rebuild and switch | `curl .../dashboard/api/overview \| jq '.analyst.trust.auth'` printed `"analyst_actions": "off"` |
| Live probes | a decision without a token answered 404 (an unknown item: it reached the lookup, so no token was needed); a wrong token the same; without an analyst id 422; the paging parameter gave the next items with none twice; `/audit/anchor`, `/approvals/expire`, `/ingest/outcome`, `/sandbox/detonate`, `/retention/run`, `/retention/rotate` and `/retention/destroy` each still answered 403 without a token; none of the probes added an audit entry (2138 before and after) |
| Older suites inside the script | retention 193, audit 149, privacy 129 passed (unchanged) |

**In my sandbox:**

| What | Result |
|---|---|
| All 25 test files | passed |
| `dashboard_browser_test` (Chromium, API answered by a stand-in) | 71 passed, 0 failed |
| `validate_phase24.sh` against a live copy | 27 passed with sign-in off, 26 with `ANALYST_AUTH=token`, 0 failed in both |
| Patch script | applied to the Phase 23b files, it gave the same four files as the tested tree; a second run changes nothing |
| Mutation checks on this phase | 52 deliberate faults across the switch, the scrolling box and the paging; all caught except one reviewed and left, because it changes nothing a person can do (section 3 point 4) |

## 6. Not verified

- The console in your browser: the scrolling box, the sticky column names, the arrows, and the layout on a phone (checked in headless Chromium at one window size only).
- A real approval from the page with sign-in off (Part E of the guide). The server side is covered by tests and by the live probes.
- Bulk answers against your real server with many items: the browser test answers with a stand-in and proves what the page sends.
- Any real analyst's opinion. The review is mine, from the code and from seeded data.
- That switching sign-in off is acceptable where you run it.

## 7. Limits

- **With sign-in off, the analyst id is typed text.** Anyone who can open port 8000 can approve and reject, and the log can no longer show *who* acted, only that nothing was altered afterwards.
- The queue pages through the 100 oldest waiting items; with more than 100 waiting, the console says how many others are in Approvals.
- Filter and sort apply to the page shown.
- The dashboard remains readable by anyone who can reach the port (pseudonymous data).
- Not built: mail context, an AI explanation of a proposal, a feedback form on the console, assignment or handover between analysts, alerts for waiting items.

## 8. Open

1. Authentication and roles (individual accounts, a second approver for quarantines), which your guide planned for later.
2. Plain-language reasons, waiting alerts, live quality figures from decisions.
3. Results from the analysts' review pack, to turn into a ranked change list.
4. Optional: box the Decided list too; a collapsed "Context" section with the threat-picture cards.
5. Pruning the exports folder; the Phase 20 items (`flagged` report for PhiUSIIL, the AI on real data, a second phishing source, `show mailfeeds`, the `validate_phase19.sh` warning); the LLM adaptation experiment, if you go ahead.

## 9. Reproduce

```
python3 scripts/patch_phase24.py            # safe to run twice
docker compose up -d --build
docker compose exec -T api python -m app.analyst_auth_test | tail -1     # Passed: 38   Failed: 0
docker compose exec -T api python -m app.dashboard_test | tail -1        # Passed: 159   Failed: 0
./scripts/validate_phase24.sh | tail -3                                  # Failed: 0
# open http://localhost:8000/dashboard (no token box, amber note, arrows under the list)
# to require the token again:  echo "ANALYST_AUTH=token" >> .env && docker compose up -d
```
