# Phase 21b: Dashboard completion (pending status and everything visualisable)

**Status:** done. Tag: `phase-21b`. Follows Phase 21. The project guide asked for a dashboard centred on pending status; Phase 21 gave the page, this phase fills the gaps I listed.

## 1. What this phase adds

| View | Added |
|---|---|
| Overview | Pending status first: open items by time left (`expired`, `under 6 h`, `6 to 24 h`, `24 to 48 h`, `over 48 h`), by proposed action, by queue, oldest open item; five-step approval funnel; activity per hour (48 h), last decision and last message; mailbox actions; feedback; ATT&CK coverage |
| Approvals | Decided items: who decided, time to decide, decided per day, recent decided |
| Actions | By status, action and source |
| Mail | Rules that fired, links found per message (capped at "4"), verdict per link |
| Layers | Privacy card: profile, hash, key id, time granularity and the session counters (`exports`, `blocked`, `scans`, `scan_findings`) |
| Audit | Event lookup (re-hashes an event id and lists matching entries; the id is not stored) |
| Evaluation | CSV download per table; synthetic-dataset flag on experiment runs |
| Policy | New, read-only: active policy, router and rules |
| Header | Export JSON, Print |

The nine views are: Overview, Approvals, Actions, Mail, Layers, Audit, Evaluation, Policy, Try it.

## 2. How it works

- `dashboard.py` still serves `GET /dashboard`, `/dashboard/api/overview?days&scan` and `/dashboard/api/evaluation?run&point&reps`. All are read-only; reading adds no audit entry (checked: 1911 before and after).
- The page is one ASCII file, no external script, font or image, with the CSP `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:`. Values are rendered through `textContent`.
- The token is typed into the page and kept in memory only. The analyst id is checked in the page against `^[a-z0-9_.\-]{1,32}$`.
- Only pseudonymous data is shown. A canary address and link planted in a message never reach the page (tested).

## 3. Files

| File | Change |
|---|---|
| `backend/app/dashboard.py` | the new summaries (pending by time left, funnel, hourly activity, decided, mailbox, feedback, ATT&CK, privacy counters) |
| `backend/app/web/dashboard.html` | the views above, CSV and JSON export, print styles |
| `backend/app/dashboard_test.py` | 83 checks (57 in Phase 21) |
| `scripts/validate_phase21.sh` | 41 checks, 1 warning (35 in Phase 21) |

## 4. Verification (your machine)

| What | Result |
|---|---|
| `dashboard_test` | **83 passed, 0 failed** |
| `validate_phase21.sh` | **41 passed, 0 failed, 1 warning** (the look of the page needs a browser) |
| `finaleval_test` | 105 / 0 |
| `assurance_test` | all passed |
| `sandbox_test` | 173 / 0 |
| Label filter, text, ATT&CK, mail signals | unchanged, passed inside `validate_phase21.sh` |
| Audit chain | intact; reading the dashboard added no entry |

The line `dashboard: <lambda> failed: ZeroDivisionError` in the test output is expected: one test deliberately breaks a summary to prove that one failing part does not take the page down.

Mutation checks on my side found weak tests (paging over 5000 entries, per-day sums, the time-left buckets, the three mailbox outcomes, the "over 48 h" bucket, feedback by day); they were strengthened. One mutation (`len(batch) < 1`) does not change behaviour, so no test can catch it.

## 5. Not verified by me

- You reported snapshots of the page; I have not seen them. I did not receive your event lookup result or whether Export JSON, the CSV buttons and Print worked, nor in which browser. These are therefore not claimed here.
- Edge, Firefox and Safari were not tested by me.

## 6. Decisions and corrections

- **Pending status first.** The Overview opens with what is waiting for a person and how long is left of the 72 hours.
- **Correction:** I had said blocked exports are not counted. `privacy.STATS` does count them; they are now on the Layers privacy card, tested and mutation-checked.
- **Step B4 returned `000`:** a timing problem, not a defect. `curl` ran one second after the API container started, before it was listening. Re-checking with a wait loop gave 200; the guide's step should wait for the API.
- **Host `python`:** the tests run inside the container (`docker compose exec -T api python -m app.dashboard_test`); `python` does not exist on the host.

## 7. Limits

- Counters of the running API restart with the API; log-based charts do not.
- Only the newest 3000 decisions, 3000 messages and 200 approvals are summarised.
- Anyone who can reach port 8000 can read the page. Port 8000 is bound to `127.0.0.1`; add a login before exposing it.
- The hashes stay in the append-only log permanently. This is addressed in the next phase (section 8).

## 8. Open

1. **Retention (decided, next phase):** scheduled key rotation with destruction of the old key, plus expiry of the non-chained tables (cache, approvals, actions, feedback). The rotation period is to be set; 30 days suggested. Cost: linking by event id, the verdict cache and approval merging stops across a rotation.
2. A login for the dashboard.
3. Phase 20 items: the `flagged` report for PhiUSIIL, the AI on real data, a second phishing source, `show mailfeeds`, the `validate_phase19.sh` warning.
4. A dashboard act in the demo script.

## 9. Reproduce

```
docker compose up -d --build
docker compose exec -T api python -m app.dashboard_test | tail -1
./scripts/validate_phase21.sh | tail -4
# open http://localhost:8000/dashboard
```
