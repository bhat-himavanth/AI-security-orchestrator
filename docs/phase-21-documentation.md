# Phase 21: The dashboard

**Status:** done. Tag: `phase-21`. Suggested by the project guide because the command-line output is hard to read.

## 1. What this phase does

One page, `http://localhost:8000/dashboard`, served by the API itself, that shows what the system has done and how it is doing, and lets an analyst decide from it. It replaces reading JSON and terminal tables.

| View | Shows | Source |
|---|---|---|
| Overview | Decisions, messages, items waiting for a person, actions, audit chain state; decisions and messages per day, final action, risk spread, signals that fired, who decided, brands imitated | The audit log (newest 3000 decisions and 3000 messages) |
| Approvals | Open items with the time left of the 72 hours; Approve / Reject (queue `approval`), Phishing / Benign (queue `analyst_review`); recently decided | The approval queue (newest 200) |
| Actions | Executed, failed, released; Release and Retry | The action table |
| Mail | Verdict per message, which layer decided it, message signals | `mail_verdict` entries |
| Layers | AI model reachable and its counters, router, policy and circuit breaker, text layer, sandbox and its budget, threat feeds, privacy settings | The status endpoints |
| Audit | Hash chain, tables against the log, anchors, newest entries; write an anchor | `/audit/verify` and the log |
| Evaluation | What each layer adds with 95 % intervals, paired comparisons, per source, time, AI and sandbox frequency, the 32 safeguard checks, the link-level runs | Stored Phase 14 to 20 results; nothing is recomputed with a model |
| Try it | One link or one pasted message followed through the pipeline, stage by stage | The ordinary API endpoints |

## 2. How it works

- **The page** (`backend/app/web/dashboard.html`) is one file: HTML, CSS and script, no external script, font or image, inline SVG charts, light and dark theme, one column on a phone. Every value from the API is put on the page as text (`textContent`), never as HTML.
- **`dashboard.py`** adds `GET /dashboard` (with `Cache-Control: no-store` and a Content-Security-Policy of `default-src 'none'` that allows only same-origin requests) and two read-only summaries, `/dashboard/api/overview` and `/dashboard/api/evaluation`. Reading them writes nothing to the audit log.
- **Changing state** uses the existing endpoints (`/approvals/{id}/decide`, `/actions/{id}/release`, `/actions/{id}/retry`, `/audit/anchor`), which need the `X-Audit-Token`. The token is typed into the page and kept in the page's memory only: never in storage or a cookie, gone on reload. The analyst id is checked in the page against the API's own rule (lower-case letters, digits, `. _ -`, up to 32), so a name like "Himavanth B" gets a clear message and not a raw 422.
- **Privacy:** the page shows only what the audit log holds, which is pseudonymous (keyed hash of the domain, suffix, age bucket, brand, signals). A canary address and link planted in a message never appear in the data the page receives (tested).
- **Try it** analyses a link with `/analyze` and `/decide/baseline` without recording anything; the "record in the audit log" box goes on through the policy with `/analyze/audited`. A pasted message always goes through `/ingest/email`, which logs the verdict only.

## 3. Files

| File | Purpose |
|---|---|
| `backend/app/dashboard.py` | the page route and the two summaries |
| `backend/app/web/dashboard.html` | the page |
| `backend/app/dashboard_test.py` | 57 checks |
| `backend/app/main.py` | mounts the router (two lines); version 0.21.0 |
| `backend/app/sandbox_test.py` | one line: the endpoint part now uses its own evaluation folder (section 6) |
| `scripts/demo_seed.sh` | fills a demonstration environment with about 18 links and the 17 sample messages |
| `scripts/validate_phase21.sh` | 35 checks, 1 warning |
| `scripts/patch_phase21.py` | the two `main.py` edits and the `sandbox_test.py` line; safe to run twice |

## 4. Verification

| What | Result |
|---|---|
| `dashboard_test` | 57 passed, 0 failed |
| Mutation check | the code was broken 12 ways (time left, histogram clamp, day range, reading the log from the start, entries leaking the payload, a paging stop condition, the mail per-day field, `innerHTML`, the token in `localStorage`, an external script, the policy header removed, a wrong status for an unknown run). Two tests were strengthened after the first round; then 11 of 12 were caught. The paging stop condition does not change behaviour, so no test can catch it |
| `validate_phase21.sh` | **35 passed, 0 failed, 1 warning** on your machine (the look of the page and the buttons need a browser) |
| Earlier suites unchanged | finaleval 105, assurance all passed, sandbox 173 (after the fix in section 6), label filter 38, text 295, ATT&CK 142, mail signals 115 |
| The page in your browser | you reported it looked as described in the guide |

Also checked in headless Chromium on my side, with demonstration data and no script error: light, dark and phone width; Approve with a valid token (`approve: approved, action QUARANTINE executed`), with a wrong token (`403: a valid audit token is required for this action`) and with a missing one; Benign; Release; Write an anchor; the analyst-id message; the Evaluation view with a stored mail run, the 32 checks and link-level runs.

## 5. What you see (your system)

After `demo_seed.sh` your log held 1869 entries, with 837 decisions, 294 message verdicts and 79 approvals pending. These figures include the demonstration records (event ids starting `SEED-`) added on top of what the system had already logged. The audit chain stayed intact and reading the dashboard added no entry. The Evaluation view lists your stored runs (`demo20`, `mailfeeds`, `mailfinal`) and the link-level runs. **The dashboard's numbers are not new results**: it draws the audit log and the Phase 20 evaluation, and the conclusions of Phase 20 stand unchanged.

## 6. Decisions and a defect found

- **One file, no framework, no CDN.** The page works offline, adds no package and cannot load anything from outside; the policy header enforces it.
- **Summaries on the server.** The browser receives counts and short lists, not thousands of entries.
- **Read-only by construction.** The summaries only read; the page changes state only through endpoints that already need the token.
- **No token for the page or the summaries**, like `/audit/status` and the other status endpoints. They show pseudonymous data. Port 8000 is bound to `127.0.0.1` in the compose file; do not expose it without a login in front.
- **The seed script writes permanent records**, because the audit log is append-only. It warns, and it is not part of validation.
- **A test that depended on live state (found by your run).** `sandbox_test` gave 166 passed and 7 failed after you switched the text layer on for the demo. Its endpoint section called the live app, which picked up your `mail` text model from the evaluation folder and changed the verdicts it expects. I reproduced the same 7 failures here with a model present, and fixed it by pointing that section at its own temporary folder; with the model present it now gives 173 / 0 and removing the line brings the 7 back. No code of the system changed.

## 7. Limits

- **Counters of the running API** ("decided without the AI", the router, the circuit-breaker gauge) restart with the API. The log-based charts do not.
- **Only the newest 3000 decisions, 3000 messages and 200 approvals** are summarised. Older ones are in the log but not on the page; the totals from the log status are exact.
- **Anyone who can reach the port can read the summaries and the page.** Only changes need the token.
- **Tested in Chromium** by me; you looked at it in your own browser. Edge, Firefox and Safari were not tested by me.
- **The AI view reflects the counters of the API**, not a live call to the model; the AI path was not exercised through the dashboard.
- **The Evaluation view shows stored runs.** It does not run anything, and the recall caveat of Phase 20 (it depends on where the phishing came from) applies to every figure on it.

## 8. Open (not done, not claimed)

1. The open items of Phase 20 (section 8 of its document) are untouched: the `flagged` report for the PhiUSIIL runs, the AI on real data, a second phishing source, `show mailfeeds`, the `validate_phase19.sh` warning.
2. A login for the dashboard, if it is ever exposed beyond localhost.
3. Time ranges and per-source filters on the log-based charts.
4. An act for the dashboard in the demo script.

## 9. Reproduce

```
python3 scripts/patch_phase21.py
docker compose up -d --build
docker compose exec -T api python -m app.dashboard_test | tail -1
./scripts/validate_phase21.sh
./scripts/demo_seed.sh        # optional: writes permanent demonstration records
# open http://localhost:8000/dashboard
```
