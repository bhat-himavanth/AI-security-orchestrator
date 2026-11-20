# Phase 28a documentation: live API traffic from access logs

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-28a`
**State after this phase:** The API module reads live traffic from a web server's access log. An n8n workflow runs a pass every minute and splits the raised clients into "contain now" and "for the analyst". The 5-minute API windows now expire like the other working data. Phase 28b adds the dashboard's API views and the final evaluation. Actions at the gateway are still placeholders.

## 1. Purpose

Until now, API traffic reached the module only through `POST /ingest/api` or the datasets of Phase 26. A deployment needs a feed that:
- needs no change to the web server or the application;
- survives restarts, failed batches and log rotation without skipping or duplicating traffic;
- keeps no log content outside the API module's own keyed records.

The windows of Phase 25 were bounded only by size. Retention (Phase 22) did not cover them, and a key rotation left them holding keys that could never be matched again.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/apisec/poller.py` | Parsers (`combined`, `json`), one pass (`poll_once`), state file, status, `sample` (the 19 scenarios as access-log lines); CLI `once`, `status`, `sample` |
| `backend/app/data/api_poller.json` | Sources (name, path, format, start position), batch size 500, at most 5,000 lines per pass, lines up to 16 KB |
| `workflows/Phase28 - API log poller.json` | n8n workflow: every minute (plus a manual webhook), `POST /apisec/poll`, one item per raised client, IF QUARANTINE or BLOCK |
| `backend/app/apisec_poll_test.py` | 58 checks (in the container) |
| `scripts/patch_phase28a.py` | 12 exact edits in 5 existing files; idempotent; refuses a file that differs from Phase 27 |
| `scripts/validate_phase28a.sh` | Files and workflow (on the host), suites, live log read through `/logs`, n8n reachable |

Changes in existing files (by the patch):

| File | Change |
|---|---|
| `apisec/windows.py` | each key remembers its last use (wall clock); `expire()` drops keys idle for one window length; the size limit leaves no trace |
| `apisec/collect.py` | `expire_windows()`, called after every batch |
| `retention.py` | the hourly run expires idle window keys (`api_window_keys_expired`); a key rotation empties the windows |
| `main.py` | `POST /apisec/poll` (all or named sources, optional `mode`) and `GET /apisec/poll/status`; `409` while a pass runs |
| `docker-compose.yml` | `${API_LOG_DIR:-./logs}:/logs:ro` on the api service |

## 3. Design

### 3.1 Formats

| Format | Source | Fields |
|---|---|---|
| `combined` | nginx and Apache default (also the common format without referer and agent) | address, user, time, method, path, query, status, size, user agent |
| `json` | an API gateway or application, one object per line | every field of an API record, including bodies, headers, auth and response |

### 3.2 One pass

1. Read the complete lines since the saved position, at most 5,000.
2. Parse each line into an API record.
3. Send batches of at most 500 to the API module, exactly as `/ingest/api` does.
4. Save the position after each accepted batch.

| Situation | Behaviour |
|---|---|
| restart | goes on from the saved position |
| a batch fails | that source stops; the position stays after the last accepted batch, so the failed batch is sent again next pass (at least once, never skipped) |
| half-written last line | left for the next pass |
| rotation (new file id under the same name) | the new file is read from its start |
| truncation (`copytruncate`) | read from the start |
| bad, empty or overlong line | counted and skipped; never stored or printed |
| one source fails | the others run |
| a second pass while one runs | `409`; n8n carries on |
| new source | starts at the end of the file (`start_at: end`) |
| file missing at the first pass | read from its start once it appears |

**Privacy.** The state file (`data/ingest/api-poller.json`, ignored by git) holds file ids, positions and counters only. Raw lines stay in the poller. The API module keeps what it kept since Phase 25: keyed references, no addresses or paths.

### 3.3 The n8n workflow

```text
Every minute ─┐
              ├─► Poll access logs ─► One item per client ─► Contain now? ─┬─ QUARANTINE or BLOCK ─► Rate-limit or block at the gateway
Webhook ──────┘   (POST /apisec/poll)  (Code node)                         └─ REVIEW or ALERT ─────► Analyst console
```

- Each item carries the address the gateway needs, the keyed reference, the action, the execution and approval state, the signals and the OWASP ids.
- The two end nodes are placeholders (No-op). Approvals still go through the policy of Phase 9.
- The workflow keeps no execution data, is imported unpublished, and treats a `409` as "nothing this time".

### 3.4 What an access log can show

Each of the 19 scenarios was judged twice: from full API records, and written as combined log lines and read back. The strongest action on its attackers:

| Scenario | Full records | Combined access log |
|---|---|---|
| `bola` | QUARANTINE | REVIEW |
| `credential_stuffing` | QUARANTINE | REVIEW |
| `account_takeover` | ALERT | ALERT |
| `stolen_token` | REVIEW | ALERT |
| `scraping` | REVIEW | REVIEW |
| `recon_sweep` | ALERT | ALERT |
| `fuzzing` | REVIEW | REVIEW |
| `sql_injection` | QUARANTINE | REVIEW |
| `script_and_traversal` | REVIEW | REVIEW |
| `log4shell` | QUARANTINE | QUARANTINE |
| `ssrf` | REVIEW | ALLOW |
| `function_level` | REVIEW | ALLOW |
| `mass_assignment` | REVIEW | ALLOW |
| `unsigned_token` | QUARANTINE | ALLOW |
| `expired_token` | REVIEW | ALLOW |
| `otp_flood` | REVIEW | REVIEW |
| `secret_leak` | REVIEW | ALLOW |
| `error_storm` | REVIEW | ALERT |
| `shadow_api` | ALERT | ALERT |

- **13 of 19 are raised from a plain access log.**
- **The other 6 need the JSON format:** SSRF and mass assignment need bodies; function-level access and the unsigned and expired tokens need the auth fields; the secret leak needs responses.
- **No normal user is raised either way.**

### 3.5 Retention for the windows

- **Every batch:** keys unused for 5 minutes (wall clock) are dropped.
- **The hourly retention run** does the same and reports `api_window_keys_expired`.
- **A key rotation empties the windows,** because their keys were made with the old key.
- **Restarts:** the windows stay in memory, so a restart still empties them.

## 4. Results

### 4.1 Run on Docker (the author)

- `patch_phase28a.py`: applied; a second run reported every step as already done.
- **Part C, a first pass by hand.**
  - The first status showed the file missing, and the first pass read 0 lines.
  - After the sample was appended (2,219 lines), one pass with the rules only read **2,219 lines in 5 batches, 0 bad, in 2.08 s**, and raised **21 clients**: 1 QUARANTINE (Log4Shell), 7 REVIEW and 13 ALERT.
  - Every raised client was a simulated attacker (198.51.100.x); no normal user (203.0.113.x).
- `validate_phase28a.sh`: **33 passed, 0 failed, 0 warnings.**
  - The workflow file passed its host checks: 7 nodes, schedule, URL, 409 handling, split, no execution data, all nodes connected.
  - The compose mount is read-only, and the state folder is ignored by git.
  - Suites: Phase 28a 58, Phase 27 70, API module 134, retention 193, audit 149, privacy 129 and dashboard 159, all passing. Simulator 19/19.
  - Live: 2,219 lines read in one pass (5 batches, 1.94 s, 0 bad); at least 15 attack clients raised (2 QUARANTINE, 6 REVIEW, 13 ALERT); no normal user; no AI call in a `baseline_only` pass.
  - The next pass read nothing twice, the status showed the log read to its end, and the state file held no log content. An unknown source was refused with 400, and the windows held 53 keys after the pass.
  - n8n was reachable.
- **n8n.** The workflow was imported, published, and ran on its schedule: "Every minute" → "Poll access logs" (1 item) → "One item per client".
  - The status during those runs showed the poller about one sample (about 410 KB) behind, with the records count growing (6,719, then 11,095).
  - With the workflow published, scheduled passes ran with the AI layer and overlapped with manual webhook calls. Those calls got the `409` answer and returned no clients (see 6).

### 4.2 Development checks

- All 30 test files pass.
- **Mutation testing:** 19 deliberate faults (position saved before a batch is accepted, half-written lines, rotation, truncation, `start_at`, bad-line counting, batch size, the pass lock, one failing source, the per-pass limit, parsing details, window expiry by batch, by retention and by rotation). All 19 caught. Two checks were added while writing them.
- `validate_phase28a.sh` in the development environment, with `logs/` bind-mounted read-only at `/logs`: 32 passed, 0 failed, 1 warning (no n8n there).
- The patch applied to a copy of the Phase 27 tree gives the tested tree; a second run changes nothing.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| Part C read 0 lines after the sample was appended | The first pass found no file and saved nothing; when the file appeared, the poller treated it as a new source and started at its end | A missing file is remembered; once it appears it is read from its start. A check was added |
| The test failed in the container: `/workflows/...` not found | The container mounts only `backend/app`; the workflow, compose file and `.gitignore` are outside it. The test had been run from the full repository | Those seven checks moved to `validate_phase28a.sh` (host, `jq` and `grep`); the container test has 58 checks. Now also tested from a copy holding only `backend/app` |
| The import file was not visible from Windows | The workflow file lives in WSL | Copied to the Windows Downloads folder (`wslpath` of `%USERPROFILE%`), then **Import from File** |
| Webhook answered "No item to return was found" | No new lines since the last pass, or the published schedule's pass was still running (`409`, handled as empty) | Expected behaviour; test with the workflow unpublished and the `/webhook-test/` address |
| `logs/` owned by root | Docker creates a missing bind-mount folder as root | `mkdir -p logs` before `docker compose up` |
| An equivalent mutant | The first version of "position saved early" changed nothing | Rewritten so the position is saved before the batch is sent; a two-source check catches it |

## 6. Findings

- **Access logs are a zero-setup feed with a clear ceiling.** 13 of 19 attack patterns survive in a plain access log. The rest need bodies, auth fields or responses, which a gateway's JSON log provides.
- **The rules alone keep up easily.** 2,219 lines took about 2 s per pass.
- **The AI layer sets the pace.** A pass of 5 batches may make up to 10 model calls of about 15 s each. That is longer than the one-minute schedule, so scheduled passes overlap, and the next call gets `409` and returns nothing. The status showed the poller about one sample behind while this happened. Nothing is lost: the position only moves after accepted batches. For heavy traffic, use `?mode=baseline_only` in the workflow, or a smaller AI budget.
- **"At least once" is the right promise for a security feed.** A failed batch is read again. A duplicate decision is visible in the audit log, while a skipped one would be invisible.

## 7. Limits

- **Lines written to the old file after the last pass and before a rotation are not read.** The poller follows the name.
- **A custom nginx `log_format`** different from `combined` shows up as bad lines; use `json`.
- **More than 5,000 lines a minute** builds a backlog (`behind_bytes`).
- **The gateway actions in n8n are placeholders.**
- **The windows remain in memory:** a restart costs up to 5 minutes of history.

## 8. Commands

```bash
curl -s localhost:8000/apisec/poll/status | jq .                          # sources, positions, counters
curl -s -X POST "localhost:8000/apisec/poll?mode=baseline_only" -H "Content-Type: application/json" -d '{}'
docker compose exec -T api python -m app.apisec.poller sample >> logs/access.log    # test traffic
docker compose exec api rm -f app/data/ingest/api-poller.json             # forget the saved positions
API_LOG_DIR=/var/log/nginx docker compose up -d api                       # read a real server's logs
bash scripts/validate_phase28a.sh                                          # with the workflow unpublished
```

## 9. Next

**Phase 28b:**
- the dashboard's API views (raised clients, OWASP categories, actions over time, AI routing and budget, poller status);
- the final evaluation of both use cases, including the alert cut-off and whether the API AI layer stays on.
