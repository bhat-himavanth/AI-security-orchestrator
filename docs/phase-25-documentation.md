# Phase 25 documentation: the API module (second use case)

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-25`
**State after this phase:** API traffic is triaged end to end with four cheap API checkers. The rules decide: there is no AI layer for API events yet (Phase 27), and actions are still simulated. The link (phishing) pipeline is unchanged: every earlier suite keeps its earlier count.

## 1. Purpose

The orchestrator was built for one kind of event, links in mail. This phase adds a second kind, **API requests**, to show that the core of the system is independent of the domain:
- fusion, rules, routing, policy, privacy export, audit log, approvals and analyst console stay as they are;
- only the checkers that read the event are new.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/apisec/__init__.py` | Package map |
| `backend/app/apisec/records.py` | One API request (`ApiRecord`) and one batch (`ApiBatch`, 1 to 500 records). Only `client_ip`, `method`, `path` and `status` are required; every field has a size limit |
| `backend/app/apisec/inventory.py` | The API being protected (`data/api_inventory.json`): endpoints, roles, writable fields, object ids, sensitive flows; path matching with `{id}` templates |
| `backend/app/apisec/probe.py` | Cheap per-request checks: injection families, SSRF, inventory, roles, mass assignment, size, user agents, JWT claims (read, not verified), response samples |
| `backend/app/apisec/windows.py` | Bounded in-memory 5-minute sliding windows per client, account and token, keyed by keyed hashes |
| `backend/app/apisec/collect.py` | A batch: probe, windows, one event per client (facts are numbers only), shared pipeline, audit; `GET /apisec/status` |
| `backend/app/apisec/modules.py` | The four API checkers: `api_request`, `api_behaviour`, `api_auth`, `api_response` |
| `backend/app/apisec/tags.py` | OWASP API Security Top 10 (2023) and MITRE ATT&CK tags per signal |
| `backend/app/apisec/simulate.py` | 19 labelled attack scenarios plus 8 normal users per batch; in-process or `--post` to a running API (standard library only) |
| `backend/app/data/apisec.json` | Thresholds, patterns, user-agent lists, privileged fields, block and allow lists, tag table |
| `backend/app/data/api_inventory.json` | The demo shop API (15 endpoints) |
| `backend/app/data/api_rules.json` | 8 API decision rules |
| `backend/app/data/api_correlation.json` | 8 API correlation rules |
| `backend/app/data/api_routing.json` | API routing; declares `"ai_layer": false` |
| `backend/app/security_modules/registry.py` | Replaced: `REGISTRY` (4 link modules, unchanged) and `API_REGISTRY` (4 API modules); `registry_for(event_type)` |
| `backend/app/apisec_test.py` | 134 checks |
| `backend/app/apisec_browser_test.py` | 14 browser checks (needs Playwright; skipped in the API image) |
| `scripts/patch_phase25.py` | 56 exact edits in 14 existing files; idempotent; refuses a file that differs from Phase 24 |
| `scripts/validate_phase25.sh` | Files, suites, live API, simulator, audit and privacy checks |

Changes in existing files (by the patch):

| File | Change |
|---|---|
| `signals.py` | 43 API signals in `API_SIGNALS`; `SIGNALS` (link catalog, 33) untouched; `ALL_SIGNALS` for validation |
| `schemas.py` | Evidence validated against `ALL_SIGNALS` |
| `fusion.py` | `domain` field on fused evidence (`url` or `api`); API features and correlation file |
| `runner.py`, `adaptive.py` | Modules chosen by event type; routing may declare no AI layer |
| `decision.py`, `ai.py` | Attack type `API_ATTACK` and the API rules file; the link AI is never offered `API_ATTACK` |
| `privacy.py` | Export target kind `client`, references `cl_…` |
| `audit.py`, `data/audit.json` | API grey cases answered `malicious` or `benign` (links stay `phishing` or `benign`); `api_batch` log entry |
| `main.py` | `POST /ingest/api`, `GET /apisec/status`; a refused API batch is not echoed |
| `dashboard.py`, `web/dashboard.html` | API rows: "an API client", OWASP chips, "malicious or benign?", meaning of the action on an API, OWASP ids in the filter |
| `data/fusion.json` | Gap weights for `api.no_inventory` (0.2) and `api.no_response_data` (0.05) |

## 3. Design

**Flow of a batch.**
1. Every request is probed.
2. It is added to the client, account and token windows under keyed hashes.
3. Per client, the batch counts and the window counts become the event's facts. These are numbers only: no path, body, token or response text gets past this step.
4. The event (type `api`) runs through the shared pipeline.
5. A client whose final action is not ALLOW is exported (`cl_` reference) and stored, which queues an approval or runs the action. Allowed clients are only counted.
6. One `api_batch` entry records the batch as counts.

**The four checkers and their phishing counterparts.**

| Phishing checker | API checker | Looks at |
|---|---|---|
| `url_analyzer` | `api_request` | what one request carries |
| `domain_analyzer` | `api_behaviour` | what the client did in the last 5 minutes |
| `typosquatting` | `api_auth` | logins, tokens, roles |
| `reputation` | `api_response` | what the API sent back |

**Decisions.**
- On an API, QUARANTINE means rate-limit the client and BLOCK means refuse it.
- The rules, in order: blocklisted (BLOCK, certain); a checker failed (ALERT); allowlisted but risky (REVIEW); critical sign (QUARANTINE); risk 0.85 or more (QUARANTINE); 0.5 or more (REVIEW); 0.2 or more (ALERT); else ALLOW.
- Policy, circuit breaker, 72-hour expiry and merging of waiting items are unchanged.

**Tags.** Each risk signal maps to an OWASP API Security Top 10 (2023) category and to ATT&CK techniques, chosen as the API-specific list rather than the general OWASP Top 10 (2025). Injection has no category in the 2023 API list, so injection signals carry ATT&CK T1190 only.

**Privacy.**
- The audit log holds `cl_` references, signal and rule names, and counts.
- Addresses, paths, queries, bodies, user agents, account names, tokens and response samples are not stored.
- Windows hold keyed hashes in memory only.

## 4. Results (as reported by the author, on Docker)

### 4.1 First run of `validate_phase25.sh` (simulator on)

All files present; the image held the module; API module tests 134/0; every earlier suite unchanged (fusion 47, decision 43, routing 40, AI 39, policy 68, privacy 129, audit 149, contract 21, aggregator 111, dashboard 159, analyst sign-in 38); browser test skipped in the image.

Live API: `/apisec/status` correct (4 modules, 15 endpoints, 300 s window, no AI layer); `/modules` still 4 link modules; a link still uses the link modules; bad records refused without echo; more than 500 records refused.

Simulator against the running API: **19 of 19 scenarios passed, no normal user raised.**

| Scenario | Final action | Queue | OWASP |
|---|---|---|---|
| bola | QUARANTINE | none | API1, API3 |
| credential_stuffing | QUARANTINE | none | API2, API6 |
| account_takeover | ALERT | none | API2 |
| stolen_token | REVIEW | analyst_review | API2 |
| scraping | REVIEW | analyst_review | API4, API6 |
| recon_sweep | ALERT | none | API5 |
| fuzzing | REVIEW | analyst_review | API9 |
| sql_injection | QUARANTINE | none | API8 |
| script_and_traversal | REVIEW | analyst_review | - |
| log4shell | QUARANTINE | none | - |
| ssrf | REVIEW | analyst_review | API7 |
| function_level | REVIEW | analyst_review | API5 |
| mass_assignment | REVIEW | analyst_review | API3 |
| unsigned_token | QUARANTINE | none | API2 |
| expired_token | REVIEW | analyst_review | API2 |
| otp_flood | REVIEW | analyst_review | API6 |
| secret_leak | REVIEW | analyst_review | API3 |
| error_storm | REVIEW | analyst_review | API6, API8 |
| shadow_api | ALERT | none | API4, API9, API8 |

The audit log grew by 85 entries, `api_batch` entries held no address or path, and the hash chain verified. Two checks failed (section 5). Result: 38 passed, 2 failed, 3 warnings.

### 4.2 Final run after fixing the two checks (`SIM=0`)

```text
stored: {"decisions": 27, "client_refs": 27, "leak": false, "pending_api": 15, "owasp": 9}
PASS  stored API decisions name a keyed client (cl_...) and hold no address, path, key or token
PASS  API items wait in the queues and carry OWASP categories
PASS  the hash chain still verifies
Passed: 37   Failed: 0   Warnings: 4
```

What the numbers say:
- All 27 stored API decisions name a `cl_` client, and none holds an address, path, key or token.
- 15 API items wait for a person.
- Their signals cover 9 OWASP API categories.

The four warnings:
- the browser test is skipped in the image;
- `SIM=0`;
- answering from the page is checked by hand;
- real-traffic quality belongs to Phase 26.

### 4.3 By hand

A batch of three requests from one client: an SQL injection probe answered with a MySQL error, then `' OR 1=1--` and a `UNION SELECT`.
- **Signals:** `api.sql_injection`, `api.database_error` and `api.scripted_agent` (the records had no user agent).
- **Combination rule fired:** `injection_answered_by_database`.
- **Score and decision:** risk 0.901, so rule `api_strong` applied: QUARANTINE (rate-limit), run automatically.
- **Tags:** OWASP API8 and API6, ATT&CK T1190.

The result matched the guide's captured output exactly, apart from the keyed `cl_` reference.

Running `scripts/patch_phase25.py` a second time changed nothing: every step reported "already done" in all 14 files, so the patch is idempotent.

### 4.4 Development checks (in the build environment)

- All 27 test files passed, including the 14 browser checks.
- Mutation testing: 31 deliberate faults, 30 caught. The remaining one only changes speed, so no test can see it.
- The patch was applied to a copy of the Phase 24 tree; with the new files, the result was byte-identical to the tested tree. A second run changed nothing.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| "stored API decisions …" failed | The check read `/audit/entries?kind=decision&limit=500`; on a log of 2,223 entries that window did not reach the newest (API) decisions | The check now reads the newest 400 decisions directly from the audit database in the container |
| "the analyst console lists API clients …" failed | Some older pending link items have no target (`target_ref` null); `startswith` on null broke the jq filter. The queue itself was fine (98 items, all reachable) | The check now counts pending `cl_` items in the database and maps their signals to OWASP, treating an empty target as not an API item |
| The fixed checks did not run with `SIM=0` | They had been placed inside the simulator branch | Moved after it, so they always run |
| The moved check crashed on `None.startswith` | Same empty targets | `(r or "").startswith("cl_")` |

All four were faults in the validation script; the API module itself needed no change.

## 6. Findings

- **The core is domain-independent.** A second domain needed new checkers, data files and a registry entry. Fusion, decision, policy, export, audit and console needed only small, generic changes, and no earlier test changed its count.
- **Time windows are the structural difference.** A link is judged alone. API attacks such as credential stuffing, BOLA enumeration and scraping only show across many requests, so the API side keeps per-client, per-account and per-token windows.
- **Not every client is stored.** API traffic is much larger than mail, so only clients with an action other than ALLOW reach the audit log; batches are recorded as counts.
- **Some pending link items carry no target.** This is harmless for the pipeline, but any tool reading `target_ref` must allow it to be empty.

## 7. Limits

- **Simulated traffic only.** The 19 scenarios prove the plumbing, not detection quality on real traffic.
- **Thresholds and severities are design choices, not measured** (for example 120 or 400 requests per minute, 5 accounts, a run of 10 ids).
- **A client is an address.** Attacks spread over many addresses are seen only through the account and token windows. Per-account stuffing from many addresses is not built.
- **No AI layer for API events.** Grey cases go straight to a person.
- **Actions are simulated.** Nothing is enforced at a gateway.
- **The windows have limits.** They are in memory, emptied on restart, and not shared between API processes.
- **The inventory is the demo shop API.** A real API needs its own inventory, roles and fields.
- **Response checks need response samples in the log.** Without them a gap is reported.
- **Answering API items from the page was not checked by the script.** The browser test covers it, but it did not run in the API image.

## 8. Data sources

- No external data in this phase. All traffic is synthetic, from `apisec/simulate.py`.
- The addresses are documentation ranges: users 203.0.113.0/24, attackers 198.51.100.0/24.
- Phase 26 will use these public datasets: RBA login dataset, web robot detection logs, SR-BH 2020, ATRDF, BAC-ML-1M, CSIC 2010.

## 9. Next

- **Phase 26:** dataset adapters and evaluation on the public datasets; per-threat precision and recall; threshold tuning.
- **Phase 27:** AI layer for API events, learned aggregator on API evidence.
- **Phase 28:** log-file poller and n8n workflow for live traffic, retention for window state, dashboard API views, final evaluation.
- **Open:** a server-side kind filter (links or API clients) for the console queue.
