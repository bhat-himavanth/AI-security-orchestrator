# AI Security Orchestrator

A lightweight, cost-aware, adaptive and privacy-preserving security orchestration framework for resource-constrained organizations. Cheap checks run first, AI reasoning is used only on suspicious events, and uncertain events are escalated to deeper analysis. Everything runs locally (n8n, FastAPI, Ollama).

First use case: phishing detection.
Second use case: API detection.
## Architecture (target)

```mermaid
flowchart TD
    A[Security event] --> B[n8n orchestrator]
    B --> C[Cheap security checks]
    C --> D[Evidence normalization and fusion]
    D --> E[Local AI - Ollama]
    E --> F{Confident?}
    F -- yes --> G[Policy engine]
    F -- no --> H[Additional analysis]
    H --> E
    G --> I[Action: allow / alert / review / quarantine / block]
    I --> J[(Audit DB)]
```

## Status

| Phase | Description | Status |
|---|---|---|
| 0 | Environment (WSL2, Docker, Python, Git, Ollama) | Implemented |
| 1 | n8n to FastAPI pipeline | Implemented |
| 2 | Security module framework (interface, registry, runner) | Implemented |
| 3 | URL, domain, typosquatting and reputation checks (static-list baseline) | Implemented |
| 3b | Data-source layer: open feeds, popularity ranking, Public Suffix List | Implemented |
| 4 | Final evidence schema 1.0 (signals, directions, provenance, contract test) | Implemented |
| 5 | Evidence fusion (n8n orchestration, /fuse, unified object) | Implemented |
| 6 | Baseline decision engine (rules.json) and evaluation harness | Implemented |
| 6b | Fusion refinements: correlation rules, drop-one contributions | Implemented |
| 7 | Local AI decision layer (Ollama): guarded, schema-forced, baseline fallback | Implemented |
| 8 | Adaptive routing: rules decide when decisive, AI only when needed; modes, statistics | Implemented |
| 9 | Policy engine: AI cannot block alone, low-confidence to an analyst, modes, circuit breaker | Implemented |
| 10 | Privacy: keyed-hash pseudonymous export, leak scanner, zones, log redaction | Implemented |
| 11 | Audit database: hash-chained log, approval queue, actions, feedback cache | Implemented |
| 12 | AI security tests: injection, bad model answers, poisoning, robustness, evasion | Implemented |
| 13 | Closing measured gaps: disguised links, look-alike letters, review-queue merging | Implemented |
| 14 | Evaluation: datasets, statistics, ablations, workload | Done (tag `phase-14`) |
| 15 | Mail ingestion: mail messages, link extraction, one verdict, IMAP poller | Done (tag `phase-15`) |
| 15b | Message-level evidence: link text vs target, sender authentication, Reply-To and display name, attachment names, mail and mailbox audit entries | Done (tag `phase-15b`) |
| 16 | Learned aggregator: logistic regression trained on the train split, judged on the test split against the hand-set rules and tuned rules, with a shuffled-label control | Done (tag `phase-16`) |
| 17 | MITRE ATT&CK tags: every finding mapped to ATT&CK 20 techniques, checked against the official data, with audit log and dataset reports and Navigator layers | Done (tag `phase-17`) |
| 18 | Message-text classifier (Layer 3): TF-IDF and logistic regression on the visible words, two bands set by a false-positive budget, honest-measurement tools; on real archives it fits them but flagged 85% of the author's own mail, so no live model is installed | Done (tag `phase-18`) |
| 19 | Sandbox (Layer 4): a separate Chromium container behind a pinned egress proxy opens grey-zone links and reports facts about the page; four rules; off by default | Done (tag `phase-19`) |
| 19b | Two repairs: sandbox brand rule asks whether the brand is prominent; Gmail label filter and dropped terms for the text model. Retrained on own modern mail: 1.9% of held-out own mail flagged (was 85%); text layer left off | 173 + 38 unit, 49 browser, 13 live | `phase-19b` | [doc](docs/phase-19b-documentation.md) |
| 20 | Final evaluation: mail-layer ablation with intervals, cost and AI/sandbox frequency; 32 privacy, audit and override checks. Own-inbox false alarms 2.2% (full), AI about 24 s per call | 105 + 32 assurance, 26 validate | `phase-20` | [doc](docs/phase-20-documentation.md) |
| 21 | Dashboard: one page for approvals, decisions, mail, layer health, audit and the evaluation; approve, reject and release from it; read-only summaries, no external resource | 57 unit, 35 validate | `phase-21` | [doc](docs/phase-21-documentation.md) |
| 21b | Dashboard completion: pending status, funnel, activity, decided items, privacy counters, policy view, CSV/JSON export | 83 + 41 checks | `phase-21b` | [doc](docs/phase-21b-documentation.md) |
| 22 | Retention: key rotation with destruction, expiry of working tables | 193 retention tests, validate 40/0 | `phase-22` | [doc](docs/phase-22-documentation.md) |
| 23 | Analyst console: a separate duty screen (status line, queue with reasons, filter, sort, bulk answers, decided list, event lookup) beside the full dashboard (?view=full); backup and rollback scripts | 149 unit, 47 browser, 31 live |
| 24 | Analyst sign-in switch (ANALYST_AUTH, token off for analyst actions for now), scrolling queue with 25 per page and arrows, review of the dashboard | 38 sign-in, 159 unit, 71 browser, 26 live | `phase-24` | [doc](docs/phase-24-documentation.md) |
| 25 | API module, the second use case: POST /ingest/api, four API checkers (request, behaviour, auth, response) with 5-minute client/account/token windows, OWASP API Top 10 (2023) and ATT&CK tags, API rows in the analyst console; 19/19 simulated scenarios, no normal user raised | 134 unit, 14 browser, 37 live | `phase-25` | [doc](docs/phase-25-documentation.md) |
| 26 | Evaluation of the API module on public datasets (ATRDF, CSIC 2010, SR-BH 2020, RBA logins, web robot logs) with a development/test split; 4 new request signals (46 in all) and a learned parameter schema; ATRDF recall 0.37 to 0.92, held-out CSIC 0.13 to 0.70 with the schema at 2 false alarms in 36,000 | 70 unit, 134 API unit, 19/19 simulator, 24 live |
| 27 | AI second opinion for API clients: the local model sees grey clients (REVIEW) only, at most 2 per batch, with its own prompt, a schema without ALLOW or BLOCK, and 7 guards; repeated attack patterns (5 in 5 minutes) reach a person; learned API score measured and left off (equal held-out AUC); real model agreed with the rules on 40 of 40 cases, about 14 s each | 70 unit, 134 API unit, 19/19 simulator, 35 live | [doc](docs/phase-27-documentation.md) |
| 28a | Live API traffic from access logs: poller for combined and JSON logs (positions saved after each accepted batch, rotation, truncation, half-written lines), POST /apisec/poll and /apisec/poll/status, n8n workflow every minute (contain now / analyst), API windows expire by batch, hourly retention and key rotation; 13 of 19 scenarios raised from a plain access log | 58 unit, 33 validate | [doc](docs/phase-28a-documentation.md) |
| 28b | API tab on the full dashboard (traffic, decisions, OWASP and ATT&CK, sources, log poller, AI budget; keyed references only); final report of both use cases (python -m app.finalreport); ALERT cut-off kept at 0.2 (0.075 would raise real-traffic false alarms from 0.5 % to 17.7 %); AI second opinion for API clients off by default (settled 0 of 20 benign clients), ?mode=adaptive per batch | 40 unit, 13 browser, 33 validate | [doc](docs/phase-28b-documentation.md) |
| 28c | The AI proposes, the analyst decides: AI containments wait for approval, an AI 'harmless' cannot dismiss a REVIEW or an alert; Ask the AI on each waiting item (verdict, suggested action, reason, checks; stored in the audit log, never decides); link AI check on PhiUSIIL (244 grey test links, all phishing; AI raised 5 of 10 to REVIEW, 2 stayed ALERT) -> deciding AI off for links too; finalreport --apply sets routing from the answers (logged) | 74 unit, 8 browser, 40 validate | [doc](docs/phase-28c-documentation.md) |

## What it is

A local orchestrator that triages security events and decides what to do with each one:
- **allow** it;
- **alert** on it;
- **ask an analyst**;
- **contain** it (quarantine a link, or rate-limit an API client);
- **block** it.

Everything runs on one machine: no cloud service sees your data. Cheap checks go first, and a small local language model (Ollama, `qwen2.5:3b`) is called only when they cannot decide. Disruptive actions wait for a person, and every decision is written to a tamper-evident audit log.

Two kinds of event are supported:

| Use case | Input | Status |
|---|---|---|
| Phishing links in mail | single URLs, or whole e-mails (`POST /ingest/email`, IMAP poller) | built and evaluated (Phases 1-24) |
| API traffic | batches of API requests (`POST /ingest/api`) | built and tested on simulated traffic (Phase 25); real-data evaluation is next |

## How an event flows

```
event -> checkers -> fusion -> decision rules -> adaptive routing -> (local AI) -> policy
      -> privacy export (keyed hashes) -> hash-chained audit log -> approvals / actions -> analyst console
```

1. **Checkers** give evidence, each with a severity and a confidence.
   - **Links:** URL, domain, typosquatting, reputation (threat feeds). Then message signals and a text classifier for mail, and an optional browser sandbox.
   - **API clients:** request, behaviour (5-minute windows), auth (logins, tokens, roles), response.
2. **Fusion** turns the evidence into a risk score, a data-uncertainty score and correlation boosts.
3. **Decision rules** propose an action.
4. **Adaptive routing** sends only unclear cases to the local AI (links only; API events have no AI layer yet). A learned aggregator is available as an alternative.
5. **The policy** decides what runs on its own and what needs a person:
   - modes: `advisory`, `semi_auto`, `auto`;
   - a circuit breaker allows 20 disruptive actions per hour;
   - a BLOCK needs certainty.
6. **The privacy export** replaces targets with keyed hashes (`dm_`, `ip_`, `cl_`) and checks for leaks before anything is stored.
7. **The audit log** is append-only and hash-chained. It holds approvals (72 h expiry, then nothing is done), actions (simulated executor), analyst feedback and a verdict cache.
8. **The analyst console** is read-only, with a strict content security policy and actions through the API.

## Stack

FastAPI (Python 3.12) · n8n · Ollama with `qwen2.5:3b` · SQLite · Docker Compose · optional Playwright/Chromium sandbox container. Developed on Windows 11 with WSL2 Ubuntu 24.04; Ollama runs on Windows.

## Repository layout

```
backend/
  app/
    main.py                  API endpoints
    security_modules/        link checkers and the registry (REGISTRY, API_REGISTRY)
    apisec/                  API checkers, time windows, batch intake, simulator
    fusion.py decision.py adaptive.py ai.py policy.py privacy.py audit.py
    ingest.py                mail intake and IMAP poller
    dashboard.py web/        analyst console and full dashboard
    retention.py             key rotation and table expiry
    intel/                   threat-feed and list updates
    sandboxd/                browser sandbox service (its own container, off by default)
    data/                    rules, thresholds, routing, policy, feeds (JSON)
    *_test.py                test suites
scripts/                     validate_phaseN.sh, patch and helper scripts
workflows/                   n8n workflow
docs/                        one documentation file per phase
```

## Run locally

Requirements: Docker with Compose, and Ollama with the model pulled (`ollama pull qwen2.5:3b`). The API reaches Ollama through `OLLAMA_URL`.

```bash
docker compose up -d --build
curl http://localhost:8000/health
```

| Address | What |
|---|---|
| http://localhost:8000/dashboard | analyst console (queue, reasons, filter, bulk answers, decided list, event lookup) |
| http://localhost:8000/dashboard?view=full | full dashboard (nine views) |
| http://localhost:5678 | n8n; import the workflow from `workflows/` |

Keep threat feeds fresh. The console warns when a feed is older than 48 hours.

```bash
docker compose exec api python -m app.intel.update openphish
```

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `ANALYST_AUTH` | `off` in compose | `token` makes analyst actions (decide, feedback, release) need the token |
| `INTEL_ENABLED` | see compose | threat-feed lookups |
| `SANDBOX_ENABLED` | `false` | open suspicious links in the sandbox container |
| `RETENTION_AUTORUN` | see compose | scheduled key rotation and table expiry |
| `OLLAMA_URL` | see compose | where the local model runs |
| `IMAP_HOST`, `IMAP_USER`, `IMAP_PASSWORD`, `IMAP_SSL` | none | mailbox for the poller |

Administrative endpoints always need the `X-Audit-Token` header. The token file is created when the API starts. Rules, thresholds, routing and policy are JSON files in `backend/app/data/`. A change there needs `docker compose restart api`, not a rebuild.

## Using it

**One link:**

```bash
curl -s -X POST localhost:8000/analyze/audited -H "Content-Type: application/json" \
  -d '{"event_id":"demo-1","payload":{"url":"https://paypal-secure-login.verify-now.xyz/signin"}}'
```

**Mail.** Send a message to `POST /ingest/email`, or poll a mailbox. The poller is a dry run unless you add `--apply`, which moves QUARANTINE and BLOCK to `AI-Quarantine` and flags REVIEW.

```bash
docker compose exec api python -m app.ingest poll
```

**API traffic.** Send up to 500 requests per batch. Each client gets one verdict: QUARANTINE means rate-limit the client, BLOCK means refuse it.

```bash
curl -s -X POST localhost:8000/ingest/api -H "Content-Type: application/json" -d @batch.json
(cd backend && python3 -m app.apisec.simulate --list)                          # 19 attack scenarios
(cd backend && python3 -m app.apisec.simulate --post http://localhost:8000)    # send them all
```

**Main endpoints:**

| Endpoint | Purpose |
|---|---|
| `GET /health`, `GET /modules`, `GET /signals`, `GET /apisec/status` | status and catalogs |
| `POST /analyze`, `/analyze/governed`, `/analyze/audited` | one event: evidence only, with policy, or stored |
| `POST /ingest/email`, `POST /ingest/api` | mail messages, API request batches |
| `POST /approvals/{id}/decide`, `POST /feedback` | analyst answers |
| `GET /audit/status`, `/audit/verify`, `/audit/entries` | the log and its hash chain |
| `GET /dashboard`, `/dashboard/api/overview` | console and its data |

## Tests

Each phase has a validation script that checks files, unit suites and the running API:

```bash
bash scripts/validate_phase25.sh          # SIM=0 skips sending the simulated API scenarios
```

To run every unit suite inside the container:

```bash
for f in backend/app/*_test.py; do m=$(basename "$f" .py); echo "$m :: $(docker compose exec -T api python -m app.$m 2>&1 | tail -1)"; done
```

The browser tests (`dashboard_browser_test`, `apisec_browser_test`) need Playwright; inside the API image they report `skipped`.

## Privacy and security

- No message text is stored. Links, addresses, paths, tokens and request bodies are replaced by keyed hashes or dropped before storage. The pseudonym key rotates on a schedule and the old key is destroyed.
- The audit log is append-only and hash-chained, so any edit or deletion is detectable (`/audit/verify`).
- Disruptive actions need certainty or an analyst. Approvals expire doing nothing, and a circuit breaker caps automatic actions.
- **Analyst sign-in is off by default (`ANALYST_AUTH=off`).** Anyone who can open the console can approve, so do not expose port 8000 beyond your machine.
- The action executor is simulated: nothing is enforced at a mail server (apart from the poller's own moves) or at an API gateway.

## Data sources

- **Phishing:** OpenPhish feed, Tranco list, PhiUSIIL phishing URL dataset (evaluation and learned aggregator), test mailboxes.
- **API:** simulated traffic (Phase 25) and five public datasets (Phase 26): ATRDF, CSIC 2010, SR-BH 2020, the RBA login dataset and web robot detection logs. BAC-ML-1M was inspected and not used (its labels do not follow from the traffic).

Details, licences and results are in the phase documents.

## Roadmap

| Phase | Plan |
|---|---|
| 28c | The AI assists, the analyst decides: one evidence rule for the AI in both use cases, approval for AI actions, AI reasons in the console |
| later | Analyst authentication and roles, plain-language reasons, alerts for waiting items, LLM adaptation (LoRA) study |

## Docs

One file per phase in [`docs/`](docs/), starting with [docs/phase-0-1-documentation.md](docs/phase-0-1-documentation.md).
