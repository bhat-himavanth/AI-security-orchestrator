# Phase 26 documentation: measuring the API module on public datasets

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-26`
**State after this phase:** The API module of Phase 25 is measured on five public datasets with a development/test split. The misses on the development data led to four new request signals (46 API signals in all) and an optional learned parameter schema. Every earlier suite keeps its count; the 19 simulated scenarios still pass. There is still no AI layer for API events (Phase 27), and actions are still simulated.

## 1. Purpose

Phase 25 proved the plumbing of the API module with 19 simulated scenarios. Simulated traffic says nothing about detection quality. This phase:
- feeds public, labelled datasets through **exactly the code that judges live traffic**;
- reports precision, recall, false-alarm rate and AUC, each with honest limits;
- fixes what the development data showed to be missing, without looking at the test data;
- adds a tool to learn what each endpoint normally receives (a parameter schema), which gateways do with OpenAPI.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/apisec/datasets.py` | Readers turning each dataset into labelled samples: `atrdf`, `csic`, `srbh`, `rba`, `robots` (and `bacml`, kept for inspection only). Large JSON is streamed; long values are clipped keeping both ends |
| `backend/app/apisec/evaluate.py` | The evaluation runner: `run`, `peek`, `compare`, `list`; options `--path --limit --label --inventory --skip --window`. Uses a throw-away audit database, key and windows; saves counts and signal names only, never request content |
| `backend/app/apisec/learn.py` | Learns a parameter schema from normal traffic: endpoints, methods, per parameter the narrowest type (`int`, `number`, `word`, `text`, `any`) and the longest value. `records` (JSON lines) or `csic` input |
| `backend/app/apisec_eval_test.py` | 70 checks: readers, clipping, schema learning, the new signals, measuring, isolation from the live log |
| `scripts/patch_phase26.py` | 23 exact edits in 7 existing files; idempotent; refuses a file that differs from Phase 25 |
| `scripts/validate_phase26.sh` | Files, suites, live API (two single requests), saved results |

Changes in existing files (by the patch):

| File | Change |
|---|---|
| `signals.py` | 4 new API signals: `api.line_break_injection` (MEDIUM), `api.serialized_object` (HIGH), `api.parameter_mismatch` (MEDIUM), `api.sensitive_file` (MEDIUM). 46 API signals in all; the link catalog is untouched |
| `apisec/collect.py` | `assess()`: steps 1 to 4 of a batch (probe, windows, facts, pipeline) without storing anything. `ingest` now calls it, so live traffic and the evaluation share one path |
| `apisec/probe.py` | Log4Shell strings in every header; line breaks; serialized objects (Python pickle, Java, PHP, .NET); stacked `; SELECT … FROM`, `updatexml`, `extractvalue`, `load_file`, `concat(user())`; template expressions reaching `__globals__`; backup and hidden files; parameter checks against a schema; no key check on unknown login or token paths; command names matched in lower case only; a plain number is never read as a host |
| `apisec/inventory.py` | Endpoints may carry `"params"` (type and longest value per parameter) |
| `apisec/modules.py` | The request checker reports the new signals |
| `data/apisec.json` | Patterns, sensitive file list, login/token path pattern, schema slack (1.5 × longest + 4) |
| `apisec_test.py` | Signal count 42 → 46 |

## 3. Design

**One path for live traffic and evaluation.** `collect.assess()` holds probe, windows, facts, checkers, fusion, rules and policy. `ingest` adds storage and approvals on top; `evaluate` adds counting on top. A measured number is therefore a number about the code that runs live.

**Isolation.** Each run gets a fresh temporary audit database, keyed-hash key and window store. The live API, its audit log and its counters are never touched. Saved results hold counts, rates and signal names only; the validation script fails a result file that contains request content.

**Two levels.**

| Level | Datasets | What is judged |
|---|---|---|
| request | ATRDF, CSIC 2010, SR-BH 2020 | each request alone, as its own client (no real client addresses in these datasets) |
| client | RBA logins, web robot logs | each address, after its requests are replayed in time order in batches of 500 with the windows carrying over |

**Two answers per request or client.**
- **raised:** final action is not ALLOW (an ALERT counts);
- **acted:** final action is REVIEW, QUARANTINE or BLOCK.

For each: precision, recall and false-alarm rate with 95 % Wilson intervals, F1; plus the AUC of the risk score, recall per attack class, and the signals behind hits and false alarms (statistics from `app/stats.py`, Phase 14).

**Development/test split.** Only data not used for development is reported as a result.

| Dataset | Used for development | Reported as the result |
|---|---|---|
| ATRDF | all four labelled sets (one generator, so a split tests nothing new) | the same: **development numbers, optimistic** |
| SR-BH 2020 | first 43,646 rows | remaining 864,169 rows |
| CSIC 2010 | nothing (held out) | both test files; the schema is learned from the training file the dataset defines for that purpose |
| RBA logins | first 491,038 rows (window experiment) | next 491,039 rows |
| Web robot logs | nothing | first 300 MB |

**Learned schema.** `learn` reads normal traffic, turns ids, long hex and UUIDs in paths into `{id}` templates, keeps fixed paths before templates, merges methods, and keeps per parameter the narrowest type that fits every value and the longest value. With `"params"` on an endpoint, the request checker reports `api.parameter_mismatch` for an unknown name, a value of the wrong type, or a value longer than 1.5 × the longest seen + 4. The schema is optional: the demo inventory has none.

## 4. Results

### 4.1 Run on Docker (the author)

- `patch_phase26.py`: applied; a second run reported every step as already done.
- `validate_phase26.sh`: **24 passed, 0 failed, 1 warning.**
  - Files present; the image holds the evaluation code.
  - Phase 26 tests 70/0; API module tests 134/0 (46 signals); fusion 47, decision 43, routing 40, policy 68, privacy 129, audit 149, contract 21, dashboard 159, all unchanged.
  - Simulator: 19 of 19 scenarios still pass with the new checks.
  - Live API: `/apisec/status` shows 4 API modules; a Log4Shell string in the `Sec-Fetch-Site` header is found (`api.jndi_lookup`) and the client rate-limited (QUARANTINE); a pickled object in a cookie is found (`api.serialized_object`).
  - Saved results for ATRDF, CSIC (both), RBA and the robot logs passed their checks and hold no request content. The warning is the SR-BH result file, which is not on the Docker machine: SR-BH 2020 was evaluated in the development environment (4.2).
- `$E list`: `atrdf-after`, `csic-after`, `csic-learned`, `rba-test-w300`, `rba-test-w86400`, `robots-after`. Every count matched the development environment exactly.

### 4.2 Results table

Arrows go from the Phase 25 code to the Phase 26 code. A single bold value is Phase 26 only.

| Dataset (what is judged) | Recall (raised) | False alarms | Precision | Recall (acted) | AUC |
|---|---|---|---|---|---|
| ATRDF (development) (459,049 requests) | 0.370 → **0.916** | 0.0186 → **0.0130** | 0.774 → **0.924** | 0.237 → **0.678** | 0.646 → **0.947** |
| CSIC 2010, no schema (held out) (61,065 requests) | 0.127 → **0.240** | 0.0000 → **0.0000** | 1.000 → **1.000** | 0.067 → **0.067** | 0.563 → **0.620** |
| CSIC 2010, learned schema (held out) (61,065 requests) | **0.703** | **0.0001** | **1.000** | **0.067** | **0.920** |
| SR-BH 2020, test rows (864,169 requests) | 0.467 → **0.531** | 0.0653 → **0.0667** | 0.838 → **0.852** | 0.466 → **0.475** | 0.695 → **0.725** |
| SR-BH 2020, development rows (43,646 requests) | 0.922 → **0.962** | 0.2118 → **0.2137** | 0.792 → **0.797** | 0.790 → **0.794** | 0.841 → **0.857** |
| RBA logins, test rows, 5-min window (170,838 clients) | **0.042** | **0.0110** | **0.118** | **0.004** | **0.516** |
| RBA logins, test rows, 1-day window (experiment) (170,838 clients) | **0.204** | **0.0409** | **0.148** | **0.149** | **0.583** |
| Web robot logs (real; stand-in label) (3,634 clients) | 0.007 → **0.007** | 0.0060 → **0.0052** | 0.045 → **0.053** | 0.000 → **0.000** | 0.422 → **0.423** |

ATRDF, CSIC, RBA and robot logs: measured on Docker and in the development environment, identical. SR-BH 2020: measured in the development environment.

### 4.3 Reading the results

**ATRDF (development, optimistic).**
- Five of the seven classes are raised in every row; Phase 25 almost never found Log4J, cookie injection and log forging.
- XSS stays at 0.50: half of the XSS rows are plain page views of a forum where a script was stored earlier, so nothing in the request shows the attack.
- All false alarms but 26 are `api.secret_exposed` on `GET /api/swagger.json`, whose published example carries a token: a real finding about that API, counted false because the dataset labels those requests normal. The 26 others are line breaks in normal values.

**CSIC 2010 (held out).**
- No schema: zero false alarms in 36,000 normal requests; recall 0.13 → 0.24 (backup files, line breaks).
- Schema learned from the training file (28 endpoints, 42 parameters): recall 0.70 with 2 false alarms in 36,000; AUC 0.92. More than half of CSIC's anomalous requests are tampered values with no attack pattern (`id=2/`, unknown names, overlong values), which only a schema can see.
- Recall when acting stays 0.067: a tampered value is MEDIUM, so it raises an ALERT, not a REVIEW.
- Disclosure: the miss analysis that suggested the schema was done on CSIC's test files. The schema itself is learned only from the training file, and the code holds nothing specific to CSIC.

**SR-BH 2020 (test rows).**
- Recall 0.47 → 0.53. Gains: HTTP response splitting 0.12 → 0.97 (line breaks), path traversal 0.67 → 0.98.
- The two largest misses cannot be seen in what the dataset records: "fake the source of data" (55,983 rows; spoofed client headers that the dataset does not keep) and PHP code injection (15,130 rows; 1.3 % found).
- The false-alarm rate is mostly label noise: **32,263 of the 501,904 rows labelled normal (6.4 %) carry unmistakable payloads** (`/etc/passwd`, `;cat`, `sleep(1)`, `<script`), against 33,469 false alarms in all. The rate is an upper bound.

**RBA logins (test rows).**
- Weak: AUC 0.52, close to chance. The label marks addresses found in attacker lists, not behaviour, and the values are synthesized with random timing; a listed address sends about 11 logins in two weeks, so a 5-minute window rarely sees a pattern.
- Window experiment on the development rows (recall / false alarms): 5 min 0.036 / 0.009; 1 h 0.083 / 0.021; 1 day 0.198 / 0.036.
- On the test rows a 1-day window raises 0.20 of the listed addresses, but with 4 % false alarms (6,758 normal addresses in one week) at precision 0.15. **The live window stays at 5 minutes.**

**Web robot logs (real traffic).**
- 18 of 3,634 real clients (0.5 %) are raised, 15 of them for request rate; 2 are acted on (Phase 25 code: 21 false alarms).
- Declared crawlers mostly behave politely, so the stand-in label says nothing about attacks. The useful number is how rarely real traffic is raised.

### 4.4 Development checks (in the build environment)

- All 28 test files passed.
- Mutation testing: 20 deliberate faults in the new code. One changed nothing because the code it removed was redundant (an IPv4 guard), so that code was removed. The tests catch the other 19.
- A second run of the patch changes nothing.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| Streaming the ATRDF JSON got slower with every record | The reader sliced the buffer from the start for each record | A position index into the buffer instead of slicing |
| SR-BH columns not found | Column names are `66 - SQL Injection` (not zero-padded) and the status column is `response_http_status_code` | Exact names in `SRBH_ORDER`; rows without any class are skipped |
| Every ATRDF sign-in was a false alarm | `/bookstore/signin` answers with an API key by design | No key check on unknown login or token paths (`token_paths`) |
| A phone (`Android 10; CAT S62`) read as command injection | Command names matched case-insensitively | Command names lower case only (`(?-i:…)`) |
| A 10-digit ISBN reported as SSRF | A plain number was parsed as an IP address | Bare numbers are never hosts |
| BAC-ML-1M dropped | Its labels do not follow from the traffic: most "IDOR" rows request the caller's own id, requests for other users' ids are labelled normal | Reader kept for inspection; not part of the evaluation |
| RBA first described as real logins | Its README says the values are "plausible, but totally artificial" | Described as synthesized from a real service |
| `learn records app/data/eval/raw/api/my-traffic.jsonl` failed on Docker | `my-traffic.jsonl` in the guide was a placeholder for one's own traffic, not a shipped file | Explained; a sample file built from the simulator (84 lines, 7 endpoints, 6 parameters) shows the tool end to end |
| README settings | The overview named `OLLAMA_HOST`; the compose file uses `OLLAMA_URL` | Corrected in this commit |

## 6. Findings

- **Measuring changed the module more than any design step.** Recall on ATRDF went from 0.37 to 0.92 with four signals and three false-alarm fixes, all found by reading the misses.
- **Patterns have a ceiling; a schema breaks it.** On held-out CSIC, patterns reach 0.24; knowing what each endpoint expects reaches 0.70 at almost no false-alarm cost. This is the case for feeding an OpenAPI description into the inventory.
- **Labels matter as much as detectors.** SR-BH labels thousands of attacks normal; BAC-ML's labels do not follow from requests; RBA's label is a list of addresses. Each number must be read with its labels.
- **Real traffic is quiet.** On real library logs only 0.5 % of clients are raised, mostly for rate.
- **Single findings alert, they do not act.** Acted recall stays low on request-level data by design: one MEDIUM finding should not fill the analyst queue.

## 7. Limits

- **No public dataset has real API traffic with real attack labels.** ATRDF and CSIC are generated; SR-BH is a honeypot labelled by rules; RBA is synthesized; the robot logs are real but unlabelled for attacks.
- **ATRDF numbers are development numbers**, and the CSIC schema idea came from looking at its test misses (disclosed in 4.3).
- **Request-level datasets give each request its own client**, so the behaviour windows are not tested by them.
- **Login attacks on real logins are not shown.** The RBA result says that 5-minute address behaviour cannot recognise listed attacker addresses; it does not measure stuffing in the simulator sense. Per-account and longer windows are future work.
- **The learned schema trusts its learning period.** Whatever an attacker sent then becomes normal.
- **Thresholds are still design choices**, now checked against data but not tuned per dataset.

## 8. Data sources

| Dataset | Source | Licence |
|---|---|---|
| ATRDF (Cisco and Ariel University) | github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge | no licence file; cited as its CITATION.cff asks |
| CSIC 2010 (Spanish National Research Council) | github.com/msudol/Web-Application-Attack-Datasets | free for research (mirror GPL-3) |
| SR-BH 2020 (Riera et al.) | doi.org/10.7910/DVN/OGOIXX | CC0 |
| RBA login dataset (Wiefling et al.) | zenodo.org/records/6782156 | CC BY 4.0 |
| Web robot detection logs (Lagopoulos et al.) | zenodo.org/records/3477932 | CC BY 4.0 |
| BAC-ML-1M | inspected, not used (section 5) | — |

Downloads and results live under `backend/app/data/eval/` and are not in git.

## 9. Next

- **Phase 27:** AI layer for API events (grey cases), learned aggregator on API evidence, and a look at whether repeated MEDIUM findings from one client should lead to REVIEW.
- **Phase 28:** log-file poller and n8n workflow for live traffic, retention for window state, dashboard API views, final evaluation.
- **Open:** per-account login windows; importing an OpenAPI description into the inventory.
