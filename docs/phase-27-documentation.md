# Phase 27 documentation: an AI second opinion for API clients

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-27`
**State after this phase:**
- The local model (Ollama, qwen2.5:3b) gives a second opinion on API clients that the rules would send to a person (REVIEW), at most two per batch, under its own prompt, answer schema and guards.
- A client that repeats attack patterns within the 5-minute window now reaches a person.
- A learned API score was trained and measured. It did not beat the hand-set weights, so it is not used live.
- Every earlier suite keeps its count. Actions are still simulated.

## 1. Purpose

Phase 26 measured the API module and left three questions:
- Can the model take work off the analyst, as it does for links (Phase 7)?
- A single tampered value raises only an ALERT. What about a client that sends many?
- Would learned weights combine the API signals better than hand-set ones (as Phase 14 found for links)?

This phase answers all three with code, tests and measurements, including the real model on the author's machine.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/apisec/reasoning.py` | What the model sees of an API client (`build_input`), the answer schema (`VERDICT_SCHEMA`) and the API guards (`check_guards`) |
| `backend/app/data/prompts/api-decision-v1.txt` | The API prompt |
| `backend/app/apisec/aicheck.py` | The AI check: asks the real model about a fixed random sample of routed clients and judges each answer by its effect on the analyst's work |
| `backend/app/apisec/score.py` | The learned API score: `train`, `test`, `show`; reuses the Phase 14 fitting, cross-validation and cut-off code |
| `backend/app/data/api_scorer.json` | Its settings: folds, l2 grid, 20,000 rows, false-alarm targets 0.02 / 0.01 / 0.002 |
| `backend/app/apisec_ai_test.py` | 70 checks, with a fake model standing in for Ollama |
| `scripts/patch_phase27.py` | 43 exact edits in 12 existing files; idempotent; refuses a file that differs from Phase 26 |
| `scripts/validate_phase27.sh` | Files, 13 suites, simulator, live API with the real model, saved results |

Changes in existing files (by the patch):

| File | Change |
|---|---|
| `ai.py` | API events get the API view, prompt (`api_prompt_version`) and schema; links unchanged; `/ai/status` names both prompts |
| `data/ai.json` | `"api_prompt_version": "api-decision-v1"` |
| `data/api_routing.json` | AI layer on; seven routing rules; `max_ai_calls_per_batch: 2` |
| `apisec/collect.py` | AI budget per batch; each request is marked as an attempt in the window; window fact `attempts`; `ai_calls` and `decided_by` in the `/ingest/api` answer |
| `apisec/modules.py` | `api.repeated_findings` in the behaviour checker |
| `signals.py`, `data/apisec.json` | the new signal (47 API signals), threshold `repeated_findings.requests: 5`, ATT&CK T1190 |
| `apisec/evaluate.py` | the model is never called in an evaluation; clients routed to it are counted (`routed_to_ai`) |
| `apisec/simulate.py` | `--mode`, default `baseline_only`, so the 19 scenarios never depend on a model |
| `apisec_test.py`, `apisec_browser_test.py` | the model is unreachable in these rule tests; routing and status checks expect the AI layer; 47 signals |
| `apisec_eval_test.py` | the signal check no longer pins the total to 46 |

## 3. Design

### 3.1 Routing

The router reads the rules' decision first. The first rule that holds decides the path:

| Rule | When | Path |
|---|---|---|
| `api_known_threat` | blocklisted client | rules (BLOCK) |
| `api_checks_failed` | an API check failed | rules |
| `api_clearly_clean` | rules say ALLOW | rules |
| `api_alert_only` | rules say ALERT | rules (no person involved, nothing to save) |
| `api_strong` | rules say QUARANTINE or BLOCK | rules (contain at once) |
| `api_allowlisted` | allowlisted client behaving like an attacker | rules (a person decides) |
| `api_second_opinion` | the rest, which means REVIEW | **AI** |

The model's job is to **save analyst time** on clients that would otherwise reach a person, not to find more attacks.

**Budget.** At most 2 AI calls per batch, because `/ingest/api` answers only after every client is decided. Clients over the budget are decided by the rules (route `mode_baseline_only`). `?mode=baseline_only` skips the AI for one batch. `"mode": "baseline_only"` in `api_routing.json` turns it off entirely.

### 3.2 What the model sees

Fixed names and numbers only:
- the combined risk and the data uncertainty;
- the four module scores, the correlation risk and the requests in the window;
- whether the client is allowlisted or blocklisted;
- each risk, benign or gap signal: a short id, name, severity and confidence;
- the OWASP API Top 10 (2023) ids, the correlation rule ids and the top contributors.

No address, path, query, body, header, token or response reaches the prompt. A test checks this on an SSRF client whose requests hold `169.254.169.254` and `/api/v1/webhooks`.

### 3.3 What the model may answer

The schema offers **ALERT** (settle without a person), **REVIEW** (a person decides) and **QUARANTINE** (rate-limit).
- **ALLOW is not offered:** a client raised by the rules stays at least recorded.
- **BLOCK is not offered:** only the blocklist blocks.

Guards (a failing answer is retried once, then the rules' REVIEW stands):

| Guard | Refuses |
|---|---|
| `guard_api_action` | ALLOW or BLOCK from a model that ignores the schema |
| `guard_api_attack_type` | PHISHING or KNOWN_THREAT |
| `guard_inconsistent` | a risk level that does not fit the action |
| `guard_unknown_evidence` | a cited id not in the evidence |
| `guard_known_malicious` | any answer about a blocklisted client |
| `guard_critical_lowered` | anything below QUARANTINE after a CRITICAL sign |
| `guard_unsafe_reason` | a reason with an address, a link, markup or hidden characters |

### 3.4 Repeated attack patterns

Every request carrying an attack pattern counts as an **attempt** in the client's 5-minute window. The patterns are SQL, script, traversal, command, JNDI, line break, serialized object, schema mismatch, sensitive file and internal address. Five attempts or more raise `api.repeated_findings` (HIGH, confidence 0.8), which moves the client from ALERT to REVIEW. Attempts add up over batches and leave with the window.

### 3.5 Measuring the model

- **`evaluate.py`** never calls the model; it counts the routed clients. Calling it on every one would take about 250,000 calls on the datasets.
- **`aicheck.py`** draws a fixed random sample (reservoir sampling, seed 27) of routed decisions: half attacks, half benign. It asks the real model about each and judges every answer:

| Label | Answer | Counted as |
|---|---|---|
| attack | REVIEW / QUARANTINE | kept |
| attack | ALERT | **lowered** (the harmful mistake) |
| benign | ALERT | **settled** (a person saved) |
| benign | REVIEW | to a person (no gain, no harm) |
| benign | QUARANTINE | **contained** (a normal client wrongly limited) |

### 3.6 The learned API score

A logistic regression over the API signals, the four module scores and three counts.
- **Training:** on ATRDF, 20,000 balanced requests, 5-fold cross-validated.
- **Testing:** on held-out data (CSIC 2010 and the SR-BH 2020 test rows), next to the rules as they are and next to the same hand-set score with cut-offs tuned on ATRDF for the same false-alarm targets ("tuned rules").
- **Rule:** it would replace the hand-set weights only if it beat them on held-out data.

## 4. Results

### 4.1 Run on Docker (the author)

- `patch_phase27.py`: applied; a second run reported every step as already done.
- `validate_phase27.sh`: **35 passed, 0 failed, 0 warnings.**
  - Phase 27 tests 70/0; API module 134/0 (47 signals); Phase 26 tests 70/0. Links AI 39, routing 40, fusion 47, decision 43, policy 68, privacy 129, audit 149, contract 21 and dashboard 159, all unchanged. Simulator 19/19.
  - Live, with the real model: a grey SSRF client got one AI call and the model's answer decided it (`local_ai`, REVIEW). Three grey clients in one batch got 2 AI calls, and the third was decided by the rules. Five line breaks from one client raised `api.repeated_findings` and a REVIEW.
  - All saved results passed their checks and hold no request content.

### 4.2 The real model on routed clients (Docker, qwen2.5:3b, CPU)

| | ATRDF | RBA logins (test rows) |
|---|---|---|
| Routed decisions to sample from | 38,511 attack, 5,078 benign | 23 attack, 267 benign |
| Cases asked | 10 attack + 10 benign | 10 attack + 10 benign |
| Answered | 20 (1 after a retry: `guard_inconsistent`) | 20 (1 after a retry: `guard_inconsistent`) |
| Attacks kept / lowered | **10 / 0** | **10 / 0** |
| Benign settled / to a person / wrongly limited | **0** / 10 / 0 | **0** / 10 / 0 |
| Agrees with the rules | 20 of 20 | 20 of 20 |
| Time per case: mean, median, max | 14.0 s, 12.3 s, 32.2 s | 15.6 s, 14.6 s, 30.5 s |
| Tokens per answer (in, out) | 778, 81 | 788, 78 |

The model answered **REVIEW in all 40 cases**:
- **Safe:** it never lowered an attack and never rate-limited a normal client. Its answers held up: no fallback, and only two retries for a risk level that did not fit the action.
- **No gain:** it settled none of the 20 benign cases, so it saved no analyst time. Each answer costs about 12 to 16 s, and the first call about 30 s while the model loads.

### 4.3 The evaluation with Phase 27 (routed clients)

Detection is identical to Phase 26 on ATRDF, CSIC (both), SR-BH and the robot logs. On RBA, 2 of 165,084 normal addresses move from REVIEW to QUARANTINE: their logins carried attack patterns five or more times in five minutes. The raised and acted counts are unchanged.

| Dataset | Judged | Routed to the AI | Attacks | Benign |
|---|---|---|---|---|
| ATRDF (requests) | 459,049 | 43,589 (9.5 %) | 38,511 | 5,078 |
| CSIC 2010, no schema | 61,065 | 1,666 (2.7 %) | 1,666 | 0 |
| CSIC 2010, learned schema | 61,065 | 1,478 (2.4 %) | 1,478 | 0 |
| SR-BH 2020, test rows | 864,169 | 202,635 (23.4 %) | 172,216 | 30,419 |
| RBA logins, test rows (clients) | 170,838 | 179 (0.1 %) | 22 | 157 |
| Web robot logs (clients) | 3,634 | 2 (0.1 %) | 0 | 2 |

SR-BH on Docker matched the development environment exactly: recall 0.5312, false alarms 0.0667, AUC 0.7247, and the same routed counts.

### 4.4 The learned API score (Docker, identical to the development environment)

Training: 20,000 rows (10,000 attack) from 459,049 ATRDF requests; l2 0.01; out-of-fold AUC 0.961.

| Held-out data | AUC: rules' risk | AUC: learned | Raised recall: rules / tuned rules / learned | False alarms |
|---|---|---|---|---|
| CSIC 2010, no schema (61,065) | 0.620 | 0.620 | 0.240 / 0.240 / 0.240 | 0 |
| CSIC 2010, learned schema (61,065) | 0.920 | 0.920 | 0.703 / 0.839 / 0.839 | 0.0001 |
| SR-BH 2020, test rows (864,169) | 0.725 | 0.728 | 0.531 / 0.531 / 0.531 | 0.0667 |

What the numbers say:
- **The ranking does not improve:** the AUC is equal on CSIC and only 0.003 higher on SR-BH.
- **The CSIC gain (0.703 to 0.839) comes from the cut-off, not from learning.** The hand-set score with a cut-off tuned on ATRDF (0.075 instead of 0.2) gets exactly the same.
- **The model learns the generator.** Its strongest negative weights are `api.scripted_agent` (−9.25) and `api.secret_exposed` (−6.84). In ATRDF, normal traffic is scripted, and the Swagger page with its token is labelled normal.
- **Its cut-offs collapse.** All three are 0.0889, because ATRDF's normal requests have few distinct feature sets. Everything it raises it would also rate-limit, which is not a usable policy.
- **The SR-BH variant.** A variant trained with the SR-BH development rows added (in the development environment) reached AUC 0.743 on the SR-BH test rows. That is a same-source gain: CSIC was unchanged, and the model learned a negative weight for path traversal (−4.1) from SR-BH's label noise.

**Decision:** the learned score is not used live. A test checks that `collect.py` does not import it.

### 4.5 Development checks

- All 29 test files pass.
- **Mutation testing:** 22 deliberate faults. The tests first caught 19. The three misses were a weaker severity for the new signal, a sample taken only from the start of a dataset, and a training set not filled up when one class runs short. One check was added for each, and all 22 are now caught.
- `validate_phase27.sh` was also run in the development environment, against the API with a stand-in for Ollama: 35/0/0.
- The patch applied to a copy of the Phase 26 tree gives the tested tree byte for byte; a second run changes nothing.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| The AI check would never reach a model | It asked the model inside the isolated block, which points `OLLAMA_URL` at nothing (so no test run reaches a model) | The model is asked after the isolated block; a check verifies the configured address is used |
| Rule tests would call the real model on Docker | With the AI layer on, `/ingest/api` in the API tests routes grey clients to Ollama (slow, and the results change with the model) | `apisec_test.py`, `apisec_browser_test.py` and the new tests point `OLLAMA_URL` at an unreachable address; the simulator defaults to `baseline_only` |
| The window helper of `apisec_test.py` failed | The window items gained a tenth field (attempt) | The test helper fills in "not an attempt" |
| A routing check without an AI layer | Phase 25 tests required that no rule route to the AI | Rewritten: exactly one rule (the last) routes to the AI, and an AI rule without an AI layer is refused |
| The evaluation would call the model hundreds of thousands of times | With the AI layer on, every REVIEW is routed | `evaluate.py` passes a stand-in that refuses at once; the rules decide and the route is counted |
| Per-signal numbers for the model | The fused evidence keeps no finding data (only names, severity and confidence) | The view shows names, scores and window size only |
| `score test srbh` failed on Docker | The SR-BH file had not been downloaded | Downloaded (436,437,661 bytes) and run |
| An evaluation crashed during mutation testing | A mutant was writing `api_routing.json` while another run read it | Rerun after the mutation testing; runs and mutation testing are kept apart |

## 6. Findings

- **A small local model is a safe but idle second opinion here.** In 40 of 40 grey cases it agreed with the rules (REVIEW). It lowered no attack and limited no normal client, but it settled no benign case either. It cost about 14 s per client. It sees what the rules see (signal names and scores), so it has nothing new to decide on.
- **The useful change is in the rules.** Repeated attack patterns now reach a person, and a tuned cut-off on the hand-set score would raise CSIC recall from 0.70 to 0.84 at no false-alarm cost. Phase 28's final evaluation decides that cut-off.
- **Learned weights learn the dataset.** Trained on generated traffic, the model rewards scripted clients and the Swagger token, and its cut-offs collapse. Equal held-out AUC means no reason to replace hand-set weights that can be explained.
- **Budgets keep the AI from stalling ingestion.** Two calls per batch add about 30 s to a batch on this CPU (2 × ~14 s). A model that hangs is cut off by the AI timeout, and the rules decide.

## 7. Limits

- **40 model answers** are a small sample. The 0-of-20 settled rate means the model rarely settles grey cases, not that it never does.
- **The benign ATRDF cases are all one kind** (the Swagger page with its token). Benign RBA cases are synthesized logins.
- **The model sees no request content.** That keeps it private and safe from prompt injection, but limits what it can add. Showing it more would trade privacy for usefulness.
- **The learned score was trained on one generator.** The SR-BH variant comes from the development environment only.
- **Thresholds** (5 attempts, 2 calls per batch) are design choices, not tuned.

## 8. Commands

```bash
E="docker compose exec api python -m app.apisec.evaluate"   # evaluations, with routed counts
A="docker compose exec api python -m app.apisec.aicheck"    # the real model on routed clients
S="docker compose exec api python -m app.apisec.score"      # train / test / show the learned score
$A atrdf --cases 20
$A rba --cases 20 --skip 491038 --limit 491039
$S train && $S show && $S test csic && $S test srbh --skip 43646 --label test
bash scripts/validate_phase27.sh
```

## 9. Next

**Phase 28:**
- the log-file poller and n8n workflow for live API traffic;
- retention for window state;
- dashboard API views;
- the final evaluation, including the alert cut-off on the hand-set score and whether the API AI layer stays on (or gets a richer, still private, view).
