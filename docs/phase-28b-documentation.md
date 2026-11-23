# Phase 28b documentation: the API dashboard and the final evaluation

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-28b`
**State after this phase:**
- The full dashboard has an API tab. The evaluation view shows the API results and a final report.
- The two questions left open by Phase 27 are answered by rules written down before the deciding runs:
  - the ALERT cut-off for API clients stays at 0.2;
  - the AI second opinion for API clients is off by default (`baseline_only`), and available per batch with `?mode=adaptive`.
- Every earlier suite keeps its count, apart from one check in each dashboard test that now expects the API tab. Actions are still simulated.

## 1. Purpose

- **No view of API traffic.** Since Phase 25, API traffic could only be followed through the JSON endpoints, and the link charts silently included API clients.
- **Two questions left open by Phase 27:**
  - should an alert start at combined risk 0.075 instead of 0.2?
  - should the local model keep giving grey API clients a second opinion?
- **The final evaluation** needed mail and API results in one place, from the results already stored.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/finalreport.py` | The final report: mail (newest stored run, two operating points), API (one row per dataset), the two questions with their rules, the learned score; writes `data/eval/final-report.json` |
| `backend/app/finalreport_test.py` | 40 checks |
| `backend/app/apisec_dashboard_browser_test.py` | 13 checks in Chromium; prints `skipped` where no browser exists (the API image) |
| `scripts/patch_phase28b.py` | 32 exact edits in 9 existing files; idempotent; refuses a file that differs from Phase 28a |
| `scripts/validate_phase28b.sh` | Files, 11 suites, simulator, browser test, live API and dashboard, cut-off runs, final report |

Changes in existing files (by the patch):

| File | Change |
|---|---|
| `decision.py` | `rules_override(domain, rules)`: other rules for one domain inside a block; experiments only, never live traffic |
| `apisec/evaluate.py` | `--alert-cutoff`; the cut-off used is saved in every result; the evaluation routes in adaptive mode with a stand-in model whatever the live default, so "routed to the AI" keeps its meaning |
| `dashboard.py` | `api_summary` (the API view); the link views count links only; the evaluation view adds the API results and the final report |
| `web/dashboard.html` | the API tab; three API cards in the Evaluation tab; the overview tile reads "decisions logged (links and API)" |
| `data/api_routing.json` | `"mode": "baseline_only"`, with a note on why and how to turn it back on |
| `apisec_ai_test.py`, `scripts/validate_phase27.sh` | ask for the AI explicitly (`mode="adaptive"`, `?mode=adaptive`), so they test what they tested before |
| `dashboard_test.py`, `dashboard_browser_test.py` | the list of full-dashboard tabs includes API |

## 3. Design

### 3.1 The API tab

From the audit log and the live state, pseudonymous like the log itself: clients appear as keyed references (`cl_…`), never as addresses.

| Part | Content |
|---|---|
| Tiles | requests read, clients judged, clients raised and their share, rate-limited, blocked, AI calls, decided by the AI, AI second opinion on or off, latest batch |
| Decisions | raised clients per day by final action; every judged client including ALLOW; combined risk of raised clients; who decided; route; automatic or waiting for approval |
| What was seen | OWASP API Top 10 (2023), ATT&CK techniques, signals, the 15 latest raised clients |
| Where the traffic comes from | batches per source; the log poller per access log; window keys and the AI budget |

### 3.2 Question 1: the ALERT cut-off

**Rule** (written before the deciding runs):
- lower the cut-off to 0.075 only if, on every held-out or real-traffic dataset, the false-alarm rate rises by at most 0.002;
- and the recall rises by at least 0.01 on one of them.

ATRDF, the development set, is shown but does not decide.

### 3.3 Question 2: the AI second opinion for API clients

**Rule:** keep it only if, in the AI checks of Phase 27, it settled at least a quarter of the benign clients without a person and lowered no attack to an alert.

### 3.4 The final report

`python -m app.finalreport [--mail-run NAME]`. It reads stored results only:
- **Mail:** a run of the final mail evaluation (Phase 20) at `alert_or_higher` and `review_or_higher`, for the full pipeline and the links alone.
- **API:** one row per dataset. Phase 27 runs are preferred, and Phase 26 runs stand in when missing.
- **The two questions** with their rules, numbers and answers.
- **The learned score** results of Phase 27.

The report holds counts, rates and names only.

## 4. Results

### 4.1 Run on Docker (the author)

- `patch_phase28b.py`: 32 edits in 9 files; a second run reported every step as already done. The image rebuilt in 255 s.
- `validate_phase28b.sh`: **33 passed, 0 failed, 0 warnings.**
  - Phase 28b 40, Phase 28a 58, Phase 27 70 (asking for the AI explicitly), Phase 26 70, API module 134, dashboard 159, decision 43, AI 39 and final mail evaluation 105, all passing. Simulator 19/19. The browser test is skipped in the container.
  - **Live:**
    - by default a grey client was decided by the rules (REVIEW, no AI call);
    - with `?mode=adaptive` the model was asked once;
    - the overview held the API view with batches, raised clients and OWASP categories, the routing in force (`baseline_only`, 2 calls per batch), the validation's source, and no client address;
    - the page had the API tab.
  - **Final evaluation:** all five cut-off runs were made with 0.075. The report holds counts and names only, and answers both questions. A stored mail run was included, and the evaluation view shows the report.
- **The API tab** (screenshots): 31,106 requests read; 1,729 clients judged in 180 batches; 359 raised (20.8 %); 49 rate-limited; 0 blocked.
  - **Who decided:** 32 AI calls, all decided by the model, from the Phase 27 validations; the rules decided 327.
  - **Routes:** `mode_baseline_only` 238, `api_rules_decide` 57, `api_second_opinion` 32, `api_alert_only` 29, `api_strong` 3.
  - **OWASP:** API2:2023 (broken authentication) the most frequent, at 168 raised clients.
  - **Sources:** simulator (133 batches), poller-web (33 batches, 15,533 requests), and the validation runs. The poller has read 15,533 records with 0 bytes behind and 0 bad lines.
  - **Window keys: 0.** The idle keys had expired, as designed (Phase 28a).

### 4.2 Question 1: the ALERT cut-off (Docker; identical to the development environment)

| Dataset | Kind | Recall 0.2 → 0.075 | False alarms 0.2 → 0.075 | Alerts 0.2 → 0.075 |
|---|---|---|---|---|
| CSIC 2010, no schema | held out | 0.2401 → 0.2401 | 0.0 → 0.0 | 4,352 → 4,352 |
| CSIC 2010, learned schema | held out | 0.703 → 0.8392 | 0.0001 → 0.0001 | 15,957 → 19,371 |
| SR-BH 2020, test rows | held out | 0.5312 → 0.5344 | 0.0667 → 0.0728 | 23,265 → 27,529 |
| RBA logins, test rows | held out | 0.0422 → 0.0429 | 0.011 → 0.0111 | 1,872 → 1,904 |
| Web robot logs | real traffic | 0.0071 → 0.0214 | 0.0052 → 0.1769 | 17 → 619 |
| ATRDF (development, not deciding) | development | 0.9162 → 0.9162 | 0.013 → 0.1071 | 16,042 → 52,882 |

**Answer: keep 0.2.**
- On real traffic, false alarms rise by 0.1717: one real client in six would raise an alert, and 602 of the 618 false alarms carry `api.scripted_agent` (scripts and crawlers).
- SR-BH's false alarms rise by 0.0061, three times the limit, for a recall gain of only 0.003.
- The CSIC gain (+0.136) comes from parameter mismatches that only a learned schema produces.

### 4.3 Question 2: the AI second opinion (from the author's Phase 27 checks)

| AI check | Cases | Benign settled | Attacks lowered | Agrees with the rules | Mean time |
|---|---|---|---|---|---|
| ATRDF | 20 | 0 of 10 | 0 of 10 | 20 | 14.0 s |
| RBA | 20 | 0 of 10 | 0 of 10 | 20 | 15.6 s |

**Answer: switch it off.** 0 of 20 benign clients were settled (needed: 25 %), and no attack was lowered. The default is now `baseline_only`:
- `?mode=adaptive` asks the model for one batch;
- `"mode": "adaptive"` in `data/api_routing.json` turns it back on for everything;
- the layer, its prompt, guards and budget are kept;
- links are unchanged.

### 4.4 The rest of the report

- **API results per dataset:** unchanged from Phase 27. Held-out recall: CSIC 0.240 (no schema) and 0.703 (learned schema), SR-BH 0.531, RBA 0.042. False alarms: 0 to 0.0667. Real traffic: 0.5 % of clients raised.
- **Learned API score:** equal AUC on CSIC (0.620, 0.920), 0.728 against 0.725 on SR-BH. Not used live (Phase 27).
- **Mail:** the report took the newest stored mail run, `demo20`: 17 messages (11 phishing, 6 benign), full pipeline recall 0.818 and false alarms 0.167; links only, recall 0.364.
  - `demo20` is a small demonstration run. The evaluation run of Phase 20 is `mailfinal` (262 phishing, 974 benign of the author's inbox): full recall 79.4 % and false-positive rate 2.2 % at `review_or_higher`.
  - `mailfinal` is the mail figure to quote. `python -m app.finalreport --mail-run mailfinal` puts it in the report.

### 4.5 Development checks

- All 32 test files pass. The first full run caught one check in each existing dashboard test that expected the old tab list; both were updated.
- **Mutation testing:** 16 deliberate faults, all caught. They covered:
  - the override ignored or left in place, and the wrong cut-off moved;
  - the evaluation following the live default;
  - the development set deciding, false alarms ignored, recall gain ignored, lowered attacks ignored, settled share ignored;
  - no Phase 26 fallback, the development run required;
  - link views counting API clients, ALLOW left out, sources not counted, the AI on by default, the tab missing.
- `validate_phase28b.sh` in the development environment, with a stand-in model: 32 passed, 0 failed, 1 warning (no mail run there).
- The patch applied to a copy of the Phase 28a tree gives the tested tree; a second run changes nothing.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| An evaluation run crashed (`JSONDecodeError`) in development | `api_routing.json` was being edited while the run read it | Run again after the edit; edits and runs kept apart |
| Two dashboard tests failed in the first full run | They listed the full-dashboard tabs exactly | They now include API |
| The final report took the demonstration mail run | "Newest stored run" picked `demo20`, made after `mailfinal` | `--mail-run mailfinal` names the run; the documentation quotes `mailfinal` |
| The phishing AI stays on while the API AI is off | 28b answered the API question only; the phishing AI has only a synthetic-data test (Phase 20: recall 60 % → 33 % with the AI), and the real-data test Phase 20 left open was never run | Phase 28c: the same rule for both use cases, the AI proposing and the analyst approving, and AI reasons in the console |

## 6. Findings

- **Fixed cut-offs are a trade between datasets.** 0.075 helps a generated dataset with a learned schema and floods real traffic with alerts about scripts. Real traffic decides.
- **A model that sees only what the rules saw adds nothing.** 40 of 40 answers repeated the rules' REVIEW at about 15 s each. That is the reason for switching it off, and it points to where a model can help: preparing the grey cases for the analyst rather than deciding them (Phase 28c).
- **Consistency between use cases matters.** The same question (does the AI help?) must be asked of both use cases with the same kind of rule. 28b did it for API only; 28c closes that gap.

## 7. Limits

- The cut-off answer rests on public datasets and one real, unlabelled log.
- The AI answer rests on 40 answers of one 3-billion-parameter model shown signal names only.
- The final report's default mail run is the newest one, not necessarily the evaluation run.
- The OWASP and ATT&CK names in the API tab are cut to fit the card.

## 8. Commands

```bash
docker compose exec api python -m app.finalreport --mail-run mailfinal       # the final report with the evaluation mail run
docker compose exec api python -m app.apisec.evaluate run robots --alert-cutoff 0.075 --label cut075   # a cut-off experiment
curl -s -X POST "localhost:8000/ingest/api?mode=adaptive" -H "Content-Type: application/json" -d @batch.json   # ask the AI for one batch
bash scripts/validate_phase28b.sh
```

Dashboard: `http://localhost:8000/dashboard?view=full` → **API**, and **Evaluation** for the report.

## 9. Next

**Phase 28c: the AI assists, the analyst decides (both use cases).**
- One evidence rule for whether the AI decides, using the real-data phishing test Phase 20 left open.
- AI quarantines wait for approval, and an AI "harmless" still goes to a person.
- Each grey case in the console carries the AI's suggested action and reason.
