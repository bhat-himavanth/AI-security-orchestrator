# Phase 14 documentation: evaluation

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.13.0 (unchanged; this phase adds command-line tools only)
**Tag:** `phase-14`

## 1. Purpose

Phases 1 to 13 built and attacked the system, but never measured detection on a labelled set, the contribution of each part, or the human workload. Every threshold was chosen by reasoning. Phase 14 adds the measuring instrument: a dataset builder, a statistics module and an experiment runner. This phase was defined by the author and the assistant after Phase 12; it was not in the original phase list.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/stats.py` | Confusion rates, Wilson interval, AUC, average precision, Brier score, calibration (ECE), seeded bootstrap, exact McNemar test. Plain Python |
| `backend/app/dataset.py` | Sources: `csv`, `list`, `mbox`, `intel`. Removes duplicates and contradictions. Splits by registered domain. Synthetic generator. Feed-overlap check. Commands `synth`, `inspect`, `build`, `stats`, `list` |
| `backend/app/experiment.py` | Runs a configuration over a dataset, stores every prediction, then `report`, `show`, `compare`, `runs`, `configs` |
| `backend/app/data/experiment.json` | 14 configurations, 3 operating points, statistics settings |
| `backend/app/stats_test.py`, `experiment_test.py` | 41 and 107 checks |
| `scripts/validate_phase14.sh` | 47 live checks with fixed expected numbers |
| `.gitignore` | `data/eval/datasets/`, `runs/` and `raw/` are not committed |

No existing file was changed.

## 3. Design decisions

1. Positive means phishing. A detection is a final action in an operating point: `blocked` (QUARANTINE, BLOCK), `flagged` (also REVIEW), `any` (also ALERT).
2. The split is decided by a hash of the registered domain, so no domain is in both parts.
3. Every prediction is stored, so new metrics and tests need no new run.
4. Intervals everywhere: Wilson for rates, bootstrap for F1 and AUC, exact McNemar for pairs.
5. Feed leakage is measured (`dataset stats`). The `static` configuration forces the feeds off.
6. The policy circuit breaker is off inside runs. Domain age is never looked up over the network during a run.
7. Repeats only apply to model configurations. A model configuration refuses to run if the model is not usable.
8. A stand-in AI (`--stub-ai`) tests the model path without a model and is marked in every output.
9. Synthetic data is marked as synthetic in the file, every report and the run list.
10. Calibration describes the hand-set noisy-OR score; it is the baseline a learned aggregator must beat.

## 4. Results (confirmed by the author)

### 4.1 Tests and regression (all with 0 failures)

`stats_test` 41; `experiment_test` 107; validate_phase1: 6; phase2: 9; intel selftest: 39; phase3b: 12; phase4: 13; contract_test: 21; fusion_test: 47; phase5: 15; decision_test: 43; phase6: 14; phase6b: 16; ai_test: 39; adaptive_test: 40; policy_test: 68; privacy_test: 129; audit_test: 149; security_test: 53; hardening_test: 87; validate_phase12: 31; validate_phase13: 34.

`validate_phase14.sh`: 47 passed, 0 failed.

### 4.2 Synthetic demo (400 links, seed 1, 122 test events: 55 phishing, 67 normal; feeds off)

This data is made up by a recipe. It shows the method, not real phishing performance.

| Run | Recall (95 % CI) | False positive rate | AUC | Human queue |
|---|---|---|---|---|
| static (reference) | 38.2 % (26.5 to 51.4) | 0 % (below 5.4 %) | 0.917 | 4.9 % |
| no_correlation | 5.5 % | 0 % | 0.912 | 19.7 % |
| no_age | 16.4 % | 0 % | 0.944 | 14.8 % |
| drop_url_analyzer | 32.7 % | 0 % | 0.704 | 3.3 % |
| drop_domain_analyzer | 7.3 % | 0 % | 0.942 | 18.9 % |
| drop_typosquatting | 0 % | 0 % | 0.906 | 17.2 % |
| drop_reputation (feeds off) | 38.2 % | 0 % | 0.917 | 4.9 % |

| Comparison with the reference | McNemar (phishing events) | Recall difference |
|---|---|---|
| no_correlation | 18 against 0, p = 7.63e-06 | +32.7 points (+20.0 to +47.2) |
| no_age | 12 against 0, p = 0.000488 | +21.8 points (+11.8 to +33.3) |

| Policy mode | Recall | Human queue | Detections waiting for approval |
|---|---|---|---|
| advisory | 38.2 % | 22.1 % (27 events) | 21 |
| semi_auto | 38.2 % | 4.9 % (6 events) | 0 |
| auto | 38.2 % | 4.9 % (6 events) | 0 |

By recipe at the `blocked` point: brand hyphen 7 of 7, digit swap 6 of 6, punycode 2 of 2, brand-in-subdomain 6 of 7, IP host 0 of 5 (they are REVIEW, found at `flagged`), and `compromised_site` 0 of 17 at every operating point.

### 4.3 Feeds on against off (the author's run)

With the downloaded feeds the same events gave the same detections (38.2 % recall, 0 false alarms, p = 1.0 against the static run). Only the scores moved slightly (AUC 0.917 to 0.914, ECE 0.185 to 0.177). The overlap check reported 33 of 200 benign domains in the popularity list and 0 of 200 phishing URLs in the blocklists.

### 4.4 Dataset builder (author's run)

A 6-row test CSV was read: 5 usable rows, the row with an unmapped label (`maybe`) skipped and counted, 1 duplicate removed, 4 events (2 phishing, 2 normal), domain age kept for 3, no domain in both splits.

## 5. Findings

1. At the quarantine line, most detections depend on the correlation rules and the domain age (recall 38.2 % falls to 5.5 % and 16.4 %).
2. Dropping the URL analyzer costs little recall but collapses the ranking (AUC 0.917 to 0.704): an operating point alone would hide it.
3. The domain age lifts phishing but also young normal sites: AUC rises from 0.917 to 0.944 without it.
4. The score ranks well (AUC 0.917) but the action thresholds leave phishing at ALERT or ALLOW. This is the argument for a learned aggregator.
5. The policy changes who acts, not what is detected: advisory leaves 22.1 % of events to people, semi_auto 4.9 %.
6. A link-only analysis cannot find phishing on an old, clean site (0 of 17 at every operating point).

## 6. Limits

- The system analyses links only: no text classifier, no page content, no sandbox.
- No real-data result exists yet. The demo is synthetic and its numbers follow from the author's recipes.
- Public URL datasets rarely have a domain age, so age-based rules cannot work on them.
- Datasets drawn from the feeds the system uses are partly look-ups; use `static` and report the overlap.
- Normal links taken from a popularity list are too easy.
- Thresholds are untuned. Calibration describes a hand-set score.
- Not tested: reading any real public dataset or real e-mail archive, the `intel:` sources with real feeds, and the model runs (the stand-in path is tested). Steps E4, E8 (real data), E10, E11 and E12 of the guide were not run by the author.
- Comparisons use the first repeat; many comparisons raise the chance of a lucky p value.
- The workload merge count is an upper bound; analyst speed and alert fatigue are not modelled.

## 7. Next

Run the tool on a real labelled dataset (with `static`, and with the overlap reported), then the model runs on a balanced sample (E11). After that: Phase 15 learned aggregator (train on the train split, report on test), Phase 16 MITRE ATT&CK tags (optional), Phase 17 text classifier and sandbox (optional, largest).
