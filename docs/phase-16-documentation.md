# Phase 16 documentation: a learned aggregator, judged fairly against the hand-set rules

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.16.0
**Tag:** `phase-16`

## 1. Purpose

Until this phase one number decided most things: the combined risk, made by hand-set weights and a noisy-OR (Phases 5 to 6b). Phase 16 asks whether a model that **learns** how to combine the same signals from labelled examples does better on links it has never seen, and builds the means to answer that without fooling ourselves. The learned model sits beside the rules and is not in the decision path.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/aggregator.py` | Features, a logistic regression in pure Python (no new library), cross-validation by domain, thresholds, the model file, the command line (`features`, `train`, `models`, `show`, `evaluate`, `control`, `explain`) and the endpoint logic |
| `backend/app/data/aggregator.json` | Settings: left-out modules, feature caps, folds, regularisation grid, false-positive targets (ALERT 15%, REVIEW 5%, QUARANTINE 1%), signals that keep the rule decision |
| `scripts/patch_phase16.py` | Adds `POST /analyze/learned` to `main.py`; version 0.16.0 |
| `backend/app/aggregator_test.py` | 111 offline checks |
| `scripts/validate_phase16.sh` | 41 live checks |
| `.gitignore` | `backend/app/data/eval/raw/`, `datasets/`, `runs/`, `models/` (the 54 MB source file, datasets, runs and trained models are not committed) |

Changed: `backend/app/main.py` (one endpoint, version 0.16.0).

## 3. Design

1. **Inputs (34 features):** one 0/1 input per non-neutral signal of the cheap modules, the modules' own risk scores, the correlation risk, the log of the domain age (and whether it is known), the brand-similarity, the number of risk, benign and gap signals, and the worst risk severity. All between 0 and 1. The URL is never an input and the model file holds only feature names and numbers.
2. **Model:** logistic regression with a ridge penalty, fitted by Newton's method. Pure Python, so nothing new is installed; the weights can be read.
3. **The fair-test rules:**
   - training reads the train split only; the regularisation is chosen by 5-fold cross-validation inside it, with folds made **by registered domain**;
   - the decision thresholds come from **out-of-fold** predictions, so that on benign training events at most 15%, 5% and 1% are raised;
   - `evaluate` refuses any split but `test` unless `--allow-train` (then the run is marked optimistic), and refuses a dataset that changed since training;
   - the **reputation module is left out** of the features and training runs with the feeds off, so the model cannot look up the answer in a feed-derived dataset. A known-malicious hit still keeps at least the rule's action;
   - a **control** trains on shuffled labels; its out-of-fold AUC must be 0.5.
4. **Three runs per judgement**, in the Phase 14 run format, so `experiment report` and `compare` (intervals, McNemar) work unchanged: `rules` (hand-set cut-offs), `rules_tuned` (the **same rule score** with cut-offs tuned on the training split for the same targets) and `learned`. Only learned against `rules_tuned` answers whether learning to combine signals helps; learned against `rules` also contains the effect of the cut-offs.
5. **`POST /analyze/learned?model=NAME`** shows the rules and the model side by side with the five strongest feature pushes. It is advisory, decides nothing and writes nothing (the audit log is unchanged).
6. The mail signals of Phase 15b are not inputs: the datasets hold links, not messages.

## 4. Results (confirmed by the author)

### 4.1 Tests and regression

`aggregator_test` 111 checks and `validate_phase16.sh` 41 checks passed with 0 failures. The full regression (27 lines, including `mailsignals_test` 115 and `validate_phase15b.sh` 31) passed with the expected counts. The synthetic walk-through (E1 to E5: features, training, three-run judging, control, endpoint) printed the expected output. Synthetic data only proves the tooling: a model learns its recipe almost perfectly and says nothing about real phishing.

### 4.2 Real data: PhiUSIIL (UCI, 235,795 URLs; label 1 legitimate, 0 phishing; CC BY 4.0)

Built a balanced sample of 5000 per class (425 duplicates removed): 10,000 events, 9,033 registered domains, test split 1,509 benign and 1,606 phishing, train split 3,491 benign and 3,394 phishing, **0 domains in both splits**. The file has no domain age (0 of 10,000). Feed overlap: 0 of 5000 phishing URLs listed, 535 of 5000 benign domains in the popularity list (why training and judging run with the feeds off).

Training: 6,885 events, 6,373 domains, regularisation 0.01 chosen by cross-validation (log loss 0.3487), **out-of-fold AUC 0.8505**, thresholds ALERT 0.2237, REVIEW 0.2237, QUARANTINE 0.3527. Strongest features: `module_risk:typosquatting` +10.4, `signal:url.not_https` +7.7, `signal:url.many_hyphens` +6.7, `signal:url.long` +6.1, `signal:brand.impersonation` -5.9 (it partly cancels the module score: collinear inputs must be read together), `module_risk:url_analyzer` +4.4, `risk_signal_count` +4.1, `max_risk_severity` +3.8, `signal:url.credential_words` +3.1, `signal:url.shortener` +2.9; intercept -1.26.

Test split (3,115 events), first judgement (the shipped rules against the learned model), operating point `blocked` (QUARANTINE or BLOCK):

| | recall (95% CI) | false positive rate (95% CI) | precision | F1 | AUC | AP | Brier | ECE |
|---|---|---|---|---|---|---|---|---|
| Hand-set rules | 0.7% [0.4-1.2] | 0.0% [0.0-0.2] | 100.0% | 0.013 | 0.840 | 0.842 | 0.362 | 0.422 |
| Learned | 69.2% [66.9-71.4] | 1.4% [0.9-2.1] | 98.1% | 0.811 | 0.846 | 0.852 | 0.123 | 0.020 |

At `flagged` (REVIEW and above): rules 2.1% recall [1.5-2.9], learned 69.6% [67.3-71.8], both with the same false-positive rates as above. Paired comparison: rules right and learned wrong 21, rules wrong and learned right 1,100, McNemar p = 1.3e-293 (benign only: 21 against 0, p = 9.5e-07); recall difference -68.5 percentage points (95% interval -70.7 to -66.2), false-positive rate difference -1.4 points (-2.0 to -0.9).

**How to read it.** This comparison mixes two things: where the line is drawn (the hand-set cut-offs quarantine almost nothing) and how the signals are combined. The two scores rank the test events almost equally well overall (AUC 0.840 against 0.846), so a third run was added to separate them (4.3). The learned model's false-positive rate (1.4%) is near its 1% target, not equal to it, as expected for thresholds set on training data.

Control (labels shuffled, 3 models): out-of-fold AUC 0.5003, 0.4972, 0.4992 (mean 0.4989); AUC on the true test labels 0.283, 0.278, 0.728 (a random direction, not a measure of anything). Nothing other than the signals leaks the label.

Probes: `https://www.wikipedia.org/` gave rules ALLOW (risk 0.0) and learned REVIEW (probability 0.2245, just above the REVIEW threshold 0.2237; only a very small push from the brand signal); `https://www.wikipedia.org/login?next=/home` gave rules ALLOW (risk 0.075) and learned QUARANTINE (0.9454; the credential-word signal pushes +2.13).

### 4.3 The comparison with tuned rules

The judgement was run again with three runs on the same test events: the shipped rules, the same rule score with cut-offs tuned on the training split for the same false-alarm targets (`rules_tuned`), and the learned model. At the operating point `blocked`:

| | recall (95% CI) | false positive rate (95% CI) | precision | F1 | AUC | human queue |
|---|---|---|---|---|---|---|
| Hand-set rules | 0.7% [0.4-1.2] | 0.0% [0.0-0.2] | 100.0% | 0.013 | 0.840 | 0.7% |
| Tuned rules | 17.0% [15.2-18.9] | 0.0% [0.0-0.2] | 100.0% | 0.291 | 0.840 | 27.6% |
| Learned | 69.2% [66.9-71.4] | 1.4% [0.9-2.1] | 98.1% | 0.811 | 0.846 | 0.2% |

Paired comparison, tuned rules against learned: tuned right and learned wrong 21, tuned wrong and learned right 838, McNemar p = 3.4e-217 (phishing only: 0 against 838, p = 1.1e-252; benign only: 21 against 0, p = 9.5e-07); recall difference -52.2 percentage points (95% interval -54.6 to -49.8); false-positive rate difference -1.4 points (-2.0 to -0.9).

**How to read it.**
- Tuning the cut-offs alone lifts the rules from 0.7% to 17.0% recall, so the cut-offs were part of the gap, but only a small part: the learned model finds 69.2%.
- The tuned rules still show 0.0% false positives although the target was 1%. The rule score takes only a few distinct values, so a cut-off cannot land at 1%: it has to jump from a group of identical scores that contains benign links to the next one. The learned score is nearly continuous and uses the 1% budget (it ends at 1.4%). So the comparison at `blocked` is not at equal false-positive rates: the learned model spends about 1.4 points of false alarms that the tuned rules do not. The AUCs (0.840 against 0.846) say that, over all possible cut-offs, the two scores rank events about equally well; the large difference at these particular cut-offs is a difference in where each score can place a cut-off.
- The tuned rules put 27.6% of all events in the human queue (REVIEW), against 0.2% for the learned model: tuning the rules to catch more costs analyst work, where the learned model's score separates the classes more cleanly at the same cut-off budget.
- Not computed: recall of each score at an **identical** false-positive rate (a ROC comparison). It is the cleanest answer to "does learning to combine the signals help?" and the stored runs allow it (`predictions.jsonl` holds each event's score); see section 8.

## 5. Problems met, and their fixes

| Symptom | Cause | Fix |
|---|---|---|
| `ERROR: column 'URL_COLUMN' not found` | The placeholders `URL_COLUMN` and `LABEL_COLUMN` of the guide were typed literally | Use the real column names shown by `inspect` (here `URL` and `label`) |
| `mini.csv` could not be trained on | It is the 6-row toy file of Phase 14; training needs at least 20 events of each class in the train split | Use a real labelled file (PhiUSIIL) |
| `curl` download of the dataset ran at about 1 KB/s | The UCI server was very slow from the author's network | Download in a Windows browser, copy the zip into WSL and extract with Python |
| Comparing the learned model with the rules as shipped could not separate the cut-offs from the combination (the AUCs were nearly equal) | The hand-set cut-offs are conservative | `evaluate` now also writes `rules_tuned` (the same rule score, cut-offs tuned on the training split for the same targets). Model format 2 stores `rule_thresholds`; format-1 models are refused (retrain, a few seconds). Unit tests 100 to 111, live checks 40 to 41. The result (4.3): tuning raised the rules' recall only from 0.7% to 17.0% (an early reading that most of the gap was the cut-offs was wrong) |
| (development) A single-seed control looked unstable | A model trained on shuffled labels has a random direction, so its AUC on the true test labels scatters from about 0.1 to 0.8 | The control trains several models, bases its pass condition on the out-of-fold AUC (near 0.5) and prints the test AUCs only as information |

## 6. Findings

1. On PhiUSIIL the learned model finds 69.2% of phishing at 1.4% false alarms, against 17.0% (0.0% false alarms) for the same rule score with tuned cut-offs and 0.7% for the shipped cut-offs. The gain is real in the sense of a large, significant difference on 3,115 unseen events. What the evidence does not show is how much of it is better *combination* and how much is the finer-grained score that allows a cut-off near 1%: the AUCs are almost equal (0.846 against 0.840), and no equal-false-positive-rate comparison was made.
2. On this dataset about 30% of phishing links carry no signal that the cheap, link-only modules can see, which is consistent with a recall ceiling of about 70% at 1.4% false alarms. More recall needs new evidence (page content, text), not a better combination of the same signals.
3. The hand-set rule score takes few distinct values, so cut-offs for a 1% false-alarm target cannot be placed; and thresholds placed just above a group of identical learned scores make events with a tiny difference (the Wikipedia home page, with a small brand-signal push) fall on the other side.
4. A shuffled-label control separates a real learned effect from a pipeline artefact; the out-of-fold AUC must sit at 0.5.
5. The hand-set risk score is not calibrated (Brier 0.362, ECE 0.422); the learned probability is (Brier 0.123, ECE 0.020) on this class mix.

## 7. Limits

- Synthetic runs prove tooling only. The real-data result depends on one public dataset; PhiUSIIL has no domain age, one source style per class and may have quirks that any model can find. The control catches a leak of the labels, not a shortcut in the data.
- Only the signals of the cheap modules are inputs. No page content, no text, no mail signals.
- Thresholds are set on training data; test false-positive rates are near the targets, not equal. Probabilities reflect the class mix of the dataset (50% phishing), not real mail.
- The reputation module is excluded from training, so the model knows nothing of the feeds; a known-malicious hit keeps the rule decision.
- A model is a snapshot: no automatic retraining, no drift monitoring. It is valid only for the feature list it was trained on (the loader refuses a mismatch).
- Not in the decision path: `/analyze/learned` is advisory.
- Evaluation on one 5000-per-class sample (seed 1); other samples were not run.
- The comparison at `blocked` is at unequal false-positive rates (learned 1.4%, tuned rules 0.0%); see 4.3.

## 8. Next

Open question from Phase 16: recall of the rule score and of the learned score at an identical false-positive rate (a ROC comparison on the stored runs). Remaining from the plan: MITRE ATT&CK tags (Phase 17, optional) and a text classifier with a sandbox (optional, largest). Given finding 2, the most valuable direction for detection is new evidence (the text of the message), not another combination of link signals.
