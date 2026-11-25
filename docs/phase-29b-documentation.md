# Phase 29b documentation: a fair second test of the meta-model, on mail it never saw

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-29b`
**State after this phase:**
- The mail meta-model of Phase 29 was trained on all of `mailfinal` and judged on `mailfresh`, 3,564 messages it never saw:
  - phishing from later years of the same archive, and phishing from another source;
  - legitimate mail from a second account, and from the SpamAssassin corpus.
- At the decision levels it beat the hand-set rules by a wide margin, on every source, with false alarms close to the rules':
  - REVIEW or higher: 84.9 % of phishing against 68.9 %;
  - QUARANTINE or higher: 80.7 % against 28.2 %.
- Its lowest threshold (ALERT) didn't transfer to the new legitimate sources (73 % false alarms), so by the rule written before Phase 29 the rules keep deciding mail and the model stays advisory.
- The same model without the two features suspected of tracking the source generalised better on every point.

## 1. Purpose

Phase 29 left two weaknesses in the meta-model's result:
1. **The REVIEW false alarms doubled, partly by design.** The thresholds were matched to the rules before the rules' safety limits were applied, so the containment floor added the rules' own contained messages to the model's REVIEW count.
2. **The gains might come from the sources.** All phishing came from one archive and all legitimate mail from one inbox. Weights such as "more links means benign" could describe a source rather than phishing.

Phase 29b fixes the first and tests the second. The rule for question 4 was not touched.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/crosssource_test.py` | 26 checks: thresholds matched after the limits, the cross-source test, results by source, the robustness model, refusal of mismatched runs |
| `scripts/patch_phase29b.py` | 11 exact edits in 3 existing files; idempotent; refuses a file that differs from Phase 29 |
| `scripts/validate_phase29b.sh` | The setting written before the run, the unchanged rule, 4 suites, the fresh run, the cross-source result by source, question 4 and the setting |

Changes in existing files:

| File | Change |
|---|---|
| `mailmodel.py` | `matched_after_limits`; `fit_on` and `judge` shared by the split and the cross-source test; `train --test-run`, which refuses a test run with another text model (by fingerprint) or other feeds settings, leaves out messages the two runs share, and adds results by source and a robustness model; `show` prints both |
| `data/mailmodel.json` | `"threshold_matching": "after_limits"` with a dated note on why, and `"robustness_drop": ["link.count", "text.unscored"]`. The rule (`gate`) is unchanged. |
| `finalreport.py` | Question 4 names the run the model was judged on |
| `autoadvice_test.py` | "Newest first" is checked against the times the queue stamped, which are to the second, so two items made in the same second no longer fail the check (§5) |

## 3. Design

### 3.1 Thresholds matched after the limits

For each level (ALERT, REVIEW, QUARANTINE), on the benign training mail:
1. Count the messages that the limits alone (a feed hit, a sandbox finding, the containment floor) already raise to that level.
2. The model may raise only as many more as the rules raised in total at that level, minus that count.
3. The threshold sits just above the first out-of-fold probability that would exceed that budget.

This was set after Phase 29's result, which is why it is judged only on `mailfresh`, a run no setting was chosen on. `"before_limits"` reproduces Phase 29.

### 3.2 The cross-source test

`python -m app.mailmodel train mailfinal --test-run mailfresh`:
- trains on all 1,236 messages of `mailfinal`;
- leaves out every test message whose text `mailfinal` also holds (11);
- refuses a test run collected with another text model or other feeds settings.

The judging is the same as Phase 29: three operating points, McNemar tests on phishing and on benign, each layer alone, and the shuffled-label control. Two things were added:
- the rules and the model **by source**;
- a **robustness model** without `link.count` and `text.unscored`.

### 3.3 The fresh run, `mailfresh`

Collected like `mailfinal`: feeds off, text model `real2.text` (fingerprint `c9c2f731ef6fb099`).

| Source | Class | Messages | What it tests |
|---|---|---|---|
| `nazario-2024-25` (`phishing-late.mbox`) | phishing | 782 | later years of the training archive |
| `phishing-pot` (rf-peixoto/phishing_pot, 500 of 12,865 sampled with seed 29) | phishing | 489 | another phishing source |
| `second-account` (a second Gmail account, Inbox and Sent) | benign | 107 | a second, modern mailbox |
| `spamassassin-easy` | benign | 737 | another legitimate source (2002–2003) |
| `spamassassin-easy2` | benign | 1,387 | the same |
| `spamassassin-hard` | benign | 73 | legitimate mail that looks like spam (2003–2004) |

Collection read 5,672 messages and kept 3,575. It skipped:
- 1,951 that the text model was trained on;
- 144 copies;
- 2 excluded by Gmail label (spam and trash).

## 4. Results

### 4.1 Run on Docker (the author)

- **Patch and image.** `patch_phase29b.py`: 11 edits in 3 files. The image rebuilt in 425 s. `crosssource_test` 26/0 in the container.
- **Data.** `phishing_pot` holds 12,865 messages in `email/`. `finaleval runs`: `mailfresh` 3,575 messages, feeds off, model `real2.text`, like `mailfinal`.
- **`validate_phase29b.sh`:** 18 passed and 1 failed.
  - The one failure was the automatic advice "newest first" check, which passed when run on its own (25/0). Its cause is in §5.
  - All other checks passed: the setting written before the run, the unchanged rule, the fresh run, the cross-source result, question 4 and `mailmodel.json` matching the answer.

### 4.2 The meta-model on `mailfresh`

Test: 3,564 messages (1,271 phishing, 2,293 benign). AUC 0.956. Thresholds: ALERT 0.0151, REVIEW and QUARANTINE 0.6839. Regularisation 0.01.

| Point | Rules: recall (95 % interval), false alarms | Model: recall (95 % interval), false alarms | McNemar on phishing | McNemar on benign |
|---|---|---|---|---|
| `alert_or_higher` | 93.5 % (92.0–94.7), 5.9 % | 97.6 % (96.6–98.3), **73.3 %** | p = 2.1 × 10⁻⁸ (model only 70, rules only 18) | p < 0.001 |
| `review_or_higher` | 68.9 % (66.3–71.4), 0.52 % | **84.9 %** (82.8–86.8), 0.87 % | p = 5.4 × 10⁻⁵⁵ (208 / 5) | p = 0.077 |
| `quarantine_or_higher` | 28.2 % (25.8–30.7), 0.22 % | **80.7 %** (78.5–82.8), 0.74 % | p = 1.0 × 10⁻¹⁵⁰ (721 / 53) | p = 0.0075 |

By source (the share raised: recall for phishing, false alarms for benign):

| Source | Class | Messages | ALERT or higher: rules / model | REVIEW or higher: rules / model |
|---|---|---|---|---|
| `nazario-2024-25` | phishing | 782 | 96.8 % / 98.6 % | 73.4 % / **91.4 %** |
| `phishing-pot` | phishing | 489 | 88.1 % / 95.9 % | 61.8 % / **74.4 %** |
| `second-account` | benign | 96 | 22.9 % / 15.6 % | 5.2 % / 6.2 % |
| `spamassassin-easy` | benign | 737 | 4.1 % / **65.4 %** | 0.0 % / 0.8 % |
| `spamassassin-easy2` | benign | 1,387 | 4.2 % / **84.6 %** | 0.2 % / 0.4 % |
| `spamassassin-hard` | benign | 73 | 34.2 % / 12.3 % | 5.5 % / 2.7 % |

Each layer alone at `review_or_higher` (the rules combining it):

| Layer | Recall | False alarms |
|---|---|---|
| links only | 3.0 % | 0.1 % |
| link text only | 0.1 % | 0.1 % |
| authentication only | 0.0 % | 0.0 % |
| sender only | 3.1 % | 0.0 % |
| attachments only | 3.6 % | 0.1 % |
| text only | 38.4 % | 0.0 % |
| all layers (the rules) | 68.9 % | 0.5 % |

**Robustness model**, without `link.count` and `text.unscored`: AUC **0.984**.

| Point | Recall | False alarms |
|---|---|---|
| `alert_or_higher` | 96.5 % | 8.4 % |
| `review_or_higher` | **87.5 %** | **0.52 %** (the rules' rate) |
| `quarantine_or_higher` | 86.8 % | 0.4 % |

Other measurements:
- **Shuffled-label control:** test log loss 0.812 against 0.707 for the base rate (gain −0.106), so no label leak.
- **The rules' limits** changed the model's verdict on 56 test messages.
- **Strongest weights:** text score +12.6, authentication failure +6.7, link count −6.0, HTML attachment +5.8, display-name brand +4.2, text unscored +3.8, strong phishing wording +3.5, no links −3.0.

**Question 4: keep the mail rules deciding** (the model stays advisory). At `alert_or_higher` its false alarms were 73.3 % against the rules' 5.9 %.

### 4.3 The final report

`finalreport --apply` changed nothing. Its mail section now reads `mailfresh`, the largest stored run:

| Point | Recall | False alarms | Precision |
|---|---|---|---|
| `alert_or_higher` (rules) | 93.5 % | 5.9 % | 89.7 % |
| `review_or_higher` (rules) | 68.9 % | 0.52 % | 98.7 % |

Mean time per message was 9.7 ms (95th percentile 32.9 ms), with no AI and no sandbox. Questions 1 to 3 are unchanged.

### 4.4 Development checks

- `crosssource_test` 26/0. The Phase 29 (58), final report (40), automatic advice (25), Phase 28c (74), dashboard (159), final mail evaluation (105) and aggregator (111) suites pass unchanged.
- **Mutation testing:** 10 deliberate faults, all caught:
  - the budget not counting the forced messages;
  - an off-by-one threshold;
  - matching before the limits;
  - shared messages kept;
  - the text-model check removed, and the feeds check removed;
  - the wrong robustness features;
  - by-source rates taken before the limits;
  - training on half the run;
  - the setting reverted.
- **The fixed "newest first" check** still catches the oldest-first fault.
- **Live:** `validate_phase29b.sh` against a running copy, on invented runs named like the real ones: 19 passed, 0 failed.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| The first second-mailbox file was the main inbox again (same 3,066 messages, same size) | The file in Downloads was a copy of the 29 October export | `checkmail.sh` (counts only: messages, labels, years, overlap with `mailfinal` and the text model's training mail) caught it; the export was redone signed in as the other account |
| Some second-account messages were already used (11 in `mailfinal`, 25 in the text model's training) | Both addresses receive the same bulk mail | Left out automatically: text-model training mail at collection, shared messages at the cross-source test |
| The automatic advice "newest first" check failed inside the validation script but passed alone | Waiting items are stamped to the second; on a busy machine two of the four items can share a second, and the test assumed creation order | The check uses the queue's own stamp, the same order the sweep uses |
| The image build sent 2.62 GB of context | The raw mail and datasets sit under `backend/app/data/eval/raw/`, which the build copies | Noted; a `.dockerignore` entry for `app/data/eval/raw/` would cut the build, since the folder is mounted at run time anyway |

## 6. Findings

- **On mail it never saw, the learned combiner catches far more phishing than the hand-set rules at the decision levels.**
  - At REVIEW: +16 points (208 messages only the model caught, 5 only the rules), with false alarms 0.87 % against 0.52 % (p = 0.077).
  - At QUARANTINE: 80.7 % against 28.2 %.
  - It held on both phishing sources: later years of the training archive (91 % against 73 %) and a different source (74 % against 62 %).
- **Its ALERT threshold didn't transfer.** At 0.015 it was tuned to the author's inbox, where the rules alert on 10 % of legitimate mail. On SpamAssassin it raised 65–85 % of legitimate messages. On the second account and on SpamAssassin's hard ham it raised *fewer* than the rules. The failure is in the calibration of the lowest level under a change of benign source, not in the ranking.
- **The two features suspected of tracking the source are what broke it.** Without `link.count` and `text.unscored`:
  - the AUC rose from 0.956 to 0.984;
  - ALERT false alarms fell from 73 % to 8.4 %;
  - REVIEW recall rose to 87.5 % at exactly the rules' 0.52 % false alarms.

  Those features fitted the training sources; they were not about phishing.
- **The text model is the strongest single layer** (38.4 % at no false alarms here), but alone it catches about half of what the combination catches. The combination, by rules or by learning, is what the project's thesis claims, and the learned combination is clearly the better one at REVIEW and QUARANTINE.
- **By the rule written before any run, the model doesn't decide yet.** It failed on the one level that matters least (ALERT means "record and close"), and that is reported as a failure, not argued away.

## 7. Limits

- **The second account is small** (96 messages in the test), so each false alarm moves its rate by about 1 %.
- **SpamAssassin is from 2002–2004:** old mail, a real change of source, and not modern business mail.
- **phishing_pot** was sampled to 500 (489 kept). Part of it isn't in English, which the text model doesn't read well.
- **`mailfresh` has now been seen.** The two designs these results suggest (the model without the two features, and the model deciding REVIEW and above while the rules keep ALERT) must be judged on mail that neither Phase 29 nor 29b used.
- **The sandbox** stays outside the model, acting through its rules.

## 8. Commands

```bash
docker compose exec -T api python -m app.finaleval collect mailfresh --model real2.text --feeds off --source '...'   # the fresh run (guide, part C1)
docker compose exec api python -m app.mailmodel train mailfinal --test-run mailfresh     # the cross-source test
docker compose exec api python -m app.mailmodel show meta-mailfinal-on-mailfresh         # the stored result
docker compose exec api python -m app.finalreport --apply                                # question 4 and the setting
bash scripts/validate_phase29b.sh
```

## 9. Next

- **Phase 29c:** may the local LLM settle grey mail items (less analyst work)? This needs a collection that stores the LLM's input for grey links, and a rule written before the run.
- **A third, untouched test of the two suggested designs:** the model without `link.count` and `text.unscored`, and the model deciding REVIEW and above while the rules keep ALERT. Both must be written down before the run.
- **Later:** roles (RBAC), scalability measured on one machine, and the evaluation package for the paper.
