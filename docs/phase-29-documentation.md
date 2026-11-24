# Phase 29 documentation: a learned meta-model over every layer, and AI advice made automatically

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-29`
**State after this phase:**
- **The meta-model.** A learned meta-model combines every replayable layer into the verdict of a mail message. It was trained and judged on the author's labelled mail run (`mailfinal`) against the hand-set mail rules at the same false alarms.
  - On held-out messages it caught far more phishing at the `alert_or_higher` and `quarantine_or_higher` points.
  - At `review_or_higher` it raised twice the rules' false alarms (4.7 % against 2.3 %), so the rule written before the run kept the rules deciding.
  - The model is stored and advisory, and can be switched on by `finalreport --apply` once a model passes.
- **Automatic advice.** The local LLM's advice is made automatically for every item that enters the analyst's queues: verdict, suggested action, confidence, reason and checks, in the background, within an hourly budget. The LLM still decides nothing.
- **The README** now says how the system decides: the cascade, the meta-model, the LLM as assistant, each component switched on by evidence, and the data sources actually used.

## 1. Purpose

The problem statement of this project says that cheap, individually imperfect layers, combined by a meta-learning aggregator, can come close to enterprise-grade protection for a resource-constrained organisation. A review of the implementation against that statement (after Phase 28c) found three gaps:
1. **The meta-model wasn't the decider.** The hand-set mail rules combined the layers. The Phase 16 aggregator stayed advisory and saw the link signals only, not the message, text or sandbox layers.
2. **The README overstated the LLM.** It described the local LLM as the central decision step, while by evidence it decided nothing by default (Phases 20, 27, 28c).
3. **The LLM was idle.** Grey items reached the analyst without its view unless someone clicked Ask the AI.

Phase 29 addresses all three. The meta-model may decide only when a held-out test shows it is better than the rules. The LLM works on every item a person must look at, and decides nothing.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/mailmodel.py` | The meta-model: features, the fixed 70/30 split, training, thresholds matched to the rules' false alarms, the held-out test with McNemar tests, each layer alone, the shuffled-label control, the rule, the live decision with the rules' limits, the text-model fingerprint check |
| `backend/app/data/mailmodel.json` | Who decides mail (`rules` or `learned` with a model), the split, training settings, the rule (`gate`) and the limits (`keep_rules_for`) |
| `backend/app/mailmodel_test.py` | 58 checks |
| `backend/app/data/advice.json` | Automatic advice: the queues, pass interval, per-pass and hourly limits, retry after a failure |
| `backend/app/autoadvice_test.py` | 25 checks |
| `scripts/patch_phase29.py` | 31 exact edits in 9 existing files; idempotent; refuses a file that differs from Phase 28c |
| `scripts/validate_phase29.sh` | Files, 11 suites, who decides mail, a live message, automatic advice on a new grey item, the meta-model result, question 4 and the setting |

Changes in existing files (by the patch):

| File | Change |
|---|---|
| `main.py` | `/ingest/email` asks the meta-model when it decides; the answer and the audit entry carry `decided_by`, `rules_verdict` and the probability; `GET /mail/decider`; the startup begins automatic advice; `GET /ai/advice` |
| `advice.py` | The automatic sweep: newest waiting items first, per-pass and hourly limits, failed advice retried after 30 minutes, the pass stopped when the model cannot be reached |
| `assurance.py` | An isolated test environment turns automatic advice off |
| `docker-compose.override.yml` | `AUTO_ADVICE=${AUTO_ADVICE:-on}` for the running service |
| `finalreport.py` | Question 4 (the newest meta-model test); `--apply` sets the decider and logs a `routing_changed` entry |
| `web/dashboard.html` | The evaluation card shows four questions; advice made automatically says so; the advice checks are listed one per line (a Phase 28c display fault) |
| `README.md` | Summary, diagram, "What it is", event flow, data sources, roadmap |
| `advice_test.py`, `apisec_dashboard_browser_test.py` | The evaluation card names four questions |

## 3. Design

### 3.1 The meta-model

One logistic regression over the layers that a stored mail run can replay:

| Layer | Features |
|---|---|
| 1-2 links (feeds, URL and domain checks) | the strongest action the rules gave any link (`link.max_ALERT` … `link.max_BLOCK`), the number of links (capped at 10), no links |
| message | one feature per signal: link text against target, SPF/DKIM/DMARC, reply-to, display-name brand, attachments |
| 3 text | the text model's score, or "could not score" |

The sandbox (layer 4) can't be replayed on stored mail, so it isn't a feature. Three limits keep the rules in charge, applied the same way in the test and live:
- **a feed hit** (a link the rules BLOCK) keeps at least the rules' verdict;
- **a sandbox finding** keeps at least the rules' verdict;
- **a containment the rules proposed** is never lowered below REVIEW.

The model falls back to the rules, with the reason in the answer, when:
- its file is missing;
- its features no longer match the code;
- the live text model differs from the one it was trained with, compared by fingerprint, not by name.

### 3.2 How it is judged

1. **Split.** A hash of each message puts it in the training part (70 %) or the test part (30 %), the same way every time. The test part is used for nothing else.
2. **Regularisation** is chosen by 5-fold cross-validation on the training part.
3. **Thresholds** come from out-of-fold probabilities. At each level, they raise no more benign training messages than the rules raised at that level.
4. **Test.** At three operating points: recall, false alarms and precision with 95 % intervals; exact McNemar tests on phishing (caught) and on benign (raised); each layer alone as the rules combine it; the number of verdicts changed by the limits.
5. **Control.** The same model trained on shuffled labels must predict the test part no better than the base rate.

**The rule for question 4** was written in `data/mailmodel.json` before the run. The model may decide mail only if:
- at `alert_or_higher` and `review_or_higher` it catches at least as much phishing as the rules;
- at both points its false alarms are at most the rules' + 0.005;
- the phishing gain is significant (p < 0.05) at one of them;
- the control is at chance (log-loss gain ≤ 0.02);
- the test part holds at least 30 phishing messages.

### 3.3 Automatic advice

The Ask the AI advice of Phase 28c is now also made without a click:
- **The sweep.** Every 20 s it takes the items waiting in `analyst_review` and `approval`, newest first, and asks the LLM about those without advice: at most 3 per pass and 60 per hour.
- **Stored like a click.** Each answer is stored as one `ai_advice` audit entry, `asked_by: auto`, and the console shows "made automatically".
- **Failures.** A failed answer is tried again after 30 minutes, and an unreachable model ends the pass.
- **Scope.** Clear events never reach a queue, so the LLM is asked only about what a person must look at.
- **It changes no decision.** It runs only where `AUTO_ADVICE=on` (the compose override), never in tests.

## 4. Results

### 4.1 Run on Docker (the author)

- `patch_phase29.py`: 31 edits in 9 files; a second run reported every step as already done. The image rebuilt in 238 s.
- `mailmodel_test` 58/0 and `autoadvice_test` 25/0 in the container. `/ai/advice`: automatic true, running true.
- `finaleval runs`:

  | Run | Messages | Feeds | Text model |
  |---|---|---|---|
  | `demo20` | 17 | off | none |
  | `mailfeeds` | 2,637 | on | none |
  | `mailfinal` | 1,236 | off | `real2.text` |

- `mailmodel textcheck mailfinal`: run model `real2.text`, live model `mail`, the same fingerprint `c9c2f731ef6fb099`, so it matches.
- `validate_phase29.sh`: **29 passed, 0 failed, 0 warnings.**
  - Phase 29 58, automatic advice 25, final report 40, Phase 28c 74, final mail evaluation 105, Phase 16 aggregator 111, mail intake 120, mail signals 115, dashboard 159, audit 149 and policy 68, all passing.
  - The rules decide mail, and the sample phishing message got QUARANTINE.
  - **Automatic advice, live.** A new grey link got its advice with no click, made by qwen2.5:3b in 18.4 s: attack, REVIEW, confidence 0.96, "High risk signals from domain impersonation and brand impersonation".
  - The audit chain verified, and `mailmodel.json` matches answer 4 (rules).

### 4.2 The meta-model on held-out mail (`meta-mailfinal`)

Training: 863 messages of `mailfinal`. Test: 373 messages (72 phishing, 301 benign). AUC 0.9969. Regularisation l2 = 0.1.

| Point | Rules: recall (95 % interval), false alarms | Model: recall (95 % interval), false alarms | McNemar on phishing | McNemar on benign |
|---|---|---|---|---|
| `alert_or_higher` | 88.9 % (79.6–94.3), 10.3 % | **100.0 %** (94.9–100.0), **9.6 %** | p = 0.0078 (model only 8, rules only 0) | p = 0.845 |
| `review_or_higher` | 77.8 % (66.9–85.8), **2.3 %** | **95.8 %** (88.4–98.6), **4.7 %** | p = 0.00024 (13 / 0) | **p = 0.039** |
| `quarantine_or_higher` | 18.1 % (10.9–28.5), 2.0 % | **95.8 %** (88.4–98.6), 2.0 % | p = 2.8 × 10⁻¹⁷ (56 / 0) | p = 1.0 |

Each layer alone at `review_or_higher` (the rules combining it), on the same test messages:

| Layer | Recall | False alarms |
|---|---|---|
| links only | 0.0 % | 0.0 % |
| link text only | 1.4 % | 0.0 % |
| authentication only | 0.0 % | 0.0 % |
| sender only | 8.3 % | 0.3 % |
| attachments only | 8.3 % | 0.0 % |
| text only | 62.5 % | 0.0 % |
| all layers (the rules) | 77.8 % | 2.3 % |

Other measurements:
- **Shuffled-label control:** test log loss 0.583 against 0.493 for the base rate (gain −0.090), so no label leak through the pipeline.
- **Thresholds:** ALERT 0.0188, REVIEW 0.2248, QUARANTINE 0.2810.
- **The limits** changed the model's verdict on 6 test messages.
- **Strongest weights:** text score +6.56, link count −5.26, auth failure +3.57, text unscored +3.53, HTML attachment +3.15, strong phishing wording +2.95, display-name brand +2.20, no links −2.18.

**Question 4: keep the mail rules deciding.** At `review_or_higher` the model's false alarms were 4.65 % against the rules' 2.33 %, above the allowed +0.5 point. The model stays advisory, and `mailmodel.json` stays `rules`.

### 4.3 The final report

`finalreport --apply` changed nothing:
- questions 1–3 are as in Phase 28c (cut-off 0.2; the LLM off for API clients and for links);
- question 4 keeps the rules deciding mail.

The mail part of the report still reads `mailfeeds`, the largest run; see §7.

### 4.4 Development checks

- All 36 test files pass, with the routing on `adaptive` and on `baseline_only`.
- **Mutation testing:** 30 deliberate faults, all caught.
  - **Meta-model (19):** feature errors, a split that trains on everything, thresholds not matched to the rules, each condition of the rule removed, each limit removed, the limits missing from the test, the text-model checks removed, the model's verdict not applied, the audit entry without `decided_by`, the setting not changed or not logged, question 4 reading the oldest result.
  - **Automatic advice (11):** oldest first, no per-pass or hourly limit, failed advice retried at once, the pass not stopping for an unreachable model, items with advice asked again, the wrong `asked_by`, on by default, tests not isolated, no start at startup, the console text.
- `validate_phase29.sh` against a running copy with a stand-in model: 29 passed, 0 failed.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| The first control (shuffled labels, test AUC) gave 0.005 on invented mail | With features that separate the classes, any tiny weight a shuffled model learns gives an AUC near 0 or 1 | The control compares the shuffled model's test log loss with the base rate, which is near zero when nothing was learned |
| An invented model lowered a rules QUARANTINE to REVIEW, and a rules REVIEW to ALLOW | A combiner can lower what the rules over-flagged; nothing stopped it from letting a containment through | The containment floor (never below REVIEW), applied in the held-out test as well as live |
| The live text model is named `mail`, the run's model `real2.text` | Phase 19b installed a copy under another name | The check compares fingerprints (`textcheck`), not names |
| Automatic advice kept asking a model that was down | The pass stopped only on failure codes starting with `ollama`; the client raises `unreachable` or `timeout` | Any failure that isn't a problem with the answer ends the pass |
| In the sandbox, one mail intake and one mail signal check failed while an invented text model was installed | Those suites read the live text model, which calls the no-links sample phishing | Not a Phase 29 fault; with the real model they pass (validation above) |
| The advice checks ran into two columns in the console | A table rule set the list's layout | `.advice ul.checks` is a plain block list |

## 6. Findings

- **The learned combiner catches far more phishing than the hand-set rules at the same false alarms where containment is decided.** At `quarantine_or_higher` it found 95.8 % of the phishing against the rules' 18.1 %, both at 2.0 % false alarms (69 of 72 against 13 of 72; p = 2.8 × 10⁻¹⁷). At `alert_or_higher` it found all 72 with fewer false alarms than the rules. This is the strongest evidence in the project that combining the layers by learning beats combining them by hand.
- **At `review_or_higher` it doubled the false alarms.** It raised 14 of 301 benign messages for review against the rules' 7, and the difference is significant (p = 0.039). Two causes are visible:
  - The REVIEW and QUARANTINE thresholds are close (0.225 and 0.281), so the model rarely says REVIEW without QUARANTINE.
  - The containment floor lifts every message the rules would contain to at least REVIEW, which adds the rules' own contained benign messages to the model's review count.

  The thresholds were matched to the rules on the model's own verdicts, not on the verdicts after the limits. The rule written before the run therefore kept the rules deciding.
- **Some weights point to the source, not to phishing.** The second-strongest weight is the number of links (more links, more benign), and "text unscored" counts towards phishing. Both can be properties of the two sources rather than of phishing:
  - the benign mail is the author's inbox, rich in newsletters with many links;
  - the phishing is an archive.

  With one source per class, the control cannot detect this. This is the main threat to the validity of the gains above.
- **The text model is the strongest single layer** (62.5 % at no false alarms), and the link checks alone find none of this phishing at REVIEW. The phishing in this archive is carried by its wording, not by its links.
- **Automatic advice works on the real model.** Each answer took 18 s, which fits the hourly budget of 60.

## 7. Limits

- **One run, two sources.** The model must be tested on mail from other sources and other months before its gains can be claimed in general; this is the next step.
- **The test part has now been seen.** Any change made because of this result, such as matching the thresholds after the limits, must be judged on new held-out mail, not on this test part again.
- **The sandbox acts through its rules,** outside the model.
- **The final report's mail section** uses the largest run (`mailfeeds`, no text model). The meta-model uses `mailfinal`. `--mail-run mailfinal` gives the matching mail section.
- **Automatic advice uses the model up to 60 times an hour** while the queue has items without advice.

## 8. Commands

```bash
docker compose exec api python -m app.finaleval runs                      # stored mail runs
docker compose exec api python -m app.mailmodel textcheck mailfinal       # live text model = the run's?
docker compose exec api python -m app.mailmodel train mailfinal           # train and judge the meta-model
docker compose exec api python -m app.mailmodel show meta-mailfinal       # the stored result
docker compose exec api python -m app.finalreport --apply                 # question 4 and the setting
curl -s localhost:8000/mail/decider | jq                                  # who decides mail
curl -s localhost:8000/ai/advice | jq                                     # automatic advice: running, budget, last pass
bash scripts/validate_phase29.sh
```

## 9. Next

- **Phase 29b: a fair second test of the meta-model.**
  - **Fix.** Match the thresholds after the rules' limits, written down before the run.
  - **Fresh mail.** Judge it on mail collected from other months and, if possible, another phishing source and another benign mailbox, so that a source effect can be seen.
  - **Same rule.** Question 4 stays as written.
- **Question 3 version 2:** whether the LLM may settle grey mail items. It needs a mail run that stores the LLM's input for grey links.
- **Later:** roles (RBAC), scalability measured on one machine, and the evaluation package for the paper.
