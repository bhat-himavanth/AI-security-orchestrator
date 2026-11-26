# Phase 29c documentation: the meta-model's final test, and the local LLM on grey mail

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-29c`
**State after this phase:**
- The mail meta-model's second design was judged on `mailthird`, 2,882 messages that no setting was chosen on:
  - two features left out (`link.count`, `text.unscored`);
  - the model decides REVIEW and above only;
  - training on `mailfinal` and `mailfresh` together.
- It caught far more phishing than the rules at REVIEW (76.9 % against 58.3 %) and at QUARANTINE (75.0 % against 43.8 %), and matched the rules exactly at ALERT.
- Its REVIEW false alarms on Enron business mail were 3.8 % against the rules' 0.5 %. **By the rule written before Phase 29, the rules keep deciding mail and the model stays advisory.**
- Question 5 was answered: the local LLM may **not** settle grey mail. It let no grey phishing through, but it settled none of 13 grey benign messages, at about 50 s per message. **Grey mail stays with a person, and the LLM advises.**
- With this phase the mail use case is complete: every open question has an answer fixed by a rule written before its data was seen.

## 1. Purpose

Phase 29b left two open items:
1. **A third test of the meta-model.** Phase 29b showed that the model's ALERT threshold did not transfer to new benign sources (73 % false alarms), and that the model without `link.count` and `text.unscored` generalised better. Those two lessons became a design, which had to be judged on mail neither Phase 29 nor 29b used.
2. **Question 5: may the local LLM settle grey mail?** A grey message is one the rules sent to a person (REVIEW). If the LLM could safely close some of them, a small business would need less analyst time.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/mailllm.py` | Question 5: the LLM's view of a message, the fixed sample, the check, the rule, and the live hook for `/ingest/email` |
| `backend/app/data/llmsettle.json` | The rule for question 5 and its fallback, dated 26 Nov 2026, before the run; `llm_may_settle` (false) |
| `backend/app/phase29c_test.py` | 45 checks |
| `scripts/patch_phase29c.py` | 24 exact edits in 11 existing files; idempotent; refuses a file that differs from Phase 29b |
| `scripts/validate_phase29c.sh` | Design and rules, 6 suites, the third run, question 4, question 5, the final report, the live API |

Changes in existing files:

| File | Change |
|---|---|
| `data/mailmodel.json` | `"features_drop": ["link.count", "text.unscored"]`, `"decide_from": "REVIEW"`, and a dated design note. The rule (`gate`) is unchanged. |
| `mailmodel.py` | `govern` with `decide_from`; features left out; `load_runs` (runs joined with `+`: same text model and feeds required, each message once); `train` on joined runs |
| `advice.py` | The Phase 28c prompt and its checks split out as `ask_view`, so mail uses the same prompt and guards |
| `main.py` | `/ingest/email` asks the LLM about a REVIEW message only when `llm_may_settle` is true; a settled message becomes ALERT with `decided_by: local_ai` |
| `finalreport.py` | Question 5, and `--apply` for it (sets `llm_may_settle`, logs `routing_changed`) |
| `finaleval.py` | A link whose host can't be parsed no longer stops a collection (§5) |
| `web/dashboard.html` | The final report card shows five questions |
| `.dockerignore` | `app/data/eval/raw/` left out of the image (it is mounted) |
| `advice_test.py`, `apisec_dashboard_browser_test.py` | "five questions" |
| `mailmodel_test.py`, `crosssource_test.py` | Pinned to the Phase 29 and 29b design they test |

## 3. Design

### 3.1 The meta-model's second design (question 4)

All of it was written in `mailmodel.json` before the third run, with the reason:
- **Two features left out.** `link.count` and `text.unscored` fitted the training sources in 29b rather than phishing.
- **The model decides REVIEW and above only.** Below REVIEW the rules choose between ALLOW and ALERT, so a badly calibrated lowest threshold can't reach a user. If the model says ALLOW or ALERT on a message the rules sent to REVIEW, it becomes ALERT, never ALLOW.
- **The limits are unchanged:** a feed-hit BLOCK and a sandbox finding keep the rules' verdict, and a rules QUARANTINE is never below REVIEW.
- **Training:** `mailfinal+mailfresh`. A message in both runs is used once.
- **Thresholds** are matched to the rules' false alarms after the limits, on the training mail (Phase 29b).
- **The rule** is the one of Phase 29: at ALERT and at REVIEW, recall at least the rules', false alarms at most 0.5 points above the rules', a significant McNemar gain on phishing at one of them, a shuffled-label control gain of at most 0.02, and at least 30 test phishing.

### 3.2 The third run, `mailthird`

Collected like the other two: feeds off, text model `real2.text` (fingerprint `c9c2f731ef6fb099`).

| Source | Class | Messages | What it tests |
|---|---|---|---|
| `enron-sent`: Enron `sent`, `sent_items` and `_sent_mail` folders (126,326 files; 2,000 sampled with seed 29) | benign | 1,994 | real business mail written by employees, legitimate by construction, new to the system |
| `phishing-pot-2`: rf-peixoto/phishing_pot (12,865 messages; 1,000 sampled with seed 30) | phishing | 942 | a new sample from a known phishing source |

Collection read 3,000 messages and kept 2,936 (64 copies skipped). At the test, the 54 messages `mailthird` shares with the training runs were left out. Those are phishing_pot messages that `mailfresh` also sampled.

Received folders were not used, because they can hold spam. No unused legitimate mail of the author's remained: the inbox was used in `mailfinal`, the second account and SpamAssassin in `mailfresh`.

### 3.3 Question 5: the LLM on grey mail

- **What the LLM sees** (`mailllm.message_view`): the message as the system sees it, as fixed names and numbers only:
  - the signal names, each with an id (`e1`, `e2` …);
  - the text model's score;
  - the number of links and the strongest action the rules gave one.

  No address, link, subject or text leaves the system.
- **Why the whole message.** On real mail, REVIEW comes mostly from the message itself: wording, sender and attachments. Links alone raised only about 3 % of phishing to REVIEW in 29b. A first design that replayed only the link input was dropped for that reason.
- **The prompt and checks** are those of the Phase 28c advice: verdict, suggested action, reason, and the evidence ids it relied on, all checked.
- **Settled** means the LLM said *benign* **and** suggested ALERT (record it, no person needed).
- **The sample** is fixed: 20 grey phishing and up to 20 grey benign messages, by digest order with seed 29.
- **The rule** (`llmsettle.json`, written before the run): the LLM may settle grey mail only if:
  - it settles at least 25 % of the grey benign messages;
  - it lets **no** grey phishing message through;
  - and at least 5 grey benign messages were asked.
- **The fallback**, written before the run: if `mailthird` alone has fewer than 5 grey benign messages, the check runs once on all three runs joined. The LLM was never tuned on any of them.
- **Live use** only if the rule passes: `/ingest/email` asks the LLM about each REVIEW message and turns settled ones into ALERT, saying so in the answer (`llm`) and the audit log.

## 4. Results

### 4.1 Run on Docker (the author)

- **Patch and image.** `patch_phase29c.py`: 24 edits in 11 files. The build context fell from 2.62 GB to 2.35 MB with the `.dockerignore` entry.
- **Data.** 126,326 Enron sent-mail files extracted from the 423 MB archive; 12,865 phishing_pot messages.
- **`validate_phase29c.sh`:** 26 passed, 0 failed:
  - the design and both rules as written;
  - the 6 suites;
  - the third run;
  - both answers and their settings;
  - the live API and the audit chain.

### 4.2 Question 4: the meta-model on `mailthird`

Test: 2,882 messages (889 phishing, 1,993 benign). AUC 0.909. Thresholds: ALERT 0.715, REVIEW and QUARANTINE 0.814. Regularisation 0.01.

| Point | Rules: recall (95 % interval), false alarms | Model: recall (95 % interval), false alarms | McNemar on phishing | McNemar on benign |
|---|---|---|---|---|
| `alert_or_higher` | 87.2 % (84.8–89.2), 9.5 % | 87.2 % (84.8–89.2), 9.5 % | p = 1.0 (the rules decide here) | p = 1.0 |
| `review_or_higher` | 58.3 % (55.0–61.5), 0.5 % | **76.9 %** (74.1–79.6), **3.8 %** | p = 2.9 × 10⁻⁴⁴ (model only 171, rules only 5) | p = 2.7 × 10⁻²⁰ |
| `quarantine_or_higher` | 43.8 % (40.5–47.0), 0.5 % | **75.0 %** (72.1–77.8), 3.6 % | p = 1.2 × 10⁻⁶⁶ (295 / 17) | p = 1.7 × 10⁻¹⁵ |

Each layer alone at `review_or_higher` (the rules combining it):

| Layer | Recall | False alarms |
|---|---|---|
| links only | 4.4 % | 0.1 % |
| link text only | 0.1 % | 0.0 % |
| authentication only | 0.0 % | 0.0 % |
| sender only | 1.2 % | 0.0 % |
| attachments only | 0.1 % | 0.0 % |
| text only | 5.7 % | 0.0 % |
| all layers (the rules) | 58.3 % | 0.5 % |

Other measurements:
- **Shuffled-label control:** test log loss 0.631 against 0.618 for the base rate (gain −0.013), so no label leak.
- **The rules' limits** changed the model's verdict on 207 test messages.
- **Strongest weights:** text score +17.2, authentication failure +9.2, HTML attachment +3.9, double extension +3.6, a link at REVIEW +3.5, phishing-like wording −2.3, display-name brand +2.2, link-text brand mismatch −1.7.

**Question 4: keep the mail rules deciding** (the model stays advisory). At `review_or_higher` its false alarms were 3.8 % against 0.5 %, and the limit was +0.5 points.

### 4.3 Question 5: the LLM on grey mail

**`mailthird` alone:** 142 grey messages, all phishing. The rules sent no Enron message to REVIEW: the few they raised went straight to QUARANTINE. The LLM was asked about 20 grey phishing messages:
- it kept all 20 (18 *unsure*, 1 *attack*, 1 no usable answer);
- it let none through;
- mean 38.1 s per message.

The rule could not decide (0 grey benign messages), so the fallback ran as written.

**All three runs joined:** 802 grey messages (789 phishing, 13 benign). The LLM was asked about 20 phishing and all 13 benign.

| | Asked | Settled or let through | Kept with a person | LLM verdicts |
|---|---|---|---|---|
| Grey phishing | 20 | **0 let through** | 20 | 14 *unsure*, 6 *attack* |
| Grey benign | 13 | **0 settled** | 13 | 4 *benign* (all with REVIEW), 8 *unsure*, 1 no usable answer |

The mean was 49.6 s per message (14–95 s). The 4 *benign* verdicts all came on the author's own inbox, but each suggested REVIEW, not ALERT. So by the definition fixed before the run, none settled the message.

**Question 5: keep every grey mail item with a person** (the LLM advises). It settled 0 % of grey benign mail, and 25 % was needed.

### 4.4 The final report

`finalreport --apply` changed nothing: both answers already matched their settings (`mailmodel.json` decider `rules`, `llm_may_settle` false). The report now holds five answers:
1. keep the API ALERT cut-off at 0.2;
2. the AI second opinion for API clients off;
3. the deciding AI for links off;
4. the mail rules keep deciding;
5. grey mail stays with a person.

### 4.5 Development checks

- `phase29c_test` 45/0. All 38 test files pass, the Phase 29b (26), Phase 29 (58), final report (40), automatic advice (25), Phase 28c (74) and final evaluation (105) suites among them.
- **Mutation testing:** 12 deliberate faults, all caught:
  - `decide_from` ignored in `govern`;
  - the dropped features kept;
  - joined runs not deduplicated, and only the first of the joined runs read;
  - the live hook asking when `llm_may_settle` is false;
  - any *benign* answer counted as settled, whatever its action;
  - a grey phishing message let through not failing the rule;
  - unknown signal names passed to the LLM;
  - grey messages not limited to REVIEW;
  - a settled message not turned into ALERT live;
  - question 5's change not written to the audit log;
  - the design reverted in `mailmodel.json`.
- **Live (development copy, invented runs, a stand-in LLM):** `validate_phase29c.sh` 26 passed, 0 failed, including the fallback.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| `phase29c_test` crashed in the container at its `.dockerignore` check | `.dockerignore` stays outside the image, so `/code/.dockerignore` doesn't exist; the test had only been run on the host | In the container the test records that this check is done on the host; `validate_phase29c.sh` reads the file there |
| The first `mailthird` collection stopped after 2,000 messages: `'placeholder_1' does not appear to be an IPv4 or IPv6 address` | phishing_pot hides link hosts as `http://[placeholder_1]/…`; since Python 3.12, `urlsplit(...).hostname` raises on a bracketed host that isn't an IP address. The collector's per-domain count didn't catch it. The detection layers and `/ingest/email` already handled such links. | `finaleval.domain_key` counts an unparsable host under an empty domain; reproduced and fixed, `finaleval_test` 105/0, then the collection was rerun in full |
| `mailthird` had no grey benign message | The rules raise very little legitimate business mail at all, and those few go straight to QUARANTINE | The fallback written before the run: the check on all three runs joined (13 grey benign) |
| The image build sent 2.62 GB (Phase 29b) | The raw datasets under `app/data/eval/raw/` were copied into the build | `.dockerignore` entry; the folder is mounted at run time |

## 6. Findings

- **Across three runs and four benign sources, the learned combiner consistently catches far more phishing than the hand-set rules at the decision levels:**

  | Phase | Test mail | REVIEW: model vs rules | QUARANTINE: model vs rules |
  |---|---|---|---|
  | 29 | held-out part of `mailfinal` | — | 95.8 % vs 18.1 % |
  | 29b | `mailfresh` | 84.9 % vs 68.9 % | 80.7 % vs 28.2 % |
  | 29c | `mailthird` | 76.9 % vs 58.3 % | 75.0 % vs 43.8 % |

  In 29c, 171 phishing messages were caught at REVIEW only by the model, and 5 only by the rules.
- **Its weakness is calibration under a change of legitimate-mail source, not ranking.**
  - The thresholds are matched on the training mail.
  - On a new benign source the model raises more legitimate mail than the rules: 3.8 % against 0.5 % on Enron at REVIEW.
  - 29c's design removed the failure at ALERT (identical to the rules) but not at REVIEW.
  - A likely contributor, **not verified here**, is authentication: the model weighs an authentication failure at +9.2, and Enron mail (2000–2002) carries no modern SPF, DKIM or DMARC results.
- **The design works as a safe deployment path.** The learned aggregator runs on every message and is measured continuously, but it decides only when a rule written in advance says it has earned it. Three times it was clearly better at catching phishing, and three times the rule kept it advisory for its false alarms. That is the intended behaviour for an SME, where a wrongly quarantined business email costs real money.
- **A small local LLM is safe but not useful as a decider for grey mail.**
  - It never called a grey phishing message benign: 0 of 40 across both checks. On questions 2 and 3 as well, it never lowered an API attack and lowered only 2 of 10 phishing links.
  - But it also almost never commits to *benign + ALERT*: 0 of 13.
  - At about 50 s per message on a laptop CPU, it would cost more time than an analyst's glance.
  - Its place is advisory: explaining a grey item to the person who decides, as Phase 28c built.
- **Every learned or AI component now has a pre-registered, evidence-based answer, and the system applies it automatically** (`finalreport --apply`, logged as `routing_changed`). None of the five answers was changed after seeing its data.

## 7. Limits

- **Enron mail is from 2000–2002** and has no modern authentication headers. Its false-alarm rates are not a modern inbox's rates, though rules and model were judged on the same messages.
- **Thirteen grey benign messages** is a small sample. The result (0 settled) is clear, but the 25 % threshold is judged on few cases.
- **The LLM is `qwen2.5:3b` on CPU.** A larger model or a GPU could answer differently and faster. That is outside the cost the project targets for an SME.
- **phishing_pot** partly isn't in English, which the text model reads poorly.
- **`mailthird` has now been seen.** Any further design change would need a fourth, untouched run. None is planned: the mail use case is closed here.

## 8. Commands

```bash
docker compose exec -T api python -m app.finaleval collect mailthird --model real2.text --feeds off --source '...'   # the third run (guide, part C1)
docker compose exec api python -m app.mailmodel train mailfinal+mailfresh --test-run mailthird                       # question 4
docker compose exec api python -m app.mailllm mailthird                                                              # question 5
docker compose exec api python -m app.mailllm mailfinal+mailfresh+mailthird                                          # question 5, the fallback
docker compose exec api python -m app.finalreport --apply                                                            # the five answers and their settings
bash scripts/validate_phase29c.sh
```

## 9. Check against the problem statement

| Aim | State after Phase 29c |
|---|---|
| Cheap layers first, in a cascade | Done for mail (links, link text, authentication, sender, attachments, text model) and API (schema, rules, anomaly score). Measured per layer. |
| AI only where needed (cost-aware) | Done. The adaptive router sends only uncertain links to the AI; mean 9.7 ms per message without AI. |
| A meta-learning aggregator | Built and evaluated for both use cases on held-out and cross-source data. It is better at catching mail phishing, but by the pre-written rule it stays advisory, as does the learned API score (no gain in AUC). |
| AI-driven | The local LLM advises on every waiting item automatically (Phase 29). It was tested as a decider three times (API clients, links, grey mail), and the evidence kept it advisory each time. |
| Privacy-preserving | Done. The LLM sees signal names and numbers only; the export layer is pseudonymised; everything runs locally. |
| SME-focused | Done. One laptop, Docker, a 3B local model, an evidence-driven configuration, and a hash-chained audit trail. |
| Roles, scalability | Not done; planned as one small closing phase. |

## 10. Next

- **The detection pipeline is frozen.** No further tests or designs are added to the mail or API use cases.
- **One small closing phase**, if required: two roles (analyst, admin) and a short scalability note.
- **Then the demonstration, and the evaluation package for the paper,** from the results already in the five answers and Phases 26 to 29c.
