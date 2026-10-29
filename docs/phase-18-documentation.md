# Phase 18 documentation: the message-text classifier (Layer 3)

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.18.0
**Tag:** `phase-18`
**State of the layer after this phase:** code complete and tested, **switched off** (no live model installed). See section 6.

## 1. Purpose

Phases 1 to 17 judge a message by what is around its words: links, headers, attachments. A message with no link and no attachment, such as a business-email-compromise request ("Are you at your desk? I need you to purchase gift cards"), gives them nothing to look at. Phase 18 reads the words: the subject and the text a reader sees. A text model reports a score and one of two bands (`like`, `strong`); four mail rules turn a band into a verdict that can only raise, never lower, and never gives BLOCK. The model itself decides nothing.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/data/textclf.json` | Settings: live model name, text limits, features, training, band targets, novelty analysis (41 lines) |
| `backend/app/textclf.py` | The classifier: visible-text reader, cleaning, TF-IDF, logistic regression by SGD, cross-validation, model files, scoring, command line (729 lines) |
| `backend/app/textdata.py` | Corpora and judging: `mbox`, `folder` and `csv` sources, corpus building, evaluation, shuffled-label control, disguise probes, links-versus-words comparison (596 lines) |
| `backend/app/textsynth.py` | Invented mail generator for tests and the demo (167 lines) |
| `backend/app/data/mail_samples/text_{lure,bec,benign,lure_link}.eml` | Four sample messages (subjects start with the marker `ZZ-TEXT-9317`) |
| `scripts/patch_phase18.py` | Patches six existing files (below); safe to run twice (173 lines) |
| `backend/app/textclf_test.py` | 295 offline checks (756 lines) |
| `scripts/validate_phase18.sh` | 67 live checks (196 lines) |

Changed by the patch: `main.py` (`POST /analyze/text`, `GET /text/status`, version 0.18.0), `mailsignals.py` (the wording becomes the signals `mail.text_phishing_like` and `mail.text_phishing_strong`; `TextRequest`, `analyze_text`), `mailrules.json` (two signals, four rules), `attack.json` (the new findings are listed as having no technique, each with a reason), `attack_test.py` and `validate_phase17.sh` (three checks and one count that assumed every mail rule is mapped). `.gitignore` gained `backend/app/data/eval/text/` and `backend/app/data/eval/textmodels/`. No new library.

## 3. Design

1. **Plain Python.** TF-IDF (single words and word pairs, sublinear term frequency, length-1 vectors) and a logistic regression by stochastic gradient descent (lazy L2 scaling, balanced class weights, seeded shuffle). No scikit-learn, no GPU.
2. **What is read.** Subject plus visible text. HTML is parsed; script, style, head and title are skipped, and so is anything hidden (`display:none`, `visibility:hidden`, `font-size:0`, `opacity:0`, `max-height:0`, the `hidden` attribute). Quoted `>` lines are dropped. The longer of the plain and HTML parts is used. At most 20000 characters.
3. **Cleaning.** NFKC, lower case, look-alike letters folded to Latin, zero-width characters removed; links, addresses, money and numbers become placeholders.
4. **Two bands defined by a false-positive budget, not by a probability.** The cut-offs are the scores above which 2 % (`like`) and 0.2 % (`strong`) of legitimate training mail would be flagged, measured out of fold (3 folds). A message is flagged when `score > cut-off`. The regularisation is chosen by 3-fold cross-validation on log-loss.
5. **Deterministic training.** Rows are sorted by digest; folds come from a hash of the digest. The same messages give the same model in any order (the fingerprint differs between runs because it also covers the time of training).
6. **A model that cannot be trusted is switched off.** A missing, damaged or wrong-version model turns the layer off with a reason (`no_model`, `model_unusable`, `disabled`); a message under 12 words is `too_short`. The other evidence then decides alone.
7. **Rules only raise.** `text_like` ALERT; `text_strong` REVIEW; `text_like_risky_link` (wording plus links already at ALERT or worse) QUARANTINE; `text_like_auth_fail` REVIEW. The verdict is never below the links' and never BLOCK.
8. **Privacy.** The text is scored in memory and dropped. The answer, the audit log and the logs hold no word of it; the audit entry holds signal and rule names. A model file holds words and numbers, so models and corpora are kept out of git.
9. **Honest measurement built in.** Test split by default; a model refuses the corpus it was trained on (`--allow-train`) and an outside corpus without `--other`; a corpus changed after training is refused; messages occurring in both training and test data are left out; intervals on every rate; near copies of training mail counted; shuffled-label control; disguise probes; links-versus-words comparison.
10. **Why no DistilBERT.** The paper studied (Ahmed and Pourmoafi, arXiv 2607.18429; 82,255 emails from six public datasets) reports 98.59 % for TF-IDF with logistic regression against 99.04 % for DistilBERT on clean data, and 64.00 % against 63.64 % under its adversarial test (275 emails), a drop of about 35 points for both. A transformer adds a model of about 250 MB and slow CPU inference for half a point on clean data. Section 6 adds a reason from this phase's own data.

## 4. Results (as reported by the author)

### 4.1 Tests

| Check | Result |
|---|---|
| `textclf_test` (offline) | **295 passed, 0 failed** (294 as delivered; one check was added in section 5) |
| `attack_test`, `mailsignals_test`, `validate_phase18.sh`, the regression list, the output of the demo steps (E1 to E10) and of the patch step | **Not part of what I was given.** A model named `validate18.text` was installed on your machine at the end, which the live validation script leaves behind, so it was run; its result was not reported. The commit procedure runs it as a gate and stops unless it prints `Passed: 67   Failed: 0   Warnings: 0` |

Before delivery, in my test environment: the guide rebuilt from nothing gave files identical to the tested tree; 294 unit checks, 67 live checks, 142 `attack_test`, 115 `mailsignals_test`, 120 `ingest_test`, and Phase 15b (31) and Phase 17 (40) validation passed, also with a demo model live. That is my environment, not yours.

### 4.2 Real data used

| Part | Source | Messages |
|---|---|---|
| Phishing, training | Jose Nazario's phishing corpus, years 2020 to 2023 (CC-BY-4.0, his own hand-classified inbox) | 884 read (41 too short), 767 after copies were removed |
| Legitimate, training | SpamAssassin public corpus `easy_ham` (2,493 read) and `hard_ham` (249 read), 2003 | 2,699 after copies |
| Phishing, held out | Nazario 2024 and 2025 | 876 read, 778 after copies |
| Legitimate, held out | SpamAssassin `easy_ham_2` | 1,397 read, 1,385 after copies |
| Own mail | Google Takeout "All mail Including Spam and Trash", 291,317,880 bytes | 3,066 read, 2,758 scored, 308 too short |

Corpus `real`: 3,466 messages (median 681 characters), split 539 phishing and 1,897 legitimate for training, 228 and 802 for testing. The model trained on 2,436 messages, 30,000 terms (the cap), 8.4 s. Regularisation 1e-05 (log-loss 0.0426, out-of-fold AUC 0.9991). Cut-offs: `like` 0.1533, `strong` 0.6408.

### 4.3 Held-out test split of the training sources

| | `like` | `strong` |
|---|---|---|
| Phishing found (228) | 100.0 % (98.3 to 100.0) | 96.9 % (93.8 to 98.5) |
| Legitimate flagged (802) | 1.7 % (1.0 to 2.9) | 0.0 % (0.0 to 0.5) |

AUC 0.9998 (0.9995 to 1.0). Near copies of training mail: 6.3 %. On the 928 messages unlike anything in training (156 phishing): `like` found 100.0 %, flagged 1.4 %; `strong` found 95.5 %, flagged 0.0 %. By source, share flagged at `like`: `spamassassin-easy` 0.4 %, **`spamassassin-hard` 15.3 %** (72 messages), `nazario-2020-23` 100.0 %.

### 4.4 Held out by time and by archive (`late`)

Phishing of 2024 and 2025 and legitimate mail of another SpamAssassin archive, none seen in training (2,159 messages after 4 overlapping ones were left out: 775 phishing, 1,384 legitimate).

| | `like` | `strong` |
|---|---|---|
| Phishing found | 99.5 % (98.7 to 99.8) | 92.3 % (90.2 to 93.9) |
| Legitimate flagged | 1.7 % (1.1 to 2.5) | 0.1 % (0.0 to 0.4) |

AUC 0.9994 (0.999 to 0.9997). Near copies 0.8 %. On the 1,943 messages unlike anything in training: `like` found 99.4 %, flagged 1.7 %; `strong` found 91.3 %, flagged 0.1 %. So the recall of the `like` band did not fall for phishing written after the training data, and the false-positive rate on another archive matched its target; the `strong` band lost about 4.6 points of recall.

### 4.5 What the model learned (`show real.text --top 30`)

- Towards phishing: `your` (+8.15), `account`, `monkey` (+4.91), `please`, `monkey org` (+4.61), `email`, `dear`, `org`, `delivery`, `your account`, `below`, **`jose`** (+3.55), `password`, `de`, `notification`, `update`, `payment`, `document`, `pending`, `customer`, `pdf`, `view`, `incoming`, `mailbox`.
- Towards legitimate: `i` (-5.40), `re`, `url __url__`, `__url__ date`, `it`, `that`, **`list`** (-3.04), **`wrote`** (-2.92), `but`, `mailing`, `mailing list`, `they`, `my`, `just`, `like`, `me`.

Many terms are real phishing wording (`account`, `password`, `delivery`, `notification`, `pending`, `mailbox`). But `monkey`, `monkey org`, `org`, `jose` name the corpus owner's own domain and first name, and `list`, `wrote`, `mailing list`, `re`, first-person words and `url __url__ date` are the vocabulary of mailing-list discussions, which is what the 2003 legitimate archives are. The model separates two kinds of archive as much as phishing from legitimate mail.

### 4.6 Control and probes

Control (three models trained on shuffled labels, judged on 1,030 test messages): out-of-fold AUC 0.5097, 0.483, 0.5005, mean 0.4977; AUC on the true test labels 0.4653, 0.4841, 0.484. Nothing is learned from shuffled labels, so the high AUC above is not an artefact of the code.

Probe (228 test phishing messages, found at `like` / `strong`):

| What was done to the text | `like` | `strong` |
|---|---|---|
| Unchanged | 100.0 % | 96.9 % |
| Same text as HTML; hidden padding; zero-width characters | 100.0 % | 96.9 % |
| Look-alike (Cyrillic) letters | 100.0 % | 96.5 % |
| Typos in 20 % of the long words | 100.0 % | 96.9 % |
| **Visible legitimate text added (1 message)** | **77.6 %** | **47.8 %** |
| **Visible legitimate text added (3 messages)** | **19.7 %** | **6.6 %** |

Hidden padding, look-alikes, zero-width characters and typos change nothing; visible padding is the weakness, and it reproduces on real phishing (on invented mail it was 91.7 % and 10.6 %).

### 4.7 Links against words

On the test split of `real` (1,030 messages, 876 with a link), links judged by the offline rules (no feeds, no domain age):

| Flagged at ALERT or higher | Phishing found | Legitimate flagged |
|---|---|---|
| Links only | 24.6 % (19.4 to 30.5) | 4.9 % (3.6 to 6.6) |
| Words only | 100.0 % (98.3 to 100.0) | 1.7 % (1.0 to 2.9) |
| Links and words | 100.0 % (98.3 to 100.0) | 6.1 % (4.7 to 8.0) |

At REVIEW or higher: links only 0.4 % found, 0.0 % flagged; words only 96.9 % and 0.0 %; both 97.4 % and 0.5 %. Who found the phishing (ALERT or higher): both 56 (24.6 %), links only 0, **words only 172 (75.4 %)**, neither 0.

On `late` (2,163 messages): links only 14.8 % found / 3.3 % flagged; words only 99.5 % / 1.7 %; both 99.7 % / 4.8 %. Who found the phishing: both 113 (14.5 %), links only 2 (0.3 %), words only 661 (85.0 %), neither 2 (0.3 %).

Reading: on these archives the words find almost everything the link rules find and far more. Two cautions. The link rules here have no feeds and no domain age, and old phishing links are dead, so the "links only" row is not what the running system achieves. And the combined row's higher false-positive rate (6.1 %) is the link rules' own (4.9 %) added to the words'.

### 4.8 Your own mail

The Takeout file includes Spam and Trash. `score real.text` read 3,066 messages and scored 2,758:

| Band | Messages | Share |
|---|---|---|
| `strong` | 896 | 32.5 % (30.8 to 34.3) |
| `like` | 1,449 | 52.5 % (50.7 to 54.4) |
| below | 413 | 15.0 % (13.7 to 16.4) |
| too short | 308 | not scored |

**85.0 % of the scored mail was flagged, against a design target of 2 %.** This is not a pure false-positive rate: the file includes the Spam and Trash labels, and I do not know how many of the flagged messages are spam or phishing that Gmail had already caught. A target of 2 % cannot explain 85 %, though, and one third of the messages are in the `strong` band. One message (number 1234) was looked up for its subject; whether it was one of the flagged ones was not reported, and no flagged message was inspected. A model made live from `real` was installed once and removed again as the last step (`rm` of `mail.json`); the layer is off.

## 5. Problems met, and their fixes

| Problem | Cause | Fix / status |
|---|---|---|
| The first build read 0 messages from `phishing-train.mbox` (a file of 4 bytes), and `build` went on to make a corpus with no phishing | Windows saved the downloads as `phishing-2020.txt` and so on; the join loop looked for names without `.txt` | The join uses `phishing-$y*`, which accepts both. **The build now stops with an error when a source gives no messages** (new check, 295 in total; applied with `update_empty_source.py`) |
| `score ... inbox.mbox`: `is not a file or a folder` | `inbox.mbox` in G10 was a placeholder; no mailbox had been exported | Google Takeout export copied to `backend/app/data/eval/raw/mail/inbox.mbox` |
| The first message of every Nazario year file is a mail-server placeholder ("DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA") | An IMAP folder artefact | Too short to score, so skipped automatically (part of the 41 skipped) |
| Found during delivery | The first version of `patch_phase18.py` did not apply the `mailsignals.py` changes | Fixed before delivery; the guide's round trip from a clean Phase 17 tree now reproduces all six patched files byte for byte |
| Found during delivery | Three source files held non-ASCII characters, which break copy and paste | Replaced by `\u` escapes; behaviour unchanged |

## 6. Findings

1. **The code and the measurement tools work.** On the held-out part of the same archives the model reaches AUC 0.9998, finds 100 % of the phishing at `like` with 1.7 % legitimate flagged, close to its 2 % target. The controls behave (shuffled labels give AUC 0.50; hidden padding, look-alikes and zero-width characters change nothing).
2. **It generalises across time inside the same source.** Phishing of 2024 and 2025 was found at 99.5 % (`like`) by a model trained on 2020 to 2023, with the false-positive rate on another archive at 1.7 %.
3. **It does not transfer to modern mail.** 85 % of the author's own mail (spam and trash included) was flagged against a 2 % target. The strongest terms explain why: the model learned in large part what separates a 2003 mailing-list discussion from a notification-style message and from one inbox's own boilerplate (`monkey org`, `jose`), not what separates phishing from legitimate mail. The most likely explanation is that modern legitimate mail (notifications, receipts, delivery messages, marketing) is written in the vocabulary the model learned to call phishing (`your account`, `delivery`, `update`, `please`, `notification`). I did not inspect which messages were flagged, so this is an inference from the terms, not an observation.
4. **The confound named in the guide is real and decides the result.** Each source holds one class, so the held-out tests of 4.3 and 4.4 cannot separate "phishing" from "this archive". They show the model is consistent within its sources; the inbox result shows it is not general. This is why the layer stays off.
5. **A different model would not fix this.** The limit is the data, not the classifier: a transformer trained on the same two kinds of archive would learn the same split. This is my reasoning from the result, not something that was tested.
6. **Where the words add evidence, they add a lot.** On the held-out sources, 75.4 % (test split) and 85.0 % (`late`) of all the phishing was found by the words only and not by the link rules, in line with Phase 17's finding that 30.8 % of PhiUSIIL phishing has nothing the cheap modules can see. This holds for these archives only (finding 3).
7. **Visible padding defeats the model on real phishing**: one appended legitimate message lowers recall at `like` to 77.6 %, three to 19.7 %.
8. **`hard_ham` is harder**: 15.3 % of the 72 test messages of ham that looks like spam were flagged, against 0.4 % for easy ham.

## 7. Limits

- No result of this phase says how the text model performs on a modern inbox, apart from the negative one of 4.8. No live text model is installed and none should be until the training data includes modern legitimate mail.
- The own-mail figure of 85 % includes the Spam and Trash labels and is not a clean false-positive rate; its direction, not its size, is the finding.
- Both public phishing and legitimate corpora are old, English, one class per source, and the phishing corpus is one person's inbox, hand classified and possibly with errors. The Nazario README states that it is "representative, not exhaustive".
- The score is not a probability. The cut-offs mean "2 % of the legitimate training mail" and move with the training data.
- Visible padding defeats the model; scoring paragraphs separately is not built.
- Words only: images, attachments and languages other than English are not read.
- The link-only figures in 4.7 use the offline rules without feeds or domain age.
- I did not see the output of the demo steps (E1 to E10), the live validation, or the regression; section 4.1 says so.

## 8. Data sources and attribution

- Jose Nazario, phishing corpus, https://monkey.org/~jose/phishing/ , licensed CC-BY-4.0 (attribution required: cite it in any report).
- The SpamAssassin public corpus, https://spamassassin.apache.org/old/publiccorpus/ (`20030228_easy_ham`, `20030228_easy_ham_2`, `20030228_hard_ham`).
- Ahmed, T. and Pourmoafi, S., adversarial robustness of phishing email detection (TF-IDF with logistic regression against DistilBERT), arXiv 2607.18429.
- The Takeout mailbox is private; it, the corpora and the model files are in folders git ignores.

## 9. Next

- **Keep the text layer off.** The code stays; no model is installed.
- **Retrain with modern legitimate mail** (a possible Phase 18b): your own mail as the legitimate source, exported by label (Inbox and Sent, not Spam or Trash), with part of it held out for the false-positive check, together with the Nazario phishing. The model file would hold words of personal mail, so it must stay private (it is already git-ignored). Then repeat the by-source, top-terms and own-mail checks. I have not tried this.
- **Remove source-identifying words** from the training text (the recipient's name and domain, list footers) and check `show --top` again.
- **Score paragraphs separately** and take the highest score, against visible padding.
- Still open from earlier: update `validate_phase1.sh` for the third container (`testmail`); the recall of the rule score and the learned score at an identical false-positive rate (Phase 16); feedback on the Navigator layers (Phase 17).
- Remaining from the plan: the sandbox (optional), the final evaluation and the write-up. The honest result of this phase, a working layer whose real-data test is negative on modern mail, belongs in the write-up as a finding.
