# Phase 19b documentation: a more precise sandbox brand rule, and the text model retrained on modern mail

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.19.0 (unchanged; no endpoint changed)
**Tag:** `phase-19b`
**State of the layers after this phase:** the sandbox rule is changed (layer still off unless `SANDBOX_ENABLED=true` in `.env`); the text layer **passes the go-live rule of this phase but is switched off** (see 4.6 and 6.7).

## 1. Purpose

Two repairs to the findings of Phases 18 and 19.

1. **Sandbox (Phase 19).** `sandbox_brand_login` (QUARANTINE) fired when a password field and a known brand named *anywhere* in the page were both present. The practice page `the-internet.herokuapp.com/login` was rated QUARANTINE. The rule now asks whether the brand is *prominent*: named in the title, the site-name meta tag, a visible `h1` or `h2`, or the sign-in box.
2. **Text model (Phase 18).** The model fitted old archives but flagged 85 % of the author's own mail, because it learned corpus words (`monkey`, `org`, `jose`, `list`, `wrote`). This phase adds a Gmail label filter and a dropped-terms list, so that the author's modern inbox can be the legitimate class, and re-runs the real-data evaluation.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/textlabels_test.py` (new) | 38 offline checks: label parsing, the filter, dropped terms, and `build` + `train` + `labels` on an invented Takeout-style file (195 lines) |
| `scripts/validate_phase19b.sh` (new) | 13 live checks when the sandbox is on, 11 plus a warning when it is off (71 lines) |
| `scripts/patch_phase19b.py` (new) | Patches seven existing files; safe to run twice (177 lines) |

Changed by the patch:

| File | Change |
|---|---|
| `backend/app/sandboxd/probe.py` | Reports `brands_prominent` (title, site-name meta, visible `h1`/`h2`, the sign-in box and its image alt texts); `brands_mentioned` is kept |
| `backend/app/sandbox.py` | `reduce` uses `brands_prominent` when present, else falls back to `brands_mentioned` |
| `backend/app/sandboxd/selftest.py` | Three pages (`/ribbon`, `/logo`, `/headline`), six checks: 43 to 49 |
| `backend/app/sandbox_test.py` | Four checks: 169 to 173 |
| `backend/app/textclf.py` | `features.drop_terms` (validated, recorded in `training.drop_terms`), `train --drop-terms`, the `labels` command |
| `backend/app/textdata.py` | `gmail_labels`, `print_labels`, and `include=` / `exclude=` on `mbox:` sources (case-insensitive Gmail labels); filtered messages count as `skipped["label filter"]`; a `limit=` is applied before the filter |
| `scripts/validate_phase19.sh` | The two counts (49 and 173) |

The sandbox image changed, so the phase needs `docker compose up -d --build`. No new library.

## 3. Design

1. **Prominence, not mention.** A brand in a ribbon, a footer or a link elsewhere on the page no longer counts. A brand in the title, a heading or the sign-in box does.
2. **A cost, accepted.** Real phishing that shows its brand only as a logo outside the sign-in box, with no brand in the title or a heading, now gives `credential_form` (REVIEW) instead of `brand_login` (QUARANTINE). This lowers recall for fewer false alarms. It is **untuned and unmeasured** on real phishing pages.
3. **Labels from the export.** Gmail Takeout writes `X-Gmail-Labels` into each message. `include=Inbox&exclude=Spam,Trash` keeps legitimate mail of the real inbox and leaves out spam and trash. Sent mail is not used (the author's name is on all of it).
4. **Dropped terms are recorded.** A single word is removed from the vocabulary together with every word pair that contains it, and the list is stored in the model, so the choice is auditable. It is a patch for words that were *seen*; it cannot remove those that were not.
5. **A written go-live rule** (set before the run, a judgement): the text model goes live only if (1) the held-out own mail is flagged at most about 3 % at `like` and about 0.5 % at `strong`, (2) the shuffled-label control sits near AUC 0.5, and (3) recall on newer phishing is clearly above what the link rules find alone.

## 4. Results (as reported by the author)

### 4.1 Tests

| Check | Result |
|---|---|
| `sandbox_test` | **173 passed, 0 failed** |
| `textlabels_test` | **38 passed, 0 failed** |
| `textclf_test` | **295 passed, 0 failed** (unchanged) |
| `attack_test` | **142 passed, 0 failed** (unchanged) |
| `mailsignals_test` | **115 passed, 0 failed** (unchanged) |
| Browser self-test inside the sandbox container | **49 passed, 0 failed** |
| `validate_phase19b.sh` (layer on) | **13 passed, 0 failed, 0 warnings** |
| `validate_phase19.sh` | **66 passed, 0 failed, 1 warning** (the warning was not shown; see section 5) |
| Regression | Phase 1: 6/0, Phase 17: 40/0, Phase 18: 67/0 (warnings 0) |

The patch ran twice on the author's tree: seven files patched, then seven "already patched". Before delivery, the patch on a clean Phase 19 tree gave all seven files identical to my working tree.

### 4.2 The sandbox rule on a real page

`POST /sandbox/detonate` on `https://the-internet.herokuapp.com/login`:

```
{"visit":"ok","signals":["mail.sandbox_credential_form"],"verdict_from_page":"REVIEW","rules":["sandbox_credential_form"]}
```

In Phase 19 the same page was rated QUARANTINE (`brand_login` fired). It is now a credential form (REVIEW) and no longer a brand login. The explanation I proposed, the "Fork me on GitHub" ribbon, fits this result but **was not isolated**: I did not capture the page's brand list before and after, so it is consistent with the hypothesis, not proof of it. The self-test (invented pages) does show the intended behaviour: a ribbon-and-footer brand is not prominent; a brand in the sign-in box or an `h1` is.

### 4.3 The corpus (`real2`)

`labels` on the author's Takeout file (3,066 messages): 3,052 Inbox, 2,876 unread, 1,326 Category Updates, 924 Social, 732 Promotions, 13 Sent, 1 Spam. The export is almost all Inbox, so the filter removed only 14 messages; 296 were too short.

| Source | Class | Messages (after de-duplication) |
|---|---|---|
| `nazario-2020-23` | phishing | 767 |
| `spamassassin-easy` | legitimate | 2,457 |
| `spamassassin-hard` | legitimate | 242 |
| `my-inbox` | legitimate | 2,496 |

Corpus: 5,962 messages (420 copies removed), split train 539 phishing + 3,701 legitimate, test 228 + 1,494. The warning `no source holds both classes` remains and is true.

### 4.4 What the model learned

First training (no dropped terms): out-of-fold AUC 0.9978; band `like` found 98.7 % of phishing, `strong` 82.4 %. Strongest phishing terms: `monkey` (+6.33), `monkey org` (+5.75), `account`, `org`, `jose`, `dear`. Legitimate: `i`, `url`, `re`, `list`, `wrote`, `himavanth`, `bhat`, `mailing list`.

Second training with `--drop-terms monkey,org,jose,list,wrote`: out-of-fold AUC 0.9977; `like` still 98.7 %, `strong` fell from 82.4 % to 75.9 %. The phishing side is now words that mean phishing (`account`, `dear`, `please`, `mailbox`, `delivery`, `payment`, `pending`, `password`, `confirm`, `kindly`). **The legitimate side still contains corpus and owner terms**: `himavanth` (-2.67), `bhat` (-2.32), `india` (-2.20), `google`, `mailing`, `rpm`. Those were not dropped in this phase (see 6.4).

### 4.5 Held-out evaluation

`evaluate real2.text real2` (test split, 1,722 messages: 228 phishing, 1,494 legitimate):

| Band | Cut-off | Phishing found | Legitimate flagged |
|---|---|---|---|
| `like` | 0.2658 | 97.4 % (94.4-98.8) | 1.0 % (0.6-1.7) |
| `strong` | 0.9309 | 78.1 % (72.3-83.0) | 0.0 % (0.0-0.3) |

AUC 0.9986 (0.997-0.9997). By source, share flagged at `like`: `spamassassin-easy` 0.1 % (730), `spamassassin-hard` 1.4 % (72), **`my-inbox` 1.9 % (692 held-out messages)**, `nazario-2020-23` 97.4 %. For `my-inbox` the interval is not printed by the tool; my own Wilson interval for about 13 of 692 is roughly 1.1 to 3.2 %. On messages unlike anything in training (1,379), `like` found 96.1 % with 1.1 % flagged, AUC 0.9979, so the result does not lean on near copies (11.2 % of the test messages).

Held out by time and archive, `evaluate real2.text late --other` (newer phishing 2024-25 and `easy_ham_2`; 2,159 messages, 4 overlapping ones left out):

| Band | Phishing found | Legitimate flagged |
|---|---|---|
| `like` | 95.0 % (93.2-96.3) | 0.8 % (0.4-1.4) |
| `strong` | 60.5 % (57.0-63.9) | 0.0 % (0.0-0.3) |

AUC 0.9979. On the unfamiliar messages only, `like` found 94.5 %.

### 4.6 Control, probes, complement, own inbox

- **Control** (shuffled labels): out-of-fold AUC 0.4879, 0.5033, 0.5003; mean **0.4972**. The pipeline cannot learn from shuffled labels.
- **Probes** (228 phishing messages, recall at `like` / `strong`): unchanged 97.4 / 78.1; hidden padding 97.4 / 78.1; look-alike letters 97.4 / 72.4; zero-width characters 97.4 / 78.1; typos 97.4 / 74.1; **visible legitimate text added: one message 48.2 / 9.7, three messages 10.1 / 0.9.**
- **Links against words** (offline link rules, no feeds):

| Set | Judged by | Phishing found (ALERT+) | Legitimate flagged (ALERT+) | Phishing found (REVIEW+) | Legitimate flagged (REVIEW+) |
|---|---|---|---|---|---|
| `real2` test | links only | 24.6 % | 4.7 % | 0.4 % | 0.0 % |
| `real2` test | words only | 97.4 % | 1.0 % | 78.1 % | 0.0 % |
| `real2` test | both | 97.8 % | **5.5 %** | 80.7 % | 0.2 % |
| `late` | links only | 14.8 % | 3.3 % | 1.0 % | 0.1 % |
| `late` | words only | 95.0 % | 0.8 % | 60.5 % | 0.0 % |
| `late` | both | 96.7 % | **4.0 %** | 64.7 % | 0.1 % |

Who found the phishing (ALERT+): `real2` test, words only 73.2 %, links only 0.4 %, both 24.1 %, neither 2.2 %; `late`, words only 81.9 %, links only 1.7 %, both 13.1 %, neither 3.3 %.

- **Whole inbox** (`score ... inbox.mbox --model real2.text`, 3,066 read, 2,758 scored): `strong` 0 (0.0-0.1 %), `like` 41 (1.5 %, 1.1-2.0), 308 too short. **This figure is optimistic**: the model trained on part of this file. The honest rate is the held-out 1.9 % of 4.5. In Phase 18 the same inbox, with spam and trash, was flagged at 85 %.

### 4.7 Going live, briefly

The model was trained under the live name (`train real2 --name mail --drop-terms monkey,org,jose,list,wrote`) and `/text/status` reported `enabled: true, available: true`. The next command in the log removed `mail.json` (`rm -f`), so **the text layer is off again** at the end of this phase. I do not know whether that was intended (the guide gives that command as the way to switch the layer off). The models are in a git-ignored folder, so the repository is the same either way.

## 5. Problems met, and their fixes

| Problem | Cause | Fix / status |
|---|---|---|
| `validate_phase19.sh` gave 66 passed, 1 warning, where the Phase 19 run gave 70 passed, 0 warnings | **Unexplained.** The tail of the output did not show which check warned; the run was with the sandbox on | Open. To see it: `./scripts/validate_phase19.sh \| grep -E 'WARN\|FAIL'`. No failure was reported |
| The sandbox container is an extra service, so `validate_phase1.sh` counts the wrong number | Existing note from Phase 19 | The regression stops `sandbox` and `testmail` first, as documented |
| Found during delivery | The mbox in my label test was appended across calls; training had too few legitimate rows; one count threshold was too tight; one patch anchor missed | All fixed in the tests before delivery |

## 6. Findings

1. **The label filter and the dropped-terms list work, and the sandbox rule changed the practice page's verdict from QUARANTINE to REVIEW.** The tests pass and the live page behaves as intended. Whether the ribbon was the cause is likely but not isolated (4.2).
2. **Own modern mail as the legitimate class removes the Phase 18 failure.** The held-out share of the author's mail flagged at `like` is **1.9 %**, against 85 % in Phase 18 and a 2 % target. `strong` flagged 0.0 % (0.0-0.3) of all legitimate test mail (the figure for `my-inbox` alone is not printed). The Phase 18 conclusion, "the limit is the data", is supported: the same classifier, with modern legitimate mail in the training data, behaves.
3. **The go-live rule of section 3 is met**: 1.9 % at `like` (about 1.1-3.2 %), 0.0 % at `strong` (all legitimate), control AUC 0.4972, and on `late` the words alone find 95.0 % of phishing against 14.8 % for the links alone. The layer was then switched off (4.7).
4. **The confound is reduced, not removed.** All legitimate mail of `my-inbox` is the author's, and all phishing comes from one archive. The legitimate-side terms `himavanth`, `bhat`, `india` and `google` show that the model uses the owner's name and city as evidence of legitimate mail. A phishing message addressed to the owner by name would be pushed *down*; the model has not been tested on it. Dropping those terms is the obvious next step and was **not done or measured**. The 1.9 % also says nothing about phishing from other sources, because `my-inbox` holds no phishing.
5. **Recall on `late` is a different year of the same archive**, not an independent source (95.0 % at `like`, 60.5 % at `strong`). It does not show how the model does on phishing written by others in 2026.
6. **Visible legitimate text still defeats the model**: one appended message lowers recall at `like` to 48.2 %, three to 10.1 % (Phase 18: 77.6 % and 19.7 %). The other disguises change little. A real attacker who pads with legitimate text is not stopped by the words; the link rules and the sandbox are the other layers.
7. **The false positives of the combined offline rules are mostly the links.** At ALERT or higher, the link rules alone flag 4.7 % of legitimate test mail (3.3 % on `late`) and the words 1.0 % (0.8 %); together 5.5 % (4.0 %). At REVIEW or higher, both together flag 0.2 % (0.1 %). This belongs in the final evaluation (Phase 20): the cost of ALERT is the link layer's, not the text layer's.
8. **Dropping five corpus words changed little.** Out-of-fold AUC 0.9978 to 0.9977; `strong` recall 82.4 % to 75.9 %. The corpus words were not what made the difference; the data was.

## 7. Limits

- The new brand rule is untuned and unmeasured on real phishing pages; its recall is lower by design (3.2). It was checked on one real page and the invented self-test pages.
- Everything in 4.3 to 4.6 is on **one person's mail** plus public archives from 2002-2005 (ham) and 2020-2025 (phishing, one author's inbox). The held-out rate for `my-inbox` is about 692 messages, roughly 13 flags; its interval is wide.
- The owner's name and city are still among the model's strongest terms (6.4).
- The label filter relies on Gmail's `X-Gmail-Labels` header; other exports do not have it. The tests of the filter use invented mail.
- The own-inbox score of 1.5 % is optimistic (the model trained on part of it).
- The score is not a probability; the cut-offs mean "2 % / 0.2 % of the legitimate training mail" and move with the data.
- Words only: images, attachments and languages other than English are not read.
- The link-only figures use the offline rules, without feeds or domain age.
- The text layer is **off** (4.7), and neither the text nor the sandbox signals are fed into the learned aggregator.

## 8. Data sources and attribution

- Jose Nazario, phishing corpus, https://monkey.org/~jose/phishing/ , licensed CC-BY-4.0 (attribution required: cite it in any report).
- The SpamAssassin public corpus, https://spamassassin.apache.org/old/publiccorpus/ (`20030228_easy_ham`, `20030228_easy_ham_2`, `20030228_hard_ham`).
- The author's own Gmail Takeout export is private. It, the corpora and the model files (which hold words of personal mail) are in folders git ignores.

## 9. Next

- **Decide on the text layer.** The rule is met (6.3). To switch it on: `docker compose exec -T api python -m app.textclf train real2 --name mail --drop-terms monkey,org,jose,list,wrote`. A cleaner model would first drop the owner terms (`himavanth,bhat,india`) and repeat F5 and F6 of the guide. I have not run that.
- **Phase 20: the end-to-end evaluation.** Ablation per layer, cost and latency, how often the AI and the sandbox run, false positives with intervals (including the ALERT-level cost of the link rules, 6.7), privacy, audit and human override. Then the write-up.
- **Measure the new brand rule** on real phishing pages, if any can be obtained safely; it is the unmeasured change of this phase.
- Open from earlier: update `validate_phase1.sh` for the `testmail` and `sandbox` containers; feed the text and sandbox signals to the aggregator; score paragraphs separately against visible padding.
