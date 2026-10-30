# Phase 20: The final evaluation and the assurance checks

**Status:** done, with open results listed in section 8. Tag: `phase-20`.

## 1. What this phase does

Phases 1 to 19b built the layers. Phase 20 asks, with numbers and intervals, what each layer is worth, what it costs, how often the expensive ones run, how many false alarms there are, and whether the safeguards (privacy, audit, human override) really hold.

| Question | Tool | Method |
|---|---|---|
| What does each layer add (ablation)? | `python -m app.finaleval` (mail), `python -m app.experiment` (links) | One part switched off or on at a time, on the same messages; paired differences with 95 % intervals; exact McNemar test |
| What does it cost? | same | Milliseconds per part, measured; AI time per call, measured on your hardware |
| How often do AI and sandbox run? | `finaleval` | The routing rules and the sandbox picker applied to every stored message; no model is called |
| False positives with intervals | both | Wilson intervals; your own inbox reported as its own source |
| Privacy, audit, human override | `python -m app.assurance` | 32 checks against the real API, with invented mail containing a canary in every sensitive place |

## 2. How it works

**`finaleval collect`** reads whole messages once and stores one privacy-safe record each: signals and numbers, never an address, text or link (a link is kept only as a hash of its domain, so sandbox visits can be counted). `show` and `report` then combine the signals in any configuration in milliseconds. The six families (`finaleval.json`) are `link_text`, `authentication`, `sender`, `attachments`, `text`, `sandbox`. The text model is judged only on messages outside its training split. The sandbox cannot be replayed on stored mail (pages are dead or live), so only its frequency and time are reported.

**`assurance`** starts the real application in-process through its ASGI interface (no web server, no test-client package), with a temporary audit database, token and key, and sends invented mail. A check that cannot fail proves nothing, so the scan is first shown to find a planted canary (P0), and `assurance_test` breaks three protections on purpose (an always-OK audit verify, open endpoints, log redaction off) and requires the matching checks to fail.

## 3. Files

| File | Purpose |
|---|---|
| `backend/app/finaleval.py` | collect, show, runs, report; `--ai-ms` to use your measured AI time |
| `backend/app/data/finaleval.json` | families and operating points (nothing tuned on data) |
| `backend/app/finaleval_test.py` | 105 checks |
| `backend/app/assurance.py` | the 32 checks; its own ASGI client |
| `backend/app/assurance_test.py` | the scenario passes on the real code and fails when a protection is broken |
| `scripts/validate_phase20.sh` | 26 checks, 1 warning (live parts) |
| `scripts/patch_phase20.py` | `.gitignore`: the stored records (they describe your own mail) stay out of git |

## 4. Verification

| What | Result |
|---|---|
| `validate_phase20.sh` | 26 passed, 0 failed, 1 warning (the live parts are measured by hand) |
| `finaleval_test` / `assurance_test` | 105 / all pass |
| Earlier suites unchanged | sandbox 173, label filter 38, text 295, ATT&CK 142, mail signals 115 |
| `python -m app.assurance` in your container | **32 of 32** |

Assurance in short: no canary in answers, database (including its journal files), read endpoints, AI view, export or logs; token and key `0600`. Advisory mode never acts alone; only a token holder decides; approve runs the action and names the analyst; reject never runs; a quarantine can be released and a BLOCK cannot; a person's "benign" verdict is shown but does not change the decision; five events for one domain make one item; the circuit breaker lets 20 run and holds 5; an unanswered proposal expires after 73 hours without running. AI down: rules decide (`baseline_fallback`). Sandbox down: same verdict as without it. Oversized request: 413. Audit: chain verifies, database refuses edit and delete, and an edit, a delete, a truncation and a forged action row in a damaged copy are each caught.

## 5. Results

**All numbers below are from your runs. The link-level runs are on a synthetic dataset and are not evidence about real phishing.**

### 5.1 Mail layers (mailfinal: 262 phishing from `phish-archive`, 974 benign from `my-inbox`; feeds off; text model `real2.text`)

Operating point `review_or_higher` (a person looks at REVIEW and above):

| Configuration | Recall | False-positive rate | Benign flagged per 1000 |
|---|---|---|---|
| links only (Phases 1 to 13) | 0.8 % [0.2-2.7] | 0.0 % [0.0-0.4] | 0.0 |
| links + text | 70.2 % [64.4-75.4] | 0.2 % [0.1-0.8] | 2.1 |
| full | 79.4 % [74.1-83.9] | 2.2 % [1.4-3.3] | 21.6 |
| full without text | 19.5 % [15.1-24.7] | 1.9 % [1.2-3.0] | 19.5 |
| text only | 67.9 % [62.1-73.3] | 0.0 % [0.0-0.4] | 0.0 |

What each family changes (paired; first minus second, percentage points):

| Family | Recall | False positives | Reading |
|---|---|---|---|
| text (full vs full-text) | +59.9 [54.1, 65.3] | +0.2 [0.0, 0.5] | The bulk of detection |
| attachments | +4.2 [1.9, 6.6] | 0.0 | Pure gain, p = 0.001 |
| authentication | +2.7 [1.1, 4.9] | 0.0 | Pure gain, p = 0.016 |
| sender | +1.9 [0.4, 4.2] | +0.6 [0.2, 1.1] | Small gain, small cost |
| link_text | +0.4 [0.0, 1.2] | **+1.3 [0.6, 2.1]** | Adds false alarms for almost no recall |

At `quarantine_or_higher` (automatic action): full recall 25.2 % [20.3-30.8], false-positive rate 1.5 % [0.9-2.5]; the link-only baseline detects 0.0 %.

**Findings.**
1. The link checks alone barely see this mail (0.8 %): the phishing archive's links are mostly dead or unaged, and many messages carry no link at all. The mail layers are what make the system useful on mail.
2. `authentication` and `attachments` are free: recall gain with zero false positives.
3. `link_text` is the weak family here: 13.3 false alarms per 1000 benign messages alone, precision 40.9 % when added to the links, for a recall gain that is not significant (p = 0.26). It is the first candidate for tuning; I did not change it.
4. At the automatic level only about a quarter of this phishing is acted on; the rest waits for a person. That is the design (cost of a wrong automatic action is higher), not a defect.

**The main caution.** In this run every phishing message comes from one archive and every benign message from your inbox, so the text model's 68 % recall alone can partly be "looks like the archive, not like my mail" (the Phase 18 problem). The false-positive rate on **your own inbox** (974 messages, none used to train the model) is the figure that is not affected by this, and it is the one to quote: 2.2 % for full, 0.0 % for text alone. A fair recall needs a second phishing source the model never saw (`phishing-late.mbox`; see section 8).

### 5.2 Cost and frequency

| Part | Time per message (mean / 95th percentile) |
|---|---|
| Links | 16.4 / 34.9 ms |
| Text model | 8.6 / 20.7 ms |
| Link text, authentication, sender, attachments | 4.1 + 0.2 + 0.5 + 0.3 ms (means) |
| **All offline layers** | **30.1 / 64.7 ms** |

| | Messages | Links sent to the AI | AI calls per 1000 messages | Messages with an AI call | Sandbox visits per 1000 messages |
|---|---|---|---|---|---|
| Phishing | 262 | 20.0 % | 358.8 | 25.6 % | 15.3 |
| Benign (own inbox) | 974 | 2.3 % | 210.5 | 5.1 % | 37.0 |

The AI is called for 5.1 % of your benign messages (210 calls per 1000 messages, because one message can have several grey links). The sandbox is reached by few messages (it skips anything already QUARANTINE or higher, and opens at most 2 links per message and 30 per hour).

**AI time per call, measured on your CPU:** 22.3 s (the `ai_always` run: 15 events, 335 s) and 25.6 s (the `adaptive` run: 15 calls in 384 s). The assumption in `routing.json` is 30 s, so it was slightly pessimistic. At about 24 s per call, 210.5 calls per 1000 benign messages is **about 84 minutes of model time per 1000 messages** (78 to 90 depending on which measurement), against 30 ms for everything offline. The AI is the dominant cost by more than two orders of magnitude, which is why the router sends it only the uncertain middle.

> The `--ai-ms 4200` in the report command of the guide was my example value, not a measurement. The report `docs/phase-20-evaluation.md` must be regenerated with `--ai-ms 24000` (section 9).

**Sandbox time per visit:** a fresh visit to the practice login page took **9.6 s** (one measurement; the result was `ok`, `reached`, 0 redirects, 1 request blocked by the address guard). The next two calls took 8 and 10 ms because the sandbox keeps the facts of an address in memory for a few minutes (`cache_minutes`, `CACHE` in `sandbox.py`); they were cache hits, not visits. So a fresh visit costs about 10 s, one sample only. At 37 visits per 1000 benign messages that is roughly 6 minutes of browser time per 1000 messages, an estimate from one timing.

### 5.3 The AI, link level (synthetic dataset, 60 events: 30 phishing, 30 benign, real local model)

| Run | Recall | False-positive rate | AI calls | Mean time per event |
|---|---|---|---|---|
| rules only | 60.0 % [42.3-75.4] | 0.0 % [0.0-11.3] | 0 | 10.6 ms |
| adaptive (AI on the uncertain middle) | 33.3 % [19.2-51.2] | 0.0 % [0.0-11.3] | 15 | 6400 ms |

Paired: the adaptive run lost 26.7 points of recall [12.5, 44.1] (McNemar p = 0.0078; 8 phishing events the rules caught and the adaptive run did not, none the other way) with no change in false positives. In `ai_always` (15 events) recall was 0 %. **On this synthetic data, with the 3-billion-parameter local model and the privacy view it is shown (no link, no host, no query), the AI did not help: it moved verdicts down, never up.** My explanation (the model sees too little and errs toward "benign") is a hypothesis; I did not test it. A real-data run (PhiUSIIL, section 8) is needed before drawing a conclusion about the AI layer; this run supports "the AI layer adds cost and, here, risk", not more.

### 5.4 Link-level ablation on real data (PhiUSIIL, 3115 test events, rules only, feeds on)

Operating point `blocked` (QUARANTINE or BLOCK counts as a detection):

| Run | Recall | False-positive rate | AUC |
|---|---|---|---|
| all modules | 0.6 % [0.3-1.1] | 0.0 % [0.0-0.2] | 0.859 |
| without correlation rules | 0.1 % [0.0-0.4] | 0.0 % | 0.859 |
| without domain age | 0.6 % | 0.0 % | 0.859 |
| without URL analyzer | 0.0 % [0.0-0.2] | 0.0 % | **0.552** |
| without domain analyzer | 0.6 % | 0.0 % | 0.835 |
| without typosquatting | 0.3 % [0.1-0.7] | 0.0 % | 0.863 |
| without reputation | 0.6 % | 0.0 % | 0.859 |

**Reading.** At the automatic level the hand-set rules almost never act on this data (recall 0.6 %, false positives 0.0 %): they are conservative by design, and the comparison at this threshold is nearly empty. The AUC, which does not depend on a threshold, is the better measure here: the rules rank phishing above benign reasonably (0.859). **The URL analyzer carries almost all of it** (without it the AUC falls to 0.552, no better than chance); the domain analyzer adds about 0.02; typosquatting adds nothing on this data (AUC 0.863 without it, 0.859 with); domain age and reputation add nothing (the dataset has no age, and no feed matched). Correlation rules matter only at the threshold (0.6 % to 0.1 % recall). The learned aggregator of Phase 16 is the tool that fixed this low recall on this dataset; this phase measures the rules as they are. A run at the `flagged` operating point (anything above ALLOW) is pending (section 8).

### 5.5 Link-level ablation on the synthetic dataset (151 test events)

Removing the correlation rules drops recall from 55.3 % to 15.8 % (paired difference +39.5 points [27.9, 50.8], p = 1.9e-9); removing the domain analyzer to 4.0 %; typosquatting to 0.0 %. **These are properties of the synthetic generator (its phishing is built from those recipes) and are not results about real phishing**; they show the tooling attributes recall to modules correctly. An unexplained difference: in my sandbox `no_age` gave 23.7 %, in your container 4.0 %, on the same recipe and seed; the environments differ (feeds), and I did not investigate.

## 6. Decisions

- **Ablation is replayed from stored signals**, not by re-running mail, so a result can be re-cut in milliseconds and the stored records can be shared without exposing mail.
- **Operating points** instead of one threshold; the default is `review_or_higher`, because that is what a person acts on.
- **The sandbox and the AI are counted, not replayed**: their value needs live pages or a model run, and replaying old mail would be misleading.
- **The assurance checks use an in-process ASGI client** because the container's Starlette needs an extra package for its test client; adding a dependency for a test was not worth it.
- **Fail-closed scanner kept as is.** A very short, common user name in a link (my first test used `user`) matched the signal name `url.userinfo` and blocked the export. That is a false block, not a leak, in the safe direction; the test now uses a distinctive name.

## 7. Limits

- Recall for mail is confounded by source (section 5.1); only the false-positive rate on your inbox is clean.
- 262 phishing messages remained after excluding the text model's 2625 training messages; its interval is [74.1, 83.9], not narrow.
- Threat feeds were off; old mail against today's lists is not a fair test.
- The AI run is on synthetic data. The sandbox time is one measurement.
- The assurance checks test the code on invented mail and a temporary database; they are not an audit of your deployment, disk or network. A truncated audit log is caught only through the separately kept anchor file; an attacker who can replace both is not caught by anything inside this system.
- The 17-message sample run proves the tool works, nothing more.

## 8. Open (not done, not claimed)

1. **The `flagged` operating point for the PhiUSIIL runs** (`experiment report ... --point flagged`), to see the ablation where the rules actually fire. The runs exist; only the report is missing.
2. **The AI on real data** (PhiUSIIL, `adaptive --limit 60`, about 6 minutes). The only AI run is on synthetic data.
3. **A second phishing source for the mail recall** (`phishing-late.mbox`), to separate "detects phishing" from "detects the archive".
4. **`show mailfeeds`**: the feeds-on collection was made but its result was not pasted.
5. One unexplained warning of `validate_phase19.sh`.

## 9. Reproduce

```
docker compose exec -T api python -m app.finaleval_test | tail -1
docker compose exec -T api python -m app.assurance | tail -3
docker compose exec -T api python -m app.finaleval collect mailfinal --source '...' --source '...' --model real2.text
docker compose exec -T api python -m app.finaleval show mailfinal
docker compose exec -T api python -m app.finaleval report mailfinal --urls RUN... --assurance --ai-ms 24000 > docs/phase-20-evaluation.md
./scripts/validate_phase20.sh
```
