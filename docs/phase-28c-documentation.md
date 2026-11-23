# Phase 28c documentation: the AI proposes, the analyst decides

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first, API traffic second)
**Author:** Himavanth
**Tag:** `phase-28c`
**State after this phase:**
- Both use cases follow one rule for whether the local AI decides grey items. On real data the answer is "no" for both:
  - links: `routing.json` → `baseline_only`, set by `finalreport --apply` and logged;
  - API clients: `api_routing.json` → `baseline_only`, as in Phase 28b.
- When the AI does decide (`?mode=adaptive` or `ai_always`), it only proposes:
  - a containment waits for approval;
  - an AI "harmless" on an item the rules sent to a person still goes to a person;
  - an AI ALLOW cannot remove an alert.
- Every waiting item in the console can be given AI advice on request (**Ask the AI**): a verdict, a suggested action, a reason and what to check. It is stored in the audit log and never changes the decision.
- Every earlier suite keeps its count. Seven expectations changed on purpose (§5). Actions are still simulated.

## 1. Purpose

Phase 28b left the two use cases inconsistent:

| | Links (phishing) | API clients |
|---|---|---|
| Deciding AI by default | on (`adaptive`) | off (`baseline_only`) |
| Evidence | 60 synthetic links (Phase 20: recall 60 % → 33 % with the AI) | 40 real-data answers (Phase 27: settled 0 of 20 benign) |

The real-data link test that Phase 20 left open was never run. Beyond that, the core idea of the project is that the AI assists and a person decides, but an AI decision could still contain an item on its own (semi_auto) and could dismiss an item the rules had sent to a person.

Phase 28c closes three gaps:
1. **One evidence rule** for both use cases, measured on real data, with a way to apply the answer.
2. **The AI proposes, the analyst approves**, written into the policy.
3. **The AI reasons for the analyst** on demand, which is where Phase 28b's findings said a model can help.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/advice.py` | The advice: what the model sees (the stored privacy export), the checks on its answer, retries, storing and reusing it |
| `backend/app/data/prompts/advice-v1.txt` | The advice prompt (assistant to an analyst; evidence as data only) |
| `backend/app/linkcheck.py` | The link AI check (question 3): real labelled links, the router's grey links, a fixed sample asked of the model, judged as in Phase 27 and put through the policy |
| `backend/app/advice_test.py` | 74 checks |
| `backend/app/advice_browser_test.py` | 8 checks in Chromium; prints `skipped` where no browser exists (the API image) |
| `scripts/patch_phase28c.py` | 41 exact edits in 13 existing files; idempotent; refuses a file that differs from Phase 28b |
| `scripts/validate_phase28c.sh` | Files, 11 suites, 2 browser tests, live advice and policy, the link check, the final report and the routing |

Changes in existing files (by the patch):

| File | Change |
|---|---|
| `data/policy.json` | `ai_contain_needs_approval`, `ai_cannot_dismiss_review`, `ai_cannot_dismiss_alert` |
| `audit.py` | `record_advice` (an `ai_advice` entry; any other field refused with 422); `routing_changed` as a system entry |
| `main.py` | `POST /advice/{record_ref}` (analyst id; the token unless `ANALYST_AUTH=off`), `GET /advice/{record_ref}` |
| `dashboard.py` | each waiting item on the page carries its newest advice |
| `web/dashboard.html` | the Ask the AI button and the advice block; the evaluation card shows three questions |
| `finalreport.py` | question 3; question 2 reads API checks only; the mail run with the most messages; `--apply` |
| `apisec/aicheck.py` | the judge knows the link actions ALLOW and BLOCK; ALLOW counts as a person saved |
| `assurance.py` | `routing_mode()`: the router's own tests run in adaptive whatever is installed; the fail-safe check asks for `mode=adaptive` |
| `adaptive_test.py`, `policy_test.py` | run inside `routing_mode("adaptive")`; the AI BLOCK case now waits for approval |
| `data/attacks.json`, `security_test.py` | six attack cases and one policy check expect the new rules |
| `apisec_dashboard_browser_test.py` | the evaluation card names three questions |

`backend/app/data/routing.json` changed from `adaptive` to `baseline_only` by `finalreport --apply` (§4.3).

## 3. Design

### 3.1 The AI proposes, the analyst approves

Three policy rules, for decisions made by the local AI only. The rules' own decisions run as before.

| Rule | When | Effect |
|---|---|---|
| `ai_contain_needs_approval` | the AI decided QUARANTINE or BLOCK | waits in the approval queue |
| `ai_cannot_dismiss_review` | the AI said ALLOW or ALERT, the rules said REVIEW | stays REVIEW, analyst queue |
| `ai_cannot_dismiss_alert` | the AI said ALLOW, the rules said ALERT | stays ALERT |

They join `ai_downgrade_needs_review` (Phase 9) and `ai_cannot_block_alone`. Together they mean that the AI can raise an item to a person or propose a containment, and can never lower what the rules decided.

### 3.2 Ask the AI

- **On demand.** Nothing is asked until an analyst clicks the button (or calls `POST /advice/{record_ref}`), so it costs no model time while nobody looks.
- **What the model sees.** The privacy export already stored for the event (Phase 10):
  - known signal names with direction, severity and confidence, each under a short id (`e1`, `e2`);
  - combined risk and data uncertainty;
  - rule and correlation names;
  - for a link, the brand, imitation technique, domain age class, ending and whether a user name sits before the host.

  The export holds no link, host, address, path, token or message text, so none can reach the prompt. Unknown signal names and odd rule names are dropped.
- **What it answers:** verdict (attack, benign, unsure), suggested action (ALERT, REVIEW, QUARANTINE; never ALLOW or BLOCK), reason, up to three checks, confidence, the evidence ids it relies on.
- **The checks on the answer** (as for the deciding AI, Phase 7):
  - schema;
  - "benign" with QUARANTINE refused;
  - confidence between 0 and 1;
  - at most three checks;
  - no link, markup, hidden characters or empty text, and at most 300 characters;
  - only evidence ids that were shown.

  A broken answer is asked once more; after that the item shows that no advice came.
- **Stored.** One `ai_advice` entry per answer in the hash-chained audit log, under the record reference: who asked, for which action, the answer or the failure codes, model, prompt version, time and tokens. Asking again returns the stored advice; **Ask again** forces a new one; a failure is never reused.
- **It never decides.** The item keeps its status and proposal; approve and reject are unchanged.

### 3.3 Question 3: should the AI decide grey links?

`python -m app.linkcheck DATASET --cases 20`:
1. Every link of the test split goes through the modules and the rules.
2. The router, in adaptive mode, picks the links it would send to the AI.
3. A fixed random sample of those (seed 28; half phishing, half benign when both exist) is asked of the real model.
4. Each answer is judged: phishing **kept** (REVIEW or higher) or **lowered** (ALLOW, ALERT); benign **settled** (ALLOW, ALERT), **to a person** (REVIEW) or **contained**.
5. Each answer is also put through the policy (semi_auto), to show what would really happen.

**Rule** (the same as question 2, written before the run): keep the deciding AI for links only if it settled at least a quarter of the benign links without a person and lowered no phishing link below REVIEW.

### 3.4 Applying the answers

`python -m app.finalreport --apply` sets the `"mode"` line of `api_routing.json` (question 2) and `routing.json` (question 3) from each decided answer: `adaptive` to keep the AI, `baseline_only` to switch it off. Only that line changes. Each change is a `routing_changed` entry in the audit log with its reason. An undecided question changes nothing, and running it again changes nothing. The routing files are read on every call, so the change applies at once.

## 4. Results

### 4.1 Run on Docker (the author)

- `patch_phase28c.py`: 41 edits in 13 files; a second run reported every step as already done. The image rebuilt in 223 s. `advice_test` in the container: 74 passed, 0 failed.
- `validate_phase28c.sh` (after the fix in §5): **40 passed, 0 failed, 1 warning.**
  - Phase 28c 74, policy 68, security 53, Phase 28b 40, Phase 27 70, AI 39, routing 40, experiment 107, audit 149, dashboard 159 and analyst sign-in 38, all passing. Both browser tests are skipped in the container.
  - **Advice, live:**
    - a bad analyst id was refused before the model was asked (422; this API runs with `ANALYST_AUTH=off`);
    - qwen2.5:3b answered in 28.5 s: verdict attack, QUARANTINE, confidence 0.96, "High-risk signals from domain impersonation and brand name impersonation";
    - asking again returned the stored advice with no model call;
    - the audit entry held no link or host, and the chain verified.
  - **Warning:** 112 items wait, and the console lists the 100 oldest, so the validation item was not yet visible there (§5).
  - **Policy, live:** a grey link with `mode=ai_always` was decided by the AI (REVIEW) and stayed with a person.

### 4.2 Question 3: the link AI check on PhiUSIIL

`python -m app.linkcheck phiusiil --cases 20`, on the 3,115 test links:

| | Count |
|---|---|
| Test links routed to the AI | 244 phishing, **0 benign** |
| Asked (all phishing; no benign link was grey) | 10 |
| Phishing kept (REVIEW or higher) | 8 |
| Phishing at ALERT (counted as lowered) | 2, both where the rules also said ALERT |
| Agrees with the rules | 3 of 10 |
| Time per answer | mean 30.2 s, median 29.5 s, max 57.3 s; 914 tokens in, 100 out |

The ten answers against the rules:

| Rules | AI | Cases | After the policy |
|---|---|---|---|
| ALERT | REVIEW | 5 | REVIEW: raised to a person |
| ALERT | ALERT | 2 | ALERT |
| REVIEW | REVIEW | 1 | REVIEW |
| QUARANTINE | REVIEW | 2 | REVIEW (`ai_downgrade_needs_review`) |

**Answer: switch the deciding AI off for links.** Benign links settled: 0 of 0 (needed 25 %), and 2 phishing links stayed at ALERT.

### 4.3 The final report, applied

`python -m app.finalreport --apply`:
- **Question 1:** keep the cut-off at 0.2 (unchanged from 28b).
- **Question 2:** switch the AI second opinion for API clients off (0 of 20 benign settled; 14.0 s and 15.6 s per answer).
- **Question 3:** switch the deciding AI off for links.
- **Routing:** `routing.json adaptive -> baseline_only`, written to the audit log. Both use cases are now `baseline_only`.
- **Mail:** the report took `mailfeeds`, the largest stored run (2,637 messages, 801 phishing, 1,836 benign; feeds on, no text model). At `alert_or_higher` the full pipeline had recall 0.5818, false alarms 0.1187 and precision 0.6813. At `review_or_higher` it had recall 0.2285 and false alarms 0.0343. The mean time per message was 33.5 ms.

### 4.4 Development checks

- All 34 test files pass, run twice: with `routing.json` on `adaptive` and on `baseline_only`.
- **Mutation testing:** 16 deliberate faults, all caught. They covered:
  - each advice guard removed;
  - failed advice reused;
  - unknown signals shown to the model;
  - no token needed;
  - each new policy rule disabled;
  - question 2 reading link checks;
  - the newest mail run instead of the largest;
  - `--apply` not logging;
  - lowered attacks ignored;
  - the link check counting links the rules settle;
  - the policy result taken from the raw answer;
  - BLOCK not counted as kept;
  - the console item without advice.
- `validate_phase28c.sh` against a running copy with a stand-in model: 41 passed, 0 failed.
- The patch applied to a copy of the Phase 28b tree gives the tested tree; a second run changes nothing.

## 5. Problems met, and their fixes

| Problem | Cause | Fix |
|---|---|---|
| Rewriting `policy.json` with a JSON writer reformatted the whole file | The file has a hand-kept layout | The rules were inserted as text; the patch does the same |
| After `--apply` switched links to `baseline_only`, the router, policy and assurance tests failed (in development) | They tested the adaptive router through the installed default | `routing_mode("adaptive")` pins it for those tests; the fail-safe check asks for `mode=adaptive`; the 28c tests copy the routing files |
| Six attack cases and one Phase 9 check failed | They expected an AI QUARANTINE to run alone, or an AI ALLOW over a REVIEW to stand | Updated on purpose: the new rules are the point of the phase |
| `validate_phase28c.sh`: "asking without the token answered 000" | With `ANALYST_AUTH=off` the request was allowed, asked the model (28 s) and curl stopped at 20 s | The check sends a bad analyst id: 403 with the token on, 422 with it off, and the model is never asked (`fix28c.sh`) |
| `validate_phase28c.sh`: the console item had no advice | The console lists the 100 oldest waiting items, 25 per page; the new item was not on page 1 | The check pages through the reachable items and warns when the item is behind them |
| The advice suggested checking "whether this client normally calls internal services" for a link | The prompt's only example is about API clients, and the 3B model copied it | Noted; one example per kind of item in the next prompt version |

## 6. Findings

- **The router sends PhiUSIIL's phishing to the AI, not its benign links.** All 244 grey test links were phishing. The rules settle every benign link, so on this data the AI has no benign links to settle and question 3's first condition cannot be met.
- **There, the model's value is in raising, not settling.** It raised 5 of 10 grey phishing links from the rules' ALERT to REVIEW, and lowered nothing below the rules' own action once the policy applied. The rule written before the run measures settling and lowering, so it says "off". This finding argues for measuring raising too, at about 30 s per grey link: 244 links would be about 2 hours of model time on a CPU.
- **The policy makes the AI safe to run.** With the three rules the AI could not lower a single item below the rules' action: the two QUARANTINE → REVIEW answers stayed REVIEW, and every containment it proposes waits.
- **Advice is the AI's place in both use cases.** On demand, it costs one call when someone wants it, and the answer on a real phishing link was right and grounded in the right signals.

## 7. Limits

- Question 3 rests on 10 answers of one 3-billion-parameter model, on one public dataset whose grey zone held phishing only.
- The quality of the advice is checked for safety (no link or markup, evidence that was shown, an action that fits the verdict), not for being apt.
- "Largest mail run" picked `mailfeeds` (feeds on, no text model), not `mailfinal` (feeds off, text model `real2.text`). `--mail-run mailfinal` names the other run.
- The console lists the 100 oldest waiting items; newer items wait behind them.

## 8. Commands

```bash
docker compose exec api python -m app.linkcheck phiusiil --cases 20     # the link AI check (question 3)
docker compose exec api python -m app.finalreport --apply              # the report; set routing from answers 2 and 3
docker compose exec api python -m app.finalreport --mail-run mailfinal # the report with a named mail run
curl -s -X POST localhost:8000/advice/ev_... -H "Content-Type: application/json" -d '{"analyst":"himavanth"}'   # advice for one item
curl -s localhost:8000/advice/ev_...                                   # the stored advice
bash scripts/validate_phase28c.sh
```

Dashboard: `http://localhost:8000/dashboard`. Each waiting item has an **Ask the AI** button. The evaluation view shows the three questions.

## 9. Next

- **A rule for raising.** Measure whether the AI raises grey phishing the rules under-rate (5 of 10 here) against its cost, and decide links on that.
- **Advice prompt v2.** One example per kind of item (link, API client).
- **Phase 29 (postponed by the author):** a self-tuning router.
