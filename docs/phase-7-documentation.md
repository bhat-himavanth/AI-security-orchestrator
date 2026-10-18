# AI Security Orchestrator: Phase 7 Documentation

**Phase:** 7, Local AI Decision Layer (Ollama)
**Builds on:** Phase 5 and 6b (evidence fusion 1.1), Phase 6 (baseline decision engine)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Local model (`qwen2.5:3b` through Ollama) decides from fused evidence | Implemented |
| Model sees a fixed-vocabulary, numbers-only view (no URL, no domain, no event id) | Implemented |
| Schema-forced JSON output, validated after parsing | Implemented |
| Guards: unknown evidence, risk/action consistency, known-malicious implies BLOCK, no URL in the reason | Implemented |
| Up to 2 attempts on answer problems, then fallback to the baseline decision | Implemented |
| Versioned prompt (`decision-v2`, with `decision-v1` kept) | Implemented |
| Endpoints `/decide/ai`, `/ai/status`, `/ai/unload` | Implemented |
| n8n workflow `Phase7 - AI` (webhook `security-event-ai`) | Implemented |
| `evaluate.py --ai` (AI against baseline on the sample events) | Implemented, **not run** in this phase |
| Adaptive escalation (only call the AI when needed) | Planned (Phase 8) |
| Policy enforcement on the AI decision | Planned (Phase 9) |
| Quantitative comparison of AI and baseline | Planned (Phase 14) |

---

## 2. What Was Built and Why

### 2.1 The model sees a view, not the event
`ai.build_input` turns the fused object into a small JSON view: scores, a short id (`e1`, `e2`, ...) for each evidence item, named features, signals with direction, severity and confidence, conflicts, and the checks that were missing or failed. The URL, the domain name and the event id never reach the model. The model works on a fixed vocabulary of signal names and on numbers. This keeps private data local and removes the largest prompt-injection surface, because attacker-controlled text (the URL) is never part of the prompt.

### 2.2 6b-aware view
Fusion 1.1 added correlation rules and drop-one contributions. The view now also carries `features.correlation_risk`, the ids of fired correlation rules (only ids that exist in `correlation.json`), and the top 3 contributing signals with their numeric delta (only signals that exist in the catalog). A hostile or unknown id is dropped before it reaches the prompt. The prompt moved from `decision-v1` to `decision-v2`, which explains the new fields and states that they describe how the score was built, not new facts.

### 2.3 Schema-forced output
Ollama is called with a JSON schema for the answer: `risk`, `confidence`, `attack_type`, `reason`, `requires_more_analysis`, `recommended_action`, and cited evidence ids. The reply is parsed and validated again in code, because forcing a schema does not guarantee sensible content.

### 2.4 Guards
| Guard | What it catches |
|---|---|
| Unknown evidence | The model cites an id that is not in this event's view |
| Risk and action consistency | For example risk LOW with action BLOCK (allowed pairs are in `ai.json`) |
| Known-malicious implies BLOCK | A blocklist hit can never be downgraded by the model |
| No URL in the reason | A reply containing `://` is rejected |

Answer problems (`invalid_`, `guard_`, `empty_`) are retried once. Connection and timeout problems are not retried, since another attempt would fail the same way. After the attempts are used up, the baseline decision is returned and flagged `baseline_fallback`, so the system always produces a decision.

### 2.5 Determinism and cost control
Temperature 0 and seed 42 make repeated runs comparable. `keep_alive` is 5 minutes so the model stays loaded between calls, and `/ai/unload` frees the memory on request. Every response carries latency and prompt/output token counts for the cost analysis in Phase 14.

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | The model never sees the URL, domain or event id | Privacy (local-first, minimal disclosure) and prompt-injection resistance |
| 2 | Fixed vocabulary and numbers only | The model reasons over evidence, not over attacker-written text |
| 3 | Short ids (`e1`...) mapped back to real evidence ids in code | The model cannot invent or leak real ids, and citations are checked mechanically |
| 4 | Schema-forced JSON plus code validation | Schema alone guards the shape, code guards the meaning |
| 5 | Guards override the model, not the other way round | A 3B model must not be able to downgrade a blocklist hit |
| 6 | Fallback to the baseline decision | The pipeline never fails because the model failed |
| 7 | Retry only answer problems | Retrying a timeout wastes minutes on a CPU |
| 8 | Prompt is a versioned file, `decision-v1` kept next to `v2` | Prompt changes can be compared in Phase 14 |
| 9 | Small local model (3B) | Fits 16 GB RAM with no GPU, no data leaves the machine |
| 10 | The patch for 6b was a script with asserts, not a rewrite | Idempotent and it fails loudly if a file differs |

---

## 4. Files Changed

```
backend/app/
├── ai.py                       (new: view, prompt, Ollama call, validation, guards, fallback)
├── ai_test.py                  (new: 39 checks, fake Ollama server)
├── evaluate.py                 (extended: --ai)
├── main.py                     (extended: /decide/ai, /ai/status, /ai/unload)
└── data/
    ├── ai.json                 (new: model and prompt settings)
    └── prompts/
        ├── decision-v1.txt     (new, kept for comparison)
        └── decision-v2.txt     (new, 6b-aware, active)
scripts/
├── validate_phase7.sh          (new: 14 checks)
└── patch_phase7_for_6b.py      (new: adapts the Phase 7 files to fusion 1.1)
n8n workflow "Phase7 - AI"      (webhook: security-event-ai)
```

Settings in `ai.json`: model `qwen2.5:3b`, prompt `decision-v2`, temperature 0, seed 42, `num_ctx` 2048, `num_predict` 320, 2 attempts, `keep_alive` 5m, timeout 120 s.

---

## 5. Validation

### 5.1 Results

| Check | Expected | Result |
|---|---|---|
| `python -m app.ai_test` | 39 passed | 39 passed |
| `python -m app.fusion_test` | 47 passed | 47 passed |
| `./scripts/validate_phase5.sh` | 15 passed | 15 passed |
| `./scripts/validate_phase6.sh` | 14 passed | 14 passed |
| `./scripts/validate_phase6b.sh` | 16 passed | 16 passed |
| `./scripts/validate_phase7.sh` | 14 passed, 0 failed, 0 warnings | **14 passed, 0 failed, 0 warnings** |
| `/ai/status` | `decision-v2`, reachable, model present | as expected |

### 5.2 What validate_phase7.sh checks
- Ollama is reachable, the model is installed, and the active prompt is `decision-v2`.
- Uncertain event: the model answered, the answer passed validation, and the final decision is from `local_ai` with output tokens recorded.
- Every decision is well formed (all fields present, confidence between 0 and 1) and its risk and action pair is allowed.
- Cited evidence ids belong to the event. No URL appears in any AI response.
- Obviously bad event (blocklisted domain): final decision BLOCK.
- Middle and clean events produce well-formed, consistent decisions.
- A malformed fused object is rejected with 422. The model can be unloaded on request.
- The n8n workflow returns an outcome whose baseline matches the direct baseline.
- The AI unit tests pass.

### 5.3 What the unit tests cover (fake Ollama server)
Prompt hygiene (no URL, event id or domain reaches the model), the view (correlations and top contributors, at most 3 contributors, hostile ids and signals dropped), prompt versions, schema validation, every guard, retries only for answer problems, fallback to the baseline, and the status endpoint.

---

## 6. Observed Behaviour (real model, one run)

| Event | AI decision | Baseline decision | Note |
|---|---|---|---|
| Uncertain (`micros0ft-login.xyz`, 2 days old) | REVIEW / MEDIUM / 0.9, `local_ai` | QUARANTINE | **Disagreement**, 36.3 s, tokens 930 in / 102 out |
| Obviously bad (blocklisted) | BLOCK, `local_ai`, no guard failures | BLOCK | Agreement |
| Middle (new unknown domain) | REVIEW, `local_ai` | REVIEW | Agreement |
| Clean (wikipedia.org) | ALLOW, `local_ai` | ALLOW | Agreement |

Reading the disagreement: on the uncertain event the model chose a less severe action (REVIEW) than the rules (QUARANTINE) although fusion reports a combined risk of about 0.94 to 0.96 with a brand look-alike on a two-day-old domain. The rules are stricter here, and for a likely phishing event the stricter answer looks more appropriate. This is one run on one event, so it is an observation and not a measurement. It is the kind of case the Phase 8 router and the Phase 14 evaluation exist to measure. The prompt was not tuned to this event.

Latency of 36 s per call on a CPU is why Phase 8 will call the AI only when the cheap modules and the rules are not already decisive.

---

## 7. Limitations and Notes

- A 3B model is weak at calibrated judgement. Its confidence (0.9 on a MEDIUM risk answer) is not a probability and should not be used as one.
- One real run is not an evaluation. Agreement with the baseline, accuracy and stability across repeats are measured in Phase 14.
- `evaluate.py --ai` exists but was not run in this phase (marked optional). Its numbers will come with Phase 14.
- Guards enforce consistency and the blocklist rule. They do not make the model correct. A wrong but consistent answer passes.
- The model reads numbers produced by heuristic weights (fusion and correlation values). Errors in those weights flow into its input.
- Temperature 0 and a fixed seed make a run repeatable on the same model build, but a different Ollama version or model build can change answers.
- Prompt injection is reduced by never sending attacker-written text, not eliminated. Phase 12 tests this.
- The model runs on the Windows host and the API reaches it over `host.docker.internal`. If Ollama is stopped, the API falls back to the baseline and `/ai/status` reports it unreachable.

---

## 8. Version Control

```bash
cd ~/ai-security-orchestrator
cp "/mnt/d/MSIS - Class Materials/Project/Phases Docs/phase-7-documentation.md" docs/
git add -A
git commit -m "Phase 7: local AI decision layer (Ollama) with guards, fallback and 6b-aware prompt"
git tag -a phase-7 -m "Phase 7 validated: local AI decision layer"
git push origin main phase-7
```
The README status table gets a row for Phase 7 after the 6b row.

---

## 9. What Comes Next

**Phase 8: adaptive escalation.** Run the cheap modules in parallel, let the baseline rules answer when they are decisive, and call the AI only for uncertain events. Add deeper analysis when evidence is missing. Optional ablation: model tiering.
