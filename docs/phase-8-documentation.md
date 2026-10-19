# AI Security Orchestrator: Phase 8 Documentation

**Phase:** 8, Adaptive Routing (spend only as much analysis as an event needs)
**Builds on:** Phase 6 (baseline rules), Phase 6b (fusion 1.1), Phase 7 (local AI layer)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Router with readable rules in `data/routing.json` (4 routes) | Implemented |
| Rules decide when decisive; the AI is called only for the rest | Implemented |
| Three modes: `adaptive`, `baseline_only`, `ai_always` (for Phase 14 ablation) | Implemented |
| One AI call at a time; a waiting event falls back to the baseline (`ai_busy`) after 5 s | Implemented |
| Deep-module stage with parallel runner | Implemented, **tested only with fake modules** (no real deep module exists yet) |
| Statistics: per-route counts, AI calls made and avoided, estimated model time saved | Implemented |
| Endpoints `/analyze/adaptive`, `/decide/adaptive`, `/adaptive/stats`, `/adaptive/stats/reset` | Implemented |
| `evaluate.py --adaptive` and `--mode=` | Implemented |
| n8n workflow `Phase8 - Adaptive` (webhook `security-event-adaptive`) | Implemented |
| Threshold calibration | Planned (Phase 14) |
| Policy enforcement on the final decision | Planned (Phase 9) |

---

## 2. What Was Built and Why

### 2.1 The problem
In Phase 7 one local AI call took 36 to 52 seconds on the CPU. Most events do not need it: a blocklisted URL is certain, and a well-known clean site is obviously fine. The router decides how much analysis each event deserves and spends model time only where the rules are not decisive.

### 2.2 The pipeline
```
event -> cheap modules -> fusion 1.1 -> baseline rules -> ROUTER
   rules decisive   -> final decision = baseline rules            (no AI call)
   rules not sure   -> [deep modules, if any exist, in parallel]
                    -> local AI, one call at a time -> final decision
                       (AI busy or failed -> baseline decision, flagged)
```

### 2.3 The routes (first match wins, in `routing.json`)

| Route | Condition | Path |
|---|---|---|
| `known_threat` | the rules fired `known_malicious` | rules |
| `strong_risk` | BLOCK or QUARANTINE, combined risk 0.9 or more, no conflicting benign signal | rules |
| `clearly_clean` | ALLOW, combined risk below 0.3, data uncertainty below 0.5 | rules |
| `needs_second_opinion` | everything else | AI |

Conditions use the same readable rule format as `rules.json` and are checked against the baseline decision and the fused object.

### 2.4 Modes
`adaptive` is the default. `baseline_only` never calls the AI. `ai_always` sends every event to the AI. Together they give Phase 14 the two reference points needed to measure the routed system: detection against cost. A mode can be chosen per request (`?mode=`) or in the file.

### 2.5 Protecting the CPU model
A single slot allows one AI call at a time. A second event waits up to 5 seconds (`ai_queue_timeout_seconds`) and then receives the baseline decision, marked `baseline_fallback` with the code `ai_busy`. The slot is released even when the AI call fails.

### 2.6 Deep stage and parallel runner
If the router wants an AI opinion and the baseline asks for more analysis, any registered module with cost other than `cheap` runs first, in parallel, and the event is fused and routed again (once). No deep module exists yet, so the stage is recorded as `none registered`. `run_modules(..., parallel=True)` runs modules in threads, keeps the requested order, and a crashing module does not stop the others. It is used only for the deep stage, because the four cheap modules finish in milliseconds.

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | Routing rules in a data file in the `rules.json` format | Auditable, editable, switchable for ablation |
| 2 | Skip the AI when the rules are decisive | A 3B model can downgrade a correct strong decision. In Phase 7 it answered REVIEW where the rules said QUARANTINE for a 2-day-old look-alike domain |
| 3 | Route on the rules' own output plus fusion scores | No new scoring system to explain or calibrate |
| 4 | Thresholds (0.9, 0.3, 0.5) are reasoned heuristics | Not tuned on the 16 sample events. Phase 14 measures them |
| 5 | Modes are part of the design | The research question needs `baseline_only` and `ai_always` as reference points |
| 6 | Fall back instead of queueing | A security pipeline should always answer. A flagged baseline decision beats a request that waits minutes |
| 7 | Parallel runner only for the deep stage | Cheap modules take milliseconds, so threads would cost more than they save |
| 8 | The router sits behind `/decide/adaptive`, which takes a fused object | The n8n workflow keeps running the modules and fusion; only the last node changes |
| 9 | Savings are reported as an estimate | Calls avoided multiplied by the mean AI latency; it is not a measurement of the whole system |

---

## 4. Files Changed

```
backend/app/
├── adaptive.py               (new: router, modes, AI slot, deep stage, statistics)
├── adaptive_test.py          (new: 40 checks)
├── runner.py                 (replaced: optional parallel mode, otherwise unchanged)
├── main.py                   (patched: 4 endpoints, version 0.8.0)
├── evaluate.py               (patched: --adaptive, --mode=)
└── data/
    └── routing.json          (new)
scripts/
├── patch_phase8.py           (new: applies the main.py and evaluate.py changes)
└── validate_phase8.sh        (new: 17 checks with n8n)
workflows/Phase8 - Adaptive.json
```
Not changed: the four modules, the Evidence schema, fusion, the baseline rules, the AI layer.

---

## 5. Validation

### 5.1 Results

| Check | Expected | Result |
|---|---|---|
| `./scripts/validate_phase8.sh` | 17 passed, 0 failed, 0 warnings | **17 passed, 0 failed, 0 warnings** |
| `adaptive_test` | 40 | 40 |
| `validate_phase1` / `validate_phase2` | 6 / 9 | 6 / 9 |
| `intel.selftest` / `validate_phase3b` / `validate_phase4` | 39 / 12 / 13 | 39 / 12 / 13 |
| `contract_test` / `fusion_test` | 21 / 47 | 21 / 47 |
| `validate_phase5` / `decision_test` / `validate_phase6` | 15 / 43 / 14 | 15 / 43 / 14 |
| `validate_phase6b` / `ai_test` | 16 / 39 | 16 / 39 |

### 5.2 What validate_phase8.sh checks
- **Rules path (no AI call):** blocklisted target (known_threat, BLOCK), strong evidence (strong_risk, QUARANTINE), clean target (clearly_clean, ALLOW); answers in under one second; the routed decision equals the baseline decision; no URL in any response.
- **AI path:** the middle event takes `needs_second_opinion`, the AI is called, and the decision is well formed with risk and action in agreement. Statistics read 4 events, 1 AI call, 3 avoided, rate 0.75.
- **Modes:** `baseline_only` never calls the AI; `ai_always` sends even the clean event to the AI; an unknown mode returns 422.
- **Housekeeping:** `/decide/adaptive` on a fused object gives the same route; a malformed fused object returns 422; statistics reset.
- **n8n:** the workflow returns the routed outcome (strong_risk, QUARANTINE, no AI call).
- **Unit tests** (40 checks): routing-file validation, every route, the conflict and uncertainty cases, all three modes, AI failure and busy handling, slot release, the deep stage, the full pipeline with a registered fake deep module, the parallel runner (three 0.3 s modules finish well under their sum, order and evidence ids kept, one crash does not stop the rest), statistics, and the routed evaluation over the 16 sample events.

---

## 6. Observed Behaviour (real model)

### 6.1 Cost of the AI path against the rules path

| Path | Time |
|---|---|
| Rules path (stages: cheap modules and baseline) | a few milliseconds |
| AI path, middle event, first validation run | 47.5 s |
| AI path, middle event, second validation run | 51.6 s |
| Mean AI call (two validation runs) | 51.4 s and 42.3 s |
| Mean AI call, routed evaluation | 28.2 s (933 tokens in, 89 out) |

AI latency varies by almost a factor of two between runs on this CPU, which is a reason to report it as a range.

### 6.2 Routed evaluation on the 16 sample events (`--static --adaptive`)

| | Result |
|---|---|
| Routes | `clearly_clean` 8, `strong_risk` 6, `known_threat` 1, `needs_second_opinion` 1 |
| AI called | 1 of 16 events (S02, the raw-IP link) |
| AI avoided | 15 of 16 (94 percent), about 423 s of estimated model time |
| Detection (QUARANTINE or BLOCK) | tp 7, fp 0, tn 8, fn 1: identical to the baseline |
| Missed | S02, which both the rules and the AI rated REVIEW |
| Mean time per event | 1.78 s (almost all of it the one AI call) |
| AI fallbacks | 0 |

Reading it: on this sample, routing removed 15 of 16 model calls without changing a single outcome. This is a synthetic 16-event smoke test, so it shows the pipeline works and that routing did not lose detection here. It does not show that the thresholds are right.

---

## 7. Problems Found During Validation

| Symptom | Cause | Fix |
|---|---|---|
| At the start of the session `validate_phase7.sh` reported Ollama unreachable (`timeout`) | Environment on the Windows side, not code. Everything not needing the model passed | Part 0 of the guide (check Ollama is running, the `OLLAMA_HOST` setting, the firewall rule). Phase 7 was re-validated before Phase 8 |
| `validate_phase8.sh` printed `warning: here-document ... delimited by end-of-file` and `EOFcat: command not found` after all checks passed | The script file on disk had stray text after its last line: the closing `EOF` of the paste had been glued to the next command | The file was truncated to its real last line, then replaced with a clean copy delivered as a download. Lesson: long scripts are safer copied as files than pasted into the terminal |

---

## 8. Limitations and Notes

- **The thresholds are heuristics.** 0.9 for strong risk and 0.3 for clean were reasoned, not fitted, and must not be tuned on the 16 sample events. Phase 14 will measure them with the three modes.
- **Skipping the AI has a price.** An event the rules call clean is never shown to the model, so a phishing link the cheap modules miss cannot be caught later by the AI. `ai_always` exists to measure this loss against the savings.
- **The router trusts the rules' output.** Errors in fusion weights or correlation values flow into routing.
- **The deep stage has never run a real deep module.** It is plumbing, proven with fake modules only. The parallel runner is proven with sleeping fake modules, not network-bound ones.
- **The saved-time figure is an estimate** (calls avoided times mean AI latency).
- **The AI-busy handling is simple:** one slot and a 5-second wait. It protects the CPU model but is not a real queue.
- **One sample set, one machine.** All timings are from an i5-9300H without a GPU.

---

## 9. Version Control

```bash
cd ~/ai-security-orchestrator
cp "/mnt/d/MSIS - Class Materials/Project/Phases Docs/phase-8-documentation.md" docs/
# README: add the Phase 8 row and keep the rest as planned
sed -i 's/^| 8-15 | Adaptive routing, policy, privacy, audit, AI security tests, evaluation | Planned |$/| 8 | Adaptive routing: rules decide when decisive, AI only when needed; modes, statistics | Implemented |\n| 9-15 | Policy, privacy, audit, AI security tests, evaluation, extras | Planned |/' README.md
grep -n "^| 8 \|^| 9-15" README.md
git add -A
git status --short
git commit -m "Phase 8: adaptive routing (rules decide when decisive, AI only when needed)"
git tag -a phase-8 -m "Phase 8 validated: adaptive routing"
git push origin main phase-8
```

---

## 10. What Comes Next

**Phase 9: policy engine.** Turn the final decision into an action under explicit policy: reversible actions first (alert, review, quarantine), a review route for low confidence, and the rule that the AI can recommend but not execute. The routed decision from this phase is its input.
