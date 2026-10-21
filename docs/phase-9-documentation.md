# AI Security Orchestrator: Phase 9 Documentation

**Phase:** 9, Policy Engine (the rules and the AI recommend, the policy decides what may happen)
**Builds on:** Phase 6b (fusion 1.1), Phase 7 (local AI), Phase 8 (adaptive routing)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Policy rules in `data/policy.json`, applied in order, with a loader that rejects broken files | Implemented |
| Separation of `final_action` (what is decided) from `execution` (`automatic` or `pending_approval`) | Implemented |
| Four rules: AI cannot BLOCK alone, low-confidence disruptive goes to an analyst, unsure ALLOW becomes ALERT, degraded decision flagged | Implemented |
| Three modes: `advisory`, `semi_auto` (default), `auto` | Implemented |
| Circuit breaker: 20 automatic QUARANTINE or BLOCK actions per hour | Implemented |
| Endpoints `/policy/evaluate`, `/decide/governed`, `/analyze/governed`, `/policy`, `/policy/stats`, `/policy/stats/reset` | Implemented |
| `evaluate.py --governed` and `--policy=` (counts actions waiting for approval) | Implemented |
| n8n workflow `Phase9 - Governed` (webhook `security-event-governed`) | Implemented |
| Executing actions (no mail system connected) | Not in scope |
| Stored approval queue and audit trail | Planned (Phase 11) |
| Threshold calibration | Planned (Phase 14) |

---

## 2. What Was Built and Why

### 2.1 The problem
Until Phase 8 the system ended with a recommendation. Nothing decided whether a recommendation may happen on its own, and the two errors are not equal: a wrongly blocked message costs a person their email, a missed phishing link costs a breach. One of the deciders is also a small language model that can be wrong in a confident, well-formatted way.

### 2.2 Two separate answers
| Field | Meaning |
|---|---|
| `final_action` | what is decided: the recommendation, possibly limited or softened by a rule |
| `execution` | `automatic` (may run without a person) or `pending_approval` (waits in a queue) |

```
event -> modules -> fusion -> baseline rules -> router (Phase 8) -> recommendation
                                                                       |
                                                                 POLICY ENGINE
                                                                       |
                              final_action + execution + queue + reason
```

### 2.3 The rules (applied in order, each sees the result of the one before)

| Rule | When | Effect |
|---|---|---|
| `ai_cannot_block_alone` | action is BLOCK, unless the baseline rules found a known malicious target | becomes QUARANTINE, which can be released |
| `low_confidence_disruptive` | QUARANTINE or BLOCK with confidence below 0.5 | becomes REVIEW, analyst queue |
| `low_confidence_allow` | ALLOW with confidence below 0.5 | becomes ALERT |
| `degraded_decision` | the decision came from the baseline fallback because the AI was unavailable | note added, result marked `degraded` |

### 2.4 Modes

| Mode | Runs automatically | Waits for approval |
|---|---|---|
| `advisory` | ALLOW, ALERT, REVIEW | QUARANTINE, BLOCK |
| `semi_auto` (default) | ALLOW, ALERT, REVIEW, QUARANTINE, and BLOCK only when the rules are certain | BLOCK without certainty |
| `auto` | everything | nothing (the rules and the breaker still apply) |

"Certain" is data-driven (`certain_when` in the file): the baseline rules fired `known_malicious`. The AI's own confidence never counts as certainty.

### 2.5 Circuit breaker
After 20 automatic QUARANTINE or BLOCK actions inside one hour, further ones are still decided but wait for approval (rule id `circuit_breaker`). If a bad feed entry or a bad rule starts flagging everything, the damage is capped. Actions that already wait for approval do not use up the budget, and non-disruptive actions never count.

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | Policy rules are data, in the same condition format as `rules.json` and `routing.json` | Auditable and editable, with validation on load |
| 2 | The AI recommends and never executes | Untrusted component proposes, deterministic component disposes |
| 3 | Reversibility is explicit per action (BLOCK is not reversible, QUARANTINE is) | When evidence is not certain, prefer the action that can be undone |
| 4 | Certainty comes from the rules, not from the model's confidence | A model's confidence is a claim, not evidence. Phase 14 checks its calibration |
| 5 | Invariants are tested across 540 combinations, not only on examples | A policy that works on examples can still have holes |
| 6 | The policy sees decisions, never URLs | Same privacy boundary as the AI layer |
| 7 | Modes exist for rollout | `advisory` lets the policy be observed without it ever acting |
| 8 | The policy decides but does not enforce | No mail system is connected. Storing the queue belongs with the audit database |

---

## 4. Files Changed

```
backend/app/
├── policy.py                 (new: engine, modes, circuit breaker, statistics)
├── policy_test.py            (new: 68 checks)
├── main.py                   (patched: 6 endpoints, version 0.9.0)
├── evaluate.py               (patched: --governed, --policy=)
└── data/
    └── policy.json           (new)
scripts/
├── patch_phase9.py           (new)
└── validate_phase9.sh        (new: 23 checks with n8n)
workflows/Phase9 - Governed.json
```
Not changed: the modules, fusion, the baseline rules, the AI layer, the router.

---

## 5. Validation

### 5.1 Results

| Check | Expected | Result |
|---|---|---|
| `./scripts/validate_phase9.sh` | 23 passed, 0 failed, 0 warnings | **23 passed, 0 failed, 0 warnings** |
| `policy_test` | 68 | 68 |
| `validate_phase1` / `validate_phase2` | 6 / 9 | 6 / 9 |
| `intel.selftest` / `validate_phase3b` / `validate_phase4` | 39 / 12 / 13 | 39 / 12 (after feed refresh, see section 7) / 13 |
| `contract_test` / `fusion_test` | 21 / 47 | 21 / 47 |
| `validate_phase5` / `decision_test` / `validate_phase6` | 15 / 43 / 14 | 15 / 43 / 14 |
| `validate_phase6b` / `ai_test` / `adaptive_test` | 16 / 39 / 40 | 16 / 39 / 40 |

### 5.2 What validate_phase9.sh checks
- **Rules on crafted decisions (no model):** an AI BLOCK is limited to QUARANTINE and runs; a rule-certain BLOCK stays BLOCK and runs; a low-confidence QUARANTINE becomes REVIEW in the analyst queue; an unsure ALLOW becomes ALERT; a confident ALLOW passes silently; in advisory mode both QUARANTINE and a rule-certain BLOCK wait for approval.
- **Circuit breaker:** 20 automatic quarantines run, the 21st waits for approval; resetting the state clears the breaker.
- **Whole pipeline:** blocklisted target gives BLOCK automatic; strong evidence gives QUARANTINE automatic; clean gives ALLOW with nothing queued; the middle event (rules only) gives REVIEW in the analyst queue; the policy changes none of these recommendations; statistics read 4 evaluated, 0 changed, 0 waiting; advisory mode makes BLOCK and QUARANTINE wait; no URL in any response.
- **AI path:** the real model recommends, the policy checks it, and the result is consistent.
- **Housekeeping:** `/policy` lists rules, modes and breaker; an unknown policy mode and a malformed decision both return 422.
- **n8n:** the workflow returns the governed outcome (QUARANTINE, automatic).
- **Unit tests (68):** policy-file validation, every rule and boundary (confidence exactly 0.5 is not low), rule order, the mode matrix, the breaker with a controllable clock, seven invariants over 540 combinations, the governed pipeline with a fake model (including a model that asks for BLOCK on its own and a model that is down), and the governed evaluation over the 16 sample events.

### 5.3 Invariants proven by the unit tests

| # | Invariant |
|---|---|
| I1 | A final BLOCK always has rule-based certainty behind it |
| I2 | A confident rule-certain BLOCK always stays BLOCK |
| I3 | A final ALLOW is always a confident ALLOW |
| I4 | In advisory mode nothing disruptive runs without approval |
| I5 | A disruptive final action never comes from low confidence |
| I6 | Every reason is short and holds no URL |
| I7 | The same input always gives the same final action |

---

## 6. Observed Behaviour

| Event | Recommended | Final | Execution | Queue |
|---|---|---|---|---|
| Blocklisted target | BLOCK | BLOCK | automatic | none |
| Strong evidence (look-alike on a 2-day-old domain) | QUARANTINE | QUARANTINE | automatic | none |
| Clean target | ALLOW | ALLOW | automatic | none |
| Middle event (rules only) | REVIEW | REVIEW | automatic | analyst_review |
| Middle event (real model) | REVIEW | REVIEW | automatic | analyst_review |
| Crafted: AI asks BLOCK with no rule support | BLOCK | QUARANTINE | automatic | none |
| Strong evidence in advisory mode | QUARANTINE | QUARANTINE | pending_approval | approval |

On the four real events the policy changed nothing, which is the intended behaviour: it acts when something is risky or unsure. The only change shown came from the crafted AI BLOCK. In advisory mode the 16 sample events produce 7 actions waiting for a person (6 QUARANTINE and 1 BLOCK), a human-workload figure for Phase 14.

---

## 7. Problems Found During Validation

| Symptom | Cause | Fix |
|---|---|---|
| In the regression run `validate_phase3b.sh` showed 11 passed, 1 failed (`Tranco loaded and fresh`) | Not a code problem. The downloaded threat feeds were 194 hours old (last updated 13 October), so Tranco, URLhaus and OpenPhish were marked stale | `POST /intel/update`, wait a minute, rerun: 12 passed, 0 failed. The system kept working with stale feeds, and flags them as stale in the fused data |
| A wrong count in the guide's Part E2 (the statistics were taken from an earlier command) | The reset was missing before the loop | Found while testing the guide, corrected before delivery |

---

## 8. Limitations and Notes

- **It decides, it does not enforce.** "Automatic" means "may run without a person". No mail system is connected and the approval queue is only a name. Execution and a stored queue come with the audit database (Phase 11).
- **The thresholds are heuristics.** 0.5 for low confidence, 20 per hour for the breaker, and the choice of which actions run in which mode were reasoned, not fitted. They are in a data file for Phase 14 to measure. They were not tuned on the sample events.
- **Confidence is the decider's own claim.** For the rules it is a design value, for the AI it is uncalibrated.
- **"Certain" means the blocklist said so.** A bad blocklist entry produces a certain BLOCK that runs automatically in `semi_auto`. The breaker limits the damage but does not prevent the first mistakes.
- **The breaker lives in memory.** It resets when the API restarts and counts per process.
- **No business context.** The policy sees no recipient or asset criticality. A real deployment would add it.
- **Feed freshness matters for the whole pipeline.** The feeds go stale within days. A scheduled refresh is not set up yet.

---

## 9. Version Control

```bash
cd ~/ai-security-orchestrator
cp "/mnt/d/MSIS - Class Materials/Project/Phases Docs/phase-9-documentation.md" docs/
sed -i 's/^| 9-15 | Policy, privacy, audit, AI security tests, evaluation, extras | Planned |$/| 9 | Policy engine: AI cannot block alone, low-confidence to an analyst, modes, circuit breaker | Implemented |\n| 10-15 | Privacy, audit, AI security tests, evaluation, extras | Planned |/' README.md
grep -n "^| 9 \|^| 10-15" README.md
ls workflows | grep -i phase9
git add -A
git status --short
git commit -m "Phase 9: policy engine (AI cannot block alone, modes, circuit breaker)"
git tag -a phase-9 -m "Phase 9 validated: policy engine"
git push origin main phase-9
```

---

## 10. What Comes Next

**Phase 10: privacy.** Make the privacy boundary explicit and testable: what leaves each component, hashed or minimized exports, and tests that prove no raw URL or identifier crosses the boundary. The governed outcome from this phase is the object that gets exported.
