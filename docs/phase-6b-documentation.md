# AI Security Orchestrator: Phase 6b Documentation

**Phase:** 6b, Fusion Refinements (correlation rules, drop-one contributions, repeated-signal protection)
**Builds on:** Phase 5 (evidence fusion) and Phase 6 (baseline decision engine)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Correlation rules (`data/correlation.json`) with an optional per-signal `min_severity` | Implemented |
| Drop-one contribution per risk signal (`contributions`) | Implemented |
| Same signal reported twice by one module counts once | Implemented (protection for future modules) |
| Fusion version bumped to 1.1, with new fields `correlations`, `contributions` and `features.correlation_risk` | Implemented |
| Cross-module deduplication | **Not needed**, see section 3 |
| Baseline decision rules (`rules.json`) | Unchanged |
| n8n workflows | Unchanged |
| Calibration of the correlation values | Planned (Phase 14) |

Why 6b exists: the review of seven IEEE papers (SOAR, LLM orchestration, data fusion) suggested several refinements. The ones that change fusion output had to come before Phase 7, because the AI reads only fusion output. Changing fusion after the AI was built would have meant redoing its prompt, its view and its tests.

---

## 2. What Was Built and Why

### 2.1 Correlation rules
Noisy-OR combines signals but treats them as independent. Some combinations are stronger together than apart, for example a brand look-alike on a freshly registered domain. A correlation rule names such a combination and adds one extra risk term to the combined score.

A rule in `data/correlation.json`:
```json
{
  "id": "new_domain_impersonation",
  "require": [["brand.impersonation"], ["domain.age_recent", "domain.age_new"]],
  "min_severity": {"brand.impersonation": "HIGH"},
  "risk": 0.5,
  "why": "A brand look-alike on a freshly registered domain is a classic phishing setup."
}
```
- `require` is a list of groups. A rule fires when **every group has at least one** of its signals present.
- `min_severity` (optional) demands a minimum severity for a named signal. The two brand rules need a HIGH brand match, so a weak popularity-derived match does not trigger them.
- Only the **strongest fired rule** is added to the combined score, because overlapping rules describe the same situation.
- `"enabled": false` at the top of the file switches every rule off, so Phase 14 can measure their effect (ablation).

The four rules:

| Rule | Requires | Risk |
|---|---|---|
| `new_domain_impersonation` | brand look-alike (HIGH) and a recent or new domain | 0.5 |
| `impersonation_credential_lure` | brand look-alike (HIGH) and credential-related words in the link | 0.4 |
| `new_domain_credential_lure` | recent or new domain and credential-related words | 0.3 |
| `insecure_credential_lure` | not HTTPS and credential-related words | 0.3 |

### 2.2 Drop-one contributions
For each risk signal, fusion recomputes the combined risk without it and reports the difference (`delta`), strongest first. This gives every score an explanation in numbers ("without the brand look-alike, risk falls by 0.14"). It is the equivalent, for a rule-and-noisy-OR system, of the feature-importance explanations (SHAP) that the reviewed papers use for trained models. The deltas do not add up to the combined risk, because signals interact.

### 2.3 Repeated-signal protection
If one module reports the same signal twice, only the stronger value counts. No current module does this. The protection is for the deep modules planned in Phase 8.

### 2.4 Small robustness fix
Reading the brand details (`reference`, `technique`, `similarity`) now uses `.get()`, so a future module that omits a field cannot crash fusion.

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | Correlation rules live in a data file, not in code | Same approach as `rules.json`: readable, editable, and switchable for ablation |
| 2 | Only the strongest fired rule counts | Several rules can describe the same situation. Combining them all would count it repeatedly (three overlapping rules would push the uncertain scenario to about 0.98) |
| 3 | Rule values (0.3 to 0.5) are heuristics | They are not derived from literature or data. This is stated in the file itself and they are to be evaluated in Phase 14 |
| 4 | Correlation is applied to the combined score, not to module scores | Module scores keep their meaning (`url_risk`, `domain_risk`, and so on) |
| 5 | `min_severity` on the brand rules | Found during validation: a weak brand match (a common word that happens to be a ranked site, MEDIUM severity) was triggering rules written for a strong match |
| 6 | Contributions are computed by recomputing, not by approximation | Exact, deterministic, and cheap (a handful of signals per event) |
| 7 | New fields have empty defaults | Older code that builds a fused object without them (such as the Phase 6 test stubs) keeps working |
| 8 | Rules were not tuned on the 16 sample events | Tuning on a 16-event smoke set would be fitting to the test. S02 is 0.008 below the QUARANTINE threshold and was left alone |
| 9 | Cross-module deduplication was dropped | Each signal is bound to one module in the catalog, and the signals shared by several modules (`event.no_url`, `host.not_a_domain`) are gap or neutral, never risk. Two modules therefore cannot double count risk. A unit test proves the catalog property |

---

## 4. Files Changed

```
backend/app/
├── fusion.py                 (rewritten: version 1.1)
├── fusion_test.py            (extended: 25 to 47 checks)
└── data/
    └── correlation.json      (new)
scripts/
├── validate_phase5.sh        (version check now expects "1.1")
└── validate_phase6b.sh       (new)
```
Not changed: the four modules, the Evidence schema, the baseline rules, the decision engine, the n8n workflows, `main.py`.

---

## 5. How the Score Is Computed Now

1. Each module's risk signals are combined by noisy-OR into a module score (a repeated signal counts once).
2. Correlation rules are checked against the risk signals present. The strongest fired rule gives `correlation_risk`.
3. Combined risk = noisy-OR of all module scores and `correlation_risk`.
4. For each risk signal, the whole computation is repeated without it to get its contribution.

Example (`micros0ft-login.xyz`, domain age 2 days):

| | Value |
|---|---|
| Module-only combined risk (Phase 5) | 0.911 |
| Rules fired | `new_domain_impersonation` (0.5), `impersonation_credential_lure` (0.4), `new_domain_credential_lure` (0.3) |
| `correlation_risk` (strongest only) | 0.5 |
| Combined risk now | about 0.956 (about 0.94 with live feeds, where `.xyz` is not flagged) |
| Top contributors | `brand.impersonation` (0.141), `domain.age_recent` (0.102), then smaller ones |
| Baseline decision | QUARANTINE by `strong_evidence`, unchanged |

---

## 6. Effect on the 16 Sample Events

| | Before | After |
|---|---|---|
| Decisions that changed | | **0** |
| S01, S06 (micros0ft) | 0.911 | 0.956 |
| S03, S05, S08 | 0.926 | 0.963 |
| S07 | 0.893 | 0.925 |
| S02 (raw IP, `/login/verify`, no HTTPS) | 0.774 | 0.842 (still REVIEW, threshold is 0.85) |
| Benign events | unchanged | unchanged |
| QUARANTINE or BLOCK recall | 0.875 | 0.875 |

These 16 events are a synthetic smoke test, not a dataset. They show that nothing regressed. They do not show that the correlation values are right.

---

## 7. Validation

### 7.1 Results

| Check | Expected | Result |
|---|---|---|
| `./scripts/validate_phase6b.sh` | 16 passed, 0 failed, 0 warnings | 16 passed (recorded) |
| `docker compose exec -T api python -m app.fusion_test` | 47 passed | [ ] confirm and tick |
| `./scripts/validate_phase5.sh` | 15 passed | [ ] confirm and tick |
| `./scripts/validate_phase6.sh` | 14 passed | [ ] confirm and tick |
| `decision_test` / `contract_test` | 43 / 21 passed | [ ] confirm and tick |

### 7.2 What validate_phase6b.sh checks
- The new fields: version 1.1, three rules fire for the uncertain event, `correlation_risk` is 0.5, the brand look-alike is the strongest contributor, every risk signal has a non-negative contribution, no URL in the object.
- Other scenarios: the blocklisted domain stays very high and is driven by the blocklist, the new unknown domain is lifted but stays in the middle, the clean domain has no rules and no contributions.
- Decisions did not change: QUARANTINE, BLOCK, REVIEW and ALLOW for the four scenarios, with the same rules firing.
- `/fuse` called with separately run module results gives exactly the `/analyze` result, and n8n returns the same fused object (compared by value, because n8n prints `1.0` as `1`).
- The fusion unit tests.

### 7.3 What the unit tests add (25 to 47)
Correlation: rules fire together, only the strongest counts, one signal alone does not fire a rule, a clean event fires nothing, `enabled: false` restores the module-only score, a weak brand match does not trigger the brand rules, a strong one does. Rule-file validation: unknown signal, benign signal, empty group, risk of 0 or less, duplicate id, `min_severity` for a signal the rule does not use, unknown severity name. Contributions: complete, ordered, never negative, a lone signal explains the whole score, the brand look-alike leads. Repeated signals: counted once at the stronger value, both evidence items still listed, and shared signals can never be risk signals.

---

## 8. Problems Found During Validation

| Symptom | Cause | Fix |
|---|---|---|
| `n8n returns exactly the same fused object` failed | n8n runs JavaScript and prints `1.0` as `1`, so the text differs while the values are identical | The check compares JSON values (`jq -n --argjson a ... '$a == $b'`) |
| `Blocklisted domain: ... no correlation needed` failed on the live setup | With the live Tranco list loaded, a weak popularity-derived brand match plus credential words fired a brand rule. The check wrongly assumed no rule could fire | The check now asserts only what matters (risk at least 0.9, driven by the blocklist). The underlying flaw was fixed with `min_severity` on the brand rules |

---

## 9. Limitations and Notes

- The correlation values are heuristics. Nothing in the reviewed papers supports specific numbers, and the 16 sample events cannot validate them. Phase 14 will measure them with the `enabled` switch and a labeled dataset.
- Noisy-OR still assumes independence between modules. Correlation rules correct the most obvious interactions but not all of them.
- Only the strongest rule counts. A case where two different rules each describe a separate piece of evidence is therefore under-counted.
- Contributions explain the score, not the truth. A high contribution means the signal drives the score, not that the signal is correct.
- `min_severity` applies per signal, not per rule group. Rules that need it for other signals can use the same field.

---

## 10. Version Control

```bash
cd ~/ai-security-orchestrator
cp "/mnt/d/MSIS - Class Materials/Project/Phases Docs/phase-6b-documentation.md" docs/
git add -A
git commit -m "Phase 6b: correlation rules, drop-one contributions, repeated-signal protection"
git tag -a phase-6b -m "Phase 6b validated: fusion refinements"
git push origin main phase-6b
```
The README status table gets a row for 6b after the Phase 6 row.

---

## 11. What Comes Next

**Phase 7: local AI decision layer (Ollama).** The model's view of the fused object now includes the fired correlation ids and the top contributing signals, and the prompt version moves to `decision-v2`. Everything else in Phase 7 (fixed vocabulary, schema-forced JSON, guards, fallback to the baseline) is as designed.
