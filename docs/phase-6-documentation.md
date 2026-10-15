# AI Security Orchestrator: Phase 6 Documentation

**Phase:** 6, Baseline Decision Engine
**Builds on:** Phase 5 (evidence fusion)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Rule-based decision engine (`decision.py`) with rules in data (`rules.json`) | Implemented once validation below passes |
| `POST /decide/baseline` endpoint and a `baseline` decision inside `/analyze` | Implemented once validation passes |
| n8n workflow `Phase6 - Baseline` | Implemented once validation passes (built by hand in n8n) |
| Decision model shared with the future AI (`Decision`) | Implemented |
| Evaluation harness (`app.evaluate`): two operating points, `--static` mode, any decider | Implemented |
| Decision unit tests (`app.decision_test`) | Implemented |
| Synthetic 16-event sample file (harness test only) | Implemented |
| Real labeled evaluation dataset | Planned (Phase 14) |
| Local AI reasoning producing the same Decision shape | Planned (Phase 7) |
| Adaptive routing using `requires_more_analysis`, policy engine | Planned (Phases 8 and 9) |

---

## 2. What Was Built and Why

Fusion (Phase 5) produces one evidence object. Phase 6 adds the **baseline decision engine**: simple, readable rules that turn that object into a recommendation. It is the **rule-based arm of the research comparison**, so the local AI (Phase 7) must beat it to justify itself.

```
fused evidence -> ordered rules (first match wins) -> Decision
   risk, confidence, attack type, reason, requires_more_analysis, recommended_action
```

The decision has the **same shape the AI will produce**, so the two can be compared directly. It is a recommendation only: the policy engine (Phase 9) turns it into a final action.

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | Rules are data (`rules.json`), not code | Readable, citable in the report, and thresholds can be changed for experiments without touching Python |
| 2 | The baseline is deliberately simple. Thresholds are fixed before evaluation and not tuned on test data | A weak or over-tuned baseline would distort the comparison with the AI |
| 3 | The decision is a recommendation, not an action | The policy engine (Phase 9) decides the final action. Nothing here can block anything by itself |
| 4 | A broken rule file fails loudly | Unknown operators, a missing catch-all last rule, duplicate ids and invalid values are rejected instead of silently deciding wrongly |
| 5 | Unknown is not safe: too little information gives ALLOW with low confidence and a request for more analysis | This is the case the adaptive layer (Phase 8) exists for. The policy engine can treat it more strictly |
| 6 | Decision includes `rules_fired` and `supporting_evidence` (evidence ids) | Traceability for the audit database and for the AI comparison |
| 7 | The evaluation harness accepts any decider and reports two views of "positive" | The AI and the adaptive version plug in unchanged, and every approach is measured the same way |
| 8 | `--static` mode ignores downloaded feed data | Reproducible baseline numbers (the static baseline from Phase 3b) |
| 9 | The sample dataset is synthetic | It only proves the harness works. The real labeled dataset arrives in Phase 14 |

---

## 4. The Rules (`backend/app/data/rules.json`, first match wins)

| # | Rule id | Condition | Risk | Action | Attack type | Base confidence | More analysis |
|---|---|---|---|---|---|---|---|
| 1 | `known_malicious` | reputation is known_malicious | CRITICAL | BLOCK | KNOWN_THREAT | 0.99 (not reduced) | never |
| 2 | `host_serves_known_malware` | reputation is suspicious | HIGH | QUARANTINE | KNOWN_THREAT | 0.85 | if uncertain |
| 3 | `strong_evidence` | combined risk at least 0.85 | HIGH | QUARANTINE | PHISHING | 0.85 | if uncertain |
| 4 | `moderate_evidence` | combined risk at least 0.6 | MEDIUM | REVIEW | PHISHING | 0.65 | if uncertain |
| 5 | `weak_evidence` | combined risk at least 0.3 | LOW | ALERT | UNKNOWN | 0.5 | if uncertain |
| 6 | `insufficient_evidence` | data uncertainty at least 0.5 | LOW | ALLOW | UNKNOWN | 0.3 | always |
| 7 | `no_risk_found` | always matches | LOW | ALLOW | NONE | 0.9 | if uncertain |

- **Confidence** = base x (1 - 0.5 x data uncertainty), except rule 1.
- **"If uncertain"** means data uncertainty at least 0.25 (`escalation_uncertainty`).
- A condition is `"path": {"operator": value}`. Paths read the fused object (for example `scores.combined_risk`, `features.reputation`). Operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`. All conditions in a rule must hold. An empty `when` always matches.

---

## 5. The Decision Object

| Field | Meaning |
|---|---|
| `decision_version`, `decided_by` | Format version, and who decided (`baseline_rules` now, `local_ai` in Phase 7) |
| `event_id` | The event |
| `risk` | LOW, MEDIUM, HIGH or CRITICAL |
| `confidence` | 0 to 1 |
| `attack_type` | NONE, PHISHING, KNOWN_THREAT or UNKNOWN |
| `reason` | Short text from the rule, plus scores and the top three risk signals. Never a URL, at most 300 characters |
| `requires_more_analysis` | Whether more information would help |
| `recommended_action` | ALLOW, ALERT, REVIEW, QUARANTINE or BLOCK |
| `rules_fired` | The rule that decided |
| `supporting_evidence` | Up to five evidence ids, strongest risk evidence first |

---

## 6. The Evaluation Harness (`backend/app/evaluate.py`)

```bash
docker compose exec api python -m app.evaluate app/data/eval/sample_events.jsonl --static
```
Input is a JSONL file (lines starting with `#` are ignored). Each line has `event_id`, `url`, `label` (`phishing` or `benign`) and optionally `domain_age_days`. It reports, for two views of "positive" (QUARANTINE or BLOCK, and anything but ALLOW): true and false positives and negatives, accuracy, precision, recall, F1, false-positive rate and false-negative rate. It also reports action counts, the escalation rate, the mean time per event, and the ids of missed and falsely blocked events. `--json` prints machine-readable output and `--static` ignores downloaded feed data.

### Expected output on the synthetic sample (static mode)
```
Events: 16  (phishing: 8, benign: 8)
Actions: {'ALLOW': 8, 'BLOCK': 1, 'QUARANTINE': 6, 'REVIEW': 1}
Escalation rate (requires more analysis): 0.688   Mean time per event: 3.5 ms

positive means                      tp        fp        tn        fn  accuracy precision    recall        f1 false_pos false_neg
QUARANTINE or BLOCK                  7         0         8         1     0.938       1.0     0.875     0.933       0.0     0.125
anything but ALLOW                   8         0         8         0       1.0       1.0       1.0       1.0       0.0       0.0

Phishing not blocked: S02
Benign blocked:       none
```
The baseline misses S02, a bare-IP link: IP-based URLs score about 0.77, below the 0.85 quarantine threshold, so they go to REVIEW. This is a real and explainable limitation of rules. The sample is synthetic, so these numbers are not research results.

---

## 7. n8n Workflow (`Phase6 - Baseline`)

A duplicate of `Phase5 - Fusion` with a different webhook path and one extra node.

| Node (exact name) | Settings |
|---|---|
| `Webhook` | POST, path `security-event-baseline`, Respond: When Last Node Finishes, Response Data: First Entry JSON |
| `URL analyzer`, `Domain analyzer`, `Typosquatting`, `Reputation`, `Fuse` | Unchanged from Phase 5 |
| `Baseline decision` | HTTP Request: POST `http://api:8000/decide/baseline`, JSON body (expression): `{{ JSON.stringify($('Fuse').first().json) }}` |

The workflow returns the decision. The exported file is `workflows/Phase6*.json` and contains no credentials. As in Phase 5, n8n prints whole numbers without a decimal point, so the validation script compares values, not text.

---

## 8. Endpoints (API version 0.6.0)

| Endpoint | Purpose |
|---|---|
| `POST /analyze` | Runs all modules and returns `module_results`, `fused` and `baseline` |
| `POST /decide/baseline` | Takes a fused object (as returned by `/fuse`) and returns the decision. Returns 422 for a malformed object |

---

## 9. Folder Structure (new and changed files)

```
backend/app/
├── decision.py                   (new: Decision model, rule engine, decide_baseline)
├── evaluate.py                   (new: evaluation harness and CLI)
├── decision_test.py              (new: unit tests)
├── main.py                       (adds /decide/baseline and baseline in /analyze)
└── data/
    ├── rules.json                (new)
    └── eval/sample_events.jsonl  (new: synthetic 16-event sample)
scripts/validate_phase6.sh
workflows/Phase6 - Baseline.json  (exported n8n workflow)
```
There are 34 `.py` and `.json` files under `backend/` after this phase.

---

## 10. Commands

```bash
docker compose restart api
docker compose exec api python -m app.decision_test
./scripts/validate_phase6.sh
docker compose exec api python -m app.evaluate app/data/eval/sample_events.jsonl --static

curl -s -X POST localhost:8000/analyze -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-B","payload":{"url":"https://micros0ft-login.xyz","domain_age_days":2}}' | jq '.baseline'
```

### Scenario results

| Scenario | Action | Risk | Rule | More analysis |
|---|---|---|---|---|
| Uncertain: `micros0ft-login.xyz`, age 2 days | QUARANTINE | HIGH | `strong_evidence` | yes |
| Obviously bad: blocklisted domain | BLOCK | CRITICAL | `known_malicious` | no |
| Middle: new unknown company domain, age 3 days | REVIEW | MEDIUM | `moderate_evidence` | yes |
| Clean: `www.wikipedia.org`, age 8000 days | ALLOW | LOW | `no_risk_found` | no |

### Research switch
Rules apply instantly. For example, raising the `strong_evidence` threshold from 0.85 to 0.95 moves the uncertain scenario from QUARANTINE to REVIEW. Restore the original thresholds afterwards, because the unit tests expect them.

---

## 11. Validation

### 11.1 Unit tests (`app.decision_test`, 43 checks, independent of downloaded feed data)
The shipped rule file validates. Every rule produces the right decision, including known-malicious confidence not being reduced, strong evidence with and without uncertainty, review, alert, insufficient evidence, and no risk. Boundaries (0.85, 0.6, 0.3 and just below), first-match-wins and `rules_fired`. Supporting evidence order and limit, benign evidence never listed as support, the reason text, and determinism. The rule engine (dotted paths, operators, missing values) and rejection of an unknown operator, a missing catch-all, a duplicate id and an invalid action. A changed threshold changes the decision. The Decision model rules. Four real scenarios plus an event without a URL. The evaluation metrics (hand-made example, undefined rates, the sample file, named misses, and any decider).

### 11.2 Live check (`validate_phase6.sh`, 14 checks)
The decision fields, confidence range and absence of URLs, supporting evidence ids pointing to real evidence, four scenarios, `/decide/baseline` agreeing with `/analyze`, a malformed object rejected with 422, n8n returning the same decision, the evaluation counts on the sample (7 true positives, 0 false positives, 8 true negatives, 1 miss), and the unit tests.

### 11.3 Validation record (fill in from your run)

| Check | Expected | Result |
|---|---|---|
| `app.decision_test` | `Passed: 43   Failed: 0` | [x] |
| `validate_phase6.sh` (n8n workflow published) | `Passed: 14   Failed: 0   Warnings: 0` | [x] |
| `validate_phase1.sh` | `Passed: 6` | [x] |
| `validate_phase2.sh` | `Passed: 9` | [x] |
| `app.intel.selftest` | `Passed: 39   Failed: 0` | [x] |
| `validate_phase3b.sh` | `Passed: 12   Failed: 0` | [x] |
| `validate_phase4.sh` | `Passed: 13   Failed: 0   Warnings: 0` | [x] |
| `app.contract_test` | `Passed: 21   Failed: 0` | [x] |
| `app.fusion_test` | `Passed: 25   Failed: 0` | [x] |
| `validate_phase5.sh` | `Passed: 15   Failed: 0   Warnings: 0` | [x] |

**Pre-test note:** before this guide was written, the code was tested outside Docker against a local copy of the API. The decision unit tests passed 43 of 43, including when downloaded feed data was loaded. The live script passed 13 of 13 with one warning because the n8n workflow could not be tested there. The Phase 5, contract and Phase 3b checks still passed. The n8n workflow is first exercised in your environment. Phase 6 counts as Implemented only after the record above is filled in.

---

## 12. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `decision_test` fails after editing `rules.json` | A threshold or rule was changed | Restore the original values |
| Error: `last rule must have an empty 'when'` | The catch-all rule was removed or moved | The last rule must have `"when": {}` |
| Error: `unknown operator` | A typo in a condition | Use `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in` or `contains` |
| `rules.json` is not valid JSON | A missing comma or quote | `python3 -m json.tool backend/app/data/rules.json` shows the line |
| Evaluation says `No such file` | Wrong path | Use the path relative to the container: `app/data/eval/sample_events.jsonl` |
| Evaluation numbers differ from the document | `--static` was left out, so live feed data changed outcomes | Add `--static` |
| n8n returns `null` fields in test mode | `Fuse` is not connected to `Baseline decision`, or the test listener was already used | Connect the nodes and click Listen again |
| n8n `Baseline decision` returns 422 | The `Fuse` output did not arrive | Check the connection and the expression |

---

## 13. Limitations

- The baseline is deliberately simple. Its thresholds must not be tuned on test data.
- The sample is synthetic and tiny. It tests the harness and is not evidence of detection quality.
- The rules use one combined score, so they can miss attacks whose individual signals are moderate, such as an IP-only link.
- `requires_more_analysis` is not acted on until Phase 8.
- Allowing unknowns with low confidence is a policy choice that the policy engine (Phase 9) may tighten.
- Confidence is a heuristic: the rule's base value reduced by uncertainty. It is not a calibrated probability.
- Attack types are coarse: four values set by the rules.

---

## 14. Version Control

```bash
git add -A
git commit -m "Phase 6: baseline decision engine, evaluation harness and n8n workflow"
git tag -a phase-6 -m "Phase 6 validated: baseline decision engine"
git push origin main phase-6
```

---

## 15. What Comes Next

**Phase 7: local AI with Ollama.** A small quantized model receives the fused evidence (never raw content) and returns the same Decision shape, validated against the schema. The evaluation harness then compares it with this baseline.
]633;E;echo;43af00a8-20ff-4acd-8066-10bc69d968f5]633;C
## Observed output in the author's environment

Scenario B decision (live feed data; values can differ slightly from the examples above):

```json
{
  "decision_version": "1.0",
  "decided_by": "baseline_rules",
  "event_id": "EVT-B",
  "risk": "HIGH",
  "confidence": 0.66,
  "attack_type": "PHISHING",
  "reason": "Several strong risk signals agree. Combined risk 0.89, data uncertainty 0.44; top risk signals: brand.impersonation, domain.age_recent, url.credential_word.",
  "requires_more_analysis": true,
  "recommended_action": "QUARANTINE",
  "rules_fired": [
    "strong_evidence"
  ],
  "supporting_evidence": [
    "EVT-B/typosquatting/1",
    "EVT-B/domain_analyzer/1",
    "EVT-B/url_analyzer/1"
  ]
}
```

Evaluation on the synthetic sample (static mode):

```
Events: 16  (phishing: 8, benign: 8)
Actions: {'ALLOW': 8, 'BLOCK': 1, 'QUARANTINE': 6, 'REVIEW': 1}
Escalation rate (requires more analysis): 0.688   Mean time per event: 7.22 ms

positive means                      tp        fp        tn        fn  accuracy precision    recall        f1 false_pos false_neg
QUARANTINE or BLOCK                  7         0         8         1     0.938       1.0     0.875     0.933       0.0     0.125
anything but ALLOW                   8         0         8         0       1.0       1.0       1.0       1.0       0.0       0.0

Phishing not blocked: S02
Benign blocked:       none
```
