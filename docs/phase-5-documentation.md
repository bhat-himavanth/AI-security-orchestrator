# AI Security Orchestrator: Phase 5 Documentation

**Phase:** 5, Evidence Fusion
**Builds on:** Phase 4 (evidence schema 1.0)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Fusion engine (`fusion.py`) and settings (`fusion.json`) | Implemented once validation below passes |
| `POST /fuse` endpoint and `fused` object inside `/analyze` | Implemented once validation passes |
| n8n workflow `Phase5 - Fusion` orchestrating the four modules into `/fuse` | Implemented once validation passes (the workflow is built by hand in n8n) |
| Unified object: scores, features, signals, conflicts, coverage, uncertainty | Implemented |
| Switchable aggregation method (`noisy_or` or `max`) | Implemented |
| Fusion unit tests (`app.fusion_test`) | Implemented |
| Baseline rule-based decision | Planned (Phase 6) |
| Local AI reasoning, adaptive routing, policy engine | Planned (Phases 7 to 9) |

---

## 2. What Was Built and Why

The four modules each return their own evidence list. Fusion combines them into **one unified object** that the baseline rules (Phase 6), the AI (Phase 7) and the adaptive router (Phase 8) can all read. Fusion **normalizes and combines**. It does **not decide**.

```
n8n: Webhook -> URL analyzer -> Domain analyzer -> Typosquatting -> Reputation -> Fuse (/fuse) -> response
```

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | Fusion logic lives in Python. n8n only orchestrates | Testable and versioned. n8n calls each module and hands the results to `/fuse` |
| 2 | n8n calls each module separately | Lets Phase 8 later run only some modules and escalate to others |
| 3 | A simple chain in n8n, not parallel branches | The modules take milliseconds. A chain needs no Merge node |
| 4 | Aggregation method is switchable in `fusion.json` | Phase 14 can compare `noisy_or` and `max` with a one-word change |
| 5 | Benign evidence never subtracts from risk. Strong benign next to serious risk becomes a conflict | Hiding a malicious URL behind "popular site" would be dangerous |
| 6 | Risk and uncertainty are separate numbers | "Probably phishing but little data" and "clearly safe" need different next steps |
| 7 | Output is deterministic: sorted, no timings | The same inputs always give an identical object, so the n8n path and the direct path can be compared exactly |
| 8 | `/fuse` accepts only Phase 4-valid evidence from one event, with no duplicate modules | Validation at the boundary |
| 9 | New webhook path `security-event-fused` | The Phase 1 workflow and its scripts keep working |
| 10 | The fused object holds no URLs and no explanation text | Only signal ids and numbers move forward (data minimization) |

---

## 4. The Fused Object

| Field | Meaning |
|---|---|
| `fusion_version`, `schema_version`, `method` | Fusion version, evidence schema consumed, aggregation method |
| `event_id` | The event |
| `scores.combined_risk` | Noisy-OR (or max) across module scores, 0 to 1 |
| `scores.data_uncertainty` | Noisy-OR of uncertainty contributions, 0 to 1 |
| `features` | Flat named values: `url_risk`, `domain_risk`, `impersonation_risk`, `reputation_risk`, `combined_risk`, `reputation`, `domain_age_days`, `suspicious_tld`, `impersonated_brand`, `impersonation_technique`, `impersonation_similarity`, `threat_feeds_stale` |
| `max_severity` | Highest severity among all evidence |
| `risk_signals`, `benign_signals`, `gap_signals` | Distinct signal ids, strongest first |
| `conflicts` | `{benign, risk}` signal pairs |
| `coverage` | `expected` (all cheap modules), `ok`, `failed`, `missing` |
| `modules` | Per module: status, risk score, max severity, counts by direction |
| `evidence` | Compact references: evidence id, module, signal, finding, direction, severity, confidence |

---

## 5. How the Scores Work

- A risk item's value = `severity weight x confidence`. Weights (`fusion.json`): INFO 0, LOW 0.15, MEDIUM 0.35, HIGH 0.7, CRITICAL 0.95.
- A module's score combines its risk items with **noisy-OR**: `1 - (1-a)(1-b)...`. Combined risk applies the same rule across module scores. With method `max`, the largest value is kept instead.
- Example (`micros0ft-login.xyz`, domain age 2 days): url 0.075, domain 0.713, brand 0.665, giving combined `1 - (0.925)(0.287)(0.335) = 0.911`.
- **Uncertainty** combines contributions with noisy-OR:

| Source | Default contribution |
|---|---|
| Reputation unknown (`rep.unknown`) | 0.3 |
| Domain age unavailable | 0.2 |
| Threat feeds stale or missing | 0.2 |
| No URL in the event | 0.6 |
| Any other gap signal | 0.1 |
| Each failed module | 0.3 |
| Each missing cheap module | 0.3 |
| Each conflict (at most two count) | 0.2 |

- **Conflict:** a benign signal with confidence at least 0.7 next to a risk signal of severity HIGH or above.

All weights are initial heuristics, not measured values, and live in `backend/app/data/fusion.json`. Phase 14 will tune them.

---

## 6. The n8n Workflow (`Phase5 - Fusion`)

| Node (exact name) | Type | Settings |
|---|---|---|
| `Webhook` | Webhook | POST, path `security-event-fused`, Respond: When Last Node Finishes, Response Data: First Entry JSON |
| `URL analyzer` | HTTP Request | POST `http://api:8000/modules/url_analyzer/run`, JSON body (expression): `{{ JSON.stringify($('Webhook').first().json.body) }}` |
| `Domain analyzer` | HTTP Request | Same body, URL `.../modules/domain_analyzer/run` |
| `Typosquatting` | HTTP Request | Same body, URL `.../modules/typosquatting/run` |
| `Reputation` | HTTP Request | Same body, URL `.../modules/reputation/run` |
| `Fuse` | HTTP Request | POST `http://api:8000/fuse`, JSON body (expression): `{{ JSON.stringify({ event_id: $('Webhook').first().json.body.event_id, module_results: [ $('URL analyzer').first().json, $('Domain analyzer').first().json, $('Typosquatting').first().json, $('Reputation').first().json ] }) }}` |

The nodes are connected in a chain in the order listed. Node names must match exactly, because the `Fuse` expression refers to them. The workflow is exported to `workflows/Phase5*.json` (it contains no credentials).

---

## 7. Endpoints (API version 0.5.0)

| Endpoint | Purpose |
|---|---|
| `POST /analyze` | Runs all modules and now also returns `fused` |
| `POST /fuse` | Takes `{event_id, module_results}` and returns the fused object. Returns 422 for mismatched event ids, duplicate modules, or evidence that breaks the Phase 4 schema |

---

## 8. Folder Structure (new and changed files)

```
backend/app/
├── fusion.py                  (new: fusion engine, models, request validation)
├── fusion_test.py             (new: unit tests)
├── main.py                    (adds POST /fuse and fused in /analyze)
└── data/fusion.json           (new: weights, method, uncertainty, conflict rules)
scripts/validate_phase5.sh
workflows/Phase5 - Fusion.json (exported n8n workflow)
```
There are 30 `.py` and `.json` files under `backend/` after this phase.

---

## 9. Commands

```bash
docker compose restart api
docker compose exec api python -m app.fusion_test
./scripts/validate_phase5.sh

curl -s -X POST localhost:8000/analyze -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-B","payload":{"url":"https://micros0ft-login.xyz","domain_age_days":2}}' \
  | jq '.fused | {scores, features, risk_signals, benign_signals, gap_signals, conflicts, coverage}'

curl -s -X POST localhost:5678/webhook/security-event-fused -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-B","payload":{"url":"https://micros0ft-login.xyz","domain_age_days":2}}' | jq '.coverage'
```

### Expected output, uncertain scenario (fresh feeds)
```json
{
  "scores": {"combined_risk": 0.911, "data_uncertainty": 0.3},
  "features": {
    "url_risk": 0.075, "domain_risk": 0.713, "impersonation_risk": 0.665, "reputation_risk": 0.0,
    "combined_risk": 0.911, "reputation": "unknown", "domain_age_days": 2, "suspicious_tld": true,
    "impersonated_brand": "microsoft.com", "impersonation_technique": "character substitution",
    "impersonation_similarity": 1.0, "threat_feeds_stale": false
  },
  "risk_signals": ["brand.impersonation", "domain.age_recent", "domain.suspicious_tld", "url.credential_word"],
  "benign_signals": [],
  "gap_signals": ["rep.unknown"],
  "conflicts": []
}
```
With stale or missing threat feeds, `rep.feeds_stale` is also a gap and uncertainty rises (0.44 in my test environment).

### Scenario summary

| Scenario | Combined risk | Reputation | Note |
|---|---|---|---|
| Uncertain: `micros0ft-login.xyz`, age 2 days | 0.911 | unknown | Strong risk signals plus unknown reputation: the case Phase 8 will escalate |
| Obviously bad: blocklisted domain | 0.954 | known_malicious | CRITICAL severity |
| Middle: new unknown company domain, age 3 days | 0.689 | unknown | Real uncertainty |
| Clean: `www.wikipedia.org`, age 8000 days | 0.0 | known_safe | No risk signals |

### Research switch
Set `"method": "max"` in `fusion.json` (applies instantly) to compare aggregation methods. For the uncertain scenario, combined risk drops from 0.911 to 0.665. Restore `noisy_or` afterwards, because the unit tests expect it.

---

## 10. Validation

### 10.1 Unit tests (`app.fusion_test`, 25 checks)
Score math against the formula, named features, the `max` method, feature extraction for the uncertain scenario, signal ordering, uncertainty from an unknown reputation, coverage, four scenarios (blocklisted, uncertain middle, clean, no URL), missing and failed modules, conflict detection (strong versus weak benign evidence), order independence and repeatability, absence of URLs, evidence references, and request validation (valid request, other event, duplicate module, unsafe event id, schema-breaking evidence).

### 10.2 Live check (`validate_phase5.sh`, 15 checks)
The `fused` object in `/analyze`, its required parts, no URLs, scores within 0 to 1, four scenarios, `/fuse` giving exactly the same object as `/analyze` when fed the four module results separately, a missing module reported and counted, 422 for mismatched events and for schema-breaking evidence, the n8n workflow returning exactly the same fused object, all four modules covered through n8n, and the unit tests.

### 10.3 Validation record (fill in from your run)

| Check | Expected | Result |
|---|---|---|
| `app.fusion_test` | `Passed: 25   Failed: 0` | [x] |
| `validate_phase5.sh` (n8n workflow published) | `Passed: 15   Failed: 0   Warnings: 0` | [x] |
| `validate_phase1.sh` | `Passed: 6` | [x] |
| `validate_phase2.sh` | `Passed: 9` | [x] |
| `app.intel.selftest` | `Passed: 39   Failed: 0` | [x] |
| `validate_phase3b.sh` | `Passed: 12   Failed: 0` | [x] |
| `validate_phase4.sh` | `Passed: 13   Failed: 0   Warnings: 0` | [x] |
| `app.contract_test` | `Passed: 21   Failed: 0` | [x] |

**Pre-test note:** before this guide was written, the fusion code was tested outside Docker against a local copy of the API. The unit tests passed 25 of 25 and the live script passed 13 of 13 with one warning, because the n8n workflow could not be tested there. The Phase 4 checks and the Phase 3b self-test still passed on the new code. The n8n workflow itself is first exercised in your environment. Phase 5 counts as Implemented only after the record above is filled in.

---

## 11. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `fusion_test` fails after a change | `fusion.json` was edited (for example left on `max`) | Restore `"method": "noisy_or"` |
| n8n `Fuse` node returns 422 | A node name does not match, or a module node failed | Names must be `Webhook`, `URL analyzer`, `Domain analyzer`, `Typosquatting`, `Reputation` |
| n8n "Referenced node is unexecuted" | Nodes not connected in the chain | Reconnect in order |
| n8n `ECONNREFUSED` or `ENOTFOUND api` | A URL uses `localhost` | Use `http://api:8000/...` |
| n8n webhook returns 404 | Not published, or wrong path | Publish. Path must be `security-event-fused` |
| Script says n8n output differs from direct | A field differs | Compare with `jq -S` on both outputs and `diff` |
| n8n says JSON parameter is not valid | Expression mode or format | Use Body Content Type Raw with `application/json` and the same expression |

---

## 12. Limitations

- Noisy-OR assumes independent signals. Several signals here concern the same domain, so combined risk can overstate. It is a transparent baseline, and Phase 14 compares it with `max` and other methods.
- Weights and uncertainty values are initial heuristics, not measured values.
- Benign evidence does not reduce risk. A conflict only raises uncertainty.
- The n8n chain is sequential. If the API is down, the workflow fails as a whole. Module-level failures arrive as data (`status: error`) and are handled.
- Fusion does not decide. The baseline rules (Phase 6) and the AI (Phase 7) do.
- Only four cheap modules exist, so coverage logic is simple until deeper modules are added.

---

## 13. Version Control

```bash
git add -A
git commit -m "Phase 5: evidence fusion (fusion engine, /fuse endpoint, n8n workflow)"
git tag -a phase-5 -m "Phase 5 validated: evidence fusion"
git push origin main phase-5
```

---

## 14. What Comes Next

**Phase 6: baseline decision engine.** Simple, deterministic rules that read the fused object and produce a risk decision. This is the rule-based comparison point for the AI in Phase 7.
