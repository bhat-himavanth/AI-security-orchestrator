# AI Security Orchestrator: Phase 4 Documentation

**Phase:** 4, Final Evidence Schema (version 1.0)
**Builds on:** Phase 3b (data-source layer)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Evidence schema 1.0 (signal, direction, provenance, evidence id, version fields) | Implemented once validation below passes |
| Signal catalog (32 signals) with enforcement | Implemented once validation passes |
| Data-minimization guard in the schema (no URLs, no long text in evidence) | Implemented (first guard, extended in Phase 10) |
| `event_id` input rule | Implemented |
| Module `version` and `cost` reported in every result | Implemented |
| Contract test (`app.contract_test`) | Implemented |
| Published contract: `GET /signals`, `GET /schema/evidence`, exported JSON files | Implemented |
| Evidence fusion, baseline decision, AI, policy | Planned (Phases 5 to 9) |

---

## 2. What Was Built and Why

Before this phase, evidence had a provisional format: findings were free text, "unknown" and "trusted" looked the same as "low risk" (all INFO), and nothing prevented a module from putting a raw URL into evidence. Fusion, the AI, the policy engine and the audit database all need a stable contract, so this phase freezes it as **Evidence schema 1.0**.

### New fields in every evidence item

| Field | Purpose |
|---|---|
| `schema_version` | Which format this is (`"1.0"`) |
| `evidence_id` | Unique per item (`EVT-001/typosquatting/1`), so explanations and the audit log can cite exact evidence |
| `signal` | Stable machine name from a central catalog, such as `brand.impersonation` |
| `direction` | `risk`, `benign`, `gap` or `neutral` |
| `sources` | Standard provenance: `{name, updated}` |

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | One signal catalog (`signals.py`); a module cannot report an unregistered finding | Names cannot drift. A typo becomes an isolated module error, not silent bad data |
| 2 | `direction` is part of the schema | Fusion must tell "popular domain" (benign), "age unknown" (gap) and "nothing found" (neutral) apart, although all are INFO |
| 3 | The schema rejects URLs and long text in evidence data and explanations | First data-minimization control: evidence may describe a URL (host, domain) but never carry one |
| 4 | Existing modules unchanged: `make_evidence(finding=...)` looks up the signal and direction | Additive change. Earlier validation scripts keep passing |
| 5 | Provenance is derived from fields modules already report (`provenance.py`) | No module edits. One uniform `sources` list |
| 6 | `event_id` restricted to `^[A-Za-z0-9._:-]{1,64}$` | It becomes part of evidence ids and audit keys |
| 7 | Modules report `version` and `cost` | Reproducible experiments and later cost-aware routing |
| 8 | `confidence` is defined as the module's certainty that the finding is correct about the target, not the probability the event is malicious | Avoids misreading. Values stay uncalibrated heuristics until Phase 14 |
| 9 | A contract test runs every module over varied input | Any future module change that breaks the contract is caught immediately |

---

## 4. Evidence Schema 1.0

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `evidence_id` | string | `<event_id>/<module>/<n>`, filled by the runner |
| `event_id` | string | The event this belongs to |
| `module` | string | Reporting module |
| `signal` | string | Stable id from the catalog |
| `finding` | string | Human-readable title (equal to the catalog title) |
| `direction` | enum | `risk`, `benign`, `gap`, `neutral` |
| `severity` | enum | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `confidence` | 0.0 to 1.0 | Certainty that the finding is correct about the target (uncalibrated) |
| `evidence` | object | Module-specific details. No URLs, no strings over 200 characters |
| `sources` | list | `{name, updated}` provenance |
| `explanation` | string | Under 300 characters, no URLs |

`ModuleResult` adds `schema_version`, `module`, `version`, `cost`, `status` (`ok` or `error`), `duration_ms`, `evidence` and `error`.

### Direction

| Direction | Meaning | Use in later phases |
|---|---|---|
| `risk` | Raises suspicion | Weighted by severity and confidence |
| `benign` | Lowers suspicion | Reported separately. Never overrides serious risk |
| `gap` | Information missing or unreliable | A reason to look deeper (Phase 8) |
| `neutral` | Checked, nothing to report | No weight |

### Rules the schema enforces
1. A signal must exist in the catalog, belong to the reporting module (or be shared), and carry its catalog direction.
2. Evidence data and explanation may not contain `://` or long text.
3. `confidence` is between 0 and 1, and `severity` is a known level.
4. `event_id` matches the allowed pattern.
5. A module that breaks a rule is reported as `status: error` for that module only. The others still run.

---

## 5. Signal Catalog (32 signals)

| Module | Signals (direction) |
|---|---|
| shared | `event.no_url` (gap), `host.not_a_domain` (neutral) |
| url_analyzer | `url.not_https`, `url.ip_host`, `url.userinfo`, `url.long`, `url.deep_subdomains`, `url.punycode`, `url.many_hyphens`, `url.shortener`, `url.odd_port`, `url.credential_words`, `url.credential_word`, `url.malformed` (all risk), `url.clean` (neutral) |
| domain_analyzer | `domain.suspicious_tld`, `domain.age_recent`, `domain.age_new`, `domain.age_young` (risk), `domain.age_established` (benign), `domain.age_unavailable` (gap) |
| typosquatting | `brand.impersonation` (risk), `brand.official_domain`, `brand.popular_domain` (benign), `brand.none_detected` (neutral) |
| reputation | `rep.malicious_domain`, `rep.malicious_url`, `rep.host_listed` (risk), `rep.known_safe`, `rep.popular` (benign), `rep.unknown`, `rep.feeds_stale` (gap) |

Two findings share a title across modules ("Popular domain"), so signals are looked up by module and title. To add a signal: add one line in `signals.py`, use its title in the module, then run the contract test.

---

## 6. Provenance Derivation (`provenance.py`)

`sources` is built from fields the modules already report in the evidence data:

| Field in evidence data | Resulting source |
|---|---|
| `sources` list (with `list_updated`) | One source per feed, with its update time |
| `source` string (spaces become underscores) | `event`, `rdap`, `local_blocklist`, `local_allowlist` |
| `brand_source: tranco` or a `rank` field | `tranco` with its update time |
| `brand_source: curated` or `protected` | `curated_brands` or `protected_brands` |
| `basis: computed from feeds` | `threat_feeds` |
| `basis: fallback list` | `heuristics` |

---

## 7. Folder Structure (new and changed files)

```
backend/app/
├── schemas.py                 (replaced: final schema)
├── signals.py                 (new: catalog)
├── provenance.py              (new)
├── runner.py                  (replaced: evidence ids, module version and cost)
├── contract_test.py           (new)
├── main.py                    (adds GET /signals, GET /schema/evidence; API version 0.4.0)
└── security_modules/
    └── base.py                (replaced: schema-1.0 make_evidence)
scripts/validate_phase4.sh
docs/evidence.schema.json      (exported JSON Schema)
docs/signal-catalog.json       (exported catalog)
```
There are 27 `.py` and `.json` files under `backend/` after this phase. The four security modules are unchanged.

---

## 8. Commands

```bash
docker compose restart api
docker compose exec api python -m app.contract_test
./scripts/validate_phase4.sh
curl -s localhost:8000/signals | jq 'length'          # 32
curl -s localhost:8000/schema/evidence | jq '.required'
curl -s localhost:8000/schema/evidence | jq . > docs/evidence.schema.json
curl -s localhost:8000/signals | jq . > docs/signal-catalog.json
```

### Expected evidence item
```json
{
  "schema_version": "1.0",
  "evidence_id": "EVT-2/typosquatting/1",
  "event_id": "EVT-2",
  "module": "typosquatting",
  "signal": "brand.impersonation",
  "finding": "Possible brand impersonation",
  "direction": "risk",
  "severity": "HIGH",
  "confidence": 0.95,
  "evidence": {
    "target": "micros0ft-login.xyz",
    "matched_word": "micros0ft",
    "reference": "microsoft.com",
    "similarity": 1.0,
    "technique": "character substitution",
    "brand_source": "curated",
    "brand_rank": null
  },
  "sources": [{"name": "curated_brands", "updated": null}],
  "explanation": "'micros0ft' closely resembles the brand 'microsoft' (character substitution)."
}
```

---

## 9. Validation

### 9.1 Contract test (`app.contract_test`, 21 checks)
Runs all four modules over 100 events (20 URLs, including malformed, IP, punycode, shortener, over-long and empty ones, each with five domain-age values) and verifies for every evidence item: schema version, catalog match, evidence id format and uniqueness, and absence of URLs. It then deliberately tries to break the schema (URL in data, nested URL, long text, URL in explanation, unknown signal, wrong module, contradicting direction, confidence above 1, unknown severity), checks the `event_id` rules, the catalog sanity rules, that an unregistered finding is refused, that a module reporting one is isolated as an error, and the JSON Schema export. It also prints an informational list of signals the test set did not trigger.

### 9.2 Live check (`validate_phase4.sh`, 13 checks)
JSON Schema and catalog published, every module reports version and cost, all four modules run on a real analysis, every item has schema version 1.0 and a catalog signal, evidence ids are unique and prefixed by the event id, directions and sources are valid, no URL appears anywhere in the response, the expected signals fire for the uncertain scenario, an unsafe `event_id` is rejected with 422, evidence arriving through n8n has the same schema, and the contract test passes.

### 9.3 Validation record (fill in from your run)

| Check | Expected | Result |
|---|---|---|
| `validate_phase1.sh` | `Passed: 6` | [x] |
| `validate_phase2.sh` | `Passed: 9` | [x] |
| `app.intel.selftest` | `Passed: 39   Failed: 0` | [x] |
| `validate_phase3b.sh` | `Passed: 12   Failed: 0` | [x] |
| `app.contract_test` | `Passed: 21   Failed: 0` | [x] |
| `validate_phase4.sh` | `Passed: 13   Failed: 0   Warnings: 0` | [x] |

**Pre-test note:** before this guide was written, the same files were tested outside Docker against a local copy of the API. The contract test passed 21 of 21, the live script passed 12 of 12 with one warning for the n8n webhook (not available in that environment), the Phase 3b self-test still passed 39 of 39, and the Phase 3 script passed 17 of 17 in a no-feed setup. Phase 4 counts as Implemented only after the record above is filled in from your Docker environment.

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Module `status: error` mentioning `signal catalog` | A finding text is not registered | Add it to `signals.py` (the title must match exactly) |
| `ValidationError ... may not hold URLs` | A module put a URL into evidence data or the explanation | Store the host or domain instead |
| Logs end with `ImportError` | A file is missing or half-pasted | Check the 27-file count and redo the missing file |
| 422 for events from n8n | `event_id` has spaces or special characters | Use letters, digits and `. _ : -`, up to 64 characters |
| `validate_phase4.sh` warns about n8n | Workflow unpublished | Publish it and rerun |
| Contract test fails | A rule was broken | Run it directly. The FAIL line names the rule |

---

## 11. Limitations

- Confidence is a heuristic, not a probability. Phase 14 will check how well it matches reality.
- Provenance is derived from existing fields. A new module using a new kind of source needs an entry in `provenance.py`.
- Schema 1.0 may grow with new optional fields. Removing or renaming a field would need version 2.0.
- The privacy rule is a first guard, not complete privacy. It blocks URLs and long text but does not detect personal data inside short strings. Phase 10 adds sensitive-field filtering and sanitized logs.
- Signals are a controlled vocabulary. New findings need a catalog entry, which is deliberate.

---

## 12. Version Control

```bash
git add <phase 4 files>
git commit -m "Phase 4: final evidence schema (signals, directions, provenance, contract test)"
git tag -a phase-4 -m "Phase 4 validated: evidence schema 1.0"
git push origin main phase-4
```

---

## 13. What Comes Next

**Phase 5: evidence fusion.** An n8n workflow calls each module separately and sends the four results to a `/fuse` endpoint, which returns one unified object: scores, features, conflicts, coverage and uncertainty.
