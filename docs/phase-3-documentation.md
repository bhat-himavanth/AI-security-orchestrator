# AI Security Orchestrator: Phase 3 Documentation

**Phase:** 3, Initial Security Checks (static-list baseline)
**Builds on:** Phase 2 (security module framework)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| `url_analyzer`: URL structure checks | Implemented |
| `domain_analyzer`: suspicious TLD, domain age from event data | Implemented |
| `typosquatting`: brand look-alike detection against a local brand list | Implemented (static 17-brand list) |
| `reputation`: known malicious / known safe / unknown from local lists | Implemented (small demo lists) |
| Live domain-age lookup via RDAP | **Experimental**: code written, off by default, not covered by validation |
| Shared helpers (`utils.py`, `make_evidence`, `no_target`) | Implemented |
| Real threat-intelligence feeds, popularity ranking, Public Suffix List | Planned (Phase 3b) |
| DNS, TLS, ASN, redirect, HTML/content analysis | Planned |
| Final evidence schema | Planned (Phase 4) |

**Important:** this phase is deliberately a **static-list baseline**. Its lists are hardcoded and small. It is kept as the comparison point for the dynamic, data-source-driven version planned in Phase 3b.

---

## 2. What Was Built and Why

### 2.1 What
The four placeholder modules from Phase 2 now perform real checks and return structured Evidence.

### 2.2 Why
These are the "cheap security checks" at the front of the architecture. They run in milliseconds, need no AI, and produce the evidence that later phases will fuse and reason over. Resolving most events here is what makes the system cost-aware.

### 2.3 Where it fits
```
event -> n8n -> FastAPI -> [url | domain | typosquatting | reputation] -> structured Evidence
```

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | One Evidence item per triggered rule, plus one INFO item if nothing triggers | Fusion can see which signals fired, not just a total |
| 2 | Confidence values are fixed heuristics, not calibrated probabilities | Honest starting point. Phase 14 will measure and tune them |
| 3 | Evidence stores host or domain, never the full URL | URLs can carry tokens or personal data (privacy requirement) |
| 4 | Brand and reputation lists live in `app/data/*.json`, read on every call | Edits apply instantly without a restart. Lists are data, not code |
| 5 | Domain age comes from the event (`domain_age_days`) by default | Deterministic tests and dataset-based evaluation. Live lookup is optional |
| 6 | Python standard library only | No new packages, Dockerfile and requirements unchanged |
| 7 | Missing or unparseable URL returns an INFO item, not an error | One bad event must not break the pipeline |
| 8 | Unknown reputation is INFO with confidence 0.5, never "safe" | Unknown must lead to escalation in Phase 8, not to allowing |

---

## 4. Event Format

```json
{
  "event_id": "EVT-001",
  "event_type": "email",
  "payload": {
    "url": "https://micros0ft-login.xyz",
    "domain_age_days": 2
  }
}
```
- `url` is read by all four modules. If absent, each returns "No usable URL in event".
- `domain_age_days` is optional and used only by `domain_analyzer`.

---

## 5. Folder Structure (new and changed files)

```
backend/app/
├── data/
│   ├── brands.json                  (new)
│   └── reputation.json              (new)
└── security_modules/
    ├── base.py                      (replaced: adds make_evidence, no_target)
    ├── utils.py                     (new: URL parsing, data loading)
    ├── url_analyzer/__init__.py     (real logic)
    ├── domain_analyzer/__init__.py  (real logic)
    ├── domain_analyzer/rdap.py      (new, Experimental)
    ├── typosquatting/__init__.py    (real logic)
    └── reputation/__init__.py       (real logic)
scripts/
└── validate_phase3.sh
```
`registry.py`, `runner.py`, `schemas.py` and `main.py` are unchanged. There are 15 `.py` and `.json` files under `backend/` in total.

---

## 6. Component Explanations

### 6.1 `base.py`
- `make_evidence(event, finding=..., severity=..., confidence=..., data=..., explanation=...)` builds a correctly shaped Evidence in one call.
- `no_target(event, reason)` is the standard INFO answer when there is no usable URL.
- The Phase 2 `not_implemented` placeholder was removed.

### 6.2 `utils.py`
- `parse_url(url)` returns a `ParsedUrl` (scheme, host, port, path and query, has_userinfo, is_ip, registered_domain, tld), or `None` if the URL cannot be parsed.
- The **registered domain** is the purchasable part (`evil.xyz` from `login.evil.xyz`). A small table of two-part suffixes (`co.uk`, `co.in`, and so on) handles country domains.
- `load_data(filename)` reads a JSON file from `app/data/` on every call.

### 6.3 `url_analyzer` rules

| Finding | Severity | Confidence |
|---|---|---|
| Connection is not HTTPS | MEDIUM | 0.6 |
| Host is an IP address | HIGH | 0.9 |
| URL contains an @ sign | HIGH | 0.85 |
| Unusually long URL (over 75 characters) | MEDIUM | 0.6 |
| Many subdomain levels (more than 3 dots) | MEDIUM | 0.6 |
| Punycode domain | MEDIUM | 0.7 |
| Many hyphens in host (3 or more, ignoring `xn--`) | LOW | 0.5 |
| URL shortener | MEDIUM | 0.6 |
| Non-standard port | LOW | 0.5 |
| Several credential-related words (2 or more) | MEDIUM | 0.65 |
| Credential-related word (exactly 1) | LOW | 0.5 |
| Malformed URL | MEDIUM | 0.7 |
| No suspicious URL characteristics | INFO | 0.7 |

### 6.4 `domain_analyzer` rules

| Finding | Severity | Confidence |
|---|---|---|
| Suspicious top-level domain (20 listed TLDs) | MEDIUM | 0.6 |
| Recently registered domain (7 days or less) | HIGH | 0.91 |
| Newly registered domain (8 to 30 days) | MEDIUM | 0.75 |
| Young domain (31 to 90 days) | LOW | 0.5 |
| Established domain (over 90 days) | INFO | 0.8 |
| Domain age unavailable | INFO | 0.0 |
| No domain to analyze (IP host) | INFO | 0.0 |

Age source order: `domain_age_days` in the event, then a live RDAP lookup only if `ENABLE_RDAP_LOOKUP=true`, otherwise "unavailable".

### 6.5 `typosquatting` algorithm
1. If the registered domain is an official domain of a listed brand (`login.microsoft.com`), return "Trusted brand domain" (INFO).
2. Otherwise collect candidate words from every label of the host except the TLD, split on hyphens, ignoring words shorter than 4 characters. This catches tricks such as `microsoft.com.evil.xyz`.
3. Normalize each word: `0→o, 1→l, 3→e, 4→a, 5→s, 7→t`, `rn→m`, `vv→w`.
4. Compare each word with each brand using `difflib.SequenceMatcher`, and keep the best match.
5. Similarity 0.9 or more is HIGH, 0.8 to 0.9 is MEDIUM, below 0.8 is "No brand impersonation detected". Confidence is the similarity, capped at 0.95.
6. The `technique` field records how: *brand name in unrelated domain*, *character substitution*, or *similar spelling*.

Example for `micros0ft-login.xyz`: matched word `micros0ft`, reference `microsoft.com`, similarity 1.0, technique character substitution, HIGH, confidence 0.95.

### 6.6 `reputation` logic
Blocklist first, then allowlist, otherwise unknown. Matching covers the exact host, the registered domain, and any subdomain of a listed entry.

| Result | Severity | Confidence |
|---|---|---|
| Known malicious domain | CRITICAL | 0.99 |
| Known safe domain | INFO | 0.9 |
| Domain reputation unknown | INFO | 0.5 |

### 6.7 Data files
- `brands.json`: 17 brands, each with a list of official domains (the first is the reference).
- `reputation.json`: two fake `.test` demo entries in `known_malicious` (`.test` is a reserved TLD that cannot be a real site) and seven entries in `known_safe`.

---

## 7. How to Run

```bash
cd ~/ai-security-orchestrator
docker compose up -d

# single module
curl -s -X POST http://localhost:8000/modules/typosquatting/run \
  -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-2","payload":{"url":"https://micros0ft-login.xyz"}}' | jq '.evidence[0]'

# all modules (Scenario B, uncertain event)
curl -s -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-B","payload":{"url":"https://micros0ft-login.xyz","domain_age_days":2}}' \
  | jq -c '.module_results[] | {module, status, findings: [.evidence[] | [.finding, .severity, .confidence]]}'
```

### Expected output, Scenario B (uncertain)
```
{"module":"url_analyzer","status":"ok","findings":[["Credential-related word","LOW",0.5]]}
{"module":"domain_analyzer","status":"ok","findings":[["Suspicious top-level domain","MEDIUM",0.6],["Recently registered domain","HIGH",0.91]]}
{"module":"typosquatting","status":"ok","findings":[["Possible brand impersonation","HIGH",0.95]]}
{"module":"reputation","status":"ok","findings":[["Domain reputation unknown","INFO",0.5]]}
```
Strong signals from two modules and an unknown reputation: the pattern Phase 8 will use to escalate.

### Expected output, Scenario A (obviously bad)
For `https://login.malicious-example.test/verify`, `reputation` returns `["Known malicious domain","CRITICAL"]`, a blocklist hit that needs no deeper analysis.

---

## 8. Validation

`scripts/validate_phase3.sh` runs 17 checks.

| Group | Checks |
|---|---|
| url_analyzer (5) | IP-based URL is HIGH; clean URL raises nothing above INFO; `@` trick is HIGH; malformed URL flagged; event without a URL handled |
| domain_analyzer (3) | 2-day-old `.xyz` domain gives HIGH age plus suspicious TLD; old `.com` raises nothing above INFO; missing age reported as unavailable |
| typosquatting (5) | `micros0ft-login.xyz` imitates `microsoft.com` (character substitution, HIGH); `microsoft.com.evil.xyz` is HIGH; `goggle.com` is MEDIUM; `login.microsoft.com` is trusted; `wikipedia.org` shows no impersonation |
| reputation (3) | Blocklisted domain is CRITICAL; allowlisted domain is known safe; unlisted domain is unknown |
| pipeline (1) | `/analyze` returns 4 modules with status ok and at least 2 HIGH findings |

### Validation record (fill in from your run)

| Check | Expected | Result |
|---|---|---|
| `./scripts/validate_phase3.sh` | `Passed: 17   Failed: 0` | [ ] |
| `./scripts/validate_phase2.sh` | `Passed: 9` (regression) | [ ] |
| `./scripts/validate_phase1.sh` | `Passed: 6` (regression, n8n workflow Published) | [ ] |
| Scenario B through the n8n webhook | same four modules as in section 7 | [ ] |

**Pre-test note:** before this guide was written, the same files and the same 17 checks were run against a local copy of the API outside Docker and passed 17 of 17. Phase 3 counts as Implemented only after the run in your Docker environment passes, which is what the table above records.

---

## 9. Experimental Feature: Live Domain-Age Lookup (RDAP)

- Off by default. Enable it by creating `docker-compose.override.yml` with `ENABLE_RDAP_LOOKUP=true` under `services.api.environment`, then `docker compose up -d`.
- It sends **only the domain name** to `rdap.org`, never the URL or any content, with a 3-second timeout and in-memory caching of successes.
- If the network blocks it, the result is "Domain age unavailable" and nothing breaks.
- Not covered by validation. Remove the override file before running the validation scripts. The override file is git-ignored.

---

## 10. Known Limitations

- The brand list holds 17 brands. Unlisted brands are not protected by name.
- Official-domain lists are incomplete, so a legitimate country-specific brand domain not in the list can be flagged.
- Look-alike detection covers digit swaps, `rn`/`vv` and spelling closeness, but not other-alphabet homoglyphs (punycode is only flagged).
- Words glued inside longer words (such as `microsoftonline-login.xyz`) can be missed. This is the cost of avoiding false alarms on names such as `applebees.com`.
- The suspicious-TLD list and keyword list are heuristics. Many `.xyz` sites are legitimate, so these are weak signals that fusion must weigh.
- The reputation lists are a demo sample, not real threat intelligence.
- Only one `payload.url` is analyzed per event.
- Confidence values are uncalibrated.

---

## 11. Design Discussion: Hardcoded Lists and Unknown Threats

### 11.1 The concern
Hardcoded lists only recognize what was entered manually. For a research system that must handle unknown brands, new domains and unseen campaigns, they are a prototype, not the production mechanism.

### 11.2 Decision
Keep this phase as a **static-list baseline** (tag `phase-3`) and add a data-source-driven version in **Phase 3b** (tag `phase-3b`). The baseline then serves as a before-and-after comparison in the research evaluation.

### 11.3 Candidate data sources (checked 2026-10-06)

| Replaces | Source | Notes |
|---|---|---|
| Known-malicious list | URLhaus (abuse.ch) | Free, but an Auth-Key header has been required since 30 June 2025 |
| Known-malicious list | OpenPhish Community feed | Free, updated about every 12 hours, **non-commercial use only** |
| Known-malicious list (backup) | Phishing.Database (GitHub) | Open source, but its repository history resets daily and users have reported stale lists |
| Known-safe list and brand reference | Tranco top-N ranking | Research-oriented, versioned and archived, available through an API and a Python package. Popularity does not prove safety |
| `TWO_PART_SUFFIXES` | Mozilla Public Suffix List | Through a library |
| Suspicious TLDs | Computed from feed data against a popularity baseline | Proposal |
| Domain age | RDAP | Already written (Experimental) |
| PhishTank | Not used | New user registration has been closed since 2020 and was still closed as of June 2026 |

### 11.4 How unknown cases are handled

| Unknown situation | Mechanism | Status |
|---|---|---|
| New domain, no reputation | Generic signals (age, TLD, hyphens, punycode, subdomain depth, credential words) | Implemented |
| Deeper generic signals | DNS, TLS, ASN, entropy, redirect chain | Planned |
| Unknown brand | Dynamic brand list from popularity data, plus the organization's own domains and vendors as a protected list | Planned (Phase 3b) |
| Unseen campaign | Unknown never means safe. Low confidence triggers escalation | Planned (Phase 8) |
| Still uncertain | Isolated page fetch and HTML inspection (login form, password field, form target, redirects) | Planned |
| Unfamiliar signal combinations | Local AI evidence correlation | Planned (Phase 7) |

### 11.5 Principles for future phases
1. Download open datasets into local storage and query them locally, so no URL leaves the machine at check time.
2. Record the source and list date in each evidence item.
3. Flag stale data instead of silently trusting it.
4. Keep heuristics and thresholds in editable configuration, to be learned from labeled data in Phase 14.
5. Per-request lookups to third parties (for example VirusTotal) are optional and policy-controlled, because they conflict with the local-only privacy goal.
6. Avoid evaluation leakage: test data must not come from the same feed used by the reputation module. Use a brand-level and time-based split, and include an unseen-brand test.

---

## 12. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Module shows `status: error` with `FileNotFoundError` | A file in `backend/app/data/` is missing | Recreate it and run `ls backend/app/data` |
| `JSONDecodeError` | Typo in a JSON file | `python3 -m json.tool backend/app/data/brands.json` shows the line |
| `ImportError` or `ModuleNotFoundError` in the logs | A file is missing or half-pasted | List the 15 files and redo the missing one |
| Output still says "not implemented" | API did not reload | `docker compose restart api` |
| "Missing age is reported as unavailable" fails | `docker-compose.override.yml` left in place | `rm docker-compose.override.yml && docker compose up -d` |
| Phase 1 script fails at n8n | Workflow unpublished or API crashed | `docker compose logs --tail 30 api`, then check Published in n8n |

---

## 13. Version Control

```bash
git add -A
git commit -m "Phase 3: URL, domain, typosquatting and reputation checks (static-list baseline)"
git tag -a phase-3 -m "Phase 3 validated: real security checks with static lists"
git push
git push origin phase-3

# documentation as a follow-up commit
git add docs
git commit -m "Add Phase 3 documentation"
git push
```

---

## 14. What Comes Next

**Phase 3b: data-source layer.** A sources configuration, an updater that downloads Tranco, URLhaus, OpenPhish and the Public Suffix List into local storage, modules that query the local copy and record the source and date in evidence, a protected-organization list, and a computed suspicious-TLD list. After that, **Phase 4** finalizes the evidence schema.
