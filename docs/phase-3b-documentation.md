# AI Security Orchestrator: Phase 3b Documentation

**Phase:** 3b, Data-Source Layer (replacing hardcoded lists with open datasets)
**Builds on:** Phase 3 (static-list baseline, tag `phase-3`)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Config-driven data sources (`sources.json`), local SQLite store, atomic updater | Implemented once validation below passes |
| Public Suffix List for registered-domain detection | Implemented once validation passes |
| Tranco popularity ranking: popular-domain check and brand list from the top 1000 | Implemented once validation passes |
| Protected-organization list (`protected.json`) | Implemented once validation passes |
| URLhaus and OpenPhish feeds in `reputation` (exact URL and host matching) | Implemented once a real download succeeds (F4 below). Verified only against local mock feeds before that |
| TLD risk computed from feed data, with fallback list | Implemented |
| Heuristics (words, shorteners, thresholds) moved to `heuristics.json` | Implemented |
| Stale-data warnings and provenance (source and date) in evidence | Implemented |
| Static baseline switch (`INTEL_ENABLED=false`) | Implemented |
| Intel endpoints (`GET /intel/status`, `POST /intel/update`) | Implemented |
| DNS, TLS, ASN, redirect and content analysis | Planned |
| Final evidence schema, fusion, AI, policy | Planned (Phase 4 onward) |

---

## 2. What Was Built and Why

Phase 3 used small hardcoded lists (17 brands, two demo blocklist entries, a 13-entry suffix table). That recognizes only what was typed in. Phase 3b downloads open datasets into local storage and queries them locally, so no URL leaves the machine at check time. Phase 3 stays available as the **static baseline** for the research comparison.

### What moved from code to data

| Before (Phase 3) | Now (Phase 3b) |
|---|---|
| `known_malicious` JSON list | URLhaus and OpenPhish feeds, with a local JSON as override |
| `known_safe` JSON list | Tranco ranking (reported as "popular", never "safe"), local JSON as override |
| 17 hand-picked brands | Curated JSON + protected organizations + brands derived from the Tranco top 1000 |
| 13-entry suffix table | Mozilla Public Suffix List |
| Suspicious TLD list | Computed from data (fallback list when no feed data) |
| Words, shorteners, thresholds in code | `heuristics.json` |

---

## 3. Data Sources (verified against their own documentation, 2026-10-07)

| Source | Used for | Access | Notes |
|---|---|---|---|
| Tranco | Popularity, brand list | `https://tranco-list.eu/top-1m.csv.zip` (permanent URL, zip of `rank,domain`), list id at `.../top-1m-id` | Updated daily by 0:00 UTC. The combined lists carry different licences (one non-commercial), so credit Tranco |
| URLhaus (abuse.ch) | Malware URLs | Free Auth-Key placed inside the download URL (`.../v2/files/exports/<KEY>/recent.csv`) | Dumps refresh every 5 minutes, so do not fetch more often. Covers malware only. Its policy excludes phishing. Column layout could not be confirmed, so the parser finds the URL column by content |
| OpenPhish community feed | Phishing URLs | `https://openphish.com/feed.txt`, plain URLs, one per line, no token | Refreshed about every 12 hours. Check its terms before any non-academic use |
| Public Suffix List | Registered domain | `https://publicsuffix.org/list/public_suffix_list.dat` | Library `publicsuffixlist` bundles a copy as fallback |
| PhishTank | Not used | | New registration closed |

---

## 4. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | SQLite (standard library), not in-memory sets | 100k domains load in about 2 seconds and a lookup is near-instant |
| 2 | Atomic updates: build `intel.db.new`, then replace | A failed or partial download never damages existing data |
| 3 | Each source succeeds or fails on its own | One unreachable feed does not block the others |
| 4 | Exact-URL matches rank above host matches, and host matches are ignored for popular domains | A bad page on a big site must not blacklist the whole site |
| 5 | Brands derived only from popularity are capped at MEDIUM for plain name matches | Generic words (`weather` in `weather-station.org`) are weak proof. Curated and protected brands, and digit-swap tricks, stay HIGH |
| 6 | Popular domains are never treated as imitations | Attackers cannot quickly enter the ranking (manipulation-resistant list) |
| 7 | Every feed result carries its source and list date; stale or missing feeds add a warning item | "Unknown" is less reliable when the data is old |
| 8 | `INTEL_ENABLED=false` runs on JSON files only | Reproduces the static baseline for the Phase 14 comparison |
| 9 | The Auth-Key lives only in `.env`, passed to the container, redacted from errors and never logged | The key sits inside a download URL, so it must never be printed |
| 10 | Tranco list id is stored with the data | Pins the exact ranking version for reproducible evaluation |

---

## 5. Folder Structure (new and changed files)

```
.env                                (git-ignored, holds ABUSECH_AUTH_KEY)
.env.example                        (committed template)
backend/requirements.txt            (adds publicsuffixlist)
docker-compose.yml                  (passes ABUSECH_AUTH_KEY to the api container)
backend/app/
├── main.py                         (adds /intel/status and /intel/update)
├── data/
│   ├── sources.json                (new)
│   ├── heuristics.json             (new)
│   ├── protected.json              (new)
│   ├── brands.json, reputation.json  (kept, now overrides/curated)
│   └── feeds/                      (generated, git-ignored: intel.db, public_suffix_list.dat)
├── intel/
│   ├── __init__.py
│   ├── paths.py                    (locations, INTEL_ENABLED, sources file)
│   ├── store.py                    (SQLite schema and queries, feed freshness)
│   ├── update.py                   (downloader and loaders)
│   ├── samples.py                  (helper for the live validation script)
│   └── selftest.py                 (offline self-test with a mock feed server)
└── security_modules/
    ├── utils.py                    (Public Suffix List, normalized URLs)
    ├── url_analyzer/__init__.py    (thresholds from heuristics.json)
    ├── domain_analyzer/__init__.py (computed TLD risk)
    ├── typosquatting/__init__.py   (dynamic brand table)
    └── reputation/__init__.py      (feeds, overrides, popularity, staleness)
scripts/
└── validate_phase3b.sh
```
There are 24 `.py` and `.json` files under `backend/` in total.

---

## 6. Component Explanations

### 6.1 Update flow (`intel/update.py`)
1. Take an exclusive lock so two updates cannot run at once.
2. Copy the current database to `intel.db.new` (or start empty).
3. For each enabled source: build the URL (substituting the Auth-Key if needed), download (120 s timeout, 200 MB limit), parse with the loader for its type (`ranking`, `url_list`, `public_suffix_list`), store, record time, record count and note, then commit.
4. A skipped (no key) or failed source is rolled back on its own. The error message never contains the key.
5. Recompute TLD risk, then atomically replace `intel.db`.

### 6.2 Database tables (`intel/store.py`)
`meta` (per-source time, count, note), `popular` (domain, rank, label), `bad_urls` (normalized URL, source), `bad_hosts` (host, source), `tld_stats` (TLD, bad host count, lift, flagged).

### 6.3 TLD risk
For each TLD in the malicious feeds: `lift = share in malicious hosts / share in the popularity list` (with add-one smoothing). A TLD is flagged when it has at least 15 malicious hosts and a lift of at least 3.0 (both in `heuristics.json`). With no feed data, the fallback list in `heuristics.json` is used and the evidence says `basis: fallback list`.

### 6.4 Reputation decision order (first match wins)

| # | Condition | Finding | Severity |
|---|---|---|---|
| 1 | Domain in local blocklist | Known malicious domain | CRITICAL |
| 2 | Exact URL in a feed | Known malicious URL | CRITICAL |
| 3 | Domain in local allowlist | Known safe domain | INFO |
| 4 | Host in a feed and not popular | Host serves known malicious URLs | HIGH |
| 5 | Domain in the Tranco ranking | Popular domain | INFO |
| 6 | None of the above | Domain reputation unknown | INFO |

A stale or missing threat feed adds "Threat feed data stale or missing" (INFO, confidence 0.0).

### 6.5 Typosquatting with dynamic brands
- **Brand table:** protected organizations, then curated `brands.json`, then the Tranco top 1000 (lowercase letters only, at least 5 characters). Earlier sources win on a name clash.
- **Order of checks:** official or ranked-brand domain gives "Trusted brand domain"; other popular domain gives "Popular domain"; otherwise find the best match among candidate words from the host.
- **Matching:** exact word, digit-swap normalization, or fuzzy similarity (brand at least 6 characters, similarity at least 0.8, HIGH from 0.9). Fuzzy matching uses fast pre-filters, so a check takes about 5 ms with 1000 brands.
- **Evidence** adds `brand_source` (`protected`, `curated`, `tranco`) and `brand_rank`.

### 6.6 URL parsing (`utils.py`)
The registered domain now comes from the Public Suffix List (a downloaded copy if present, otherwise the bundled one), so `user.github.io` is its own tenant and `example.co.uk` is handled. A normalized URL (lowercase scheme and host, fragment removed, empty path becomes `/`) is used for exact feed matching.

### 6.7 Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /intel/status` | Per-feed freshness, record count, note, stale flag, TLD risk summary, last update result |
| `POST /intel/update` | Starts an update in the background (callable from an n8n Schedule Trigger) |

---

## 7. Commands

```bash
docker compose up -d --build                      # rebuild after the dependency change
docker compose exec api python -m app.intel.selftest   # offline logic test
docker compose exec api python -m app.intel.update     # download real data
curl -s localhost:8000/intel/status | jq '{feeds, tld_risk}'
./scripts/validate_phase3b.sh                          # live check
```

Static baseline mode: create `docker-compose.override.yml` with `INTEL_ENABLED=false` under `services.api.environment`, run `docker compose up -d`, then `./scripts/validate_phase3.sh` (expect 17/17). Remove the override file afterwards.

---

## 8. Validation

### 8.1 Offline self-test (`app.intel.selftest`, 39 checks)
Starts a local mock web server with fixture feeds, runs the real updater against it, then checks: loading of all four sources, list-id note, TLD risk computation, Public Suffix List handling (`co.uk`, `github.io`), reputation order (exact URL, host, popular host, overrides, unknown), typosquatting (curated brand, brand found only in the ranking, MEDIUM cap, protected organization, trusted and popular domains), computed TLD risk, failure handling (wrong key fails cleanly and never leaks, old data survives, missing key is skipped), staleness warning, and static baseline mode.

### 8.2 Live check (`validate_phase3b.sh`, 12 checks with all feeds loaded)
Data sources loaded and fresh (4 checks plus TLD risk), a real feed URL is flagged CRITICAL, a popular site is not flagged, curated look-alike is HIGH, official domain is trusted, a brand found only in the ranking is caught, and `/analyze` runs all four modules. `WARN` lines (a source not loaded) are allowed and are not failures.

### 8.3 Validation record (fill in from your run)

| Check | Expected | Result |
|---|---|---|
| `validate_phase1.sh` (before any download) | `Passed: 6` | [x] |
| `validate_phase2.sh` (before any download) | `Passed: 9` | [x] |
| `validate_phase3.sh` (before any download, static behavior) | `Passed: 17` | [x] |
| `app.intel.selftest` | `Passed: 39   Failed: 0` | [x] |
| `app.intel.update`: public_suffix_list, tranco, openphish | `ok` | [ ] |
| `app.intel.update`: urlhaus | `ok`, or `skipped` if no key was set | [ ] |
| `validate_phase3b.sh` | `Passed: 12   Failed: 0` (warnings allowed) | [x] |

**Pre-test note:** before this guide was written, the same files were tested outside Docker against a local mock of the feeds. The self-test passed 39 of 39, the live script passed 12 of 12 against the mock data, the Phase 2 module checks passed, and a benchmark showed 100,000 domains loading in about 2 seconds with a typosquatting check taking about 5 ms. The real downloads from Tranco, URLhaus, OpenPhish and the Public Suffix List were **not** exercised until your run. Phase 3b counts as Implemented only after the record above is filled in from your Docker environment.

---

## 9. Setup Notes

- **abuse.ch Auth-Key:** free, from `https://auth.abuse.ch/`. Stored in `.env` (git-ignored) as `ABUSECH_AUTH_KEY=...`. Compose passes it into the `api` container. If the container reports the key is not set, check `.env`, then run `docker compose up -d`.
- **Scheduling:** an n8n workflow with a Schedule Trigger (daily) and an HTTP Request node (`POST http://api:8000/intel/update`) keeps the data fresh. Do not poll more often than every few hours.
- **Reset downloaded data:** `sudo rm -rf backend/app/data/feeds`, then restart the API and run the updater. (`sudo` is needed because the container creates those files.)

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: publicsuffixlist` | Image not rebuilt | `docker compose up -d --build` |
| Source `failed: network error` | Container cannot reach the internet or DNS is blocked | Change network or DNS and rerun the update |
| URLhaus `failed: HTTP 401` or `403` | Wrong or expired key | Regenerate the key, update `.env`, run `docker compose up -d` |
| URLhaus `skipped: ABUSECH_AUTH_KEY is not set` | `.env` missing or container not recreated | Fix `.env`, run `docker compose up -d` |
| Feed shows `stale: true` | Older than its `max_age_hours` | Run the update or schedule it |
| `update: already running` | Another update in progress | Wait and retry |
| `git status` shows `backend/app/data/feeds/` | Missing `.gitignore` entry | Add `backend/app/data/feeds/` to `.gitignore` |

---

## 11. Limitations and Terms

- No feed knows tomorrow's attack. Reputation covers known attacks, while typosquatting, domain age and the AI layer must cover new ones.
- Popularity is not safety. Popular domains are reported as INFO only.
- Brands derived from the ranking can produce false positives on generic words. The MEDIUM cap limits this, and Phase 14 will measure it.
- **Evaluation leakage:** test data must not come from OpenPhish or URLhaus, or reputation will look perfect for the wrong reason. Use a different source or a time-based and brand-level split, including an unseen-brand test.
- URLhaus covers malware, not phishing. OpenPhish is the phishing source and is a small free feed.
- Terms: URLhaus is free under fair use (commercial use may need a paid plan), OpenPhish's community feed is for non-commercial use, and Tranco asks for attribution.
- Confidence values remain uncalibrated heuristics.
- The URLhaus CSV column layout was not confirmed, so the parser finds the URL by content, which is robust to layout changes.

---

## 12. Version Control

```bash
git add -A
git commit -m "Phase 3b: data-source layer (Tranco, URLhaus, OpenPhish, Public Suffix List)"
git tag -a phase-3b -m "Phase 3b validated: open data sources replace hardcoded lists"
git push
git push origin phase-3b
```
`.env` and `backend/app/data/feeds/` are git-ignored. `.env.example` is committed.

---

## 13. What Comes Next

**Phase 4: final evidence schema.** Standardize the Evidence format now that real modules exist (including provenance fields such as source and list date), so that Phase 5 fusion can combine module results into one object.
