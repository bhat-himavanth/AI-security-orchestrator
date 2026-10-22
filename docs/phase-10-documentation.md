# AI Security Orchestrator: Phase 10 Documentation

**Phase:** 10, Privacy (what may leave each part of the system, and proof that nothing else does)
**Builds on:** Phases 5 to 9 (fusion, baseline rules, local AI, routing, policy)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Six privacy zones as data in `data/privacy.json` (ingest, modules, fusion, ai_view, decision, export), with a validating loader | Implemented |
| Pseudonymous export record (`PrivacyExport`): keyed hashes (HMAC-SHA256), age buckets, fixed vocabulary, no free text, `extra = forbid` | Implemented |
| Key management: `PRIVACY_KEY`, else a key file created once (mode 600), else a throwaway key; a broken key is an error | Implemented |
| Leak scanner: reports where, never what; checks URL parts, payload strings, event id, URL schemes, e-mails, IPv4, keys and URL-encoded text | Implemented |
| Fail-closed export: the record is scanned before it is returned | Implemented |
| Log redaction of URLs, e-mail addresses and IPv4 addresses, including tracebacks, for all loggers | Implemented |
| Endpoints `GET /privacy`, `POST /analyze/export`, `/privacy/scan`, `/privacy/ai-view`, `/privacy/redact`, `/privacy/stats/reset` | Implemented |
| `python -m app.privacy export` (file export plus an independent re-check of the written file) and `status` | Implemented |
| n8n hardening: `docker-compose.override.yml` (no execution data kept) and workflow `Phase10 - Private Export` (webhook `security-event-private`) | Implemented |
| Stored audit database that keeps only export records | Planned (Phase 11) |
| Formal privacy guarantees (k-anonymity, differential privacy) | Not in scope |

---

## 2. What Was Built and Why

### 2.1 The problem
Links from email can hold a person's address, a login token, a password in the web address, an internal host name. Until Phase 9 the system respected this by habit (the AI never saw the URL, evidence text could not hold a URL). Phase 10 makes the rules explicit, enforced in code and tested.

### 2.2 The zones
```
raw event -> modules -> fusion -> AI view -> decision / policy -> EXPORT (stored or shared)
(ingest)    (host and    (numbers,  (numbers    (event id, short    (keyed hashes, buckets,
            domain here)  event id)  only)       reasons)            fixed vocabulary)
```

| Zone | May hold | Must not hold | Checked by |
|---|---|---|---|
| `ingest` | the raw event | nothing, raw on purpose | not scannable |
| `modules` | module results with host and domain (the analyst needs them) | leaving the API towards anything but the caller | not scannable; n8n must not store it |
| `fusion` | scores, signal names, evidence ids | host, domain, URL | scan |
| `ai_view` | numbers, signal names, short ids `e1`, `e2` | event id, host, URL | scan, and the real prompt in tests |
| `decision` | decisions, route, policy outcome, short reasons | host, domain, URL | scan |
| `export` | keyed hashes, coarse buckets, fixed vocabulary | event id, host, domain, URL, free text | scan, record model, fail closed |

### 2.3 The export record
Keeps what is needed to count, compare and audit: `record_ref` (keyed hash of the event id), `target.ref` (keyed hash of the registered domain or IP), suffix, age bucket (`lt_7d`, `lt_30d`, `lt_365d`, `gte_365d`, `unknown`), userinfo yes or no, impersonated brand name, technique, scores, signal names, correlations, rules fired, route, recommended and final action, execution, queue, policy rules, day, key fingerprint, optional label. Not in it: the URL, host, subdomain, path, query, credentials, e-mail, subject, event id, free-text reasons.

### 2.4 Keys
A keyed hash is used instead of a plain hash because domains are guessable: with a plain SHA-256, a list of known domains can be hashed and matched. The key is read from `PRIVACY_KEY` (at least 32 characters) or from `backend/app/data/privacy.key` (created on first use, 64 hex characters, mode 600, git-ignored). If the disk is read-only a throwaway key is used and reported as `ephemeral`. A short or corrupted key is an error and never a silent new key, because that would break every earlier link.

### 2.5 Safety nets behind the record model
The record model is a whitelist (fixed vocabulary patterns, no extra fields). The scanner is the second net: a host such as `evil.example` fits a vocabulary pattern, but the scanner knows the event and catches it. The third is fail closed: if the scan finds anything the API returns 500 and no record.

### 2.6 Log redaction
Installed once at startup at the log-record level, so it covers uvicorn, FastAPI, our code and tracebacks. URLs become `[url]`, e-mail addresses `[email]`, IPv4 addresses `[ip]`. Format templates such as `%s://%s` are handled (the finished line is checked as well).

### 2.7 n8n
n8n keeps the payload and output of every run, including the URL. The override file sets `EXECUTIONS_DATA_SAVE_ON_SUCCESS=none`, `..._ON_ERROR=none`, `..._ON_PROGRESS=false`, `..._SAVE_MANUAL_EXECUTIONS=false`, `EXECUTIONS_DATA_PRUNE=true`, `EXECUTIONS_DATA_MAX_AGE=24`. The workflow `Phase10 - Private Export` is a webhook that calls `/analyze/export`, with the same "do not save" settings.

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | Keyed hash (HMAC-SHA256) instead of the plain hash of the paper-inspired idea | A plain hash of a guessable value can be reversed with a list. This is the one place the idea was changed on purpose |
| 2 | Hash the registered domain, not the full host | Subdomains of one campaign share a reference. A subdomain often carries a per-victim token |
| 3 | The export is a whitelist model, not a copy with fields removed | A blacklist leaks every new field by default |
| 4 | Scanner and fail closed behind the model | The patterns cannot know a value is a host, the scanner does |
| 5 | The scanner reports where, never what | Its output can be logged and shown |
| 6 | Positive controls in the tests and the validation | A scanner that finds nothing might be blind |
| 7 | A broken key is an error | A silent new key breaks linkage unnoticed |
| 8 | Zones are data | The documented rule and the enforced rule cannot drift apart |
| 9 | Redaction at the log-record factory | One place covers every logger and tracebacks |
| 10 | Day-level time, age buckets | Exact values help re-identification and add little to analysis |

---

## 4. Files Changed

```
backend/app/
├── privacy.py                (new: zones, keys, pseudonyms, export, scanner, redaction, CLI)
├── privacy_test.py           (new: 129 checks)
├── main.py                   (patched: 6 endpoints, log redaction, version 0.10.0)
└── data/
    └── privacy.json          (new)
scripts/
├── patch_phase10.py          (new)
└── validate_phase10.sh       (new: 30 checks with n8n)
workflows/Phase10 - Private Export.json
docker-compose.override.yml   (new: n8n keeps no execution data)
.gitignore                    (key file and exports folder)
```
Not changed: modules, fusion, baseline rules, router, AI layer, policy.

---

## 5. Validation

### 5.1 Results

| Check | Expected | Result |
|---|---|---|
| `./scripts/validate_phase10.sh` | 30 passed, 0 failed, 0 warnings | **30 passed, 0 failed, 0 warnings** |
| `privacy_test` | 129 | 129 |
| `validate_phase1` / `validate_phase2` | 6 / 9 | 6 / 9 |
| `intel.selftest` / `validate_phase3b` / `validate_phase4` | 39 / 12 / 13 | 39 / 12 / 13 |
| `contract_test` / `fusion_test` | 21 / 47 | 21 / 47 |
| `validate_phase5` / `decision_test` / `validate_phase6` | 15 / 43 / 14 | 15 / 43 / 14 |
| `validate_phase6b` / `ai_test` / `adaptive_test` / `policy_test` | 16 / 39 / 40 / 68 | 16 / 39 / 40 / 68 |

### 5.2 What validate_phase10.sh checks
- **Settings:** `/privacy` reports the profile, hash, key fingerprint, six zones and redaction; it never shows the key.
- **Export of a hostile link** (password, e-mail, token, port, subject, event id): keyed references, suffix, age bucket; none of the hostile values appears in the export (checked independently of the server's scanner); same event gives the same references; same domain gives the same domain reference with different event references; another domain differs; an IP target is hashed as an IP; an event without a link has an unknown target; a malformed event returns 422.
- **Zones:** positive control (the raw module results contain the host and the scanner finds it); the scanner's answer holds no leaked value; fusion and decisions are clean; the export is clean and holds no event id; the fused object would fail the export rule; the model's view is clean and holds no hostile value; unknown zone and raw zone return 422; statistics read 6 exports, 0 blocked, 6 scans.
- **Logs:** the redaction self-test returns `[url]` and `[ip]`; the line in the real API log is redacted; none of the hostile values is anywhere in the recent API log.
- **n8n:** the workflow returns the same references as the direct call with nothing hostile in it; n8n is set not to store execution data.
- **Files:** git ignores the key file and the exports folder; the file export of 16 events reports 0 leaks in the independent re-check.
- **Unit tests (129):** configuration validation, keys (env, file, mode 600, corruption, throwaway), pseudonyms (determinism, key and kind separation, not a plain hash, 2000 distinct), age bucket boundaries, the scanner (case, URL-encoding, keys, e-mail, IPv4, event-id token, cap, no values in findings), log redaction (messages, arguments, tracebacks, access-line shape, `%s://%s` templates), the record model (ten refusals), 63 pipeline runs (21 events x 3 modes) across fusion, decision, model view, real model prompt and export, fail-closed behaviour, and file export.

---

## 6. Observed Behaviour (your machine)

| Event | Result |
|---|---|
| Hostile link (`bob:s3cretpw@Micros0ft-login.xyz:8443/...`, 2-day-old domain) | Export: `dm_` reference, suffix `xyz`, age `lt_7d`, userinfo true, brand `microsoft`, technique `character_substitution`, combined risk 0.986, QUARANTINE, automatic. No hostile value in the export (0 matches) |
| Same event, raw `/analyze/governed` response | `mail-0042` 36 times and `micros0ft-login.xyz` 5 times: the modules zone, for the analyst |
| `shop.example-deals.xyz` and `WWW.EXAMPLE-DEALS.xyz:8080` | Same domain reference, different event references. `example-deals.top` has another reference |
| Raw module results scanned against the export rule | `clean: false`, kinds domain, event_id, host (24 findings, paths only) |
| Model view | clean, 12 features, first signal `e1` |
| Log self-test | `user opened [url] from [ip]` in the API log |
| 16 sample events exported | 16 records, 16 distinct targets, 0 leaks; 8 phishing (6 QUARANTINE, 1 BLOCK, 1 REVIEW), 8 benign (ALLOW) |

---

## 7. Problems Found

| Symptom | Cause | Fix |
|---|---|---|
| Docker Desktop's play button failed with `dial unix /var/run/docker.sock: no such file or directory` | The Compose app was started from the Docker Desktop UI instead of the WSL terminal. The engine itself was running | Started the project with `docker compose up -d` from `~/ai-security-orchestrator`; enable WSL integration for Ubuntu-24.04 if needed |
| (found while building) uvicorn's startup message became `%[url]` and logging errors appeared | The redaction treated the format template `%s://%s:%d` as a URL | The URL pattern ignores a scheme that follows `%`, and the finished line is checked after the arguments are redacted. A regression test was added |
| (found while building) `Uvicorn running on [url]]:8000` | The URL pattern stopped at `]` after the address was redacted | `]` and `)` are no longer excluded from the pattern |

---

## 8. Limitations and Notes

- **Pseudonymous, not anonymous.** The same domain always gives the same reference (that is what allows counting campaigns). Whoever holds the key can confirm a guessed domain, and a rare domain with a date and age bucket may be recognizable to someone who already knows it.
- **The scanner knows only what the event tells it:** this event's own values, URL schemes, e-mails and IPv4 addresses. A reworded or transformed value is not found. It is a safety net, the primary guard is the fixed vocabulary of the record model.
- **The analysis response still holds the host** for the analyst. n8n is covered by the hardening; any other caller that stores `/analyze/*` responses keeps the host.
- **Log redaction covers URLs, e-mails and IPv4 addresses**, not a bare domain written without a scheme and not free text. Container logs have no size limit by default.
- **Older n8n history** from earlier phases may hold URLs until pruned (24 hours) or deleted.
- **Event ids** are plain in the zones before the export. If an id identifies a person, use random ids in a real deployment.
- **The key sits on the same disk as the code**, git-ignored but not encrypted. Backup and automatic rotation are not built. Rotating means deleting the file and restarting the API; old and new exports can then no longer be linked.
- **No formal guarantee** (k-anonymity, differential privacy). These are engineering controls with tests, not a legal compliance statement.
- **The model path was tested with a fake model server** that records the exact messages; the real model receives messages built by the same code.

---

## 9. Version Control

```bash
cd ~/ai-security-orchestrator
cp "/mnt/d/MSIS - Class Materials/Project/Phases Docs/phase-10-documentation.md" docs/
sed -i 's/^| 10-15 | Privacy, audit, AI security tests, evaluation, extras | Planned |$/| 10 | Privacy: keyed-hash pseudonymous export, leak scanner, zones, log redaction | Implemented |\n| 11-15 | Audit, AI security tests, evaluation, extras | Planned |/' README.md
grep -n "^| 10 \|^| 11-15" README.md
ls workflows | grep -i phase10
git add -A
git add -f docker-compose.override.yml
git status --short
git commit -m "Phase 10: privacy (keyed-hash export, leak scanner, zones, log redaction)"
git tag -a phase-10 -m "Phase 10 validated: privacy"
git push origin main phase-10
```

---

## 10. What Comes Next

**Phase 11: audit database.** A hash-chained audit log that stores only the pseudonymous export records, the stored approval queue and action execution for the policy decisions, and a feedback and verdict cache.
