# AI Security Orchestrator: Phase 11 Documentation

**Phase:** 11, Audit database (what was decided, who approved it, what was done, and proof that nobody changed the record)
**Builds on:** Phases 9 and 10 (policy engine, pseudonymous export)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| SQLite audit database (WAL), configuration in `data/audit.json` with a validating loader | Implemented |
| Append-only, hash-chained `audit_log` (SHA-256 over previous hash, sequence, time, kind, subject, payload) with triggers that refuse UPDATE and DELETE | Implemented |
| Anchors in a separate per-database file (`audit.db.anchors.jsonl`) and `verify` = chain + anchors + working tables checked against the log | Implemented |
| Working tables: `records`, `approvals`, `actions`, `verdicts` (cache), `feedback` | Implemented |
| Approval queues `approval` (approve/reject) and `analyst_review` (phishing/benign), 72 h expiry | Implemented |
| Actions ALERT, QUARANTINE, BLOCK: planned / executed / failed / released; BLOCK not reversible; retry; release | Implemented |
| Pluggable executor: `simulated` (default) and `webhook` (URL never logged; failures recorded) | Implemented |
| History cache in `annotate` mode (seen before, repeat count, last decision, analyst verdict); it never changes a decision | Implemented |
| Payload guard (no URL, e-mail, IPv4, long strings), note redaction, analyst names as slugs | Implemented |
| Token (`X-Audit-Token`) for all state-changing endpoints; token file created at API start, mode 600 | Implemented |
| 16 endpoints, `python -m app.audit status \| verify \| anchor \| queue \| demo` | Implemented |
| n8n workflow `Phase11 - Audited` (webhook `security-event-audited`) | Implemented |
| Real mail-system executor, retention policy, user accounts | Not in scope |
| Tests of attacks on the system (injection, cache and feedback poisoning) | Planned (Phase 12) |

---

## 2. What Was Built and Why

### 2.1 The problem
Until Phase 10 the system decided and forgot. Phase 9 could mark an action `pending_approval`, but nothing kept the waiting item, recorded who decided, or showed afterwards what had been done. Phase 11 adds that memory and makes it trustworthy.

### 2.2 Flow
```
event -> modules -> fusion -> rules -> router -> (AI) -> policy -> EXPORT (Phase 10) -> AUDIT DATABASE
POST /analyze/audited                                              audit_log, records, approvals,
                                                                   actions, verdicts, feedback
```
Only the pseudonymous export record and references to it are stored. The URL, host, event id and e-mail never enter the database.

### 2.3 The log and the chain
Each entry: `seq`, `ts` (seconds), `kind`, `subject`, `payload`, `prev_hash`, `hash`, with `hash = SHA256(prev \n seq \n ts \n kind \n subject \n payload)` and a first `prev_hash` of 64 zeros. Kinds: `system`, `decision`, `approval_requested`, `approval_decided`, `approval_expired`, `action_planned`, `action_executed`, `action_failed`, `action_released`, `feedback`.

| Protection | Stops |
|---|---|
| SQLite triggers | an ordinary program or typo editing or deleting an entry |
| Hash chain | a deliberate edit of one entry (the next hash no longer matches) |
| Anchors (separate file) | a fully recomputed chain, or an end cut off before the anchor |
| State check | a working table edited without writing the log |

### 2.4 Approvals and actions
Automatic outcomes run through the executor and are logged. `pending_approval` creates an `approval` item: approve runs the proposed action (source `approval`), reject closes it. `REVIEW` creates an `analyst_review` item that takes a verdict and runs nothing. Items older than 72 h can be expired. QUARANTINE and ALERT can be released; BLOCK cannot.

### 2.5 Executor
The action runs outside the database lock in three steps: plan (transaction 1), execute, record the result (transaction 2). A slow receiver cannot block other writers; the price is at-least-once execution, handled by the idempotent `action_ref` sent to the receiver. The default executor is simulated because no mail system is connected.

### 2.6 Cache
History is shown next to a decision (`seen_before`, `repeat_count`, `last_final_action`, `analyst_verdict`), keyed by the keyed hash of the registered domain. It does not influence the decision, so Phase 14 measures the pipeline itself and Phase 12 can test poisoning of this history.

### 2.7 n8n
Workflow with two nodes (Webhook, HTTP Request to `/analyze/audited`), same "do not save executions" settings as Phase 10.

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | SQLite, one file, WAL | no extra service; transactional; enough at this scale |
| 2 | Append-only enforced by triggers and a hash chain | triggers stop mistakes, the chain shows deliberate edits |
| 3 | Anchors in a separate file, one per database | a chain alone can be recomputed; the anchor file is a second witness that can be copied elsewhere |
| 4 | `verify` compares working tables with the log | the log is the truth; a table edited alone is caught |
| 5 | Only Phase 10 exports and references are stored | the audit database inherits the privacy rules; tested on the raw database bytes |
| 6 | Cache annotates, never decides | keeps Phase 14 measurements clean and Phase 12 poisoning tests meaningful |
| 7 | Action executed outside the lock (plan, execute, record) | a slow webhook must not block writers; at-least-once with an idempotency key |
| 8 | Token on state-changing endpoints | reading is open to the local analyst; changing needs the token |
| 9 | Seconds in audit timestamps (export uses days) | an audit trail needs times; the log holds only references |
| 10 | Simulated executor by default | nothing may pretend to have blocked a real mailbox |

---

## 4. Files Changed

```
backend/app/
├── audit.py                  (new: config, token, executors, AuditStore, verify, CLI)
├── audit_test.py             (new: 149 checks)
├── main.py                   (patched: 16 endpoints, startup token, version 0.11.0)
└── data/
    └── audit.json            (new)
scripts/
├── patch_phase11.py          (new)
└── validate_phase11.sh       (new: 41 checks with n8n)
workflows/Phase11 - Audited.json   (new)
.gitignore                    (backend/app/data/audit/)
```
Not changed: modules, fusion, baseline rules, router, AI layer, policy, privacy layer.

---

## 5. Validation

### 5.1 Results

| Check | Expected | Result |
|---|---|---|
| `./scripts/validate_phase11.sh` | 41 passed, 0 failed, 0 warnings | confirmed correct by the author |
| `audit_test` | 149 | 149 |
| Earlier phases (1, 2, 3, 3b, 4, 5, 6, 6b and their unit tests) | 6, 9, 39, 12, 13, 21, 47, 15, 43, 14, 16, 39, 40, 68, 129 | unchanged |

### 5.2 What validate_phase11.sh checks
- **Start:** status shows a head hash, the simulated executor and the working tables; the chain, anchors and tables verify.
- **Decisions:** strong evidence is stored and QUARANTINE runs on its own; the same domain under another subdomain/port/case is recognized and the decision is unchanged; a clean target gets no action; a known threat gets BLOCK (not reversible); an unsure event lands in the analyst queue; advisory mode queues the QUARANTINE instead of running it.
- **Privacy:** nothing from a hostile link (host, password, e-mail, token, subject, event id) in responses or log entries; lookup by event id works through the keyed reference; unknown ids find nothing.
- **Approvals:** missing or wrong token gives 403; wrong decision for a queue gives 422; approve runs the action with note redaction; a second decision gives 409; verdict resolves a review item; unknown id gives 404; bad analyst name gives 422.
- **Feedback and cache:** feedback becomes history on the next decision without changing it; cache counts hits and keeps the verdict; unknown record gives 404.
- **Release:** quarantine released; second release 409; BLOCK 409; no token 403; expiry runs.
- **Tamper evidence:** anchoring needs the token; after everything chain, anchor and tables agree; the demo shows a changed entry found in a copy while the original stays intact.
- **Files:** the raw database holds none of the test hosts or ids; token file is mode 600; git ignores database, token and anchors.
- **n8n:** the workflow returns the stored record with sequence number, action and history.
- **Unit tests (149):** configuration, token, hash chain, tamper evidence, what may be written, decisions, approvals, release/retry, webhook executor (local server, failures), feedback and cache, lookup, state checks, privacy of raw bytes, 8 concurrent writers, restart and CLI.

---

## 6. Observed Behaviour

- Strong hostile link, rules only: `QUARANTINE`, `execution: automatic`, action `executed` by the simulated executor, log entries `decision`, `action_planned`, `action_executed`.
- Second link on the same registered domain: same domain reference, `history.seen_before: true`, `repeat_count: 1`, decision unchanged.
- Advisory mode: `execution: pending_approval`, queue `approval`, no action until approved with the token.
- Unsure event: `REVIEW`, queue `analyst_review`; verdict `phishing` resolves it and appears as `analyst_verdict` in later history without changing the next decision.
- Tamper demo: `AUDIT PROBLEM FOUND (entry n: entry content does not match its hash)` on the copy, `AUDIT OK` on the original.

---

## 7. Problems Found

| Problem | Cause | Fix |
|---|---|---|
| State check crashed on a tampered payload without `approval_id` | assumed fields | tolerant checks; a missing field is a finding |
| State check saw only 200 entries | used the capped listing | reads all rows |
| Tests interfered through one shared anchor file | one file per folder | anchor file named after its database |
| Test events gave REVIEW instead of QUARANTINE | host not suspicious enough | brand-like hosts in tests |
| Policy circuit breaker tripped in test loops and in repeated validation | in-memory counter, 20 per hour | reset in tests and at the start of the validation script |
| Copying a WAL database lost recent writes | data still in the WAL file | checkpoint before copying (tests, demo) |
| Token file missing on a fresh install until the first protected call | created lazily | created at API startup |

---

## 8. Limitations and Notes

- The chain cannot see entries cut off after the last anchor, and someone who can rewrite database and anchor file together can forge a consistent history. Anchor often and keep a copy of the anchors elsewhere.
- No retention or pruning of the log.
- The token is a gate, not user management; the analyst name is a supplied label and is stored.
- The executor is simulated by default; execution is at-least-once.
- Timestamps in seconds (the export uses days).
- Bare domains in analyst notes are not removed (only URLs, e-mails, IPv4).
- The policy circuit breaker is in memory (Phase 9).
- Thresholds (72 h, 30 and 365 days) are design choices, not tuned.
- SQLite, one writer at a time.

---

## 9. Version Control

```bash
cd ~/ai-security-orchestrator
cp "/mnt/d/MSIS - Class Materials/Project/Phases Docs/phase-11-documentation.md" docs/
sed -i 's/^| 11-15 | Audit, AI security tests, evaluation, extras | Planned |$/| 11 | Audit database: hash-chained log, approval queue, actions, feedback cache | Implemented |\n| 12-15 | AI security tests, evaluation, extras | Planned |/' README.md
grep -n "^| 11 \|^| 12-15" README.md
ls workflows | grep -i phase11
git add -A
git status --short
git commit -m "Phase 11: audit database (hash-chained log, approvals, actions, feedback cache)" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01SLEDAuHzFZEoNQ9ny9ZK9W"
git tag -a phase-11 -m "Phase 11 validated: audit database"
git push origin main phase-11
```

---

## 10. What Comes Next

**Phase 12: AI security tests.** Prompt injection through event fields, poisoning of the history cache and of analyst feedback, and checks that the guards from Phases 7 to 11 hold.
