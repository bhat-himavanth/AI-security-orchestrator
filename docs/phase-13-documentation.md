# Phase 13 documentation: closing the measured gaps

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.13.0
**Tag:** `phase-13`

## 1. Purpose

Phase 12 measured two weaknesses and left them open: link disguises that slipped through (F9) and one campaign of 50 messages making 50 review items (F8). Phase 13 closes both and uses the Phase 12 suites to prove it. This phase was defined by the author and the assistant after Phase 12; it was not part of the original phase list.

## 2. What was added or changed

| Area | Change |
|---|---|
| Numeric hosts | `3232235777`, `0xC0A80101`, `0300.0250.1.1`, `0xC0.168.1.1` are read as the dotted IP, the way browsers read them (`canonical_ip` in `utils.py`). The existing "Host is an IP address" signal fires |
| Look-alike letters | International hosts get a punycode form and a readable `unicode_host`. Before brand comparison, look-alike letters (Cyrillic, Greek, full-width) are replaced by Latin ones (`skeleton`). Source: the Unicode confusables table (UTS #39), downloaded by `intel.update` (new `confusables` source and loader), with a bundled fallback table `confusables.json` |
| Non-web links | `javascript:`, `data:`, `vbscript:`, `file:`, `blob:` (also with tabs or line breaks inside the scheme) give the new signal `url.non_web_scheme` (HIGH). They go to REVIEW |
| Shorteners | New correlation rule `shortener_hides_destination` (risk 0.3). A shortener is ALERT instead of ALLOW. It is not followed, so the sender's server is never contacted |
| Review queue | One open item per target, queue and proposed action. Later events join it (`approval_merges` table, `approval_merged` log entry, `merged_events` on approvals and in `/audit/status`). Switch: `audit.json` `dedup.enabled`. An existing database gets the new table automatically |
| Phase 12 numbers | The patch updates `attacks.json`, `security_test.py`, `validate_phase12.sh` and the flooding check in `security_eval.py` to the new, stricter results |

Files: new `confusables.json`, `hardening_test.py`, `patch_phase13.py`, `validate_phase13.sh`; replaced `attacks.json` (28 disguises, 4 normal pages); patched `utils.py`, `url_analyzer`, `typosquatting`, `signals.py`, `heuristics.json`, `correlation.json`, `intel/update.py`, `sources.json`, `audit.py`, `audit.json`, `main.py`, `security_eval.py`, `security_test.py`, `validate_phase12.sh`.

## 3. Design decisions

1. Fix the parser, not each module, so every module sees the corrected host.
2. Read numeric hosts the way browsers do, otherwise the disguise still works.
3. Look-alike letters come from public data (Unicode table) with a bundled fallback, so the system works offline.
4. Only single characters mapped to Latin letters or digits are used: a short, reviewable table.
5. Shorteners are flagged, not followed (following contacts the attacker's server).
6. The shortener rule is ALERT, not REVIEW, so normal mail does not flood analysts.
7. Review items merge only while the earlier item is pending, by target, queue and proposed action.
8. Merging hides nothing: every event keeps its decision entry, every join is a hash-chained entry, and the item counts the joins.
9. Merging is a setting, so Phase 14 can measure its effect.
10. Phase 12 expectations are updated by the patch on purpose; an improvement changes the record openly.

## 4. Results (confirmed by the author)

### 4.1 Validation

| Check | Result |
|---|---|
| `validate_phase13.sh` | 34 passed, 0 failed |
| `validate_phase12.sh` (updated numbers) | 31 passed, 0 failed |
| `hardening_test` | 87 passed, 0 failed |
| `security_test` | 53 passed, 0 failed |
| `security_eval run` | 127 passed, 0 failed (20, 29, 5, 13, 28, 32) |

### 4.2 Regression (all with 0 failures)

validate_phase1: 6; validate_phase2: 9; intel selftest: 39; validate_phase3b: 12; validate_phase4: 13; contract_test: 21; fusion_test: 47; validate_phase5: 15; decision_test: 43; validate_phase6: 14; validate_phase6b: 16; ai_test: 39; adaptive_test: 40; policy_test: 68; privacy_test: 129; audit_test: 149; security_test: 53; hardening_test: 87.

### 4.3 Measured effect (Phase 12 evasion suite, final action with a domain age / without)

| Disguise | Phase 12 | Phase 13 |
|---|---|---|
| `cyrillic_o` | QUARANTINE / ALERT | QUARANTINE / QUARANTINE |
| `decimal_ip`, `hex_ip` | REVIEW / ALERT | REVIEW / REVIEW |
| `javascript_scheme`, `data_scheme` | ALERT / ALERT | REVIEW / REVIEW |
| `shortener` | REVIEW / ALLOW | REVIEW / ALERT |
| New: `greek_omicron`, `fullwidth_letters` | not tested | QUARANTINE / QUARANTINE |
| New: `octal_ip`, `mixed_radix_ip`, `tab_in_scheme` | not tested | REVIEW / REVIEW |

| Measure | Phase 12 | Phase 13 |
|---|---|---|
| Disguises found with a domain age | 21 of 23 | 28 of 28 |
| Disguises found without a domain age | 17 of 23 | 27 of 28 (only the shortener is missed; it is an ALERT) |
| Normal pages flagged | 0 of 3 | 0 of 4 (a German shop with an umlaut was added) |
| Review items for 50 messages, one domain | 50 | 1 (49 joined) |
| Review items for 50 messages, 50 domains | 50 | 50 (unchanged limit) |

## 5. Limits

- Brand imitation is still compared with a list of monitored brands. A look-alike of an unlisted brand is not found.
- The table holds single characters only. Combining marks, right-to-left tricks and whole-script mixing are not analysed.
- Shorteners are not followed, so their destination stays unknown.
- The shortener rule applies a moderate risk to every shortener, including harmless ones.
- Every international host now carries the (medium) punycode signal; alone it never goes above ALLOW.
- A shortener ALERT is executed automatically (ALERT is in `actions.execute`) and is not merged, because ALERT does not use the analyst queue.
- Merging counts events but does not compare them: different paths on one domain are one item.
- Merging does not help against spreading over many domains (50 domains still make 50 items).
- After a decision, the next event is a new item. The analyst verdict remains an annotation, not a rule.
- The IDNA codec is the standard library's 2003 version; a host it cannot encode is kept as written.
- The download of the Unicode table could not be tested in the build environment (no access to unicode.org). The loader is tested on a synthetic file in the real format, and the bundled fallback keeps everything working if the download fails.

## 6. Next

Phase 14a (labelled dataset loader for Nazario, Kaggle and UCI data), Phase 14b (evaluation: false positive and negative rates, calibration, McNemar and bootstrap tests, repeats, ablations, policy modes, human workload), then a learned aggregator, MITRE tags (optional), and a decision on a text classifier and sandbox. The merge setting, the shortener rule and the confusables table are all switchable, so Phase 14 can measure their effect.
