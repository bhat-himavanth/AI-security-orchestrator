# Phase 17 documentation: MITRE ATT&CK tags for what the pipeline finds

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.17.0
**Tag:** `phase-17`
**ATT&CK version used:** 20.0 (released 13 October 2026), enterprise domain

## 1. Purpose

Until this phase the system answered one question: how risky is this link or message, and what should happen to it. An analyst, an auditor or a report also asks *what kind of attack is this*. The shared language for that is MITRE ATT&CK. Phase 17 attaches ATT&CK techniques (and their tactics) to the findings the pipeline already produces, so a verdict comes with a sentence an analyst recognises and with the findings behind it. Nothing about any decision changes: the tags are advisory, derived on request and never stored.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/data/attack.json` | The catalog: 5 tactics, 10 techniques, the mapping of 24 signals, 5 correlation rules and 11 mail rules (each line with a relation and a reason), and the 5 findings that have no technique, each with a reason |
| `backend/app/attack.py` | Validation of the catalog against the pipeline, tagging, the audit log summary, the dataset report, the Navigator layer, the check against the official ATT&CK data, and the command line (`catalog`, `coverage`, `explain`, `tag`, `verify`, `dataset`, `audit`); 601 lines |
| `scripts/patch_phase17.py` | Adds four endpoints to `main.py`: `POST /analyze/attack`, `POST /attack/tag`, `GET /attack`, `GET /attack/summary`; version 0.17.0 |
| `backend/app/attack_test.py` | 142 offline checks |
| `scripts/validate_phase17.sh` | 40 live checks |

Changed: `backend/app/main.py` (four endpoints, version 0.17.0). No new library. The official ATT&CK data file (55,271,014 bytes) lives in `backend/app/data/eval/raw/`, which git ignores.

## 3. Design

1. **Current IDs.** ATT&CK 20 moved Impersonation to `T1684.001` and Email Spoofing to `T1684.002` (the old `T1656` and `T1672` are revoked) and renamed the tactic "Defense Evasion" to "Stealth". The catalog uses the current IDs, checked against the official data file.
2. **Two strengths.** A mapping line is `direct` when the signal is a defining property of the technique (a double file extension, a threat feed listing the exact URL, a display name that claims a brand the domain does not belong to) and `supporting` when it is also common in harmless traffic. One direct signal makes a tag *observed*; otherwise it is *suspected*. Only three signals are direct.
3. **The catalog is checked against the pipeline in both directions.** A signal, correlation rule or mail rule that nobody mapped or excused is refused; so is a catalog entry for something that no longer exists, a technique nothing maps to, a bad ID, parent, tactic or relation, or a mapping without a reason.
4. **Findings without a technique are listed, with a reason**, not hidden: `url.not_https`, `url.long`, `url.malformed`, `url.non_web_scheme`, `mail.reply_to_differs`.
5. **Tags are derived, never stored.** The audit log keeps signal names; the tags are computed from them when asked. A new ATT&CK version means one edited file, and the whole history is re-tagged. The hash chain is untouched.
6. **Tags decide nothing.** The mapping is hand-written judgement, and the decisions already use the same signals; feeding tags back would count the same evidence twice. The four endpoints write nothing (checked by a live test).
7. **Privacy unchanged.** A tag holds technique IDs, signal names and the ATT&CK page link. No URL, host, address or text.
8. **The catalog can be proven against the source.** `verify` compares every technique and tactic with the official STIX file (ID exists, name, parent, tactic, not revoked or deprecated) and, for a revoked one, names its replacement.
9. **The mapping is measured.** `dataset` shows, on labelled links, how often each technique is tagged on phishing and on benign events.
10. **Navigator layers.** `dataset` and `audit` can write a layer file (format 4.5) for the ATT&CK Navigator.

## 4. Results (confirmed by the author)

### 4.1 Tests and regression

| Check | Result |
|---|---|
| `attack_test` (offline) | 142 passed, 0 failed |
| `validate_phase17.sh` (live) | 40 passed, 0 failed |
| `aggregator_test` / `validate_phase16.sh` | 111 and 41 passed |
| The other regression lines | As expected: intel selftest 39, phase 2 9, phase 4 13, contract 21, fusion 47, phase 5 15, decision 43, phase 6 14, phase 6b 16, ai 39, adaptive 40, policy 68, privacy 129, audit 149, security 53, hardening 87, phase 12 31, phase 13 34, stats 41, experiment 107, phase 14 47, ingest 120, phase 15 34, mailsignals 115, phase 15b 31 |
| `validate_phase1.sh` | First run 5 passed, 1 failed (`Both containers running (found 3)`); 6 passed, 0 failed with the mail test server stopped. See section 5 |
| `validate_phase3b.sh` | First run 11 passed, 1 failed (`Tranco loaded and fresh`); 12 passed, 0 failed, 0 warnings after the feeds were refreshed. See section 5 |

Before delivery I also rebuilt a clean tree from the guide alone in my test environment: the files were identical to the working tree and 142 and 40 checks passed there.

### 4.2 The catalog against the official ATT&CK data

```
Checked 15 catalog entries against ATT&CK 20.0 (the catalog was written for 20.0)
Catalog matches the official data.
exit code: 0
```
The 15 entries are the 10 techniques and the 5 tactics. As a proof that the check catches what it should, the catalog was deliberately changed in memory to use the old ID of Impersonation:
```
['T1656 is revoked or deprecated in ATT&CK 20.0; replaced by T1684.001 (Impersonation)']
```
The shipped catalog covers: signals 24 mapped and 5 without a technique (of 29); correlation rules 5 of 5; mail rules 11 of 11.

### 4.3 One link and one message

The link `http://secure-paypal-login.xyz/verify/account` (domain age 2 days), on this machine:
- combined risk 0.963; risk signals `brand.impersonation`, `domain.age_recent`, `url.credential_words`, `url.not_https`
- `T1598.003` Phishing for Information: Spearphishing Link, suspected, support 4, severity MEDIUM
- `T1583.001` Acquire Infrastructure: Domains, suspected, support 4, severity HIGH
- `T1684.001` Social Engineering: Impersonation, suspected, support 3, severity HIGH
- seen but without a technique: `url.not_https`
- `https://www.wikipedia.org/` (age 8000): combined risk 0.0, no tags

The same link in my test environment also raised `domain.suspicious_tld` (combined risk 0.971, `T1583.001` with support 5). On this machine that finding did not fire for the `.xyz` domain. I did not investigate why; the tags followed the evidence as designed.

The `display_spoof` sample message (verdict QUARANTINE; signals `mail.auth_fail`, `mail.display_name_brand`; rules `auth_fail`, `display_brand`, `display_brand_auth_fail`), tagged through `/attack/tag`:
- `T1684.001` Impersonation, **observed**, support 3 (the display name claims a brand: a direct signal)
- `T1684.002` Email Spoofing, suspected, support 3 (failed authentication)

An unknown name (`nope.nope`) is refused with `{"detail":"unknown: signals:nope.nope"}`.

### 4.4 The audit log

Adding one decision and one mail verdict raised the `T1684.001` count from 134 to 136. Reading the log through the catalog:

| | |
|---|---|
| Entries read | 626 (decisions and mail verdicts) |
| Tagged | 319 |
| With findings but no technique | 68 |
| Without risk evidence | 239 |

| Technique | Entries | With a defining signal |
|---|---|---|
| `T1598.003` Spearphishing Link (for information) | 232 | 0 |
| `T1583.001` Domains | 171 | 0 |
| `T1684.001` Impersonation | 136 | 9 |
| `T1204.001` Malicious Link | 66 | 0 |
| `T1684.002` Email Spoofing | 29 | 0 |
| `T1566.001` Spearphishing Attachment | 15 | 0 |
| `T1566.002` Spearphishing Link | 13 | 0 |
| `T1027.006` HTML Smuggling | 9 | 0 |
| `T1036.007` Double File Extension | 6 | 6 |
| `T1204.002` Malicious File | 6 | 0 |

These counts describe whatever this log holds, which was filled while building and testing the phases; they are not a picture of real attacks. The only techniques with *observed* tags are the ones with direct signals (display-name impersonation, double file extension), and that is what the table shows. The `audit` command only reads: no entry was written.

### 4.5 Synthetic dataset (tooling check)

1000 made-up links (seed 4), test split 307 events (151 phishing, 156 benign): 151 of 151 phishing events carry a tag (100.0%, interval 97.5% to 100.0%), 40 of 156 benign events (25.6%, 19.4% to 33.0%).

| Technique | Tagged | Phishing | Benign | Precision | Of phishing | Of benign |
|---|---|---|---|---|---|---|
| `T1598.003` | 156 | 143 | 13 | 91.7% | 94.7% | 8.3% |
| `T1583.001` | 124 | 97 | 27 | 78.2% | 64.2% | 17.3% |
| `T1684.001` | 85 | 85 | 0 | 100.0% | 56.3% | 0.0% |
| `T1204.001` | 19 | 19 | 0 | 100.0% | 12.6% | 0.0% |

This shows that the tooling works; the recipe that made the links decides these numbers.

### 4.6 Real data: PhiUSIIL (the Phase 16 dataset, test split)

3115 events: 1606 phishing, 1509 benign.

| | |
|---|---|
| Phishing events with at least one tag | 392 of 1606 (24.4%, 95% interval 22.4% to 26.6%) |
| Benign events with at least one tag | 21 of 1509 (1.4%, 95% interval 0.9% to 2.1%) |
| Phishing events with findings but no technique | 719 (44.8%) |
| Phishing events with no finding at all | 495 (30.8%) |

| Technique | Tagged | Phishing | Benign | Precision | Of phishing | Of benign | Observed |
|---|---|---|---|---|---|---|---|
| `T1583.001` Domains | 310 | 291 | 19 | 93.9% | 18.1% | 1.3% | 0 |
| `T1598.003` Spearphishing Link (for information) | 117 | 115 | 2 | 98.3% | 7.2% | 0.1% | 0 |
| `T1684.001` Impersonation | 28 | 28 | 0 | 100.0% | 1.7% | 0.0% | 0 |
| `T1204.001` Malicious Link | 25 | 25 | 0 | 100.0% | 1.6% | 0.0% | 0 |

Findings most often present on phishing events that got no tag: `url.not_https` (622), `url.long` (104).

How to read it:
- The catalog gives a technique to a quarter of the phishing links. The largest group (719 events, 44.8%) carries findings, but only the excused ones, mostly plain HTTP (`url.not_https` on 622 of them). That is what the design predicts: much of what separates these phishing links from benign ones is the shape of the link, and ATT&CK has no technique for that.
- 495 phishing events (30.8%) have no finding at all from the cheap modules. In Phase 16 the learned model found 69.2% of the phishing at its blocked operating point, which is 100% minus 30.8%. That agreement is consistent with the Phase 16 reading that the ceiling is set by events with no evidence. I have not checked event by event that the missed events are these 495.
- `T1583.001` is the broadest tag and the only one that also appears on benign links in any number (19 events, 1.3%): new or odd domains also host honest sites, which is why it is a *supporting* relation.
- `Observed` is 0 everywhere: the direct signals are mail signals and feed hits, and this report runs on links with the feeds off.
- "Precision" is the share of tagged events that are phishing in a dataset that is 51.6% phishing. It is not real-world precision.
- As a detector, "has any tag" finds 24.4% of phishing at 1.4% benign; the learned model of Phase 16 found 69.2% at 1.4%. The tags are a naming layer, not a detector.

### 4.7 Files written

The Navigator layers `audit.layer.json`, `p17.layer.json` and `phiusiil.layer.json` were written to `backend/app/data/eval/raw/`. Whether the Navigator opened them was not reported.

## 5. Problems met, and their fixes

| Problem | Cause | Fix / status |
|---|---|---|
| The ATT&CK IDs most tutorials use (`T1656`, `T1672`, "Defense Evasion") are out of date | ATT&CK 20 revoked them and moved them under `T1684`, and renamed the tactic to Stealth | Found while building, by reading the official data file. The catalog uses the current IDs and `verify` reports any such change in future |
| Step C6 printed `[Errno 13] Permission denied: 'backend/app/__pycache__/attack.cpython-312.pyc...'` and not `python syntax ok` | Most likely the folder `backend/app/__pycache__` is owned by the container's user (the API compiles files there), so `py_compile` run on your side cannot write into it | Not a fault in the code: the 142 offline checks import every file. A check that writes nothing is `python3 -c "import ast,sys; [ast.parse(open(f).read()) for f in sys.argv[1:]]; print('python syntax ok')" FILES`. The guide still holds the old command |
| `validate_phase1.sh` showed 5 passed, 1 failed: `Both containers running (found 3)` | The script expects two containers (`api`, `n8n`). Since Phase 15 the mail test server `testmail` runs as a third (`docker compose ps` lists `ai-security-orchestrator-testmail-1`, `orchestrator-api`, `orchestrator-n8n`) | Not a fault of Phase 17. With `testmail` stopped the script gives 6 passed, 0 failed; `testmail` was started again afterwards. The script's expected count (2) is out of date and was not changed |
| `validate_phase3b.sh` showed 11 passed, 1 failed: `Tranco loaded and fresh` | The downloaded popularity list was older than the script's freshness limit | `docker compose exec api python -m app.intel.update` (tranco 100000, urlhaus 116955, openphish 300 records, 4 TLDs flagged), then 12 passed, 0 failed, 0 warnings |
| A manual way to get the 55 MB data file was asked for | A slow or blocked download is possible | Step E4 of the guide now has a manual download in Windows and a copy into `backend/app/data/eval/raw/`. The `curl` download worked here (55,271,014 bytes) |

## 6. Findings

1. **The catalog is complete and current.** Every finding is mapped or excused with a reason; all 10 techniques and 5 tactics match ATT&CK 20.0.
2. **On PhiUSIIL the tags name only part of the phishing.** 24.4% of phishing carries a technique tag, 44.8% carries only findings with no technique, and 30.8% carries no finding at all.
3. **The tags are mostly "suspected" by construction.** Link features are supporting evidence; the observed tags in this audit log come from display-name impersonation and double file extensions.
4. **Most of the signal is not adversary behaviour.** The strongest link features in Phase 16 (plain HTTP, URL length, hyphens) are the shape of a URL; only some of them map to a technique. A model can use them; a technique label cannot describe them.
5. **The check against the official data is worth keeping.** It caught the renumbering that tutorials still use and names the replacement.

## 7. Limits

- The mapping is my judgement, checked against ATT&CK's names, parents and tactics and measured on labelled links, but not reviewed by an ATT&CK specialist. The relation of each line is an argument written in its reason, not a measurement.
- Tags describe the evidence, not the sender: no attribution, no campaign, no group, no proof that a technique was used.
- Only the early stages are visible (reconnaissance, resource development, initial access, execution by the user, stealth). What happens on a device afterwards is outside what the system sees.
- A bare link is not tagged as delivered by mail (`T1566.002`); only mail findings give that tag.
- The dataset report's precision depends on the share of phishing in the dataset.
- The audit counts describe this log, which holds mostly test traffic.
- Whether a stored `T1684.001` count of 136 means 136 attacks cannot be said: it counts entries.
- ATT&CK changes twice a year. The catalog is correct for 20.0 as of 28 October 2026; run `verify` against each new release.
- `validate_phase1.sh` counts running containers and expects two; with the mail test server running it fails that one check (see section 5).
- The feeds were refreshed after the checks of sections 4.3 to 4.6 had been run; the results there are from the feeds as they were before.
- The Navigator layers were checked against the format specification; whether the Navigator opened them was not reported.

## 8. Next

- Update `validate_phase1.sh` to expect the third container (or to ignore `testmail`).
- Optional: check on the stored Phase 16 run that the phishing events the learned model missed are the 495 with no finding.
- Still open from Phase 16: the recall of the rule score and of the learned score at an identical false-positive rate.
- Remaining from the plan: a text classifier and a sandbox (optional, the largest step). New evidence, such as message text, is the most valuable direction for detection: 30.8% of the phishing in PhiUSIIL has nothing the cheap modules can see.
