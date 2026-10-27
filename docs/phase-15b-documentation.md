# Phase 15b documentation: evidence from the message as a whole, and a complete audit trail

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.15.1
**Tag:** `phase-15b`

## 1. Purpose

Phase 15 judged a message only by its links. Much of what separates phishing from mail is around the link: the text a link shows, the sender, and the attachments. A message with no link (a spoofed sender, an executable attachment) came out as ALLOW. Phase 15b finds these signs, combines them with one small rule table, and lets them raise the verdict of the message. It also closes a Phase 15 limit: what the mailbox poller does to mail is now written to the audit log.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/mailsignals.py` | Finds the signals, judges the message with the rules, and defines the poller's report model |
| `backend/app/data/mailrules.json` | Eight signals, eleven rules, authentication settings, attachment extension lists, limits |
| `scripts/patch_phase15b.py` | Changes `main.py`, `audit.py` and `ingest.py` (safe to run twice) |
| `backend/app/data/mail_samples/` | Six new samples: `text_mismatch`, `auth_fail`, `auth_pass`, `display_spoof`, `attachment_exe`, `attachment_html` |
| `backend/app/mailsignals_test.py` | 115 offline checks |
| `scripts/validate_phase15b.sh` | 31 live checks |

Changed by the patch: `main.py` (`/ingest/email` uses the new evidence and writes one audit entry per message; new endpoint `POST /ingest/outcome`; version 0.15.1), `audit.py` (entry kinds `mail_verdict` and `mailbox_action`), `ingest.py` (`http_report`; the poller reports each applied change; the `eml` and `poll` lines say when the mail rules decided).

## 3. Signals and rules

Signals: `mail.link_text_mismatch`, `mail.link_text_brand_mismatch`, `mail.auth_fail`, `mail.reply_to_differs`, `mail.display_name_brand`, `mail.attachment_executable`, `mail.attachment_html`, `mail.attachment_double_extension`.

| Rule | Needs | Action |
|---|---|---|
| `text_mismatch` | link text mismatch | ALERT |
| `text_mismatch_risky_link` | mismatch and a link already ALERT or worse | QUARANTINE |
| `brand_text_mismatch` | brand text mismatch | REVIEW |
| `auth_fail` | failed SPF/DKIM/DMARC | ALERT |
| `auth_fail_risky_link` | failed authentication and a risky link | QUARANTINE |
| `auth_fail_reply_to` | failed authentication and a different Reply-To | REVIEW |
| `display_brand` | brand in the display name | REVIEW |
| `display_brand_auth_fail` | brand in the display name and failed authentication | QUARANTINE |
| `attachment_executable` | executable attachment | QUARANTINE |
| `attachment_double_extension` | `invoice.pdf.exe` | QUARANTINE |
| `attachment_html` | html attachment | REVIEW |

## 4. Design decisions

1. The mail layer is separate from the link pipeline and only raises the final verdict; the link pipeline and its Phase 14 measurements are unchanged.
2. One small rule table in a JSON file, not a score. Every verdict can be explained by the rules that fired. A rule never lowers a verdict and never gives BLOCK (validated when the file is loaded).
3. Only signal names leave the module: no address, display name, file name or link text is returned or stored.
4. Only the topmost `Authentication-Results` header is read; a header added lower down by the sender is ignored. `trusted_authserv_ids` can restrict this further.
5. A link text counts only when the whole text is a domain or web address; targets are read after gateway unwrapping; the same registered domain is no mismatch; brand matching uses whole words.
6. Attachments are judged by name only; nothing is opened.
7. A message raised by the mail rules names no single link (`verdict_event` is null); the answer shows `link_verdict` (what the links alone gave) and `verdict_source` (`links` or `mail`).
8. One `mail_verdict` entry per message (verdict, source, signals, rules, link counts). The poller reports each applied move or flag to `POST /ingest/outcome`, which needs the audit token and writes a `mailbox_action` entry; entries are written only for applied changes.

## 5. Results (confirmed by the author)

`mailsignals_test` 115; `validate_phase15b.sh` 31 passed, 0 failed; `ingest_test` 120; `validate_phase15.sh` 34. The regression list (25 lines) passed with the same counts as before: validate_phase1: 6; phase2: 9; intel selftest: 39; phase3b: 12; phase4: 13; contract_test: 21; fusion_test: 47; phase5: 15; decision_test: 43; phase6: 14; phase6b: 16; ai_test: 39; adaptive_test: 40; policy_test: 68; privacy_test: 129; audit_test: 149; security_test: 53; hardening_test: 87; validate_phase12: 31; validate_phase13: 34; stats_test: 41; experiment_test: 107; validate_phase14: 47; ingest_test: 120; validate_phase15: 34.

Own checks E1 to E5 matched the guide: the six new samples gave REVIEW (`text_mismatch`, `auth_fail`, `attachment_html`), ALLOW (`auth_pass`) and QUARANTINE (`display_spoof`, `attachment_exe`); each message left one `mail_verdict` entry holding no sender, subject, file name or link; the poller moved the quarantined messages, flagged the REVIEW ones and wrote one `mailbox_action` entry per change; the audit chain still verified; `/ingest/outcome` answered 403 without the token.

## 6. Problems met while running it, and their fixes

| Symptom | Cause | Fix |
|---|---|---|
| E5: `Temporary failure in name resolution` / `Name or service not known` | The `testmail` service was not running, so its name did not resolve inside Docker | `docker compose up -d testmail`, wait about 25 seconds, repeat E5 (the guide now says to check the service first) |
| `FAIL: A link that shows paypal.com and leads elsewhere: REVIEW raised by the mail rules` | In the author's container the link analysis rates the tracker address ALERT (threat-intel feeds are on; in the build sandbox they were off). The rule `text_mismatch_risky_link` then correctly gave QUARANTINE instead of REVIEW | The check now accepts REVIEW (links ALLOW) or QUARANTINE (links ALERT, `text_mismatch_risky_link` fired), always from the mail rules. The guide's E1, E4 and E6 notes say the same |
| `validate_phase15b.sh` audit-entry window too small on a rerun | The check looked only at the newest 60 entries | Window widened to 150 and the minimum lowered to 5 |

## 7. Findings

1. The mail evidence adds what links cannot show: a message with no link (spoofed sender, executable attachment) is now QUARANTINE instead of ALLOW.
2. Whether a link text mismatch ends as REVIEW or QUARANTINE depends on the link verdict, which depends on the threat-intel feeds. The same message gave different but correct verdicts with feeds off and on.
3. The audit chain now shows what the system decided and what it did to the mail.

## 8. Limits

- The rules are written by hand and not tuned on data; Phase 16 is where weights are learned and measured.
- Click-tracking newsletters cause link-text mismatches (ALERT, and REVIEW or QUARANTINE for brand domains or risky links).
- The brand list (`brands.json`) decides two signals; a brand not in it is not protected.
- Mail rules bypass the approval queue and the policy modes; the poller only moves or flags (reversible).
- Authentication evidence depends on the mail server writing `Authentication-Results`. A message split by a tool (n8n text/html) has only link-text checks.
- Attachments are judged by name only; renamed files, macros, passwords-protected archives and bad PDFs are not recognised.
- Reporting a mailbox change is best effort; if the service cannot be reached after a move, the move stays and the line says the log lacks its entry.
- A genuine failed authentication cannot be produced from the author's own Gmail address; the optional real-mail test (E6.7) shows the path by temporarily adding `pass` to the failure list. The real-mailbox part (E6) is optional and is not part of the results above.

## 9. Next

Phase 16: a learned aggregator, trained on the train split of the Phase 14 dataset and reported on the test split, using these signals as additional inputs. Phase 17 (MITRE ATT&CK tags, optional) and a text classifier with a sandbox (optional) follow.
