# Phase 15 documentation: mail ingestion

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.15.0
**Tag:** `phase-15`

## 1. Purpose

Until this phase every event was typed in by hand as a JSON with a `url`. In real use the input is mail. Phase 15 lets the system take a mail message as it arrives, find the links in it, analyse each one with the existing pipeline, and give **one verdict per message**. A poller reads a mailbox over IMAP and can move or flag the messages it judges dangerous. This phase was defined by the author and the assistant after Phase 14 (the learned aggregator moves to Phase 16).

## 2. What was added

| File | Role |
|---|---|
| `backend/app/ingest.py` | Reads a message in memory (HTML and text links, forms, image maps, forwarded messages), unwraps security-gateway links, builds one event per link, assembles the verdict, the IMAP poller, and the command line (`links`, `eml`, `deliver`, `poll`) |
| `backend/app/data/ingest.json` | Limits, schemes to skip, wrappers to unwrap, verdict order, mailbox actions |
| `backend/app/data/mail_samples/*.eml` | Six sample messages: phishing, phishing behind Safe Links, newsletter, no links, 15 links, numeric IP link |
| `scripts/patch_phase15.py` | Adds `POST /ingest/email` to `main.py`, a refusal handler that never repeats the message, version 0.15.0, and lets the Phase 13 and 14 scripts accept a later version |
| `backend/app/ingest_test.py` | 120 offline checks, including a fake mailbox |
| `scripts/validate_phase15.sh` | 34 live checks through the API |
| `workflows/Phase15 - Mail ingest.json` | n8n workflow: a webhook entry and a mailbox entry, both calling the endpoint, then a test for QUARANTINE or BLOCK |
| `.gitignore` | `backend/app/data/ingest/` (the saved mailbox position) |

Changed: `backend/app/main.py` (the endpoint, the refusal handler, the version), and the version check line of `validate_phase13.sh` and `validate_phase14.sh` (now "0.13.0 or later").

## 3. Design decisions

1. The service takes a **message** and answers with **one verdict**, the strongest action of any link (ALLOW, ALERT, REVIEW, QUARANTINE, BLOCK). It also names the link that decided it. The link-by-link pipeline is unchanged.
2. **Only links are analysed.** The message is read in memory; the subject, sender and body are never stored, logged or printed, and the answer contains no link.
3. A message is identified by a 16-character hash of its Message-ID (or of its content when it has none). Its events are `m<hash>-1`, `m<hash>-2`, and so on.
4. The poller calls the **API over HTTP**, never the pipeline in the same process, because the audit log is a hash chain with one writer.
5. Security-gateway links (Microsoft Safe Links, Google redirect) are **unwrapped** up to 3 deep. The host must match exactly or as a real sub-domain, so `safelinks.protection.outlook.com.evil.example` is not treated as Microsoft. The wrapped address alone is only an ALERT; the destination is QUARANTINE.
6. The scheme check ignores tabs and line breaks, as browsers do (`java<tab>script:` is still `javascript:`).
7. Limits: 5 MB per message, 40 parts, 2048 characters per link, 10 links analysed (the answer says how many were not).
8. The poller is a **dry run by default**: read-only folder, nothing remembered. Mail is fetched with `BODY.PEEK[]` so it stays unread. `--apply` moves QUARANTINE and BLOCK to `AI-Quarantine` (with `MOVE`, or copy plus `\Deleted` where `MOVE` is not available, never emptying the folder) and flags REVIEW.
9. If the API is down, the poller stops and marks nothing done. A message the API refuses is skipped and marked done, so it cannot block the mail behind it. After a `UIDVALIDITY` change it starts again from the newest messages.
10. The password comes from the environment only and is never printed. The saved position is stored under a hash of host, user and folder.
11. `IMAP_SSL=false` is accepted only for `localhost` or a name without a dot (a Docker service), because the password would otherwise travel unencrypted.
12. A refused request is answered without repeating the submitted body. The standard framework answer repeats it, which would hand the message text to any log. This was found during testing and fixed with a handler for this endpoint only.
13. The settings file is validated when loaded.

## 4. Results (confirmed by the author)

### 4.1 Tests and regression (all with 0 failures)

`ingest_test` 120; `validate_phase15.sh` 34 passed, 0 failed. Regression: validate_phase1: 6; phase2: 9; intel selftest: 39; phase3b: 12; phase4: 13; contract_test: 21; fusion_test: 47; phase5: 15; decision_test: 43; phase6: 14; phase6b: 16; ai_test: 39; adaptive_test: 40; policy_test: 68; privacy_test: 129; audit_test: 149; security_test: 53; hardening_test: 87; validate_phase12: 31; validate_phase13: 34; stats_test: 41; experiment_test: 107; validate_phase14: 47.

### 4.2 The sample messages (rules only)

| Message | Links found / analysed | Verdict |
|---|---|---|
| `phish_login` | 2 / 2 (the link repeated in the text part counted once) | QUARANTINE |
| `safelink_wrapped` | 1 / 1 (one wrapper removed) | QUARANTINE |
| `benign_newsletter` | 2 / 2 (the `mailto` link skipped and counted) | ALLOW |
| `no_links` | 0 / 0 | ALLOW, reason `no_links` |
| `many_links` | 15 / 10 (5 not analysed) | ALLOW |
| `ip_link` | 1 / 1 | REVIEW, in the analyst queue |

The same Safe Links address sent as an ordinary event gave only ALERT, which is why unwrapping matters. Refusals: an empty message gives 422, bad base64 gives 422, and raw text together with text and html gives 422 without repeating the message. After the messages above, neither the answers nor the audit log held the subject marker, the sender marker, the look-alike host or any link.

### 4.3 Real mailboxes

- **Own mail server:** a throwaway IMAP server (`testmail`, pymap in Docker) was added to the compose override file. Dry run on its four demo messages, delivery of the six samples with `deliver`, a dry run of all ten (uid 109 and 110 QUARANTINE, uid 106 REVIEW, uid 107 with 10 of 15 links), `--apply` (the two phishing messages moved to `AI-Quarantine`, uid 106 flagged, the rest unchanged and unread), a second run with 0 new, and the live run with `--loop 10` (a newly delivered phishing message was moved within the interval).
- **Real provider:** a separate Gmail test account (app password, IMAP over SSL) was read with a dry run, then applied.
- **Copy fallback:** the path used where the server or Python has no `MOVE` (copy to the folder, original marked `\Deleted`) was exercised on the same test server with `MOVE` switched off.

## 5. Problems met while running it, and their fixes

| Symptom | Cause | Fix |
|---|---|---|
| `ERROR: [Errno 2] No such file or directory: 'app/data/mail_samples/*.eml'` | The host shell expanded the `*` in a path that exists only inside the container | Run through `sh -c`: `docker compose exec -T api sh -c 'python -m app.ingest eml app/data/mail_samples/*.eml ...'` |
| `ERROR: [Errno 111] Connection refused` when polling the test server, although the server answered on port 143 | `ingest.py` was still the first version, which ignores `IMAP_SSL` and always uses the encrypted port 993 | Re-create `ingest.py`, `ingest_test.py` and `validate_phase15.sh` from the updated guide; check with `grep -c IMAP_SSL backend/app/ingest.py` |
| `testmail` slow to start | The first start installs its package; a read timeout from the package index was retried | Wait and test with a direct `imaplib` connection before polling |
| `ERROR: set IMAP_HOST, IMAP_USER, IMAP_PASSWORD in the environment` in a second terminal | `export` only applies to the shell where it was typed | Repeat the `export` and `MAIL=` lines in each terminal |
| `rm: cannot remove 'backend/app/data/ingest/state.json': Permission denied` | The container runs as root and created the file | `docker compose exec -T api rm -f app/data/ingest/state.json` |
| `ERROR: set IMAP_PASSWORD in the environment` against Gmail | The variable had been cleared by the earlier `unset` | Export the settings again and enter the app password with `read -rs` |
| The Gmail dry run was slow | The API log was idle and no model had been called, so the time was spent on the connection and on reading real mail, not on the analysis | Use `--mode baseline_only` for a first look; lower `first_run_messages` and `max_links` in `ingest.json` if needed |
| n8n cannot publish: credentials for Email Trigger (IMAP) are not set | The `Mailbox` node needs an IMAP credential | Create it (host `imap.gmail.com`, port 993, SSL on, the app password), or remove the `Mailbox` and `Analyse mail` nodes and use the webhook entry only |
| Phase 14 validation compared the exact version `0.13.0` | The version moved to 0.15.0 | The patch changes both checks to "0.13.0 or later" |

## 6. Findings

1. A phishing link inside a Microsoft Safe Links address looks like a Microsoft host (ALERT). Reading the destination first gives QUARANTINE. Gateway unwrapping is needed for any organization that uses such a gateway.
2. A whole message needs one answer, and the strongest link decides it; the named link tells an analyst where to look.
3. The framework's default validation error repeats the request body. For a mail endpoint that is a privacy leak and had to be replaced.
4. The saved mailbox position and the dry-run default make the poller safe to try: the first run reads, changes and remembers nothing.

## 7. Limits

- Only links are analysed. The text of the message, attachments, images (QR codes), the sender, and the mismatch between a link's text and its target are not.
- Mailbox changes made by the poller are not recorded in the audit log; the decisions are.
- Only Microsoft Safe Links and the Google redirect are unwrapped. Redirects and shorteners are not followed.
- At most 10 links per message are analysed, and a message is processed once; changed settings do not re-examine old mail.
- The hash of the Message-ID is not keyed, and a Message-ID is whatever the sender wrote.
- `/ingest/email` has no authentication, like the other analysis endpoints; do not expose port 8000 outside the machine.
- The poller waits for each message and does not use IMAP IDLE: "real time" means the polling interval. With the local model in `adaptive` mode, a link can take seconds to minutes on a CPU.
- No OAuth: providers that no longer accept an app password for IMAP cannot be used.
- The compose override file (with the `testmail` service) is a local file and is not committed.

## 8. Next

Phase 16: a learned aggregator, trained on the train split of the Phase 14 dataset and reported on the test split, to catch the phishing that the hand-set thresholds leave at ALERT or ALLOW. Phase 17 (MITRE ATT&CK tags, optional) and a text classifier with a sandbox (optional, largest) follow.
