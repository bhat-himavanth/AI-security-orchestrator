# Phase 22: Retention (key rotation with destruction, expiry of working tables)

**Status:** done. Tag: `phase-22`. Follows Phase 21b. Version 0.22.0.

## 1. Why

The audit log is append-only and hash-chained, and every entry holds keyed pseudonyms. A keyed hash cannot be reversed, but anyone who holds the key and guesses an event id can confirm it. Deleting entries is not possible without breaking `verify`. So the answer to "how long can someone confirm a reference" is to limit the life of the key, not of the log.

## 2. What it does

| Part | Behaviour |
|---|---|
| Key ring | The key file holds the current key and retired keys. A legacy single-line key file is still read (its date is the file date). |
| Rotation | A new key every 30 days (`rotate_days`). The old key is retired, not removed. |
| Grace period | A retired key is kept 7 days (`destroy_after_days`) so recent references can still be matched. |
| Destruction | After the grace period the old key is overwritten with zeros, then the file is replaced atomically. Only a note of the key id remains. |
| Limit | A reference can be confirmed for at most 37 days. |
| Table expiry | Approvals 30 days, actions 30, feedback 90, records 90, verdicts 60. Pending approvals and planned actions are never removed. The cut-off is strict (`<`). |
| Audit entries | New system kinds `key_rotated`, `key_destroyed`, `retention_pruned`. `retention_pruned` is written only when something was deleted. |
| Schedule | An in-process thread, started only when `RETENTION_AUTORUN` is true (the compose override sets it). First pass 60 s after start, then every 60 minutes. A failed pass logs only the error type. |
| Endpoints | `GET /retention/status` (open, no key material); `POST /retention/run`, `/rotate`, `/destroy` need the audit token. |
| Command line | `python -m app.retention status | run [--dry-run] | rotate | destroy <id> | demo` (inside the api container). |
| Dashboard | A Retention card: schedule, current key, next rotation, retired keys, keys destroyed, key file on a mounted folder, confirmable days, last rotation, last clean-up, tables kept. |

`check_state` tolerates a missing finished approval or action row only when its last log time is at or before the newest `retention_pruned` cut-off, so expiry does not hide tampering (tested, including tampering with open approvals and action rows).

## 3. Findings and corrections

1. **Mail reference was unkeyed.** `message_ref` for mail was a plain sha256 prefix of the Message-ID. The stored value is now `message_reference(plain)`, an HMAC under the key, so rotation covers it too. The plain value is still returned to the caller but not stored. `mailsignals_test` now expects the keyed form.
2. **A key baked into a Docker image defeats destruction.** Added `backend/.dockerignore` (`app/data/privacy.key*`, `app/data/audit/`, `app/data/exports/`) and checks in the guide and in `validate_phase22.sh`. The key file must live on a folder mount; a single-file bind mount breaks the atomic replace. The check reports "key file on a mounted folder" (parsed from `/proc/self/mountinfo`, ignoring pseudo filesystems and the root mount).
3. **Image check command.** `docker inspect --format '{{.Image}}'` can give an id Docker no longer holds ("No such image"). Use `{{.Config.Image}}`. Also, the good result of the check is `exit 2` (no file), not `exit 0`; the guide had this wrong in an earlier version.
4. **Test depended on the environment.** The container sets `RETENTION_AUTORUN=true`, so the app startup in `retention_test` started the real scheduler: three checks failed and the run ended with a `TypeError`. `retention_test` now sets the variable to `false` itself and stops any running schedule, and `assurance.isolated()` clears `RETENTION_AUTORUN` for every suite.
5. **`aggregator_test`** read `route.path`; a newer FastAPI wraps included routers in an object without it. It now uses `getattr`.
6. **Key cache.** `get_key()` reloads when the key file's modification stamp changes, so a rotation done by another process (the command line) is picked up by the API.

## 4. Files

| File | Change |
|---|---|
| `backend/app/retention.py`, `backend/app/data/retention.json` | new |
| `backend/app/retention_test.py` | new, 193 checks |
| `backend/app/privacy.py` | key ring, reload, `get_keys`, `message_reference` |
| `backend/app/audit.py` | lookup across keys, `prune_tables`, `record_system`, `check_state` tolerance |
| `backend/app/main.py` | version 0.22.0, retention router and startup hook, keyed mail reference |
| `backend/app/dashboard.py`, `web/dashboard.html`, `dashboard_test.py` | Retention card; 85 checks (was 83) |
| `backend/app/assurance.py`, `mailsignals_test.py`, `aggregator_test.py` | see section 3 |
| `backend/.dockerignore`, `.gitignore`, `docker-compose.override.yml` | key, log and exports kept out of images and git; `RETENTION_AUTORUN` |
| `scripts/validate_phase22.sh`, `scripts/patch_phase22.py` | new |

## 5. Verification (your machine)

| What | Result |
|---|---|
| `retention_test` | **193 passed, 0 failed** (after the fix in section 3, point 4) |
| `privacy_test`, `audit_test`, `mailsignals_test`, `dashboard_test`, `aggregator_test` | 129, 149, 115, 85, 111, all 0 failed |
| `app.retention demo` | passed: key found during the grace period, not found after destruction, an outsider holding every remaining key cannot reproduce the old reference, audit check OK (7 entries) |
| `app.retention status` / `run --dry-run` | as expected; the dry run deleted nothing and wrote nothing |
| `validate_phase22.sh` | **40 passed, 0 failed, 2 warnings** (the card needs a browser; a real 30-day rotation cannot be waited for) |
| Key file | 369 bytes, mode 600, same file inside the container and on your computer; the data folder is a folder bind mount; the container runs the current image |
| Retention card | seen in a screenshot: schedule running every 60 min, current key 5787959e, next rotation 2026-12-03, retired 41d96a72 destroyed in 7 days, key file on a mounted folder: yes |

On my side: all earlier suites pass with `RETENTION_AUTORUN=true` and unset; 43 deliberate mutations of the code were run and every non-equivalent one is caught by a test (2 do not change behaviour, so no test can catch them).

## 6. Not verified

- A real rotation after 30 days (only simulated with a clock in tests and the demo).
- The rotation of 2026-11-03 13:33 on your real key happened while you followed the guide; I did not capture which command caused it. Result: old key 41d96a72 is retired and will be destroyed on 2026-11-10. References from before the rotation can be confirmed until then only.
- The first scheduled pass in the API container was not captured separately; the card shows the schedule running and the last clean-up as "nothing was old enough yet".
- Browsers other than the one you used.

## 7. Limits

- Linking by event id, the verdict cache and approval merging stop across a rotation (the price of the 37-day limit).
- The exports folder is not pruned.
- The hash-chained entries stay; only the ability to confirm them ends.
- If the key file is on a single-file mount or inside an image layer, destruction does not work; the card and the validate script say so.
- Anyone who can reach port 8000 can read the dashboard (bound to `127.0.0.1`); add a login before exposing it.

## 8. Open

1. A login for the dashboard.
2. Phase 20 items: the `flagged` report for PhiUSIIL, the AI on real data, a second phishing source, `show mailfeeds`, the `validate_phase19.sh` warning.
3. Pruning the exports folder.

## 9. Reproduce

```
docker compose up -d --build
docker compose exec -T api python -m app.retention_test | tail -2
docker compose exec -T api python -m app.retention demo
./scripts/validate_phase22.sh | tail -6
# open http://localhost:8000/dashboard (Layers)
```
