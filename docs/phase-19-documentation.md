# Phase 19 documentation: the sandbox (Layer 4)

**Project:** Local privacy-preserving, cost-aware adaptive security orchestrator (phishing first)
**Author:** Himavanth
**Version after this phase:** API 0.19.0
**Tag:** `phase-19`
**State of the layer after this phase:** code complete and validated, **switched off by default** (`SANDBOX_ENABLED=false`). It was switched on locally through an untracked `.env` for the tests. See section 6.

## 1. Purpose

Layers 1 to 3 judge a link by its name, the headers and the wording. Some links look ordinary in all of those ways and still lead to a page that asks for a password. Only opening the page shows it. Phase 19 opens a few suspicious links in a throw-away browser inside its own container and reports facts about the page, never the page itself.

## 2. What was added

| File | Role |
|---|---|
| `backend/app/sandboxd/__init__.py` | Package marker; must not import Playwright (9 lines) |
| `backend/app/sandboxd/guard.py` | Address guard: scheme, port, user info, single-label and reserved names, numeric forms, every resolved address must be public (118 lines) |
| `backend/app/sandboxd/egress.py` | Pinned egress proxy: one lookup per name, refuses non-public addresses, connects to the address it checked; carries pages, redirects, frames and web sockets (220 lines) |
| `backend/app/sandboxd/probe.py` | One visit in Chromium (Playwright 1.56.0); JSON in, JSON out, facts only (199 lines) |
| `backend/app/sandboxd/server.py` | Service in the container: `POST /detonate`, `GET /health`; one visit at a time; kills a visit after 45 s (92 lines) |
| `backend/app/sandboxd/selftest.py` | Browser self-test against invented hostile pages, 43 checks (257 lines) |
| `backend/app/sandbox.py` | API side: policy, limits, cache, reduction to signals (256 lines) |
| `backend/app/data/sandbox.json` | Settings (grey zone, limits, query rule) |
| `backend/sandboxd.Dockerfile` | Image: python:3.12-slim-bookworm, Playwright 1.56.0 and Chromium, user `sandbox` (uid 10001), only `app/sandboxd` copied in (18 lines) |
| `backend/app/data/mail_samples/sandbox_ip_link.eml` | Sample with a grey-zone link (`http://1.1.1.1/login`); subject marker `ZZ-SBX-4471` |
| `scripts/patch_phase19.py` | Patches eight existing files; safe to run twice (192 lines) |
| `backend/app/sandbox_test.py` | 169 offline checks (507 lines) |
| `scripts/validate_phase19.sh` | 70 live checks, off and on (208 lines) |

Changed by the patch: `main.py` (`POST /sandbox/detonate`, advisory and behind the audit token; `GET /sandbox/status`; version 0.19.0; the grey-zone links of a mail are opened when the layer is on), `mailsignals.py` (the facts can carry what the sandbox saw), `mailrules.json` (4 signals, 4 rules), `attack.json` (ATT&CK mapping), `attack_test.py` and `validate_phase17.sh` (coverage line now `signals: 28 mapped, 7 without a technique (of 35)`), `docker-compose.override.yml` (sandbox service, `sandbox_net`, two settings of the API), `.gitignore` (`.env`, already present in this repository).

## 3. Design

1. **Separate container.** Chromium runs in its own container as an unprivileged user (uid 10001), all capabilities dropped, `no-new-privileges`, 1 GB memory, 1.5 CPUs, 300 processes, 512 MB shared memory. It holds only the small package `app/sandboxd`: no data, key or database.
2. **Own network.** `sandbox_net`, shared only with the API. It cannot see n8n or the mail test server.
3. **Off by default.** While off, the API does not even ask the sandbox, and a mail is judged exactly as in Phase 18.
4. **Few links.** Only links the cheaper layers rate ALERT or REVIEW; at most 2 per message and 30 per hour; one per registered domain; the more serious first. A message already at QUARANTINE or worse is not visited.
5. **Query stripped.** `strip_query: true`: a query often carries the recipient. Results are cached 60 minutes in memory (facts only, keyed by a hash of the address).
6. **Three locks.** The address guard (run by the API and again by the sandbox); the egress proxy; the container. The proxy was added after testing showed that checking each request in the browser missed redirects the browser followed by itself and web sockets, and could not stop DNS rebinding. The browser may only connect through the proxy, which looks the name up once, refuses it unless every answer is public, and connects to the address it checked.
7. **Facts only.** Status, redirects, password fields, where a form sends its data, brands named, downloads. The API reduces them to four signals. No address, host or page text is returned, stored or logged.
8. **Rules only raise a verdict**, never give BLOCK:

| Rule | Needs | Verdict |
|---|---|---|
| `sandbox_credential_form` | credential_form | REVIEW |
| `sandbox_brand_login` | brand_login | QUARANTINE |
| `sandbox_cross_domain_form` | credential_form + cross_domain_form | QUARANTINE |
| `sandbox_download_executable` | download_executable | QUARANTINE |

ATT&CK: credential form and cross-domain form → T1598.003; brand login → T1598.003 and T1684.001; executable download → T1204.002 and T1566.002.

## 4. Results (as reported by the author, on Docker)

### 4.1 Build and tests

| Check | Result |
|---|---|
| `docker compose build sandbox` | Built (204 s); first attempt failed, see section 5 |
| `sandbox_test` (in the `api` container) | **169 passed, 0 failed** |
| `attack_test` / `mailsignals_test` / `textclf_test` | **142 / 115 / 295 passed, 0 failed** |
| `selftest --show` inside the `sandbox` container (real Chromium, invented pages) | **43 passed, 0 failed** |
| `validate_phase19.sh`, layer off | **22 passed, 0 failed, 1 warning** (the sandbox checks are skipped while off) |
| `validate_phase19.sh`, layer on | **70 passed, 0 failed, 0 warnings** (after the script fixes in section 5) |
| Regression, 33 lines | All as at the end of Phase 18 (6, 9, 39, 12, 13, 21, 47, 15, 43, 14, 16, 39, 40, 68, 129, 149, 53, 87, 31, 34, 41, 107, 47, 120, 34, 115, 31, 111, 41, 142, 40, 295, 67), with `sandbox` and `testmail` stopped for Phase 1 |

### 4.2 What the browser saw (self-test, invented pages)

A plain page gives no signal. A login page names `paypal` and has one password field. A form that sends to another host (`collector.invalid`) is reported and that host is never contacted. Forms inside frames or built by scripts are found; a hidden password field is not counted. Redirects are followed and counted; a redirect that never ends stops after 19 hops. Redirects to refused addresses (`/pa`, `/to-private`) end as `refused`; a script that redirects to a private address is blocked while the page is still read. A page that opens a web socket, a `fetch` and an `XMLHttpRequest` to a service on the loopback address reaches nothing (3 requests blocked, zero connections to the service). Downloads are stopped and only the file type is reported (`exe`, `pdf`). A page that starts too many requests is cut at 40; a slow page times out.

### 4.3 Through the API

- **Off:** `detonate` answers 409 (`the sandbox is off`); without the audit token, 403; the sample mail keeps its link verdict (REVIEW) and its answer has no `sandbox` part.
- **On:** `enabled: true, reachable: true`.
- **Refused addresses (16 tried by hand, 19 by the validation):** every one answered 422 with a reason (`private_address`, `single_label_name`, `port`, `odd_address_form`, `scheme`, `credentials_in_url`, `internal_name`); none used the hourly budget. `api`, `sandbox` and `n8n` were caught by the port check first.
- **`https://example.com/?visitor=ZZ-QUERY-7710`:** reached, no signal, ALLOW. Neither the address nor the query appears in the answer.
- **`https://the-internet.herokuapp.com/login`:** reached, signals `brand_login` and `credential_form`, rules `sandbox_credential_form` and `sandbox_brand_login`, page verdict **QUARANTINE**, one request blocked. See finding 3.
- **Sample mail** (`http://1.1.1.1/login`): the link was opened (`candidates 1, opened 1, reached 1`); the page gave no signal; the verdict stayed REVIEW, decided by the links.
- **Isolation and privacy (validated):** the browser runs as uid 10001; the container holds only the package; no key, token, database or data folder; no secret in its environment; it cannot resolve `n8n` or `testmail`; no answer, audit entry or log holds a link address or the subject marker; the audit hash chain is intact.

## 5. Problems met, and their fixes

| Problem | Cause | Fix / status |
|---|---|---|
| `COPY app/sandboxd` failed: `"/app/sandboxd": not found` | The guide never created `backend/app/sandboxd/`, so the `cat >` commands for the package failed silently | Step C0 `mkdir -p backend/app/sandboxd` added to the guide; files re-created |
| `playwright install --with-deps` failed: apt could not reach `deb.debian.org` | Plain-http port 80 is blocked from the build on this network (pip over https worked) | The Dockerfile switches apt to https and sets retries; rebuilt in 204 s. Not tested before delivery (I could not run Docker) |
| `py_compile` in the completeness check: `Permission denied ... __pycache__` | The `api` container runs as root and wrote a `__pycache__` folder into the bind-mounted package | The guide's syntax check uses `ast.parse`, which writes nothing |
| Validation: budget check failed | The hand-run visit to `example.com` was cached for 60 minutes, so the validator's first visit was served from memory | Check now accepts "at most the first visit used the budget" |
| Validation: "no secret in its environment" failed | It counted the variable name `GPG_KEY` of the base image (a public key id). Confirmed: it is the only name that matches | Check lists names and excludes `GPG_KEY` |
| Validation: the herokuapp check failed twice | First, it expected exactly REVIEW and the page gave QUARANTINE (finding 3). Then my corrected jq expression looked up `.verdict_from_page` on the wrong value | Expectation widened to "credential form present, REVIEW or worse"; jq fixed with `as $v` |
| `validate_phase1.sh`: `Both containers running (found 4)` | It requires exactly 2 running services; `testmail` (Phase 15) was also running, so stopping only the sandbox left 3 | Regression stops `sandbox` and `testmail`: 6/6. Old script not edited (see section 9) |
| Found during delivery | My first design checked each request in the browser: redirects followed by the browser itself, web sockets and DNS rebinding were not covered | Replaced by the egress proxy; proven by the self-test (`/pa`, `/to-private`, `/probe-local`) and by 19 unit checks of the proxy |
| Found during delivery | Chromium refuses some ports (for example 1) before the proxy sees them, hiding a refusal test | Test targets moved to port 8099 |

## 6. Findings

1. **The layer works as designed on Docker.** Every lock tested held: forbidden addresses, redirects to private addresses, a web socket and local requests from a page, downloads, isolation of the container.
2. **A visit reaches real pages and changes verdicts.** Page signals raised a REVIEW message to QUARANTINE in the chain test with an invented login page (author's staging environment, not Docker); on Docker the sample mail's real link (`1.1.1.1`) gave no signal and the verdict stayed REVIEW.
3. **The brand rule produced a likely false positive on a real page.** `the-internet.herokuapp.com/login` is a public practice site; it was rated QUARANTINE (brand login plus credential form). The answer holds no page text, so I cannot see which brand matched. My suspicion is its "Fork me on GitHub" ribbon: a brand merely named on a page that has a password field. **This is unconfirmed.** If right, it is the weakness named in the design: `brand_login` treats "a brand is named" as "the page imitates the brand". The rules were never measured on real phishing.
4. **A clean visit proves nothing.** Pages can look harmless to a sandbox (the API answer says so).
5. **No measurement on real phishing was done.** Everything in section 4 is about whether the machinery works, not about detection quality.

## 7. Limits

- The four signals are untuned rules. False positives (finding 3) and misses (forms behind a click, cloaking, pages that need the original query) are expected.
- Stripping the query lowers recall.
- A visit shows the link's owner the host's IP address. Hence at most 2 links per message, 30 per hour, only grey-zone links.
- Chromium's own sandbox is off (`--no-sandbox`); the container and the egress proxy are the boundary. A browser vulnerability is the one risk this design cannot rule out; this is why the layer is off by default and the container holds no secrets.
- One visit at a time; bursts wait 5 s and are then answered 503.
- Docker limits (memory, processes, capabilities) were checked as configuration only, not stress-tested.
- The chain test with invented hostile pages used a test-only allowance (`SANDBOX_TEST_ALLOW`) in the author's staging environment; it is unset in the repository.

## 8. Data sources

No new data. The brand list is the one already used by Phase 15b. The public pages visited were `example.com` and `the-internet.herokuapp.com/login`.

## 9. Next

- **Phase 19b (optional):** measure the four signals on live phishing feeds and on a set of real login pages; refine `brand_login` (require the brand to be prominent, for example in the title or a form label, rather than anywhere on the page).
- Update `validate_phase1.sh` for the third and fourth containers (`testmail`, `sandbox`); until then stop both for the regression.
- Keep the layer off in normal use until the rules are measured.
- Remaining from the plan: the final evaluation and the write-up. The honest results of Phases 18 and 19 (a text layer whose real-data test was negative on modern mail; a sandbox that works but whose rules are unmeasured) belong in the write-up as findings.
