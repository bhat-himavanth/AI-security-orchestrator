# AI Security Orchestrator: Phase 2 Documentation

**Phase:** 2, Security Module Framework
**Builds on:** Phase 1 (n8n to FastAPI pipeline)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Common module interface (`SecurityModule`) | Implemented |
| Module registry | Implemented |
| Safe module runner with per-module timing and error isolation | Implemented |
| Per-module and list endpoints (`/modules`, `/modules/{name}/run`) | Implemented |
| Shared schemas (`SecurityEvent`, `Evidence`, `ModuleResult`) | Implemented (Evidence schema is **provisional**, finalized in Phase 4) |
| Four placeholder modules (`url_analyzer`, `domain_analyzer`, `typosquatting`, `reputation`) | Implemented as placeholders only |
| Real URL, domain, typosquatting and reputation detection logic | Planned (Phase 3) |
| Final evidence schema | Planned (Phase 4) |

Important: the modules do **not** detect anything yet. They return "Module not implemented yet" evidence so the framework can be tested end to end.

---

## 2. What Was Built and Why

### 2.1 What
A plug-in structure for security checks. Each check is a Python class that follows one interface and returns evidence in one common format.

### 2.2 Why
1. **Research comparison.** The project compares individual modules, rule-based fusion, AI-assisted fusion and adaptive orchestration. That only works if all modules produce comparable output.
2. **Orchestration.** In Phase 5, n8n will call each module as a separate step, so every module has its own endpoint.
3. **Cost-aware routing.** Each module declares a `cost` (`cheap` or `deep`), which Phase 8 will use to decide when to escalate.
4. **Resilience.** One failing module must never stop the others, so the runner isolates errors.
5. **Extensibility.** Future domains (OWASP API security, malware, cloud) are added as new modules without changing existing code.

### 2.3 Where it fits
```
n8n -> FastAPI -> [ module framework ] -> url_analyzer / domain_analyzer / typosquatting / reputation
```

---

## 3. Architectural Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | Each module is a class with `name`, `description`, `cost` and `analyze(event)` | One contract, so modules are interchangeable |
| 2 | Explicit registry list, not auto-discovery | Easier to read and debug. Adding a module is one line |
| 3 | Runner catches exceptions per module | A crashing module reports `status: error` and the rest still run |
| 4 | Each module has its own endpoint | n8n can call checks individually and route between them |
| 5 | `/analyze` keeps its Phase 1 fields and adds `module_results` | Backward compatible, so the Phase 1 workflow and validation script still work |
| 6 | Evidence schema is provisional | Phase 4 will finalize it after real modules exist |
| 7 | Placeholders return INFO severity with confidence 0.0 | Prevents a placeholder from being mistaken for a real finding |
| 8 | Per-module `duration_ms` is recorded | Latency is an evaluation metric in Phase 14 |

---

## 4. Folder Structure

```
backend/app/
├── __init__.py
├── main.py                       (rewritten: new endpoints)
├── schemas.py                    (new)
├── runner.py                     (new)
└── security_modules/
    ├── __init__.py
    ├── base.py                   (new)
    ├── registry.py               (new)
    ├── url_analyzer/__init__.py
    ├── domain_analyzer/__init__.py
    ├── typosquatting/__init__.py
    └── reputation/__init__.py
scripts/
└── validate_phase2.sh
```
Each folder needs an `__init__.py` so Python treats it as an importable package. There are 11 `.py` files in total under `backend/`.

---

## 5. File Explanations

### 5.1 `schemas.py`: shared data shapes
- **`SecurityEvent`:** the input (`event_id`, `event_type`, `payload`). Moved here from `main.py` so modules can import it.
- **`Severity`:** an Enum of allowed levels (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), which prevents typos.
- **`Evidence`:** one finding: `event_id`, `module`, `finding`, `severity`, `confidence` (0.0 to 1.0, enforced), `evidence` (a dict), `explanation`. It follows the format in the project specification.
- **`ModuleResult`:** one module run: `module`, `status` (`ok` or `error`), `duration_ms`, `evidence` list, and `error` text.

### 5.2 `security_modules/base.py`: the interface
- `SecurityModule` is an abstract base class (`ABC`). A subclass must implement `analyze()`, and Python refuses to create one that doesn't.
- Class attributes: `name`, `description`, `cost` (default `cheap`).
- Helper `not_implemented(event)` builds the placeholder evidence. Phase 3 replaces calls to it with real logic.

### 5.3 The four modules
Each lives in `security_modules/<name>/__init__.py`, so the folder itself is the importable module. Each subclasses `SecurityModule`:

| Module | Class | Intended check (Phase 3) |
|---|---|---|
| `url_analyzer` | `UrlAnalyzer` | URL length, HTTPS, IP-based URLs, suspicious characters |
| `domain_analyzer` | `DomainAnalyzer` | Domain age, suspicious TLD |
| `typosquatting` | `TyposquattingDetector` | Brand impersonation (for example `micros0ft-login.xyz`) |
| `reputation` | `ReputationChecker` | Known malicious, known safe, or unknown |

Currently each `analyze()` is a single line: `return self.not_implemented(event)`.

### 5.4 `security_modules/registry.py`
Holds a list of module instances and builds `REGISTRY`, a dictionary mapping module name to module object. To add a module: create it, then add one line here.

### 5.5 `runner.py`: `run_modules(event, names=None)`
1. Selects the named modules, or all of them if none are named.
2. For each module, starts a timer (`time.perf_counter`) and calls `analyze(event)` inside `try/except`.
3. On success, status is `ok`. On any exception, status is `error`, the error text is recorded, and the loop continues.
4. Returns a list of `ModuleResult` with timing.

### 5.6 `main.py`: endpoints (API version 0.2.0)

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness check (unchanged) |
| `GET /modules` | Lists registered modules: name, description, cost |
| `POST /modules/{module_name}/run` | Runs one module. Returns 404 for an unknown name and 422 for invalid input |
| `POST /analyze` | Runs all modules. Returns the Phase 1 fields (`status: "received"`, `payload_keys`, `processing_time_ms`) plus `module_results` |

---

## 6. Communication Flow

**One module:**
```
client -> POST /modules/url_analyzer/run
  -> main.py looks up "url_analyzer" in REGISTRY
  -> runner.py starts a timer and calls UrlAnalyzer.analyze(event)
  -> module returns [Evidence]
  -> runner.py wraps it as ModuleResult (status, duration, evidence, error)
  -> JSON response
```

**All modules (`/analyze`):** the same loop over every module in `REGISTRY`, with the Phase 1 fields added by `main.py`. The Phase 1 n8n workflow was **not changed**. It still forwards to `/analyze`.

---

## 7. How to Run

```bash
cd ~/ai-security-orchestrator
docker compose up -d
curl -s http://localhost:8000/modules | jq

curl -s -X POST http://localhost:8000/modules/url_analyzer/run \
  -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-001","payload":{"url":"https://micros0ft-login.xyz"}}' | jq

curl -s -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-002","payload":{"url":"https://micros0ft-login.xyz"}}' | jq
```
The API reloads automatically when files change (`--reload` plus the bind mount). If it doesn't, run `docker compose restart api`.

### Expected output (single module)
```json
{
  "module": "url_analyzer",
  "status": "ok",
  "duration_ms": 0.01,
  "evidence": [
    {
      "event_id": "EVT-001",
      "module": "url_analyzer",
      "finding": "Module not implemented yet",
      "severity": "INFO",
      "confidence": 0.0,
      "evidence": {},
      "explanation": "Placeholder until the real check is built in Phase 3."
    }
  ],
  "error": null
}
```

---

## 8. Validation

`scripts/validate_phase2.sh` runs nine checks:

| # | Check | Expected |
|---|---|---|
| 1 | `/modules` lists exactly the 4 modules | PASS |
| 2-5 | Each module runs on its own endpoint and returns evidence with the correct module name and event id | PASS x4 |
| 6 | `/analyze` runs all 4 modules with status `ok` | PASS |
| 7 | Phase 1 response fields preserved (`status: "received"`) | PASS |
| 8 | Unknown module returns HTTP 404 | PASS |
| 9 | Invalid input returns HTTP 422 | PASS |

**Result recorded:** `Passed: 9   Failed: 0`.

### Failure-isolation test (performed)
1. The `reputation` module was deliberately broken with `raise ValueError("test crash")`.
2. `/analyze` was called. Expected result: `reputation` reports `status: error` with the error text, and the other three modules report `ok`. The API did not crash.
3. The module was repaired, and `validate_phase2.sh` returned to 9/9.

### Regression check
| Check | Expected | Result |
|---|---|---|
| `./scripts/validate_phase1.sh` | 6/6 (n8n workflow must still be Published) | [ ] confirm and tick |

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'app.security_modules...'` | A folder lacks `__init__.py`, or a file wasn't created | Check that there are 11 `.py` files under `backend/` |
| `/modules` returns 404 or old output | Container didn't reload | `docker compose restart api` |
| `jq: command not found` | jq missing | `sudo apt install -y jq` |
| 422 on module run | Body lacks `event_id` | Include `"event_id"` |
| A file is empty or partial | A `cat` block was only partly pasted | Rerun the whole block (it overwrites the file) |
| Phase 1 validation fails at n8n | Workflow unpublished, or API crashed | `docker compose logs api`, then confirm **Published** in n8n |

---

## 10. Version Control

```bash
git add -A
git commit -m "Phase 2: security module framework"
git tag -a phase-2 -m "Phase 2 validated: module framework"
git push
git push origin phase-2
```
The README status table was updated to list Phase 2 as Implemented and Phases 3-15 as Planned.

---

## 11. Limitations and Notes
- The modules are placeholders. Nothing is detected yet.
- The Evidence schema may change in Phase 4, so Phase 3 modules should be written against it but expect adjustments.
- `/analyze` currently runs all modules sequentially in one process. Adaptive routing (running only some modules, escalating others) is done by n8n from Phase 5 onward.
- Error messages from failed modules are returned verbatim in `error`. This is acceptable for local development, and Phase 10 (privacy) will sanitize logs and outputs.

---

## 12. What Comes Next

**Phase 3: initial security checks.** Replace each placeholder with real logic, starting with `url_analyzer` (length, HTTPS, IP-based URL, suspicious characters), then domain age and TLD, typosquatting similarity against a trusted-brand list, and a local reputation list. Each will return real `Evidence` objects with meaningful severity and confidence.
