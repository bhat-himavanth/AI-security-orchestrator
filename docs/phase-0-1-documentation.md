# AI Security Orchestrator: Phase 0 and Phase 1 Documentation

**Project:** AI-Driven Cost-Aware Adaptive Multi-Layer Security Orchestrator for Resource-Constrained Organizations
**Scope of this document:** Phase 0 (environment preparation) and Phase 1 (core orchestrator pipe)
**Author:** Himavanth

---

## 1. Status Summary

| Item | Status |
|---|---|
| Phase 0: WSL2 + Ubuntu 24.04 | Implemented |
| Phase 0: Docker Desktop with WSL integration | Implemented |
| Phase 0: Python 3.12, Git, venv, `.gitignore` | Implemented |
| Phase 0: Ollama installed on Windows (no model pulled) | Implemented |
| Phase 1: FastAPI service (`/health`, `/analyze`) | Implemented |
| Phase 1: n8n webhook to FastAPI workflow | Implemented |
| Phases 2-15 (modules, evidence, AI, policy, privacy, audit, evaluation) | Planned |

Rule used throughout the project: nothing is marked **Implemented** until its validation checks have passed.

---

## 2. Target Architecture (context)

The project is a lightweight orchestration layer that sits above existing security controls:

```
SECURITY EVENT -> cheap checks -> evidence -> fusion -> local AI
              -> risk + confidence -> (confident | uncertain -> deeper analysis -> AI again)
              -> policy engine -> response -> local audit DB
```

Phases 0 and 1 build only the foundation and the first link of this chain: **event in, orchestrator, backend, response out**.

---

## 3. Phase 0: Environment Preparation

### 3.1 What was built
A reproducible development environment on a Windows 11 laptop (Intel i5-9300H, 16 GB RAM, no dedicated GPU).

### 3.2 Why
Every later phase depends on this base. Verifying it first prevents setup problems from being mistaken for code problems later.

### 3.3 Where each tool runs and why

| Tool | Runs where | Reason |
|---|---|---|
| Ubuntu 24.04 (WSL2) | Inside Windows | Linux shell for development |
| Docker Desktop | Windows, integrated with WSL | Hosts n8n and the API as containers |
| Python 3.12 + venv | Inside Ubuntu | Local tooling and later security modules |
| Git | Inside Ubuntu | Version control |
| Ollama | Native on Windows | Simplest CPU-only setup. Only needed in Phase 7 |

### 3.4 Architectural decisions
1. **Project lives in the Linux filesystem (`~/ai-security-orchestrator`), not `/mnt/c`.** Cross-filesystem access is much slower and causes permission problems with Docker volumes.
2. **WSL memory capped via `.wslconfig` (8 GB RAM, 6 processors, 4 GB swap).** This protects the 16 GB machine and leaves headroom for Windows and Ollama.
3. **Ollama is installed but no model is pulled.** An idle Ollama uses little memory. RAM is consumed only when a model is loaded, and a small quantized model will be chosen in Phase 7.
4. **n8n and PostgreSQL run in Docker, not installed directly.** Simpler, reproducible, and easy to remove.

### 3.5 Procedure performed
1. Checked virtualization (Task Manager, Performance, CPU) and free disk space.
2. Installed WSL2 and Ubuntu 24.04 with `wsl --install -d Ubuntu-24.04`. Confirmed with `wsl -l -v` (VERSION 2).
3. Created `%USERPROFILE%\.wslconfig`:
   ```ini
   [wsl2]
   memory=8GB
   processors=6
   swap=4GB
   ```
   Applied with `wsl --shutdown`.
4. Installed Docker Desktop, enabled the WSL 2 engine and the Ubuntu integration toggle.
5. In Ubuntu: updated packages, installed `python3 python3-venv python3-pip git curl build-essential`, configured Git identity and `init.defaultBranch main`.
6. Created the project folder, ran `git init`, and created the virtual environment:
   ```bash
   cd ~/ai-security-orchestrator
   python3 -m venv .venv
   source .venv/bin/activate
   ```
7. Created `.gitignore` (excludes `.venv/`, `.env` and `.env.*` except `.env.example`, databases, logs, caches, IDE files, `docker-compose.override.yml`) so secrets are never committed.
8. Installed Ollama on Windows.

### 3.6 Issue encountered: Ollama download failure
- **Symptom:** `winget install -e --id Ollama.Ollama` failed with `InternetOpenUrl() failed, 0x80072efd`, and the Ollama website would not load in the browser.
- **Cause:** a network-level problem (blocked or failing route to GitHub and ollama.com via DNS or ISP). It was not a problem with Windows or Ollama.
- **Resolution path:** test connectivity with `Test-NetConnection`, change DNS to 1.1.1.1 / 8.8.8.8, or use a different network. Installation was then completed.
- **Lesson:** Docker Hub was unaffected, so the project could continue while Ollama was pending.

### 3.7 Validation (all passed)
| Check | Expected |
|---|---|
| `wsl -l -v` | Ubuntu-24.04, VERSION 2 |
| `python3 --version` | 3.12.x |
| `git --version` | 2.4x |
| `docker run --rm hello-world` | "Hello from Docker!" |
| `docker compose version` | v2.x |
| `free -h` | about 7.7 GiB total (confirms the cap) |
| `curl.exe http://localhost:11434` (PowerShell) | "Ollama is running" |

**Note:** Ollama on Windows listens on Windows localhost, so it is checked from PowerShell, not from Ubuntu. Docker containers will reach it later through `host.docker.internal:11434`.

---

## 4. Phase 1: Core Orchestrator (n8n to FastAPI)

### 4.1 What is being built
A pipeline where n8n receives a security event over a webhook, forwards it to a FastAPI service, and returns the API's response to the caller.

```
curl -> n8n Webhook -> n8n HTTP Request -> FastAPI /analyze -> response -> curl
```

### 4.2 Why
This is the backbone of the framework. Every later component (security modules, evidence fusion, AI, policy) is added behind the `/analyze` endpoint or as extra n8n nodes. If this pipe is verified now, later failures can be isolated to new logic.

### 4.3 Role split (as designed)
- **n8n:** orchestration (receive events, route, call services, later conditional escalation).
- **FastAPI:** security logic backend (later: modules, evidence, validation).
- This keeps orchestration separate from analysis, so modules stay replaceable.

### 4.4 Architectural decisions
1. **Both services run as Docker containers on one Compose network.** n8n reaches the API at `http://api:8000`. `localhost` inside a container refers to the container itself, so using it is the most common mistake.
2. **Ports bound to `127.0.0.1`.** Nothing is exposed beyond the laptop, which supports the project's privacy requirement.
3. **Source code mounted into the API container with `--reload`.** Code edits apply immediately without rebuilding.
4. **n8n data stored in the named volume `n8n_data`.** Workflows and the owner account survive restarts. `docker compose down -v` would delete them and must not be used.
5. **`N8N_SECURE_COOKIE=false`.** Required only because local access uses plain `http`.
6. **No security logic yet.** `/analyze` only echoes metadata, so any failure is a plumbing failure.

### 4.5 Folder structure
```
ai-security-orchestrator/
├── docker-compose.yml
├── .gitignore
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── __init__.py
│       └── main.py
└── workflows/            # exported n8n workflow JSON files
```

### 4.6 File explanations

**`backend/requirements.txt`**
```
fastapi>=0.115,<1.0
uvicorn[standard]>=0.30,<1.0
```
FastAPI is the web framework. Uvicorn is the server that runs it.

**`backend/Dockerfile`**
```dockerfile
FROM python:3.12-slim
WORKDIR /code
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
```
Copying `requirements.txt` before the code lets Docker cache the dependency layer. `--host 0.0.0.0` makes the server reachable from other containers.

**`backend/app/main.py`**
```python
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="AI Security Orchestrator API", version="0.1.0")


class SecurityEvent(BaseModel):
    event_id: str
    event_type: str = "email"
    payload: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze(event: SecurityEvent):
    started = time.perf_counter()
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "payload_keys": list(event.payload.keys()),
        "status": "received",
        "processing_time_ms": elapsed_ms,
    }
```
- `SecurityEvent` is the input contract. FastAPI rejects malformed input with HTTP 422, which is the first layer of input validation.
- `/health` lets any service check that the API is alive.
- `/analyze` is the single entry point that later phases will extend.
- `processing_time_ms` is included from the start because latency is a planned evaluation metric.
- It returns only the payload **keys**, not the values, which fits the data-minimization principle.

**`docker-compose.yml`**
```yaml
services:
  api:
    build: ./backend
    container_name: orchestrator-api
    ports:
      - "127.0.0.1:8000:8000"
    volumes:
      - ./backend/app:/code/app

  n8n:
    image: docker.n8n.io/n8nio/n8n:latest
    container_name: orchestrator-n8n
    ports:
      - "127.0.0.1:5678:5678"
    environment:
      - GENERIC_TIMEZONE=Asia/Kolkata
      - TZ=Asia/Kolkata
      - N8N_SECURE_COOKIE=false
      - WEBHOOK_URL=http://localhost:5678/
    volumes:
      - n8n_data:/home/node/.n8n
    depends_on:
      - api

volumes:
  n8n_data:
```
Before publishing the project, pin the n8n image to a specific version instead of `latest` so results are reproducible.

### 4.7 n8n workflow (`Phase1 - Echo`)

**Node 1: Webhook**
- HTTP Method: `POST`
- Path: `security-event`
- Respond: `When Last Node Finishes`
- Response Data: `First Entry JSON`

**Node 2: HTTP Request**
- Method: `POST`
- URL: `http://api:8000/analyze`
- Send Body: on, Body Content Type: JSON, Specify Body: Using JSON
- JSON (Expression mode): `{{ $json.body }}`

The Webhook node wraps incoming requests as `headers / params / query / body`. Only `body` is forwarded to the API. If the API returns 422, use `{{ JSON.stringify($json.body) }}`.

### 4.8 Communication flow
1. A client sends `POST /webhook/security-event` (or `/webhook-test/...` in test mode) to n8n on port 5678.
2. n8n's Webhook node receives the request.
3. n8n's HTTP Request node calls `http://api:8000/analyze` over the Docker network.
4. FastAPI validates the body against `SecurityEvent` and returns JSON.
5. n8n returns that JSON to the original caller.

### 4.9 Commands
```bash
# start
docker compose up -d --build
docker compose ps

# test the API alone
curl http://localhost:8000/health
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-001","event_type":"email","payload":{"url":"https://micros0ft-login.xyz"}}'

# test through n8n (test mode: click "Listen for test event" first)
curl -X POST http://localhost:5678/webhook-test/security-event \
  -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-002","event_type":"email","payload":{"url":"https://micros0ft-login.xyz"}}'

# test through n8n (production mode: workflow must be published)
curl -X POST http://localhost:5678/webhook/security-event \
  -H "Content-Type: application/json" \
  -d '{"event_id":"EVT-003","event_type":"email","payload":{"url":"https://micros0ft-login.xyz"}}'
```
Test URLs contain `webhook-test` and work once per click of Listen. Production URLs contain `webhook` and work while the workflow is published.

### 4.10 Expected output
```json
{
  "event_id": "EVT-001",
  "event_type": "email",
  "received_at": "2026-10-04T10:15:30.123456+00:00",
  "payload_keys": ["url"],
  "status": "received",
  "processing_time_ms": 0.002
}
```

### 4.11 Day-to-day commands
| Action | Command |
|---|---|
| Start | `docker compose up -d` |
| Stop (data kept) | `docker compose down` |
| API logs | `docker compose logs -f api` |
| n8n logs | `docker compose logs -f n8n` |
| Rebuild after dependency changes | `docker compose up -d --build` |

### 4.12 Troubleshooting
| Symptom | Cause and fix |
|---|---|
| Cannot connect to the Docker daemon | Docker Desktop is not running. Start it. |
| Port already allocated | Change the left port number, for example `127.0.0.1:8001:8000`. |
| Image download stuck or timing out | Network issue as in section 3.6. Change DNS or network. |
| n8n `ENOTFOUND api` / `ECONNREFUSED` | `localhost` was used. Use `http://api:8000/analyze`. |
| API returns 422 | Wrong body forwarded. Check the expression or use the `JSON.stringify` fallback. |
| 404 on `/webhook/...` | Workflow not published or path typo. |
| `curl` hangs on the n8n URL | Webhook Respond option is not `When Last Node Finishes`. |

---

## 5. Version Control
Workflow exports (`workflows/*.json`) and all code are committed. n8n **credential** exports and `.env` files must never be committed. Commit used for this phase:
```bash
git add .
git commit -m "Phase 1: n8n to FastAPI echo pipeline"
```

---

## 6. Security and Privacy Notes (carried forward)
- Services are bound to `127.0.0.1` only.
- Secrets belong in `.env`, which is git-ignored.
- The API currently returns payload keys only, not values.
- Email or event content will be treated as **untrusted data**, never as instructions. This matters for the prompt-injection tests in Phase 12.

---

## 7. Phase 1 Validation Record (fill in as checks pass)

| # | Check | Expected | Result |
|---|---|---|---|
| 1 | `docker compose ps` | both containers running | [x] |
| 2 | `curl localhost:8000/health` | `{"status":"ok"}` | [x] |
| 3 | Direct POST to `:8000/analyze` | `"status":"received"` | [x] |
| 4 | POST to n8n `/webhook-test/` | same JSON via n8n | [x] |
| 5 | POST to n8n `/webhook/` | same JSON via n8n | [x] |
| 6 | `git log --oneline` | shows the Phase 1 commit | [x] |

Phase 1 moves from "pending validation" to **Implemented** once all six pass.

---

## 8. What Comes Next
**Phase 2: Security module framework.** A common module interface under `security_modules/` (`url_analyzer`, `domain_analyzer`, `typosquatting`, `reputation`) so every check can later return the same structured evidence format.
