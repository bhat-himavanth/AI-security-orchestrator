"""Phase 24: the analyst sign-in switch (ANALYST_AUTH).

With ANALYST_AUTH=off the analyst actions (approve, reject, feedback, release, retry) need no audit token; the analyst id stays required.
Administrative endpoints (retention, anchoring, ingest, sandbox, expiry) always need the token. The default in the API is 'token';
docker-compose.override.yml sets it to 'off' for now.

The dashboard files (dashboard.py, dashboard.html and their tests) are replaced whole, from the guide; this script changes the four files that are too large to paste.

Run from the repository root:  python3 scripts/patch_phase24.py
Safe to run twice: a step that is already done says so and changes nothing.
"""
import re
import sys
from pathlib import Path

SWITCH = '''def analyst_auth_off() -> bool:
    """ANALYST_AUTH=off lets the analyst actions (approve, reject, feedback, release, retry) run without the token.
    The default is 'token'. Administrative endpoints (retention, anchoring, ingest, sandbox, expiry) always need the token."""
    return os.getenv("ANALYST_AUTH", "token").strip().lower() == "off"


'''

GUARD = '''def require_analyst_action(request: Request) -> None:
    """Approve, reject, feedback, release and retry: the token is needed unless ANALYST_AUTH=off. The analyst id is always required."""
    if not analyst_auth_off():
        require_audit_token(request)


'''

problems = []


def edit(path, steps):
    """steps: list of (label, already_done_text, old, new). Each old text must occur exactly once."""
    file = Path(path)
    if not file.exists():
        problems.append(f"{path} not found: run this from the repository root")
        return
    text = file.read_text()
    changed = False
    for label, done, old, new in steps:
        if done in text:
            print(f"  {path}: {label}: already done")
            continue
        if text.count(old) != 1:
            problems.append(f"{path}: {label}: expected the text once, found it {text.count(old)} times")
            continue
        text = text.replace(old, new)
        changed = True
        print(f"  {path}: {label}: done")
    if changed:
        file.write_text(text)


edit("backend/app/audit.py", [
    ("the switch", "def analyst_auth_off", "def check_token(given: str | None) -> None:", SWITCH + "def check_token(given: str | None) -> None:"),
])

route_steps = [("import", "    analyst_auth_off,\n", "    api_token,\n", "    analyst_auth_off,\n    api_token,\n"),
               ("the guard", "def require_analyst_action", "@app.on_event(\"startup\")\ndef create_audit_token", GUARD + "@app.on_event(\"startup\")\ndef create_audit_token")]
for route in ('/approvals/{approval_id}/decide', '/feedback', '/actions/{action_id}/retry', '/actions/{action_id}/release'):
    old = f'@app.post("{route}", dependencies=[Depends(require_audit_token)])'
    route_steps.append((route, f'@app.post("{route}", dependencies=[Depends(require_analyst_action)])', old, old.replace("require_audit_token", "require_analyst_action")))
edit("backend/app/main.py", route_steps)

edit("backend/app/assurance.py", [
    ("test isolation", '"ANALYST_AUTH"', '"SANDBOX_TEST_ALLOW"', '"SANDBOX_TEST_ALLOW", "ANALYST_AUTH"'),
])

edit("docker-compose.override.yml", [
    ("the setting", "ANALYST_AUTH=", "      - SANDBOX_URL=http://sandbox:8090\n",
     "      - SANDBOX_URL=http://sandbox:8090\n"
     "      # Phase 24: for now the analyst actions (approve, reject, feedback, release, retry) need no token.\n"
     "      # Put ANALYST_AUTH=token in the .env file (or delete the line below) to require the audit token again. Administrative calls always need it.\n"
     "      - ANALYST_AUTH=${ANALYST_AUTH:-off}\n"),
])

if problems:
    print("\nNOT PATCHED:")
    for line in problems:
        print("  -", line)
    sys.exit(1)
print("\nPhase 24 patch complete. Next: docker compose up -d --build")
