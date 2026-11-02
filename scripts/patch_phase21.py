"""Phase 21: the dashboard. Safe to run twice.

  backend/app/dashboard.py        GET /dashboard (the page) and two read-only summaries: /dashboard/api/overview and /dashboard/api/evaluation
  backend/app/web/dashboard.html  the page: one file, no external script, font or image
  backend/app/dashboard_test.py   tests of the summaries, of what the page may contain, and of the page itself
  scripts/demo_seed.sh            fills a DEMO environment with varied decisions and mail so the dashboard has something to show
  backend/app/main.py             mounts the router; version 0.21.0
  backend/app/sandbox_test.py     the endpoint part of the test now uses its own evaluation folder, so a text model you switched on cannot change its verdicts
"""
from pathlib import Path

FILE = Path("backend/app/main.py")
EDITS = [
    ("from app.decision import Decision, decide_baseline\n", "from app.dashboard import router as dashboard_router\nfrom app.decision import Decision, decide_baseline\n", "from app.dashboard import router"),
    ('app = FastAPI(title="AI Security Orchestrator API", version="0.19.0")\n', 'app = FastAPI(title="AI Security Orchestrator API", version="0.21.0")\napp.include_router(dashboard_router)\n', "app.include_router(dashboard_router)"),
]
text = FILE.read_text()
for old, new, marker in EDITS:
    if marker in text:
        print(f"already patched: {marker}")
        continue
    assert old in text, f"main.py: text not found: {old[:70]!r}"
    text = text.replace(old, new, 1)
    print(f"patched: {marker}")
FILE.write_text(text)
TEST = Path("backend/app/sandbox_test.py")
OLD = '    os.environ["INTEL_ENABLED"] = "false"\n    from app import audit, main as service_app'
NEW = '    os.environ["INTEL_ENABLED"] = "false"\n    os.environ["EVAL_DIR"] = folder  # no text model of the live system may change the verdicts under test\n    from app import audit, main as service_app'
body = TEST.read_text()
if 'os.environ["EVAL_DIR"] = folder' in body:
    print("already patched: sandbox_test.py")
else:
    assert OLD in body, "sandbox_test.py: text not found"
    TEST.write_text(body.replace(OLD, NEW, 1))
    print("patched: sandbox_test.py")
for name in ("backend/app/dashboard.py", "backend/app/web/dashboard.html", "backend/app/dashboard_test.py", "scripts/demo_seed.sh"):
    print(("ok      " if Path(name).exists() else "MISSING ") + name)
