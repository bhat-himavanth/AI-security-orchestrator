"""Phase 20: the final evaluation and the assurance checks.

  backend/app/finaleval.py        ablation of the mail layers over real mail (collect once, show many times), cost, how often AI and sandbox run
  backend/app/data/finaleval.json the signal families and the operating points
  backend/app/assurance.py        privacy, audit and human-override checks run against the real API with invented, canary-laden mail
  .gitignore                      the stored evaluation records (they describe your own mail) stay out of git

Safe to run twice. New files of this phase: finaleval.py, finaleval_test.py, assurance.py, assurance_test.py, data/finaleval.json, scripts/validate_phase20.sh.
"""
from pathlib import Path

IGNORE = "backend/app/data/eval/final/"
ignore = Path(".gitignore")
lines = ignore.read_text().splitlines() if ignore.exists() else []
if IGNORE in lines:
    print("already patched: .gitignore")
else:
    ignore.write_text("\n".join([*lines, IGNORE]) + "\n")
    print("patched: .gitignore")
