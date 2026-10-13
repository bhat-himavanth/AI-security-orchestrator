import json
import os
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[1] / "data"


def feeds_dir() -> Path:
    return Path(os.getenv("INTEL_FEEDS_DIR") or DATA_DIR / "feeds")


def db_path() -> Path:
    return feeds_dir() / "intel.db"


def intel_enabled() -> bool:
    """Set INTEL_ENABLED=false to run with the local JSON files only (static baseline)."""
    return os.getenv("INTEL_ENABLED", "true").lower() != "false"


def load_sources() -> dict:
    path = Path(os.getenv("INTEL_SOURCES_FILE") or DATA_DIR / "sources.json")
    return json.loads(path.read_text(encoding="utf-8"))
