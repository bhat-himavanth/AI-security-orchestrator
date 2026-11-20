"""Phase 28a: the changes to existing files (retention for the API windows, the poll endpoints, the log folder in the
compose file). The new files come from the guide.

Run from the repository root:  python3 scripts/patch_phase28a.py
Safe to run twice: a step that is already done says so and changes nothing. If a file differs from Phase 27 the script
stops before writing that file and names the step.
"""
import sys
from pathlib import Path

problems = []


def edit(path, steps):
    file = Path(path)
    if not file.exists():
        problems.append(f"{path} not found: run this from the repository root")
        return
    text = file.read_text()
    changed, done = 0, 0
    for number, (old, new) in enumerate(steps, start=1):
        if new in text:  # already done (the new text can contain the old one, so test the new text first)
            done += 1
            continue
        if text.count(old) != 1:
            problems.append(f"{path}: step {number}: expected the old text once, found it {text.count(old)} times")
            return
        text = text.replace(old, new)
        changed += 1
    if changed:
        file.write_text(text)
    print(f"  {path}: {changed} changed, {done} already done")


edit('backend/app/apisec/windows.py', [
    ('window (5 minutes) of history.\n"""\nimport threading\nfrom collections import OrderedDict, deque\n',
     'window (5 minutes) of history.\n\nRetention (Phase 28a): a key nobody has touched for one window length (by the wall clock) is dropped by expire(),\nwhich ingest calls after every batch and the retention run calls every hour. After a key rotation the windows are\nemptied, because their keys were made with the old key and can no longer be matched.\n"""\nimport threading\nimport time\nfrom collections import OrderedDict, deque\n'),
    ('class Windows:\n    def __init__(self, seconds: float, max_keys: int, max_items: int):\n        self.seconds, self.max_keys, self.max_items = seconds, max_keys, max_items\n        self._data: OrderedDict[tuple[str, str], deque] = OrderedDict()\n        self.lock = threading.RLock()\n',
     'class Windows:\n    def __init__(self, seconds: float, max_keys: int, max_items: int, clock=time.monotonic):\n        self.seconds, self.max_keys, self.max_items, self.clock = seconds, max_keys, max_items, clock\n        self._data: OrderedDict[tuple[str, str], deque] = OrderedDict()\n        self._touched: dict[tuple[str, str], float] = {}\n        self.lock = threading.RLock()\n'),
    ('            self._data.move_to_end(entry)\n            items.append((ts, *item))\n            while len(self._data) > self.max_keys:\n                self._data.popitem(last=False)\n\n',
     '            self._data.move_to_end(entry)\n            self._touched[entry] = self.clock()\n            items.append((ts, *item))\n            while len(self._data) > self.max_keys:\n                gone, _ = self._data.popitem(last=False)\n                self._touched.pop(gone, None)\n\n    def expire(self) -> int:\n        """Drop the keys not touched for one window length. The oldest-touched keys come first, so this stops early."""\n        with self.lock:\n            limit, dropped = self.clock() - self.seconds, 0\n            while self._data:\n                entry = next(iter(self._data))\n                touched = self._touched.get(entry)\n                if touched is not None and touched >= limit:\n                    break\n                self._data.popitem(last=False)\n                self._touched.pop(entry, None)\n                dropped += 1\n            return dropped\n\n'),
    ('            self._data.clear()\n',
     '            self._data.clear()\n            self._touched.clear()\n'),
])

edit('backend/app/apisec/collect.py', [
    ('def reset_windows() -> None:\n    """Forget all counters (tests, and after a change of the window settings)."""\n    global _windows\n',
     'def reset_windows() -> None:\n    """Forget all counters (tests, after a change of the window settings, and after a key rotation)."""\n    global _windows\n'),
    ('        _windows = None\n\n',
     '        _windows = None\n\n\ndef expire_windows() -> int:\n    """Drop window keys idle for one window length; returns how many. Nothing to do before the first batch."""\n    with _setup:\n        return _windows.expire() if _windows is not None else 0\n\n'),
    ('    audit = get_store().record_api_batch(summary)\n    verdicts.sort(key=lambda item: -item["risk"])\n',
     '    audit = get_store().record_api_batch(summary)\n    expire_windows()\n    verdicts.sort(key=lambda item: -item["risk"])\n'),
])

edit('backend/app/retention.py', [
    ('        store.record_system("key_rotated", {"from": old_id, "to": new_id, "reason": reason})\n        return {"from": old_id, "to": new_id, "reason": reason}\n',
     '        store.record_system("key_rotated", {"from": old_id, "to": new_id, "reason": reason})\n        from app.apisec import collect  # the API windows are keyed with the old key: they can no longer be matched\n        collect.reset_windows()\n        return {"from": old_id, "to": new_id, "reason": reason}\n'),
    ('        result["pruned"] = store.prune_tables(table_days(config), dry_run)\n        return result\n',
     '        result["pruned"] = store.prune_tables(table_days(config), dry_run)\n        if not dry_run:\n            from app.apisec import collect\n            result["api_window_keys_expired"] = collect.expire_windows()\n        return result\n'),
])

edit('backend/app/main.py', [
    ('from fastapi.responses import JSONResponse\n\nfrom app.apisec import collect as api_collect\nfrom app.apisec.records import ApiBatch\n',
     'from fastapi.responses import JSONResponse\nfrom pydantic import BaseModel\n\nfrom app.apisec import collect as api_collect\nfrom app.apisec import poller as api_poller\nfrom app.apisec.records import ApiBatch\n'),
    ('\n@app.get("/apisec/status")\n',
     '\nclass PollRequest(BaseModel):\n    sources: list[str] | None = None  # the names in data/api_poller.json; none means all\n\n\n@app.post("/apisec/poll")\ndef apisec_poll(request: PollRequest | None = None, mode: Mode | None = None):\n    """One pass over the access logs of data/api_poller.json: new complete lines go to the API module (n8n, every minute)."""\n    try:\n        return api_poller.poll_once(names=(request.sources if request else None), mode=mode)\n    except api_poller.PollError as error:\n        raise HTTPException(status_code=409 if "already running" in str(error) else 400, detail=str(error))\n    except PrivacyError:\n        raise HTTPException(status_code=500, detail="export blocked by the privacy check")\n\n\n@app.get("/apisec/poll/status")\ndef apisec_poll_status():\n    """The log sources, their size, how far each was read, and the counters. No log content."""\n    try:\n        return api_poller.status()\n    except api_poller.PollError as error:\n        raise HTTPException(status_code=400, detail=str(error))\n\n\n@app.get("/apisec/status")\n'),
])

edit('docker-compose.yml', [
    ('      - ./backend/app:/code/app\n\n',
     '      - ./backend/app:/code/app\n      - ${API_LOG_DIR:-./logs}:/logs:ro   # access logs for the API poller (Phase 28a), read only\n\n'),
])

if problems:
    print("\nNOT DONE:")
    for problem in problems:
        print("  " + problem)
    sys.exit(1)
print("\nPhase 28a patch: done")
