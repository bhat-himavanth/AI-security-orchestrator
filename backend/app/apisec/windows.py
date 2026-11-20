"""Sliding time windows per client, account and token, kept in memory.

Keys are keyed hashes (app/privacy.py pseudonym), never addresses, account names or tokens. Time is the time in the
records, so a replayed log behaves like live traffic. Memory is bounded: the least recently used keys are dropped
first, and each key keeps at most a fixed number of items. A restart empties the windows, which costs at most one
window (5 minutes) of history.

Retention (Phase 28a): a key nobody has touched for one window length (by the wall clock) is dropped by expire(),
which ingest calls after every batch and the retention run calls every hour. After a key rotation the windows are
emptied, because their keys were made with the old key and can no longer be matched.
"""
import threading
import time
from collections import OrderedDict, deque


class Windows:
    def __init__(self, seconds: float, max_keys: int, max_items: int, clock=time.monotonic):
        self.seconds, self.max_keys, self.max_items, self.clock = seconds, max_keys, max_items, clock
        self._data: OrderedDict[tuple[str, str], deque] = OrderedDict()
        self._touched: dict[tuple[str, str], float] = {}
        self.lock = threading.RLock()

    def add(self, kind: str, key: str, ts: float, item: tuple) -> None:
        with self.lock:
            entry = (kind, key)
            items = self._data.get(entry)
            if items is None:
                items = self._data[entry] = deque(maxlen=self.max_items)
            self._data.move_to_end(entry)
            self._touched[entry] = self.clock()
            items.append((ts, *item))
            while len(self._data) > self.max_keys:
                gone, _ = self._data.popitem(last=False)
                self._touched.pop(gone, None)

    def expire(self) -> int:
        """Drop the keys not touched for one window length. The oldest-touched keys come first, so this stops early."""
        with self.lock:
            limit, dropped = self.clock() - self.seconds, 0
            while self._data:
                entry = next(iter(self._data))
                touched = self._touched.get(entry)
                if touched is not None and touched >= limit:
                    break
                self._data.popitem(last=False)
                self._touched.pop(entry, None)
                dropped += 1
            return dropped

    def recent(self, kind: str, key: str) -> list[tuple]:
        """The items of one key that fall inside the window, which ends at the newest item of that key."""
        with self.lock:
            items = self._data.get((kind, key))
            if not items:
                return []
            newest = max(item[0] for item in items)
            while items and items[0][0] < newest - self.seconds:
                items.popleft()
            return [item for item in items if item[0] >= newest - self.seconds]

    def size(self) -> int:
        with self.lock:
            return len(self._data)

    def clear(self) -> None:
        with self.lock:
            self._data.clear()
            self._touched.clear()
