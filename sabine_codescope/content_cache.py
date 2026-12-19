"""Bounded in-memory source-content cache shared by analyzer modules.

One ``analyze()`` run hands the same source text to security, dead-code,
complexity and dependency modules when it fits in the per-run budget. This
avoids decoding and opening the same file several times without keeping an
unbounded amount of repository content in memory.
"""
from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
import sys
import threading
from typing import Optional

#: Maximum memory used for cached text in one analysis run (64 MiB).
DEFAULT_CONTENT_CACHE_BYTES = 64 * 1024 * 1024


class FileContentCache:
    """Thread-safe, byte-bounded LRU cache of decoded source text."""

    def __init__(self, max_bytes: int = DEFAULT_CONTENT_CACHE_BYTES):
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        self.max_bytes = max_bytes
        self._entries: "OrderedDict[str, tuple[str, int]]" = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.stores = 0
        self.evictions = 0

    def read(self, path: Path) -> str:
        """Return decoded text, reading and caching it only on a miss."""
        key = str(path)
        with self._lock:
            item = self._entries.get(key)
            if item is not None:
                self._entries.move_to_end(key)
                self.hits += 1
                return item[0]
            self.misses += 1

        # Read outside the lock so parallel scanners can overlap file I/O.
        text = Path(path).read_text(encoding="utf-8", errors="ignore")
        size = sys.getsizeof(text)
        if self.max_bytes > 0 and size <= self.max_bytes:
            with self._lock:
                old = self._entries.pop(key, None)
                if old is not None:
                    self._bytes -= old[1]
                while self._entries and self._bytes + size > self.max_bytes:
                    _, (_, evicted_size) = self._entries.popitem(last=False)
                    self._bytes -= evicted_size
                    self.evictions += 1
                self._entries[key] = (text, size)
                self._bytes += size
                self.stores += 1
        return text

    def stats(self) -> dict:
        """Return cache counters for scan metadata/benchmark reporting."""
        with self._lock:
            return {
                "hits": self.hits,
                "misses": self.misses,
                "stores": self.stores,
                "evictions": self.evictions,
                "entries": len(self._entries),
                "bytes": self._bytes,
                "max_bytes": self.max_bytes,
            }


def read_text(path: Path, cache: Optional[FileContentCache] = None) -> str:
    """Read UTF-8 source text through an optional shared cache."""
    if cache is not None:
        return cache.read(path)
    return Path(path).read_text(encoding="utf-8", errors="ignore")
