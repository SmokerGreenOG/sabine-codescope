"""Bounded in-memory source-content cache shared by analyzer modules.

One ``analyze()`` run hands the same source text to security, dead-code,
complexity and dependency modules when it fits in the per-run budget. This
avoids decoding and opening the same file several times without keeping an
unbounded amount of repository content in memory.

The byte budget covers cached decoded text only; dictionary keys, per-file
stat signatures (used to detect files changing during a scan) and other scan
structures live outside that budget. Total process memory is therefore not
capped by ``max_bytes``.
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
        self._signatures: dict[str, tuple[int, int]] = {}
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
        file_path = Path(path)
        before = file_path.stat()
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        after = file_path.stat()
        before_sig = (before.st_size, before.st_mtime_ns)
        after_sig = (after.st_size, after.st_mtime_ns)
        if before_sig != after_sig:
            raise OSError(f"File changed while being read: {file_path}")
        size = sys.getsizeof(text)
        with self._lock:
            prior = self._signatures.get(key)
            if prior is not None and prior != after_sig:
                raise OSError(f"File changed during scan: {file_path}")
            self._signatures[key] = after_sig
            if self.max_bytes > 0 and size <= self.max_bytes:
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
                "tracked_files": len(self._signatures),
            }


def read_text(path: Path, cache: Optional[FileContentCache] = None) -> str:
    """Read UTF-8 source text through an optional shared cache."""
    if cache is not None:
        return cache.read(path)
    return Path(path).read_text(encoding="utf-8", errors="ignore")
