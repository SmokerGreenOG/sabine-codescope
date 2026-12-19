"""Optional content-addressed cache for per-file security findings.

Cache entries are keyed by relative path and the SHA-256 of the decoded file
text. A changed file therefore misses automatically. The cache also records
the active rule fingerprint; any scanner-rule change invalidates the whole
file. Only redacted/contextual findings are stored, never raw secrets.

The cache is opt-in (``ScanPolicy(security_cache=True)``) and lives outside
the analysed project in the user's cache directory unless ``cache_dir`` is
explicitly supplied. Cache I/O failures never fail or alter a scan.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
from typing import Iterable, Optional

CACHE_FORMAT_VERSION = 1
MAX_CACHE_FILE_BYTES = 128 * 1024 * 1024
_SECRET_FINDING_KEYS = {
    "file", "line", "rule_id", "value_hash", "redacted_hint", "confidence",
    "requires_verification", "fingerprint",
}
_UNSAFE_FINDING_KEYS = {
    "file", "line", "rule_id", "context", "confidence", "severity",
    "requires_verification", "fingerprint",
}


def _is_valid_finding(item: object, rel: str, keys: set[str]) -> bool:
    if not isinstance(item, dict) or set(item.keys()) != keys:
        return False
    if item.get("file") != rel or not isinstance(item.get("rule_id"), str):
        return False
    line = item.get("line")
    if not isinstance(line, int) or isinstance(line, bool) or line < 1:
        return False
    confidence = item.get("confidence")
    if (not isinstance(confidence, (int, float)) or isinstance(confidence, bool)):
        return False
    for key in ("fingerprint", "value_hash", "redacted_hint", "context"):
        if key in keys and not isinstance(item.get(key), str):
            return False
    if "severity" in keys and item.get("severity") not in ("high", "medium", "low", "critical"):
        return False
    if "requires_verification" in keys and not isinstance(item.get("requires_verification"), bool):
        return False
    return True


def default_cache_root() -> Path:
    """Return the per-user cache directory (never inside the project)."""
    env_dir = os.environ.get("CODEScope_CACHE_DIR") or os.environ.get("CODESCOPE_CACHE_DIR")
    if env_dir:
        return Path(env_dir)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "sabine-codescope"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "sabine-codescope"
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return Path(xdg) / "sabine-codescope"
    return Path.home() / ".cache" / "sabine-codescope"


def project_cache_key(root: Path | str) -> str:
    """Stable, non-reversible key for a project root path."""
    canonical = os.path.normcase(os.path.realpath(str(root)))
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()[:24]


def cache_path_for(root: Path | str, cache_dir: Path | str | None = None) -> Path:
    directory = Path(cache_dir) if cache_dir is not None else default_cache_root() / "security"
    return directory / f"security-{project_cache_key(root)}.json"


class SecurityScanCache:
    """Thread-safe per-project file-findings cache with atomic persistence."""

    def __init__(self, root: Path | str, rules_hash: str,
                 cache_dir: Path | str | None = None):
        self.root = Path(root)
        self.rules_hash = rules_hash
        self.path = cache_path_for(self.root, cache_dir)
        self._lock = threading.Lock()
        self.entries: dict[str, dict] = {}
        self.hits = 0
        self.misses = 0
        self.stores = 0
        self.load_error: Optional[str] = None
        self.save_error: Optional[str] = None
        self.invalidated = False
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            if self.path.stat().st_size > MAX_CACHE_FILE_BYTES:
                self.load_error = f"cache file exceeds {MAX_CACHE_FILE_BYTES} bytes"
                return
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception as exc:  # corrupt/unreadable optional cache -> empty
            self.load_error = f"{type(exc).__name__}: {exc}"
            return
        if not isinstance(raw, dict) or raw.get("schema_version") != CACHE_FORMAT_VERSION:
            self.invalidated = True
            return
        if raw.get("rules_hash") != self.rules_hash:
            self.invalidated = True
            return
        entries = raw.get("entries")
        if not isinstance(entries, dict):
            self.invalidated = True
            return
        valid: dict[str, dict] = {}
        dropped = False
        for rel, entry in entries.items():
            if not isinstance(rel, str) or not isinstance(entry, dict):
                dropped = True
                continue
            digest = entry.get("sha256")
            secrets = entry.get("secrets")
            unsafe = entry.get("unsafe")
            ph = entry.get("placeholders_skipped")
            if (not isinstance(digest, str) or len(digest) != 64
                    or any(ch not in "0123456789abcdef" for ch in digest)):
                dropped = True
                continue
            if not isinstance(secrets, list) or not isinstance(unsafe, list):
                dropped = True
                continue
            if not isinstance(ph, int) or isinstance(ph, bool) or ph < 0:
                dropped = True
                continue
            if (not all(_is_valid_finding(item, rel, _SECRET_FINDING_KEYS) for item in secrets)
                    or not all(_is_valid_finding(item, rel, _UNSAFE_FINDING_KEYS) for item in unsafe)):
                dropped = True
                continue
            valid[rel] = entry
        if dropped:
            self.invalidated = True
        self.entries = valid

    def lookup(self, rel: str, content_hash: str) -> Optional[dict]:
        """Return cached per-file findings on an exact content match."""
        with self._lock:
            entry = self.entries.get(rel)
            if (isinstance(entry, dict)
                    and entry.get("sha256") == content_hash
                    and isinstance(entry.get("secrets"), list)
                    and isinstance(entry.get("unsafe"), list)
                    and isinstance(entry.get("placeholders_skipped"), int)):
                self.hits += 1
                return {
                    "secrets": copy.deepcopy(entry["secrets"]),
                    "unsafe": copy.deepcopy(entry["unsafe"]),
                    "placeholders_skipped": entry["placeholders_skipped"],
                }
            self.misses += 1
            return None

    def store(self, rel: str, content_hash: str, secrets: list, unsafe: list,
              placeholders_skipped: int) -> None:
        with self._lock:
            self.entries[rel] = {
                "sha256": content_hash,
                "secrets": copy.deepcopy(secrets),
                "unsafe": copy.deepcopy(unsafe),
                "placeholders_skipped": int(placeholders_skipped),
            }
            self.stores += 1

    def save(self, active_rels: Optional[Iterable[str]] = None) -> None:
        """Atomically persist entries; failures set ``save_error`` only."""
        try:
            with self._lock:
                entries = dict(self.entries)
            if active_rels is not None:
                active = set(active_rels)
                entries = {rel: entry for rel, entry in entries.items() if rel in active}
                with self._lock:
                    self.entries = dict(entries)
            payload = {
                "schema_version": CACHE_FORMAT_VERSION,
                "rules_hash": self.rules_hash,
                "entries": entries,
            }
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent)
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_name, self.path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except Exception as exc:  # optional cache must never break a scan
            self.save_error = f"{type(exc).__name__}: {exc}"

    def stats(self) -> dict:
        with self._lock:
            return {
                "enabled": True,
                "hits": self.hits,
                "misses": self.misses,
                "stores": self.stores,
                "entries": len(self.entries),
                "rules_hash": self.rules_hash,
                "invalidated": self.invalidated,
                "load_error": self.load_error,
                "save_error": self.save_error,
            }
