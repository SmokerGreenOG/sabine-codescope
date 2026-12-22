"""Optional authenticated, multi-process-safe cache for per-file security findings.

Cache entries are keyed by relative path and the SHA-256 of the decoded file
text. A changed file therefore misses automatically. The cache also records
the active rule fingerprint; any scanner-rule change invalidates the whole
file. Only redacted/contextual findings are stored, never raw secrets.

Integrity
---------
Every cache file carries an HMAC-SHA256 over its canonical payload. The key is
kept in a separate per-user key file (never inside the cache JSON). A cache
file edited externally, truncated, malformed or written by an older format is
ignored and rescanned; it can never turn a dirty scan into cached-clean hits.
Like any local file, a process running with the same user's rights can read the
key file. This protects against accidental or external cache-file edits, not
against a fully compromised user session.

Concurrency
-----------
Writes are serialized with a cross-platform sibling lock file. Under the lock,
the existing valid cache is re-read and merged with this process's fresh
entries before an atomic replace, so two processes scanning the same project
do not erase each other's updates. Cache I/O or key failures never fail a scan.

The cache is opt-in (``ScanPolicy(security_cache=True)``) and lives outside
the analysed project in the user's cache directory unless ``cache_dir`` is
explicitly supplied.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
from typing import Iterable, Optional

CACHE_FORMAT_VERSION = 2
MAX_CACHE_FILE_BYTES = 128 * 1024 * 1024
CACHE_KEY_BYTES = 32
LOCK_TIMEOUT_SECONDS = 10.0
_SECRET_FINDING_KEYS = {
    "file", "line", "rule_id", "value_hash", "redacted_hint", "confidence",
    "requires_verification", "fingerprint",
}
_UNSAFE_FINDING_KEYS = {
    "file", "line", "rule_id", "context", "confidence", "severity",
    "requires_verification", "fingerprint",
}
_ENTRY_KEYS = {"sha256", "secrets", "unsafe", "placeholders_skipped"}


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


def _validate_entries(entries: object) -> tuple[dict[str, dict], bool]:
    """Return (valid entries, dropped-any) after strict structural validation."""
    if not isinstance(entries, dict):
        return {}, True
    valid: dict[str, dict] = {}
    dropped = False
    for rel, entry in entries.items():
        if not isinstance(rel, str) or not isinstance(entry, dict):
            dropped = True
            continue
        if set(entry.keys()) != _ENTRY_KEYS:
            dropped = True
            continue
        digest = entry.get("sha256")
        findings = entry.get("secrets")
        unsafe = entry.get("unsafe")
        ph = entry.get("placeholders_skipped")
        if (not isinstance(digest, str) or len(digest) != 64
                or any(ch not in "0123456789abcdef" for ch in digest)):
            dropped = True
            continue
        if not isinstance(findings, list) or not isinstance(unsafe, list):
            dropped = True
            continue
        if not isinstance(ph, int) or isinstance(ph, bool) or ph < 0:
            dropped = True
            continue
        if (not all(_is_valid_finding(item, rel, _SECRET_FINDING_KEYS) for item in findings)
                or not all(_is_valid_finding(item, rel, _UNSAFE_FINDING_KEYS) for item in unsafe)):
            dropped = True
            continue
        valid[rel] = entry
    return valid, dropped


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


def _env_key_path() -> Optional[Path]:
    raw = os.environ.get("CODEScope_CACHE_KEY_PATH") or os.environ.get("CODESCOPE_CACHE_KEY_PATH")
    return Path(raw) if raw else None


def default_cache_key_path() -> Path:
    """Return the per-user cache key path, deliberately outside the cache file."""
    env_path = _env_key_path()
    if env_path is not None:
        return env_path
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "sabine-codescope" / "cache.key"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "sabine-codescope" / "cache.key"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "sabine-codescope" / "cache.key"
    return Path.home() / ".config" / "sabine-codescope" / "cache.key"


def key_path_for(cache_dir: Path | str | None) -> Path:
    """Return the HMAC key path for a cache directory.

    An explicitly supplied cache directory stores its key next to that
    directory (not inside it), so custom/temporary caches stay self-contained
    without touching the user's persistent config directory.
    """
    env_path = _env_key_path()
    if env_path is not None:
        return env_path
    if cache_dir is not None:
        resolved = Path(cache_dir).expanduser().resolve()
        name = resolved.name or "codescope"
        return resolved.parent / f".{name}.cache.key"
    return default_cache_key_path()


def _read_key_file(path: Path) -> Optional[bytes]:
    try:
        data = path.read_bytes()
    except (FileNotFoundError, OSError):
        return None
    if len(data) == CACHE_KEY_BYTES:
        return data
    return None


def _read_published_key(path: Path) -> bytes:
    # Exclusive-create fallbacks may be visible before the writer has flushed.
    for _ in range(20):
        data = _read_key_file(path)
        if data is not None:
            return data
        time.sleep(0.01)
    raise ValueError(f"cache key file is invalid or unreadable: {path}")


def _load_or_create_key(path: Path) -> bytes:
    """Load the per-user key or create it atomically without clobbering a race."""
    path = Path(path)
    existing = _read_key_file(path)
    if existing is not None:
        return existing
    if path.exists():
        # A concurrent creator may have published after the initial miss.
        return _read_published_key(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(CACHE_KEY_BYTES)
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(tmp_name, str(path))
        except FileExistsError:
            pass
        except OSError:
            # Filesystems without hard-link support: exclusive direct create.
            try:
                fd2 = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd2, "wb") as handle2:
                    handle2.write(key)
                    handle2.flush()
                    os.fsync(handle2.fileno())
            except OSError:
                # Read only a complete published key, including a competing writer's.
                pass
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
    return _read_published_key(path)


def _canonical_bytes(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sign_payload(key: bytes, payload: dict) -> str:
    return "hmac-sha256:" + hmac.new(key, _canonical_bytes(payload), hashlib.sha256).hexdigest()


def _verify_payload(key: bytes, raw: dict) -> bool:
    marker = raw.get("integrity")
    if not isinstance(marker, str) or not marker.startswith("hmac-sha256:"):
        return False
    unsigned = {k: v for k, v in raw.items() if k != "integrity"}
    try:
        expected = _sign_payload(key, unsigned)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(marker, expected)


class _CacheFileLock:
    """Cross-platform exclusive file lock with a bounded wait."""

    def __init__(self, path: Path, timeout: float = LOCK_TIMEOUT_SECONDS):
        self.path = Path(path)
        self.timeout = timeout
        self._handle = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.path, "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self._handle.seek(0, os.SEEK_END)
                if self._handle.tell() == 0:
                    self._handle.write(b"\0")
                    self._handle.flush()
                deadline = time.monotonic() + self.timeout
                while True:
                    try:
                        self._handle.seek(0)
                        msvcrt.locking(self._handle.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"timeout waiting for cache lock: {self.path}")
                        time.sleep(0.01)
            else:
                import fcntl
                deadline = time.monotonic() + self.timeout
                while True:
                    try:
                        fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except (BlockingIOError, OSError):
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"timeout waiting for cache lock: {self.path}")
                        time.sleep(0.01)
        except BaseException:
            self._handle.close()
            self._handle = None
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._handle is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    self._handle.seek(0)
                    msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                self._handle.close()
                self._handle = None
        return False


def project_cache_key(root: Path | str) -> str:
    """Stable, non-reversible key for a project root path."""
    canonical = os.path.normcase(os.path.realpath(str(root)))
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()[:24]


def cache_path_for(root: Path | str, cache_dir: Path | str | None = None) -> Path:
    directory = Path(cache_dir) if cache_dir is not None else default_cache_root() / "security"
    return directory / f"security-{project_cache_key(root)}.json"


class SecurityScanCache:
    """Authenticated per-project findings cache with multi-process-safe saves."""

    def __init__(self, root: Path | str, rules_hash: str,
                 cache_dir: Path | str | None = None,
                 key_path: Path | str | None = None):
        self.root = Path(root)
        self.rules_hash = rules_hash
        self.path = cache_path_for(self.root, cache_dir)
        self.key_path = Path(key_path) if key_path is not None else key_path_for(cache_dir)
        self._key = _load_or_create_key(self.key_path)
        self._lock = threading.Lock()
        self.entries: dict[str, dict] = {}
        self.hits = 0
        self.misses = 0
        self.stores = 0
        self.load_error: Optional[str] = None
        self.save_error: Optional[str] = None
        self.invalidated = False
        self._load()
        self._initial_rels = set(self.entries)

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
        if not isinstance(raw, dict):
            self.invalidated = True
            return
        if raw.get("schema_version") != CACHE_FORMAT_VERSION:
            self.invalidated = True
            return
        if not _verify_payload(self._key, raw):
            self.load_error = "cache integrity check failed"
            self.invalidated = True
            return
        if raw.get("rules_hash") != self.rules_hash:
            self.invalidated = True
            return
        valid, dropped = _validate_entries(raw.get("entries"))
        if dropped:
            self.invalidated = True
        self.entries = valid

    def _read_merge_entries(self) -> dict[str, dict]:
        """Read valid entries from disk for merging under the save lock."""
        try:
            if not self.path.exists() or self.path.stat().st_size > MAX_CACHE_FILE_BYTES:
                return {}
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        if not isinstance(raw, dict):
            return {}
        if raw.get("schema_version") != CACHE_FORMAT_VERSION:
            return {}
        if raw.get("rules_hash") != self.rules_hash:
            return {}
        if not _verify_payload(self._key, raw):
            return {}
        valid, _ = _validate_entries(raw.get("entries"))
        return valid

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
        """Persist entries atomically, merging concurrent valid entries first."""
        self.save_error = None
        try:
            with self._lock:
                snapshot = dict(self.entries)
            active = set(active_rels) if active_rels is not None else None
            self.path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = self.path.with_name(self.path.name + ".lock")
            merged: dict[str, dict] = {}
            with _CacheFileLock(lock_path):
                existing = self._read_merge_entries()
                if active is not None:
                    for rel in list(existing):
                        if rel in self._initial_rels and rel not in active:
                            existing.pop(rel, None)
                merged = existing
                for rel, entry in snapshot.items():
                    if active is not None and rel not in active:
                        continue
                    merged[rel] = entry
                payload: dict = {
                    "schema_version": CACHE_FORMAT_VERSION,
                    "rules_hash": self.rules_hash,
                    "entries": merged,
                }
                payload["integrity"] = _sign_payload(self._key, payload)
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
            with self._lock:
                self.entries = dict(merged)
        except Exception as exc:  # optional cache must never break a scan
            self.save_error = f"{type(exc).__name__}: {exc}"

    def stats(self) -> dict:
        with self._lock:
            return {
                "enabled": True,
                "format_version": CACHE_FORMAT_VERSION,
                "integrity": "hmac-sha256",
                "hits": self.hits,
                "misses": self.misses,
                "stores": self.stores,
                "entries": len(self.entries),
                "rules_hash": self.rules_hash,
                "invalidated": self.invalidated,
                "load_error": self.load_error,
                "save_error": self.save_error,
            }
