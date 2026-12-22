"""Opt-in local snapshots. A single writer publishes complete generations."""

import hashlib
import hmac
import json
import math
import os
import stat
import sys
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from . import inventory, parsers, security_cache
from .context import ScanContext
from .facts import extract
from .security import _redact_secrets_from_text

SCHEMA = 1
GENERATED_DIRS = frozenset({"psi-out", ".context-cache", ".pit-cache", ".ruff_cache"})
FACTS_VERSION = "facts-13"
PROFILES = {"eco": (25000, 256), "balanced": (125000, 512), "performance": (250000, 1024)}
SOURCE = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".lua",
    ".cs",
    ".php",
    ".rs",
    ".go",
    ".java",
    ".kt",
    ".c",
    ".cpp",
    ".cc",
    ".h",
    ".hpp",
    ".html",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
}


def _location(root, cache_dir):
    directory = (
        Path(cache_dir) if cache_dir else security_cache.default_cache_root() / "index"
    ).resolve()
    if directory.is_relative_to(root):
        raise ValueError("use a trusted cache outside the project")
    project = security_cache.project_cache_key(root)
    return directory / (project + ".idx"), project


def _key_path(root, directory, custom):
    base = security_cache.key_path_for(directory if custom else None)
    path = base.with_name(base.name + ".index").resolve()
    if path.is_relative_to(root):
        raise ValueError("use an index key outside the project")
    return path


def _load(path, project, limit, key, context=None):
    if path.stat().st_size > limit:
        raise ValueError("index exceeds budget")
    files = {}
    digest = hmac.new(key, digestmod="sha256")
    with path.open("rb") as stream:
        signature = stream.read(64)
        total = len(signature)
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            total += len(block)
            if total > limit:
                raise ValueError("index exceeds budget")
            if context:
                context.checkpoint()
            digest.update(block)
        if not hmac.compare_digest(signature, digest.hexdigest().encode()):
            raise ValueError("invalid index signature")
        stream.seek(64)
        # Verify the exact bytes consumed, including any in-place change after pass one.
        check = hmac.new(key, digestmod="sha256")
        raw = stream.readline(limit + 1)
        check.update(raw)
        header = json.loads(raw)
        if header["schema"] != SCHEMA or header["project"] != project:
            raise ValueError("incompatible snapshot")
        left = total - 64 - len(raw)
        while left > 0:
            raw = stream.readline(left + 1)
            if not raw or len(raw) > left:
                raise ValueError("index changed during read")
            left -= len(raw)
            check.update(raw)
            if context:
                context.checkpoint()
            name, record = json.loads(raw)
            files[name] = record
        if left or stream.read(1) or not hmac.compare_digest(signature, check.hexdigest().encode()):
            raise ValueError("index changed during read")
    return files, header


def _publish(path, key, header, files, limit, context):
    digest = hmac.new(key, digestmod="sha256")
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(b"0" * 64)
            for item in _rows(header, files):
                context.checkpoint()
                raw = (json.dumps(item, separators=(",", ":")) + "\n").encode()
                if stream.tell() + len(raw) > limit:
                    raise ValueError("index exceeds budget")
                digest.update(raw)
                stream.write(raw)
            stream.seek(0)
            stream.write(digest.hexdigest().encode())
            stream.flush()
            os.fsync(stream.fileno())
        context.checkpoint()
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _rows(header, files):
    yield header
    yield from files.items()


def _open_source(root, path):
    if os.name == "nt":
        return path.open("rb")
    # Pin every directory component. Never traverse a swapped symlink.
    parts = path.relative_to(root).parts
    flags = os.O_RDONLY | os.O_NOFOLLOW
    directory = os.open(root, flags | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=directory)
        return os.fdopen(fd, "rb")
    finally:
        os.close(directory)


def _read(root, path, size):
    if not path.is_relative_to(root) or path.resolve(strict=True) != path:
        raise ValueError("path changed")
    with _open_source(root, path) as stream:
        opened = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_size != size
            or path.resolve(strict=True) != path
            or not os.path.samestat(opened, path.stat())
        ):
            raise ValueError("file changed")
        data = stream.read(size + 1)
    if (
        len(data) != size
        or path.resolve(strict=True) != path
        or not os.path.samestat(opened, path.stat())
    ):
        raise ValueError("file changed")
    return data


def _read_batch(root, entries, workers, context):
    """Bound in-flight reads. Parse serially for deterministic ordering."""

    def read(sf):
        context.checkpoint()
        try:
            return _read(root, sf.path, sf.size_bytes)
        except (OSError, RuntimeError, ValueError):
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i in range(0, len(entries), workers):
            context.checkpoint()
            batch = entries[i : i + workers]
            yield from zip(batch, pool.map(read, batch))


def _moves(old, files):
    groups = defaultdict(list)
    for name in old.keys() - files.keys():
        groups[old[name]["sha256"]].append(name)
    added = defaultdict(list)
    for name in files.keys() - old.keys():
        added[files[name]["sha256"]].append(name)
    return sorted(
        [names[0], added[d][0]] for d, names in groups.items() if len(names) == len(added[d]) == 1
    )


def build_index(
    root,
    *,
    cache_dir=None,
    rebuild=False,
    profile="balanced",
    max_files=None,
    max_file_bytes=1_000_000,
    max_total_bytes=2_000_000_000,
    max_index_bytes=None,
    max_workers=None,
    read_budget=16_000_000,
    context=None,
    timeout=None,
    allowed_root=None,
):
    """Refresh a snapshot. Failures before publication leave the last generation intact."""
    start = time.monotonic()
    root = Path(root).resolve(strict=True)
    if not root.is_dir() or (
        allowed_root and not root.is_relative_to(Path(allowed_root).resolve())
    ):
        raise ValueError("invalid project root")
    if timeout is not None and not math.isfinite(timeout):
        raise ValueError("finite timeout required")
    if context is not None and timeout is not None:
        raise ValueError("set a deadline on the supplied context")
    context = context or ScanContext("index", deadline=None if timeout is None else start + timeout)
    context.checkpoint()
    if profile not in PROFILES:
        raise ValueError("unknown resource profile")
    count, mb = PROFILES[profile]
    limit = mb * 1024**2 if max_index_bytes is None else max_index_bytes
    policy = SimpleNamespace(
        max_files=count if max_files is None else max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        follow_symlinks=False,
        generated_dirs=GENERATED_DIRS,
    )
    if min(policy.max_files, max_file_bytes, max_total_bytes, limit) < 1:
        raise ValueError("positive limits required")
    workers = (
        {"eco": 1, "balanced": 4, "performance": 8}[profile] if max_workers is None else max_workers
    )
    if not 1 <= workers <= 32 or read_budget < max_file_bytes:
        raise ValueError("invalid worker count or read budget")
    workers = min(workers, read_budget // max_file_bytes)
    path, project = _location(root, cache_dir)
    warnings, errors, files, old = [], [], {}, {}
    reused = 0
    parser = [*sys.version_info[:2], parsers.is_available(), FACTS_VERSION]
    lock_timeout = security_cache.LOCK_TIMEOUT_SECONDS
    if context.deadline is not None:
        lock_timeout = min(lock_timeout, max(0, context.deadline - time.monotonic()))
    with security_cache._CacheFileLock(path.with_suffix(".lock"), timeout=lock_timeout):
        context.checkpoint()
        key = security_cache._load_or_create_key(_key_path(root, path.parent, cache_dir))
        if path.exists() and not rebuild:
            try:
                old, header = _load(path, project, limit, key, context)
                if header["parser"] != parser:
                    old = {}
            except (ValueError, KeyError, RecursionError):
                warnings.append("invalid or incompatible index rebuilt")
        inv = inventory.collect_project_files(root, policy, context=context)
        errors.extend(s.reason for s in inv.skipped)
        if inv.errors or inv.truncated:
            errors.append("inventory incomplete")
        fact_count = 0
        for sf, raw in _read_batch(root, inv.included, workers, context):
            context.checkpoint()
            name = sf.relative
            if _redact_secrets_from_text(name) != name:
                errors.append("sensitive path withheld")
                continue
            try:
                if raw is None:
                    raise ValueError("read failed")
                sha = hashlib.sha256(raw).hexdigest()
                if old.get(name, {}).get("sha256") == sha:
                    row = old[name].copy()
                    reused += 1
                else:
                    row = {
                        "language": sf.language,
                        "sha256": sha,
                        "size": len(raw),
                        "method": "metadata",
                        "confidence": "none",
                        "symbols": [],
                        "refs": [],
                        "signals": [],
                    }
                    if sf.ext in SOURCE:
                        row.update(
                            extract(
                                raw.decode("utf-8-sig"), sf.ext, sf.path.name == "fxmanifest.lua"
                            )
                        )
                row["mtime_ns"] = sf.mtime_ns
                fact_count += sum(len(row[group]) for group in ("refs", "signals", "symbols"))
                if fact_count > 2_000_000:
                    errors.append("structural record limit reached")
                    inv.truncated = True
                    break
                files[name] = row
                if row.get("fallback"):
                    errors.append("parser failure: " + name)
            except (OSError, ValueError, RecursionError, RuntimeError, OverflowError):
                errors.append("unreadable or invalid: " + name)
        context.checkpoint()
        if inventory.find_changed_files(inv):
            errors.append("files changed during scan")
        methods = Counter(r["method"] for r in files.values())
        if methods["metadata"]:
            warnings.append("metadata-only entries have no symbol coverage")
        if methods["regex"] or methods["tree-sitter+regex"]:
            warnings.append("heuristic observations included")
        if not errors:
            _publish(
                path,
                key,
                {
                    "schema": SCHEMA,
                    "project": project,
                    "parser": parser,
                    "created": time.time(),
                    "methods": methods,
                    "warnings": warnings,
                },
                files,
                limit,
                context,
            )
        return {
            "schema": SCHEMA,
            "status": "partial" if errors else "ok",
            "complete": not errors,
            "files": len(files),
            "reused": reused,
            "refreshed": len(files) - reused,
            "methods": dict(methods),
            "excluded_tool_directories": sorted(GENERATED_DIRS),
            "workers": workers,
            "removed": sorted(old.keys() - files.keys()) if not errors else [],
            "possible_moves": _moves(old, files) if not errors else [],
            "warnings": warnings,
            "errors": errors,
            "truncated": inv.truncated,
            "published": not errors,
            "bytes": path.stat().st_size if not errors else 0,
            "seconds": time.monotonic() - start,
        }


def update_index(root, **options):
    return build_index(root, **options)


def open_index(root, *, cache_dir=None, max_index_bytes=1024**3, allowed_root=None):
    """Read the last published generation without traversing the project."""
    from .graph import Project

    root = Path(root).resolve(strict=True)
    if allowed_root and not root.is_relative_to(Path(allowed_root).resolve()):
        raise ValueError("invalid project root")
    path, project = _location(root, cache_dir)
    key = security_cache._read_key_file(_key_path(root, path.parent, cache_dir))
    if not key:
        raise ValueError("no index key")
    files, header = _load(path, project, max_index_bytes, key)
    if header["parser"][-1] != FACTS_VERSION:
        raise ValueError("outdated facts; run update")
    return Project(root, files, header, read_source=_read)
