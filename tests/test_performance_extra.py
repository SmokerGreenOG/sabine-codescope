"""Focused tests for post20 performance and reliability features."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile

import pytest

from sabine_codescope import inventory, security, wrapper
from sabine_codescope.content_cache import FileContentCache, read_text
from sabine_codescope.context import ScanCancelledError, ScanContext
from sabine_codescope.security_cache import SecurityScanCache, cache_path_for, default_cache_root

SECRET = "AKIA" + "ABCDEFGHIJKLMNOP"


@pytest.fixture
def tmpdir_path():
    path = Path(tempfile.mkdtemp(prefix="cs_perf_"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _write(root: Path, rel: str, text: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def _inventory(root: Path):
    policy = wrapper.ScanPolicy()
    return inventory.collect_project_files(root, policy, include_hidden=True).included


# ── Bounded shared content cache ───────────────────────────────────

def test_content_cache_lru_bounds_and_stats(tmpdir_path):
    a = _write(tmpdir_path, "a.py", "alpha\n")
    b = _write(tmpdir_path, "b.py", "beta\n")
    text_a = a.read_text(encoding="utf-8")
    size_a = sys.getsizeof(text_a)
    cache = FileContentCache(max_bytes=size_a)
    assert cache.read(a) == text_a
    assert cache.stats()["stores"] == 1
    assert cache.read(a) == text_a
    assert cache.stats()["hits"] == 1
    cache.read(b)  # evicts a because only one text fits
    stats = cache.stats()
    assert stats["entries"] == 1 and stats["evictions"] == 1
    assert cache.read(a) == text_a
    assert cache.stats()["misses"] == 3
    assert read_text(b, None) == "beta\n"


def test_content_cache_zero_budget_and_invalid_values(tmpdir_path):
    a = _write(tmpdir_path, "a.py", "alpha\n")
    cache = FileContentCache(max_bytes=0)
    assert cache.read(a) == "alpha\n"
    stats = cache.stats()
    assert stats["entries"] == 0 and stats["stores"] == 0
    with pytest.raises(ValueError):
        FileContentCache(max_bytes=-1)
    with pytest.raises(ValueError):
        FileContentCache(max_bytes=True)
    from typing import Any
    bad_value: Any = "10"
    with pytest.raises(ValueError):
        FileContentCache(max_bytes=bad_value)


# ── Content-addressed security cache ───────────────────────────────

def test_security_cache_hits_invalidates_and_never_stores_raw_secret(tmpdir_path):
    root = tmpdir_path / "project"
    cache_dir = tmpdir_path / "cache"
    _write(root, "a.py", f'API_KEY = "{SECRET}"\neval(x)\n')
    _write(root, "b.py", "x = 1\n")
    policy = wrapper.ScanPolicy(security_cache=True, cache_dir=str(cache_dir))

    first = wrapper.analyze(str(root), include_git=False, include_reports=False, policy=policy)
    assert first["success"] is True
    s1 = first["security"]
    assert s1["secrets"] and s1["unsafe_patterns"]
    assert s1["cache_stats"]["enabled"] is True
    assert s1["cache_stats"]["hits"] == 0 and s1["cache_stats"]["misses"] == 2
    assert s1["cache_stats"]["save_error"] is None

    files = list(cache_dir.glob("security-*.json"))
    assert len(files) == 1
    raw_cache = files[0].read_text(encoding="utf-8")
    assert SECRET not in raw_cache
    payload = json.loads(raw_cache)
    assert payload["schema_version"] == 1
    assert len(payload["entries"]) == 2

    second = wrapper.analyze(str(root), include_git=False, include_reports=False, policy=policy)
    s2 = second["security"]
    assert s2["cache_stats"]["hits"] == 2 and s2["cache_stats"]["misses"] == 0
    assert s2["secrets"] == s1["secrets"]
    assert s2["unsafe_patterns"] == s1["unsafe_patterns"]
    assert s2["total"] == s1["total"] and s2["risk"] == s1["risk"]

    # Change one file: only that file is rescanned, findings reflect new text.
    _write(root, "a.py", "x = 2\n")
    third = wrapper.analyze(str(root), include_git=False, include_reports=False, policy=policy)
    s3 = third["security"]
    assert s3["cache_stats"]["hits"] == 1 and s3["cache_stats"]["misses"] == 1
    assert s3["secrets"] == [] and s3["unsafe_patterns"] == []


def test_security_cache_rules_mismatch_invalidates(tmpdir_path):
    root = tmpdir_path / "p"
    _write(root, "a.py", "eval(x)\n")
    cache_dir = tmpdir_path / "cache"
    first = SecurityScanCache(root, "rules-a", cache_dir=cache_dir)
    findings = security.scan(str(root), files=_inventory(root), security_cache=first)
    assert findings["total"] >= 1
    assert first.path.exists()

    second = SecurityScanCache(root, "rules-b", cache_dir=cache_dir)
    assert second.invalidated is True and second.entries == {}
    rescanned = security.scan(str(root), files=_inventory(root), security_cache=second)
    assert rescanned["secrets"] == findings["secrets"]
    assert rescanned["unsafe_patterns"] == findings["unsafe_patterns"]


def test_corrupt_cache_is_ignored_and_replaced(tmpdir_path):
    root = tmpdir_path / "p"
    _write(root, "a.py", "eval(x)\n")
    cache_dir = tmpdir_path / "cache"
    cache_path = cache_path_for(root, cache_dir)
    cache_path.parent.mkdir(parents=True)
    cache_path.write_text("{not json", encoding="utf-8")

    cache = SecurityScanCache(root, "rules", cache_dir=cache_dir)
    assert cache.load_error and cache.entries == {}
    result = security.scan(str(root), files=_inventory(root), security_cache=cache)
    assert result["total"] >= 1
    assert cache.stats()["load_error"]
    assert any("Security cache ignored" in w.get("error", "") for w in result.get("warnings", []))
    repaired = json.loads(cache_path.read_text(encoding="utf-8"))
    assert repaired["rules_hash"] == "rules" and "a.py" in repaired["entries"]
    assert SecurityScanCache(root, "rules", cache_dir=cache_dir).load_error is None


def test_tampered_cache_entry_is_dropped_and_rescanned(tmpdir_path):
    root = tmpdir_path / "p"
    _write(root, "a.py", f'API_KEY = "{SECRET}"\n')
    _write(root, "b.py", "x = 1\n")
    cache_dir = tmpdir_path / "cache"
    first = SecurityScanCache(root, "rules", cache_dir=cache_dir)
    baseline = security.scan(str(root), files=_inventory(root), security_cache=first)
    assert baseline["secrets"]
    payload = json.loads(first.path.read_text(encoding="utf-8"))
    payload["entries"]["a.py"]["secrets"] = [{"file": "a.py"}]
    first.path.write_text(json.dumps(payload), encoding="utf-8")

    loaded = SecurityScanCache(root, "rules", cache_dir=cache_dir)
    assert loaded.invalidated is True
    assert "a.py" not in loaded.entries and "b.py" in loaded.entries
    rescanned = security.scan(str(root), files=_inventory(root), security_cache=loaded)
    assert rescanned["secrets"] == baseline["secrets"]
    assert loaded.stats()["misses"] == 1 and loaded.stats()["hits"] == 1


def test_cache_save_failure_never_breaks_scan(tmpdir_path):
    root = tmpdir_path / "p"
    _write(root, "a.py", "eval(x)\n")
    blocker = tmpdir_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    cache = SecurityScanCache(root, "rules", cache_dir=blocker)
    result = security.scan(str(root), files=_inventory(root), security_cache=cache)
    assert result["total"] >= 1
    assert cache.stats()["save_error"]


def test_default_cache_root_env_override(tmpdir_path, monkeypatch):
    monkeypatch.setenv("CODEScope_CACHE_DIR", str(tmpdir_path / "custom"))
    assert default_cache_root() == tmpdir_path / "custom"
    monkeypatch.delenv("CODEScope_CACHE_DIR", raising=False)
    monkeypatch.delenv("CODESCOPE_CACHE_DIR", raising=False)
    assert "sabine-codescope" in str(default_cache_root())


# ── Parallel scanning, determinism, cancellation ────────────────────

def test_parallel_scan_matches_sequential_and_cached(tmpdir_path):
    root = tmpdir_path / "p"
    for i in range(12):
        body = f'k{i} = "{SECRET}"\neval(x)\n' if i % 2 else f"value_{i} = {i}\n"
        _write(root, f"m{i}.py", body)
    files = _inventory(root)
    seq = security.scan(str(root), files=files, workers=1)
    par = security.scan(str(root), files=files, workers=4)
    assert par["timings_ms"]["workers"] == 4
    assert seq["timings_ms"]["workers"] == 1
    for key in ("secrets", "unsafe_patterns", "files_processed", "bytes_processed",
                "placeholders_skipped", "total", "risk"):
        assert seq[key] == par[key], key
    cache = SecurityScanCache(root, security.rules_fingerprint(), cache_dir=tmpdir_path / "cache")
    cached = security.scan(str(root), files=files, security_cache=cache, workers=4)
    assert cached["secrets"] == seq["secrets"]
    assert cached["unsafe_patterns"] == seq["unsafe_patterns"]


def test_parallel_scan_honours_cancellation(tmpdir_path):
    root = tmpdir_path / "p"
    for i in range(12):
        _write(root, f"m{i}.py", "eval(x)\n")
    ctx = ScanContext(request_id="cancel-perf")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        security.scan(str(root), files=_inventory(root), workers=4, context=ctx)


def test_policy_validates_performance_options(tmpdir_path):
    valid = wrapper.ScanPolicy(security_cache=True, cache_dir=str(tmpdir_path), security_workers=4)
    assert valid.validate() == []
    bad_cases = [
        dict(security_cache="yes"),
        dict(cache_dir=123),
        dict(cache_dir=" "),
        dict(security_workers=-1),
        dict(security_workers=True),
        dict(security_workers=33),
    ]
    for kwargs in bad_cases:
        assert wrapper.ScanPolicy(**kwargs).validate(), kwargs
