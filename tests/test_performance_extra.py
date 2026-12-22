"""Focused tests for post20 performance and reliability features."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

from sabine_codescope import dead_code, inventory, security, wrapper
from sabine_codescope.content_cache import FileContentCache, read_text
from sabine_codescope.context import ScanCancelledError, ScanContext
from sabine_codescope import security_cache as scache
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


def test_content_cache_detects_file_change_between_reads(tmpdir_path):
    a = _write(tmpdir_path, "a.py", "alpha\n")
    cache = FileContentCache(max_bytes=0)
    assert cache.read(a) == "alpha\n"
    a.write_text("beta changed\n", encoding="utf-8")
    with pytest.raises(OSError, match="File changed during scan"):
        cache.read(a)
    assert cache.stats()["tracked_files"] == 1


def test_inventory_records_mtime_and_detects_changes(tmpdir_path):
    root = tmpdir_path / "p"
    _write(root, "a.py", "x = 1\n")
    b = _write(root, "b.py", "y = 2\n")
    inv = inventory.collect_project_files(root, wrapper.ScanPolicy(), include_hidden=True)
    assert all(sf.mtime_ns > 0 for sf in inv.included)
    assert inventory.find_changed_files(inv) == []
    b.write_text("y = 33333\n", encoding="utf-8")
    changed = inventory.find_changed_files(inv)
    assert [item["file"] for item in changed] == ["b.py"]
    b.unlink()
    changed = inventory.find_changed_files(inv)
    assert [item["file"] for item in changed] == ["b.py"]
    assert "removed or unreadable" in changed[0]["reason"]


def test_wrapper_flags_file_changed_during_scan(tmpdir_path, monkeypatch):
    root = tmpdir_path / "p"
    _write(root, "a.py", "x = 1\n")
    _write(root, "b.py", "y = 2\n")
    original = dead_code.find_unused
    state = {"changed": False}

    def mutating_find_unused(*args, **kwargs):
        if not state["changed"]:
            state["changed"] = True
            (root / "b.py").write_text("y = 222222\n", encoding="utf-8")
        return original(*args, **kwargs)

    monkeypatch.setattr(dead_code, "find_unused", mutating_find_unused)
    result = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert result["success"] is False
    assert result["status"] == "partial"
    meta = result["scan_metadata"]
    assert meta["files_changed_during_scan"] == 1
    assert meta["files_changed_detail"][0]["file"] == "b.py"
    assert any(
        w.get("file") == "b.py" and "changed during scan" in w.get("error", "")
        for w in meta["warnings"]
    )
    assert any("changed during the scan" in e for e in meta["errors"])
    assert result["security"]["risk"] == "UNKNOWN"
    assert result["delta"]["status"] == "not_computed"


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
    assert payload["schema_version"] == 2
    assert payload["integrity"].startswith("hmac-sha256:")
    assert len(payload["entries"]) == 2
    key_file = tmpdir_path / ".cache.cache.key"
    assert key_file.exists() and len(key_file.read_bytes()) == 32
    assert os.path.samefile(key_file.parent, tmpdir_path)
    assert not key_file.resolve().is_relative_to(cache_dir.resolve())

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


def test_tampered_cache_is_rejected_and_rescanned(tmpdir_path):
    root = tmpdir_path / "p"
    _write(root, "a.py", f'API_KEY = "{SECRET}"\n')
    _write(root, "b.py", "x = 1\n")
    cache_dir = tmpdir_path / "cache"
    first = SecurityScanCache(root, "rules", cache_dir=cache_dir)
    baseline = security.scan(str(root), files=_inventory(root), security_cache=first)
    assert baseline["secrets"]
    payload = json.loads(first.path.read_text(encoding="utf-8"))
    # Forge a structural valid "clean" entry with matching sha256, but without
    # the key the HMAC no longer matches. Must be rejected, never trusted.
    for entry in payload["entries"].values():
        entry["secrets"] = []
        entry["unsafe"] = []
    first.path.write_text(json.dumps(payload), encoding="utf-8")

    loaded = SecurityScanCache(root, "rules", cache_dir=cache_dir)
    assert loaded.load_error and "integrity" in loaded.load_error
    assert loaded.invalidated is True
    assert loaded.entries == {}
    rescanned = security.scan(str(root), files=_inventory(root), security_cache=loaded)
    assert rescanned["secrets"] == baseline["secrets"]
    assert rescanned["unsafe_patterns"] == baseline["unsafe_patterns"]
    assert loaded.stats()["misses"] == 2 and loaded.stats()["hits"] == 0


def test_cache_key_published_during_first_read(tmpdir_path, monkeypatch):
    path = tmpdir_path / "concurrent.key"
    read = scache._read_key_file
    published = bytes(range(scache.CACHE_KEY_BYTES))

    def publish_after_miss(target):
        data = read(target)
        if data is None:
            with target.open("xb") as writer:
                writer.write(published)
        return data

    monkeypatch.setattr(scache, "_read_key_file", publish_after_miss)
    assert scache._load_or_create_key(path) == published
    assert path.read_bytes() == published


def test_invalid_cache_key_file_fails_closed(tmpdir_path):
    root = tmpdir_path / "p"
    cache_dir = tmpdir_path / "cache"
    bad_key = tmpdir_path / "bad.key"
    bad_key.write_bytes(b"too-short")
    with pytest.raises(ValueError, match="cache key file is invalid"):
        SecurityScanCache(root, "rules", cache_dir=cache_dir, key_path=bad_key)


def test_cache_entry_validation_rejects_malformed_shapes():
    valid_entry = {
        "sha256": "a" * 64,
        "secrets": [],
        "unsafe": [],
        "placeholders_skipped": 0,
    }
    good = {"a.py": valid_entry}
    assert scache._validate_entries(good) == (good, False)
    bad_entries = [
        None,
        {"a.py": {}},
        {"a.py": {**valid_entry, "sha256": "z" * 64}},
        {"a.py": {**valid_entry, "secrets": "no"}},
        {"a.py": {**valid_entry, "placeholders_skipped": -1}},
        {"a.py": {**valid_entry, "placeholders_skipped": True}},
        {"a.py": {**valid_entry, "secrets": [{"file": "a.py"}]}},
    ]
    for entries in bad_entries:
        valid, dropped = scache._validate_entries(entries)
        assert dropped is True and valid == {}, entries


def test_security_cache_prunes_deleted_file_entries(tmpdir_path):
    root = tmpdir_path / "p"
    cache_dir = tmpdir_path / "cache"
    a = _write(root, "a.py", "eval(x)\n")
    b = _write(root, "b.py", "eval(y)\n")
    policy = wrapper.ScanPolicy(security_cache=True, cache_dir=str(cache_dir))
    first = wrapper.analyze(str(root), include_git=False, include_reports=False, policy=policy)
    assert first["success"] is True
    b.unlink()
    second = wrapper.analyze(str(root), include_git=False, include_reports=False, policy=policy)
    assert second["success"] is True
    payload = json.loads(
        cache_path_for(root, cache_dir).read_text(encoding="utf-8")
    )
    assert "a.py" in payload["entries"] and "b.py" not in payload["entries"]
    assert a.exists()


def test_two_processes_merge_into_same_security_cache(tmpdir_path):
    root = tmpdir_path / "project"
    root.mkdir()
    cache_dir = tmpdir_path / "cache"
    script = tmpdir_path / "cache_worker.py"
    script.write_text(
        "import sys, time\n"
        "from pathlib import Path\n"
        "from sabine_codescope.security_cache import SecurityScanCache\n"
        "root, cache_dir, rel, digest, ready, go = sys.argv[1:7]\n"
        "cache = SecurityScanCache(root, 'rules', cache_dir=cache_dir)\n"
        "cache.store(rel, digest, [], [], 0)\n"
        "Path(ready).write_text('ready', encoding='utf-8')\n"
        "deadline = time.monotonic() + 15\n"
        "while not Path(go).exists():\n"
        "    if time.monotonic() > deadline:\n"
        "        raise SystemExit('timed out waiting for go')\n"
        "    time.sleep(0.01)\n"
        "cache.save(active_rels=[rel])\n"
        "if cache.save_error:\n"
        "    raise SystemExit(cache.save_error)\n",
        encoding="utf-8",
    )
    go = tmpdir_path / "go"
    env = os.environ.copy()
    repo_root = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = str(repo_root) + os.pathsep + env.get("PYTHONPATH", "")
    processes = []
    ready_files = []
    for rel in ("a.py", "b.py"):
        ready = tmpdir_path / f"ready_{rel}"
        ready_files.append(ready)
        processes.append(subprocess.Popen(
            [sys.executable, str(script), str(root), str(cache_dir), rel,
             "a" * 64, str(ready), str(go)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        ))
    deadline = time.monotonic() + 20
    while not all(path.exists() for path in ready_files):
        for proc in processes:
            if proc.poll() is not None:
                out, err = proc.communicate()
                pytest.fail(f"cache worker exited early ({proc.returncode}): {err}")
        if time.monotonic() > deadline:
            for proc in processes:
                proc.kill()
            pytest.fail("cache workers did not become ready")
        time.sleep(0.02)
    # Hold the cache lock while both workers attempt their save: this proves
    # they really contend, then both must finish and merge after release.
    target = cache_path_for(root, cache_dir)
    lock_path = target.with_name(target.name + ".lock")
    with scache._CacheFileLock(lock_path):
        go.write_text("go", encoding="utf-8")
        time.sleep(0.3)
        assert all(proc.poll() is None for proc in processes)
    for proc in processes:
        out, err = proc.communicate(timeout=20)
        assert proc.returncode == 0, err
    loaded = SecurityScanCache(root, "rules", cache_dir=cache_dir)
    assert loaded.load_error is None
    assert loaded.invalidated is False
    assert {"a.py", "b.py"} <= set(loaded.entries)
    for rel in ("a.py", "b.py"):
        assert loaded.lookup(rel, "a" * 64) is not None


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
    valid = wrapper.ScanPolicy(
        security_cache=True, cache_dir=str(tmpdir_path), security_workers=4,
        content_cache_bytes=1024,
    )
    assert valid.validate() == []
    assert wrapper.ScanPolicy(content_cache_bytes=0).validate() == []
    bad_cases = [
        dict(security_cache="yes"),
        dict(cache_dir=123),
        dict(cache_dir=" "),
        dict(security_workers=-1),
        dict(security_workers=True),
        dict(security_workers=33),
        dict(content_cache_bytes=-1),
        dict(content_cache_bytes=True),
        dict(content_cache_bytes="10"),
        dict(content_cache_bytes=1_000_000_001),
    ]
    for kwargs in bad_cases:
        assert wrapper.ScanPolicy(**kwargs).validate(), kwargs


def test_wrapper_applies_content_cache_budget(tmpdir_path):
    root = tmpdir_path / "p"
    _write(root, "a.py", "eval(x)\n")
    policy = wrapper.ScanPolicy(content_cache_bytes=0)
    result = wrapper.analyze(
        str(root), include_git=False, include_reports=False, policy=policy
    )
    assert result["success"] is True
    assert result["scan_policy"]["content_cache_bytes"] == 0
    stats = result["scan_metadata"]["content_cache"]
    assert stats["max_bytes"] == 0 and stats["entries"] == 0
    assert stats["stores"] == 0 and stats["tracked_files"] >= 1
