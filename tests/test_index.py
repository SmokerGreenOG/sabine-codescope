from concurrent.futures import ThreadPoolExecutor

import pytest

from sabine_codescope.context import ScanCancelledError, ScanContext, ScanTimeoutError
from sabine_codescope.index import build_index, update_index


def test_generations(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    path = root / "example.py"
    path.write_text("password='very-sensitive-data'\n")
    cache = tmp_path / "cache"

    def run(*args, **kw):
        return update_index(root, cache_dir=cache, **kw)

    assert run()["published"]
    saved = next(cache.glob("*.idx"))
    assert b"very-sensitive-data" not in saved.read_bytes()
    with ThreadPoolExecutor(2) as pool:
        assert [x["reused"] for x in pool.map(run, range(2))] == [1, 1]
    path.rename(root / "b.py")
    assert run()["possible_moves"] == [["example.py", "b.py"]]
    original = saved.read_bytes()
    path.write_text("def (")
    assert not run()["published"]
    assert not run(max_files=1)["complete"]
    assert saved.read_bytes() == original
    path.unlink()
    saved.write_bytes(b"bad")
    assert run()["warnings"]
    with pytest.raises(ValueError):
        run(max_index_bytes=1)
    with pytest.raises(ValueError):
        run(max_files=0)
    with pytest.raises(ValueError):
        run(allowed_root=cache)
    with pytest.raises(ValueError):
        build_index(root, cache_dir=root)
    ctx = ScanContext("test")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        run(context=ctx)
    with pytest.raises(ScanTimeoutError):
        run(timeout=0)
    (root / "b.py").unlink()
    assert run()["removed"] == ["b.py"]


def test_invalidations(tmp_path, monkeypatch):
    import os

    from sabine_codescope import index

    root = tmp_path / "source"
    root.mkdir()
    cache = tmp_path / "cache"
    path = root / "a.py"
    path.write_text("a=1")
    opts = {"cache_dir": cache}
    build_index(root, **opts)
    before = path.stat()
    path.write_text("b=1")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert update_index(root, **opts)["reused"] == 0
    assert index.open_index(root, **opts).query_symbols("b")["items"]
    with pytest.raises(ValueError):
        build_index(root, max_workers=0, **opts)
    with pytest.raises(ValueError):
        index.open_index(root, cache_dir=tmp_path / "other")
    saved = next(cache.glob("*.idx"))
    previous = saved.read_bytes()
    monkeypatch.setattr(index, "SCHEMA", 2)
    assert "invalid or incompatible index rebuilt" in update_index(root, **opts)["warnings"]
    assert saved.read_bytes() != previous
    previous = saved.read_bytes()

    def denied(*args):
        raise PermissionError()

    monkeypatch.setattr(index, "_read", denied)
    assert not update_index(root, **opts)["complete"]
    assert saved.read_bytes() == previous


def test_link_boundary(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("def external(): pass")
    try:
        (root / "link.py").symlink_to(outside)
    except OSError:
        pytest.skip("symlink creation unavailable")
    result = build_index(root, cache_dir=tmp_path / "cache")
    assert not result["published"] and result["files"] == 0
