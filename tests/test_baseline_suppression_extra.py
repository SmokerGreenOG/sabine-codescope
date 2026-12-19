"""Baseline persistence and delta tests."""
import json
import os
import pathlib
import tempfile

import pytest

from sabine_codescope import baseline


def _root() -> pathlib.Path:
    return pathlib.Path(tempfile.mkdtemp(prefix="cs_base_"))


def _findings(secret_fp="s1", unsafe_fp="u1", cx_fp="c1", dead_fp="d1",
              cls_fp="k1", imp_fp="i1", circ=None):
    return {
        "security": {
            "secrets": [
                {"fingerprint": secret_fp, "rule_id": "aws_key", "file": "a.py", "line": 1},
                {"rule_id": "no_fp", "file": "a.py", "line": 2},
            ],
            "unsafe_patterns": [
                {"fingerprint": unsafe_fp, "rule_id": "eval_usage", "file": "a.py", "line": 3},
            ],
        },
        "complexity": {
            "complex_callables": [
                {"fingerprint": cx_fp, "name": "heavy", "file": "a.py", "line": 4},
            ]
        },
        "dead_code": {
            "total": 3,
            "functions": [
                {"fingerprint": dead_fp, "name": "unused", "kind": "function",
                 "file": "a.py", "line": 5},
            ],
            "classes": [
                {"fingerprint": cls_fp, "name": "Unused", "file": "a.py", "line": 6},
            ],
            "imports": [
                {"fingerprint": imp_fp, "name": "os", "file": "a.py", "line": 7},
            ],
        },
        "dependencies_graph": {"circular": circ if circ is not None else ["a.py → b.py → a.py"]},
    }


def test_save_and_load_roundtrip_with_summary():
    root = _root()
    path = baseline.save_baseline(root, _findings())
    assert path == root / baseline.BASELINE_FILE
    data = baseline.load_baseline(root)
    assert data["version"] == "1.0"
    assert data["project"] == str(root)
    assert data["summary"] == {
        "total_secrets": 2, "total_unsafe": 1, "total_dead": 3,
        "total_complex_callables": 1, "total_circular": 1,
    }
    types = {f["type"] for f in data["findings"]}
    assert types == {
        "secret_aws_key", "unsafe_eval_usage", "high_complexity",
        "dead_function", "dead_class", "unused_import", "circular_dependency",
    }
    assert not any(f["fingerprint"] == "no_fp" for f in data["findings"])
    assert len(data["findings"]) == 7
    circ = [f for f in data["findings"] if f["type"] == "circular_dependency"][0]
    assert circ["evidence"] == "a.py → b.py → a.py"


def test_save_baseline_defaults_on_empty_findings():
    root = _root()
    baseline.save_baseline(root, {})
    data = baseline.load_baseline(root)
    assert data["findings"] == []
    assert data["summary"]["total_dead"] == 0


def test_load_baseline_missing_and_malformed():
    root = _root()
    assert baseline.load_baseline(root) is None
    path = root / baseline.BASELINE_FILE
    path.write_text("{not json", encoding="utf-8")
    assert baseline.load_baseline(root) is None
    path.write_text("[]", encoding="utf-8")
    assert baseline.load_baseline(root) is None
    path.write_text('{"findings": {"bad": 1}}', encoding="utf-8")
    assert baseline.load_baseline(root) is None
    path.write_text('{"findings": [], "version": "1.0"}', encoding="utf-8")
    assert baseline.load_baseline(root)["version"] == "1.0"
    path.write_bytes(b"\xff\xfe\x00\x00")
    assert baseline.load_baseline(root) is None


def test_compute_delta_without_baseline():
    d = baseline.compute_delta(_findings(), None)
    assert d == {
        "has_baseline": False, "new": [], "resolved": [],
        "unchanged": 0, "new_count": 0, "resolved_count": 0, "unchanged_count": 0,
    }


def test_compute_delta_new_resolved_unchanged():
    root = _root()
    baseline.save_baseline(root, _findings())
    old = baseline.load_baseline(root)
    # s1 stays, u1 stays; c1 removed, d1 changed; new s2 added.
    current = _findings(secret_fp="s2", cx_fp="c-removed", dead_fp="d-changed")
    current["complexity"]["complex_callables"] = []  # remove entirely
    current["dead_code"]["functions"][0]["fingerprint"] = "d2"
    d = baseline.compute_delta(current, old)
    assert d["has_baseline"] is True
    assert d["unchanged_count"] == 4  # s1, u1, k1, i1, circular? see below
    new_fps = {f["fingerprint"] for f in d["new"]}
    resolved_fps = {f["fingerprint"] for f in d["resolved"]}
    assert "s1" in resolved_fps and "d1" in resolved_fps and "c1" in resolved_fps
    assert "s2" in new_fps and "d2" in new_fps
    assert d["new_count"] == len(d["new"])
    assert d["resolved_count"] == len(d["resolved"])
    assert d["unchanged"] == d["unchanged_count"]


def test_compute_delta_identical_is_all_unchanged():
    root = _root()
    baseline.save_baseline(root, _findings())
    old = baseline.load_baseline(root)
    d = baseline.compute_delta(_findings(), old)
    assert d["new_count"] == 0 and d["resolved_count"] == 0
    assert d["unchanged_count"] == 7


def test_collect_fingerprints_rejects_bad_shapes():
    assert baseline._collect_fingerprints("not a list") == {}
    assert baseline._collect_fingerprints([
        None, "x", {}, {"fingerprint": ""}, {"fingerprint": 5},
        {"fingerprint": "ok", "type": "t"},
    ]) == {"ok": {"fingerprint": "ok", "type": "t"}}


def test_atomic_write_failure_cleans_temp_file(monkeypatch):
    root = _root()
    target = root / "out.json"

    def boom(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        baseline._atomic_write_text(target, "data")
    assert not target.exists()
    assert list(root.glob("*.tmp")) == []


def test_atomic_write_replaces_existing():
    root = _root()
    target = root / "out.json"
    baseline._atomic_write_text(target, "first")
    baseline._atomic_write_text(target, "second")
    assert target.read_text(encoding="utf-8") == "second"
    assert json.loads('{"ok": true}') == {"ok": True}
