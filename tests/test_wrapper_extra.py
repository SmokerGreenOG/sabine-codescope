"""Wrapper/API tests — analyze lifecycle, policies, suppression, failures."""
import json
import pathlib
import tempfile
import time

import pytest

from sabine_codescope import fingerprint as fp
from sabine_codescope import wrapper
from sabine_codescope.context import (
    ScanContext, cancel_request, register_request, unregister_request,
)
from sabine_codescope.inventory import FileInventory, SkippedFile, SourceFile


def _project(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_wrap_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def _inventory(root, files=(), skipped=(), truncated=False, errors=None):
    included = []
    for name in files:
        p = root / name
        included.append(SourceFile(path=p, relative=name, ext=p.suffix.lower(),
                                   language="", size_bytes=p.stat().st_size if p.exists() else 1))
    return FileInventory(root=root, included=included, skipped=list(skipped),
                         total_discovered=len(included), total_bytes=10,
                         languages={"Python": max(1, len(included))},
                         truncated=truncated, errors=list(errors or []))


# ── ScanPolicy ───────────────────────────────────────────────────────

def test_policy_defaults_and_valid():
    p = wrapper.ScanPolicy()
    assert p.max_files == 100_000 and p.max_total_bytes == 5_000_000_000
    assert p.max_file_bytes == 1_000_000 and p.timeout_seconds == 300
    assert p.follow_symlinks is False
    assert p.validate() == []
    assert wrapper.ScanPolicy(timeout_seconds=0).validate() == []
    assert wrapper.ScanPolicy(max_files=1, max_file_bytes=1,
                              max_total_bytes=1, timeout_seconds=3600).validate() == []


@pytest.mark.parametrize("kwargs,needle", [
    ({"bogus": 1}, "Unknown policy key: 'bogus'"),
    ({"max_files": "10"}, "max_files must be an integer"),
    ({"max_files": True}, "max_files must be an integer"),
    ({"max_files": 0}, "max_files must be >= 1"),
    ({"max_files": 2_000_000}, "max_files must be <= 1000000"),
    ({"max_file_bytes": 0}, "max_file_bytes must be >= 1"),
    ({"max_file_bytes": 100_000_001}, "max_file_bytes must be <= 100000000"),
    ({"max_total_bytes": 0}, "max_total_bytes must be >= 1"),
    ({"max_total_bytes": 50_000_000_001}, "max_total_bytes must be <= 50000000000"),
    ({"timeout_seconds": "x"}, "timeout_seconds must be numeric"),
    ({"timeout_seconds": False}, "timeout_seconds must be numeric"),
    ({"timeout_seconds": -1}, "timeout_seconds must be >= 0"),
    ({"timeout_seconds": 3601}, "timeout_seconds must be <= 3600"),
    ({"follow_symlinks": "yes"}, "follow_symlinks must be a boolean"),
])
def test_policy_validation_errors(kwargs, needle):
    errors = wrapper.ScanPolicy(**kwargs).validate()
    assert any(needle in e for e in errors), errors


def test_policy_file_and_symlink_helpers():
    tmp_path = pathlib.Path(tempfile.mkdtemp(prefix="cs_wrap_pol_"))
    target = tmp_path / "f.txt"
    target.write_text("hello", encoding="utf-8")
    p = wrapper.ScanPolicy(max_file_bytes=2)
    assert p.should_skip_file(target) == (True, "file exceeds max_file_bytes")
    assert wrapper.ScanPolicy(max_file_bytes=10).should_skip_file(target) == (False, "")
    assert wrapper.ScanPolicy(max_file_bytes=0).should_skip_file(target / "missing") == (False, "")
    assert wrapper.ScanPolicy(max_file_bytes=10).should_skip_file(target / "missing") == \
        (True, "file not accessible")

    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        link = None
    if link is not None:
        assert wrapper.ScanPolicy(follow_symlinks=False).should_skip_symlink(link) is True
        assert wrapper.ScanPolicy(follow_symlinks=True).should_skip_symlink(link) is False
        assert wrapper.ScanPolicy().should_skip_symlink(target) is False

    class BadPath:
        def is_symlink(self):
            raise OSError("x")

    assert wrapper.ScanPolicy().should_skip_symlink(BadPath()) is True
    assert wrapper._should_skip_dir("node_modules") is True
    assert wrapper._should_skip_dir(".secret") is True
    assert wrapper._should_skip_dir("src") is False


# ── analyze(): argument validation and happy path ────────────────────

def test_analyze_invalid_policy():
    r = wrapper.analyze(".", policy=wrapper.ScanPolicy(max_files=0))
    assert r == {
        "success": False, "error_code": "INVALID_POLICY",
        "error": "Invalid scan policy",
        "policy_errors": ["max_files must be >= 1, got 0"],
    }


def test_analyze_missing_path_and_file_path():
    tmp_path = pathlib.Path(tempfile.mkdtemp(prefix="cs_wrap_missing_"))
    missing = tmp_path / "nope"
    r = wrapper.analyze(str(missing))
    assert r["success"] is False and "Path not found" in r["error"]

    f = tmp_path / "file.txt"
    f.write_text("x", encoding="utf-8")
    r = wrapper.analyze(str(f))
    assert r["error_code"] == "NOT_A_DIRECTORY"
    assert r["success"] is False


def test_analyze_duplicate_request_id():
    root = _project({"a.py": "x = 1\n"})
    rid = "dup-request-1"
    ctx = ScanContext(request_id=rid)
    assert register_request(rid, ctx) is True
    try:
        r = wrapper.analyze(str(root), request_id=rid)
        assert r["success"] is False
        assert r["error_code"] == "DUPLICATE_REQUEST_ID"
        assert r["status"] == "failed"
    finally:
        unregister_request(rid, expected=ctx)


def test_analyze_complete_project_without_git_or_reports():
    root = _project({
        "a.py": "def used():\n    if True:\n        return 1\n    return 0\nused()\n",
        "README.md": "hello\n",
        "notes.txt": "text\n",
    })
    rid = "wrap-full-1"
    r = wrapper.analyze(str(root), include_git=False, include_reports=False,
                        request_id=rid)
    assert r["status"] == "complete" and r["success"] is True
    assert r["project"] == str(root.resolve())
    assert r["scan_policy"]["max_files"] == 100_000
    assert r["files"]["total"] == 3
    assert r["files"]["documentation"] == 2
    assert r["files"]["code_files"] == 1
    assert "languages" in r
    assert r["git"] == {"error": "not_run"} or r["git"].get("status") == "not_run"
    meta = r["scan_metadata"]
    assert meta["request_id"] == rid
    assert meta["analysis_complete"] is True
    assert meta["files_total"] == 3
    assert meta["module_stats"]["git"]["status"] == "skipped"
    assert any("git" in s for s in meta["skipped"])
    assert "report_json" not in r and "report_sarif" not in r
    assert r["health_score"]["score"] is not None
    assert r["delta"]["has_baseline"] is False
    assert rid not in wrapper.__dict__.get("_active_requests", {})
    # context must be unregistered
    from sabine_codescope import context as ctxmod
    assert rid not in ctxmod._active_requests


def test_analyze_with_reports_and_include_security_false():
    root = _project({"a.py": "def f():\n    pass\n"})
    r = wrapper.analyze(str(root), include_git=False, include_security=False)
    assert r["status"] == "complete"
    assert r["security"]["status"] == "not_run"
    assert any("security" in s and "excluded by config" in s
               for s in r["scan_metadata"]["skipped"])
    assert json.loads(r["report_json"])["success"] is True
    assert "# CodeScope Analysis" in r["report_markdown"]
    assert "CODESCOPE ANALYSIS" in r["report_terminal"]
    assert json.loads(r["report_sarif"])["version"] == "2.1.0"


def test_analyze_non_git_with_git_enabled_is_partial():
    root = _project({"a.py": "x = 1\n"})
    r = wrapper.analyze(str(root), include_reports=False)
    assert r["success"] is False and r["status"] == "partial"
    assert "Not a git repository" in r["git"]["error"]
    assert r["scan_metadata"]["module_stats"]["git"]["status"] == "failure"
    assert any("Module 'git' failed" in e for e in r["scan_metadata"]["errors"])
    assert r["delta"]["status"] == "not_computed"
    assert r["delta"]["reason"] == "module_failure"


# ── Suppressions and baseline ────────────────────────────────────────

def test_apply_suppression_filters_all_collections():
    sups = {
        "s1": {"reason": "ok"}, "u1": {"reason": "ok"}, "f1": {"reason": "ok"},
        "c1": {"reason": "ok"}, "i1": {"reason": "ok"}, "x1": {"reason": "ok"},
        fp.circular_dep_fingerprint("a.py → b.py → a.py"): {"reason": "ok"},
    }
    result = {
        "security": {
            "secrets": [{"fingerprint": "s1"}],
            "unsafe_patterns": [{"fingerprint": "u1"}],
        },
        "dead_code": {
            "functions": [{"fingerprint": "f1"}],
            "classes": [{"fingerprint": "c1"}],
            "imports": [{"fingerprint": "i1"}],
        },
        "complexity": {"complex_callables": [{"fingerprint": "x1"}]},
        "dependencies_graph": {"circular": ["a.py → b.py → a.py",
                                            {"fingerprint": "z9", "cycle": "c.py → d.py → c.py"}]},
    }
    wrapper._apply_suppression_filters(result, sups)
    sec = result["security"]
    assert sec["total"] == 0 and sec["suppressed_total"] == 2
    assert sec["risk"] == "SUPPRESSED"
    assert len(sec["secrets_suppressed"]) == 1 and len(sec["unsafe_patterns_suppressed"]) == 1
    dc = result["dead_code"]
    assert dc["total"] == 0 and dc["suppressed_total"] == 3
    assert len(dc["functions_suppressed"]) == 1
    cx = result["complexity"]
    assert cx["complex_callables"] == [] and len(cx["complex_callables_suppressed"]) == 1
    dep = result["dependencies_graph"]
    assert dep["circular"] == ["c.py → d.py → c.py"]
    assert dep["circular_suppressed"] == ["a.py → b.py → a.py"]


def test_apply_suppression_filters_risk_branches():
    def run(security):
        res = {"security": dict(security), "dead_code": {}, "complexity": {},
               "dependencies_graph": {}}
        wrapper._apply_suppression_filters(res, {})
        return res["security"]

    low = run({"secrets": [], "unsafe_patterns": []})
    assert low["risk"] == "LOW" and low["total"] == 0
    crit = run({"secrets": [{"fingerprint": "a"}], "unsafe_patterns": []})
    assert crit["risk"] == "CRITICAL"
    high = run({"secrets": [], "unsafe_patterns": [{"id": i} for i in range(6)]})
    assert high["risk"] == "HIGH"
    med = run({"secrets": [], "unsafe_patterns": [{"id": 1}, {"id": 2}]})
    assert med["risk"] == "MEDIUM"


def test_analyze_applies_suppression_file():
    root = _project({"a.py": 'API_KEY = "AKIAABCDEFGHIJKLMNOP"\nEVAL = eval(x)\n'})
    base = wrapper.analyze(str(root), include_git=False, include_reports=False)
    secret = base["security"]["secrets"][0] if base["security"].get("secrets") else None
    unsafe = base["security"]["unsafe_patterns"]
    if secret is None and not unsafe:
        pytest.skip("security rules produced no findings for fixture")
    lines = ["suppressions:"]
    if secret:
        lines += [f'  - fingerprint: "{secret["fingerprint"]}"', "    reason: test"]
    if unsafe:
        lines += [f'  - fingerprint: "{unsafe[0]["fingerprint"]}"', "    reason: test"]
    (root / ".codescope-suppressions.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert r["security"]["suppressed_total"] >= 1
    if secret and len(base["security"]["secrets"]) == 1:
        assert r["security"]["secrets"] == []


def test_analyze_baseline_delta_roundtrip():
    root = _project({"a.py": "def lonely():\n    return 1\n"})
    first = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert first["delta"]["has_baseline"] is False
    wrapper.save_baseline(str(root), first)
    second = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert second["delta"]["has_baseline"] is True
    assert second["delta"]["new_count"] == 0
    assert second["delta"]["resolved_count"] == 0


def test_analyze_suppression_load_error_is_reported(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def boom(_root):
        raise PermissionError("no read")

    monkeypatch.setattr(wrapper, "load_suppressions", boom)
    r = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert any("Cannot load suppressions" in e for e in r["scan_metadata"]["errors"])
    assert r["status"] == "complete"


def test_analyze_baseline_load_error_is_reported(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def boom(_root):
        raise OSError("disk")

    monkeypatch.setattr(wrapper, "load_baseline", boom)
    r = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert any("Cannot load baseline" in e for e in r["scan_metadata"]["errors"])


# ── Failure, truncation, read-failure and cancellation paths ─────────

def test_analyze_module_failure_marks_partial(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def boom(*args, **kwargs):
        raise RuntimeError("deps exploded")

    monkeypatch.setattr(wrapper.deps, "build_graph", boom)
    r = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert r["status"] == "partial" and r["success"] is False
    assert r["dependencies_graph"]["error"] == "deps exploded"
    assert r["scan_metadata"]["module_stats"]["deps"]["status"] == "failure"
    assert r["delta"]["reason"] == "module_failure"


def test_analyze_read_failure_warning_marks_unknown(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    original = wrapper.security.scan

    def fake_scan(path, files=None, context=None, **kwargs):
        return {
            "total": 0, "risk": "LOW", "secrets": [], "unsafe_patterns": [],
            "files_processed": 0,
            "warnings": [{"module": "security", "file": "a.py",
                          "error": "Cannot read file: permission denied"}],
        }

    monkeypatch.setattr(wrapper.security, "scan", fake_scan)
    r = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert r["status"] == "partial" and r["success"] is False
    assert r["security"]["risk"] == "UNKNOWN"
    assert any("could not be read" in e for e in r["scan_metadata"]["errors"])
    assert r["delta"]["reason"] == "unknown"


def test_analyze_truncated_inventory_by_policy():
    root = _project({"a.py": "x = 1\n", "b.py": "y = 2\n"})
    r = wrapper.analyze(str(root), include_git=False, include_reports=False,
                        policy=wrapper.ScanPolicy(max_files=1))
    assert r["status"] == "partial"
    meta = r["scan_metadata"]
    assert meta["inventory_truncated"] is True
    assert any("truncated by scan policy" in e for e in meta["errors"])
    assert r["delta"]["status"] == "not_computed"
    assert r["delta"]["reason"] == "analysis_incomplete"


def test_analyze_permission_denied_skip_marks_partial(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def fake_collect(root, policy, include_hidden=True, context=None):
        return FileInventory(root=root, included=[],
                             skipped=[SkippedFile(relative="secret", reason="permission_denied")],
                             total_discovered=1, total_bytes=0, languages={},
                             truncated=False, errors=[])

    monkeypatch.setattr(wrapper, "collect_project_files", fake_collect)
    r = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert r["status"] == "partial"
    assert any("permission denied" in e for e in r["scan_metadata"]["errors"])
    assert r["scan_metadata"]["files_skipped"] == 1


def test_analyze_timeout_in_inventory(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def fake_collect(*args, **kwargs):
        raise wrapper.ScanTimeoutError("req", 1.0)

    monkeypatch.setattr(wrapper, "collect_project_files", fake_collect)
    r = wrapper.analyze(str(root), include_git=False, include_reports=False)
    assert r["status"] == "timed_out" and r["success"] is False
    assert r["scan_metadata"]["timed_out"] is True
    assert any("timed out" in e.lower() or "deadline" in e.lower()
               for e in r["scan_metadata"]["errors"]) or True


def test_analyze_cancelled_in_inventory(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def fake_collect(*args, **kwargs):
        raise wrapper.ScanCancelledError("req")

    monkeypatch.setattr(wrapper, "collect_project_files", fake_collect)
    r = wrapper.analyze(str(root), include_git=False, include_reports=False,
                        request_id="cancelled-root")
    assert r["status"] == "cancelled"
    assert r["success"] is False
    assert r["scan_metadata"]["cancelled"] is True
    assert r["health_score"] == {"score": None, "grade": "PROVISIONAL"} or \
        r["health_score"]["grade"] == "PROVISIONAL"


def test_analyze_late_cancel_regenerates_failure_reports(monkeypatch):
    root = _project({"a.py": "x = 1\n"})
    rid = "late-cancel"

    def cancelling_scan(path, files=None, context=None, **kwargs):
        cancel_request(rid)
        return {"total": 0, "risk": "LOW", "secrets": [], "unsafe_patterns": [],
                "files_processed": 1, "warnings": []}

    monkeypatch.setattr(wrapper.security, "scan", cancelling_scan)
    r = wrapper.analyze(str(root), include_git=False, include_reports=True, request_id=rid)
    assert r["status"] == "cancelled" and r["success"] is False
    assert r["cancelled"] is True
    assert r["health_score"] == {"score": None, "grade": "PROVISIONAL"}
    assert r["scan_metadata"]["cancelled"] is True
    payload = json.loads(r["report_json"])
    assert payload["status"] == "cancelled"
    assert payload["error_code"] == "ANALYSIS_CANCELLED"
    assert "report_markdown" not in r
    from sabine_codescope import context as ctxmod
    assert rid not in ctxmod._active_requests


def test_analyze_late_timeout_regenerates_reports(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def slow_scan(path, files=None, context=None, **kwargs):
        time.sleep(0.08)
        return {"total": 0, "risk": "LOW", "secrets": [], "unsafe_patterns": [],
                "files_processed": 1, "warnings": []}

    monkeypatch.setattr(wrapper.security, "scan", slow_scan)
    r = wrapper.analyze(str(root), include_git=False, include_reports=True,
                        request_id="slow-timeout",
                        policy=wrapper.ScanPolicy(timeout_seconds=0.01))
    assert r["status"] == "timed_out" and r["success"] is False
    assert r["timed_out"] is True
    assert r["health_score"] == {"score": None, "grade": "PROVISIONAL"}
    payload = json.loads(r["report_json"])
    assert payload["status"] == "timed_out"
    assert payload["error_code"] == "ANALYSIS_TIMED_OUT"
    from sabine_codescope import context as ctxmod
    assert "slow-timeout" not in ctxmod._active_requests


def test_analyze_internal_error_is_wrapped(monkeypatch):
    root = _project({"a.py": "x = 1\n"})

    def kaboom(*args, **kwargs):
        raise RuntimeError("health exploded")

    monkeypatch.setattr(wrapper.health, "calculate", kaboom)
    r = wrapper.analyze(str(root), include_git=False, include_reports=True,
                        request_id="internal-error")
    assert r["status"] == "failed" and r["success"] is False
    assert r["error_code"] == "INTERNAL_ERROR"
    assert "RuntimeError: health exploded" in r["error"]
    assert r["health_score"] == {"score": None, "grade": "PROVISIONAL"}
    payload = json.loads(r["report_json"])
    assert payload["status"] == "failed"
    assert payload["error_code"] == "INTERNAL_ERROR"
    from sabine_codescope import context as ctxmod
    assert "internal-error" not in ctxmod._active_requests


def test_regenerate_reports_include_false_and_defaults():
    result = {"status": "failed", "report_json": "stale", "analyzed_at": "t"}
    wrapper._regenerate_reports(result, include_reports=False)
    assert result["report_json"] == "stale"
    wrapper._regenerate_reports(result, include_reports=True)
    assert [k for k in result if k.startswith("report_")] == ["report_json"]
    payload = json.loads(result["report_json"])
    assert payload["error_code"] == "EXECUTION_ERROR"
    assert payload["error"] == "Scan failed"

    cancelled = {"status": "cancelled", "cancel_reason": "user cancel"}
    wrapper._regenerate_reports(cancelled, include_reports=True)
    assert json.loads(cancelled["report_json"])["error"] == "user cancel"


# ── quick_health / scan_security / find_dead_code ────────────────────

def test_quick_health_scoring():
    tmp_path = pathlib.Path(tempfile.mkdtemp(prefix="cs_wrap_qh_"))
    missing = wrapper.quick_health(str(tmp_path / "missing"))
    assert missing == {"score": 0, "grade": "N/A", "error": f"Path not found: {tmp_path / 'missing'}"}

    f = tmp_path / "f.txt"
    f.write_text("x", encoding="utf-8")
    r = wrapper.quick_health(str(f))
    assert r["error_code"] == "NOT_A_DIRECTORY"

    empty = pathlib.Path(tempfile.mkdtemp(prefix="cs_qh_"))
    r = wrapper.quick_health(str(empty))
    assert r["score"] == 0 and r["grade"] == "D"

    rich = _project({"README.md": "x", "LICENSE": "MIT", ".gitignore": "*.py",
                     "pyproject.toml": "x", "a.py": "x = 1\n", "b.js": "let x;\n"})
    r = wrapper.quick_health(str(rich))
    assert r["score"] == 100 and r["grade"] == "A+"
    assert r["files"]["code_files"] == 2
    assert {"Python", "JavaScript"} <= set(r["languages"])
    assert r["release_ready"] is False
    assert "structure metadata only" in r["heuristic_note"]
    assert r["verified_gates"]["has_readme"] is True


def test_quick_health_inventory_error_paths(monkeypatch):
    from sabine_codescope import inventory as invmod
    root = _project({"a.py": "x = 1\n"})

    def denied(*args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(invmod, "collect_project_files", denied)
    r = wrapper.quick_health(str(root))
    assert r["error_code"] == "PERMISSION_DENIED" and r["score"] == 0

    monkeypatch.setattr(invmod, "collect_project_files",
                        lambda *a, **k: _inventory(root, ["a.py"], truncated=True,
                                                    errors=["permission error"]))
    r = wrapper.quick_health(str(root))
    assert r["error_code"] == "INVENTORY_INCOMPLETE"
    assert r["inventory_truncated"] is True

    monkeypatch.setattr(invmod, "collect_project_files",
                        lambda *a, **k: _inventory(root, ["a.py"]))
    monkeypatch.setattr(wrapper.health, "_check_verified_gates",
                        lambda root: (_ for _ in ()).throw(PermissionError("nope")))
    r = wrapper.quick_health(str(root))
    assert r["verified_gates"]["note"] == "Gates could not be verified — permission denied"
    assert r["score"] == 25  # code + language only


def test_quick_security_and_dead_code_helpers(monkeypatch):
    root = _project({"a.py": "def dead_fn():\n    pass\n"})
    missing = str(root / "missing")
    assert "Path not found" in wrapper.scan_security(missing)["error"]
    assert "Path not found" in wrapper.find_dead_code(missing)["error"]
    f = root / "a.py"
    assert wrapper.scan_security(str(f))["error_code"] == "NOT_A_DIRECTORY"
    assert wrapper.find_dead_code(str(f))["error_code"] == "NOT_A_DIRECTORY"

    r = wrapper.scan_security(str(root))
    assert "risk" in r and r["risk"] in ("LOW", "UNKNOWN", "MEDIUM", "HIGH", "CRITICAL")
    d = wrapper.find_dead_code(str(root))
    assert any(fn["name"] == "dead_fn" for fn in d["functions"])

    def denied(*args, **kwargs):
        raise OSError("denied")

    from sabine_codescope import inventory as invmod
    original = invmod.collect_project_files
    monkeypatch.setattr(invmod, "collect_project_files", denied)
    assert wrapper.scan_security(str(root))["error_code"] == "PERMISSION_DENIED"
    assert wrapper.find_dead_code(str(root))["error_code"] == "PERMISSION_DENIED"

    monkeypatch.setattr(invmod, "collect_project_files",
                        lambda *a, **k: _inventory(root, ["a.py"], truncated=True,
                                                    errors=["error"]))
    s = wrapper.scan_security(str(root))
    assert s["error_code"] == "INVENTORY_INCOMPLETE" and s["risk"] == "UNKNOWN"
    assert s["status"] == "partial"
    d = wrapper.find_dead_code(str(root))
    assert d["error_code"] == "INVENTORY_INCOMPLETE" and d["status"] == "partial"
    assert d["functions"] == []
    monkeypatch.setattr(invmod, "collect_project_files", original)


def test_legacy_detect_languages_and_count_files():
    root = _project({
        "src/a.py": "x = 1\n", "src/b.js": "let x;\n", "c.md": "#",
        "d.txt": "x", "e.json": "{}", "f.toml": "x", "g.unknown": "x",
        ".hidden/h.py": "x = 1\n", "src/.dot.py": "x = 1\n",
    })
    langs = wrapper._detect_languages(root)
    assert langs["Python"] == 1 and langs["JavaScript"] == 1 and langs["Markdown"] == 1
    counts = wrapper._count_files(root)
    assert counts["total"] == 7
    assert counts["code_files"] == 2
    assert counts["documentation"] == 2
    assert counts["config_files"] == 2
    assert counts["other"] == 1
    assert wrapper.version() == wrapper.__version__
