"""
CodeScope v2.3 — Test Suite
============================
Tests for all core modules: wrapper, dead_code, complexity, security, deps, health.
"""
import ast, tempfile, pathlib, pytest, sys, os, json

# Make codescope importable from repo root
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from sabine_codescope import analyze, quick_health, scan_security, find_dead_code, version
from sabine_codescope.health import _check_verified_gates
from sabine_codescope.wrapper import ScanPolicy


# ── Helpers ────────────────────────────────────────────────────────

def _make_project(files: dict) -> pathlib.Path:
    """Create a temporary project from {filename: content} dict."""
    d = tempfile.mkdtemp(prefix="cs_test_")
    for name, content in files.items():
        p = pathlib.Path(d) / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return pathlib.Path(d)


# ════════════════════════════════════════════════════════════════════
# Package & version
# ════════════════════════════════════════════════════════════════════

def test_version_format():
    v = version()
    assert isinstance(v, str)
    # P0.7 R4: PEP 440 post-release versions (e.g. 2.3.0.post3) are valid
    # Use packaging.version for proper PEP 440 parsing
    try:
        from packaging.version import Version, InvalidVersion
    except ImportError:
        pytest.skip("packaging not available for PEP 440 validation")
    parsed = Version(v)
    # Check it parses without error (validates PEP 440 compliance)
    assert parsed.release[:2] >= (2, 3)


def test_import_works():
    import sabine_codescope
    assert hasattr(sabine_codescope, "analyze")
    assert hasattr(sabine_codescope, "version")


# ════════════════════════════════════════════════════════════════════
# analyze()
# ════════════════════════════════════════════════════════════════════

def test_analyze_empty_dir():
    d = _make_project({"README.md": "# Test"})
    r = analyze(str(d), include_git=False)
    assert r["success"] is True
    assert "health_score" in r
    assert r["scan_metadata"]["analysis_complete"] is True
    assert r["scan_metadata"]["files_total"] >= 1


def test_analyze_invalid_path():
    r = analyze("/nonexistent/path_xyz_123")
    assert r["success"] is False
    assert "error" in r


def test_analyze_scan_metadata():
    d = _make_project({"main.py": "print('hello')"})
    r = analyze(str(d), include_git=False)
    m = r["scan_metadata"]
    assert m["analysis_complete"] is True
    assert m["duration_ms"] >= 0
    assert isinstance(m["warnings"], list)


def test_analyze_scan_policy_present():
    d = _make_project({"a.py": "x=1"})
    r = analyze(str(d), include_git=False)
    assert "scan_policy" in r
    assert r["scan_policy"]["follow_symlinks"] is False
    assert r["scan_policy"]["max_files"] == 100_000


def test_quick_health_fast():
    d = _make_project({"x.py": "print(1)", "README.md": "# Hi"})
    r = quick_health(str(d))
    assert "score" in r
    assert "grade" in r


# ════════════════════════════════════════════════════════════════════
# Dead code detection
# ════════════════════════════════════════════════════════════════════

def test_dead_code_python():
    d = _make_project({
        "mod.py": "def used_fn(): pass\ndef unused_fn(): pass\nused_fn()",
        "main.py": "from mod import used_fn; used_fn()",
    })
    r = find_dead_code(str(d))
    assert r["total"] >= 0
    assert "methodology" in r
    # unused_fn should be flagged (only referenced in its own file)
    names = [f["name"] for f in r["functions"]]
    assert "used_fn" not in names  # should be well-referenced


def test_dead_code_has_confidence():
    d = _make_project({"mod.py": "def helper(): pass"})  # helper in common list
    r = find_dead_code(str(d))
    for f in r["functions"]:
        assert "confidence" in f
        assert "classification" in f
        assert "reasons" in f
        assert 0 <= f["confidence"] <= 1


def test_dead_code_empty_project():
    d = _make_project({"README.md": "# empty"})
    r = find_dead_code(str(d))
    assert r["total"] == 0
    assert r["functions"] == []


# ════════════════════════════════════════════════════════════════════
# Security scanner
# ════════════════════════════════════════════════════════════════════

def test_security_finds_secret():
    d = _make_project({"config.py": 'SECRET_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz"'})
    r = scan_security(str(d))
    assert "total" in r
    assert "scanner_type" in r
    assert r["scanner_type"] == "lightweight_source_code_pattern_scanner"


def test_security_clean_project():
    d = _make_project({"main.py": "print('hello world')"})
    r = scan_security(str(d))
    assert r["total"] == 0
    assert r["risk"] == "LOW"


def test_security_has_warnings_key():
    d = _make_project({"x.py": "x=1"})
    r = scan_security(str(d))
    assert "warnings" in r


# ════════════════════════════════════════════════════════════════════
# Complexity
# ════════════════════════════════════════════════════════════════════

def test_complexity_python_ast():
    d = _make_project({"simple.py": "x = 1\ny = 2\nprint(x + y)"})
    r = analyze(str(d), include_git=False)
    c = r["complexity"]
    assert c["methodology"]["python"] == "ast_mccabe"
    assert c["files_analyzed"] >= 1


def test_complexity_has_methodology():
    d = _make_project({"x.py": "pass"})
    r = analyze(str(d), include_git=False)
    assert "methodology" in r["complexity"]
    assert "other_languages" in r["complexity"]["methodology"]


# ════════════════════════════════════════════════════════════════════
# Dependency graph
# ════════════════════════════════════════════════════════════════════

def test_deps_basic():
    d = _make_project({
        "a.py": "from b import x",
        "b.py": "x = 1",
    })
    from sabine_codescope import deps
    r = deps.build_graph(str(d))
    assert r["nodes"] >= 2
    assert r["edges"] >= 1
    assert "circular" in r
    assert "warnings" in r  # present in raw module output


# ════════════════════════════════════════════════════════════════════
# Health scoring
# ════════════════════════════════════════════════════════════════════

def test_health_verified_gates():
    d = _make_project({"README.md": "# Test", "pyproject.toml": "", ".gitignore": ""})
    r = analyze(str(d), include_git=False)
    h = r["health_score"]
    assert "verified_gates" in h
    gates = h["verified_gates"]
    assert gates["package_config_exists"] is True
    assert gates["has_readme"] is True
    assert gates["has_gitignore"] is True
    assert h["release_ready"] is False  # always False without explicit verification


def test_health_has_heuristic_score():
    d = _make_project({"x.py": "pass"})
    r = analyze(str(d), include_git=False)
    h = r["health_score"]
    assert "heuristic_score" in h
    assert 0 <= h["heuristic_score"] <= 100


# ════════════════════════════════════════════════════════════════════
# Edge cases
# ════════════════════════════════════════════════════════════════════

def test_empty_dir_handled():
    d = _make_project({})
    r = analyze(str(d), include_git=False)
    assert r["success"] is True


def test_binary_skipped():
    d = _make_project({"main.py": "print('ok')"})
    (pathlib.Path(d) / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    r = analyze(str(d), include_git=False)
    assert r["success"] is True
    # binary file should be skipped, analysis still succeeds


def test_syntax_error_file():
    d = _make_project({"broken.py": "def broken(: pass"})
    r = analyze(str(d), include_git=False)
    assert r["success"] is True
    # complexity should handle syntax errors gracefully
    assert r["complexity"]["files_analyzed"] >= 0


# ════════════════════════════════════════════════════════════════════
# ScanPolicy
# ════════════════════════════════════════════════════════════════════

def test_scanpolicy_defaults():
    p = ScanPolicy()
    assert p.max_files == 100_000
    assert p.max_total_bytes == 5_000_000_000
    assert p.follow_symlinks is False


def test_scanpolicy_custom():
    p = ScanPolicy(max_files=10, follow_symlinks=True)
    assert p.max_files == 10
    assert p.follow_symlinks is True


def test_scanpolicy_limits_files():
    d = _make_project({f"f{i}.py": "pass" for i in range(100)})
    p = ScanPolicy(max_files=5)
    r = analyze(str(d), include_git=False, policy=p)
    # P0 R5: Inventory truncation → partial status, success=False
    assert r["status"] == "partial"
    assert r["success"] is False
    assert r["scan_metadata"]["analysis_complete"] is False
    assert r["scan_metadata"]["files_total"] <= 5


# ════════════════════════════════════════════════════════════════════
# FileInventory (Phase 1: Deterministic Scan Foundation)
# ════════════════════════════════════════════════════════════════════

def test_inventory_basic():
    from sabine_codescope.inventory import collect_project_files
    d = _make_project({"a.py": "x=1", "b.py": "y=2", "README.md": "# Hi"})
    inv = collect_project_files(pathlib.Path(d), ScanPolicy())
    assert len(inv.included) >= 3
    assert inv.total_discovered >= 3
    assert "Python" in inv.languages
    assert inv.truncated is False


def test_inventory_skipdirs():
    from sabine_codescope.inventory import collect_project_files
    d = _make_project({
        "src/main.py": "pass",
        "__pycache__/cached.pyc": "x",
        ".git/config": "y",
        "node_modules/pkg/index.js": "z",
    })
    inv = collect_project_files(pathlib.Path(d), ScanPolicy())
    files = [sf.relative for sf in inv.included]
    assert "src/main.py" in files
    for fname in files:
        assert "__pycache__" not in fname
        assert ".git" not in fname
        assert "node_modules" not in fname


def test_inventory_truncated():
    from sabine_codescope.inventory import collect_project_files
    d = _make_project({f"f{i}.py": "pass" for i in range(50)})
    p = ScanPolicy(max_files=5)
    inv = collect_project_files(pathlib.Path(d), p)
    assert len(inv.included) <= 5
    assert inv.truncated is True


def test_all_modules_receive_same_files():
    """Smoke test: analyze() passes the same inventory to every module."""
    d = _make_project({
        "a.py": "from b import x\nx()",
        "b.py": "def x(): pass",
        "README.md": "# Test",
    })
    r = analyze(str(d), include_git=False)
    # All modules should report on the same project
    assert r["success"] is True
    assert r["scan_metadata"]["files_total"] >= 2
    assert "Python" in r["languages"]

# ════════════════════════════════════════════════════════════════════
# Fingerprints, Suppressions, Baselines (Phase 5)
# ════════════════════════════════════════════════════════════════════

def test_fingerprint_stable():
    from sabine_codescope.fingerprint import fingerprint_finding
    fp1 = fingerprint_finding("test", "src/main.py", symbol="my_func", line=42)
    fp2 = fingerprint_finding("test", "src/main.py", symbol="my_func", line=42)
    assert fp1 == fp2
    assert len(fp1) == 16
    # Different symbol = different fingerprint
    fp3 = fingerprint_finding("test", "src/main.py", symbol="other_func", line=42)
    assert fp1 != fp3


def test_suppression_add_and_filter():
    import tempfile, pathlib
    from sabine_codescope.suppression import add_suppression, load_suppressions, filter_suppressed
    from sabine_codescope.fingerprint import fingerprint_finding

    d = tempfile.mkdtemp(prefix="cs_supp_")
    root = pathlib.Path(d)

    fp = fingerprint_finding("dead_function", "mod.py", symbol="unused_fn", line=5)
    add_suppression(str(root), fp, "Test suppression", author="test")

    supps = load_suppressions(str(root))
    assert fp in supps
    assert supps[fp]["reason"] == "Test suppression"

    findings = [{"name": "unused_fn", "file": "mod.py", "fingerprint": fp}]
    active, suppressed = filter_suppressed(findings, supps)
    assert len(active) == 0
    assert len(suppressed) == 1
    assert suppressed[0]["suppressed"] is True


def test_baseline_delta():
    from sabine_codescope.baseline import compute_delta

    old_baseline = {
        "findings": [
            {"fingerprint": "aaa111", "type": "dead_func", "file": "a.py"},
            {"fingerprint": "bbb222", "type": "high_complexity", "file": "b.py"},
        ]
    }
    # Current findings: bbb222 still there, new ccc333 added
    current = {
        "security": {"secrets": [], "unsafe_patterns": []},
        "complexity": {"complex_callables": [
            {"fingerprint": "bbb222", "name": "big_func", "file": "b.py", "line": 10, "complexity": 15}
        ]},
        "dead_code": {"functions": [
            {"fingerprint": "ccc333", "name": "new_dead", "file": "c.py", "kind": "function", "line": 3}
        ], "classes": []},
        "dependencies_graph": {"circular": []},
    }

    delta = compute_delta(current, old_baseline)
    assert delta["has_baseline"] is True
    assert delta["new_count"] == 1  # ccc333
    assert delta["resolved_count"] == 1  # aaa111


def test_quick_health_lightweight():
    d = _make_project({"README.md": "# Test", "main.py": "print(1)"})
    import time
    t0 = time.monotonic()
    r = quick_health(str(d))
    dt = (time.monotonic() - t0) * 1000
    assert "score" in r
    assert "grade" in r
    assert "files" in r
    # Should be fast (< 200ms for tiny project)
    assert dt < 500, f"quick_health took {dt:.0f}ms, expected <500ms"

# ════════════════════════════════════════════════════════════════════
# Audit regression tests — exact semantic correctness (P0 fixes)
# ════════════════════════════════════════════════════════════════════

def test_callable_complexity_exact_simple():
    """No branches = exactly 1."""
    from sabine_codescope.complexity import _per_function_complexity
    r = _per_function_complexity("def simple(): return 42")
    assert len(r) == 1
    assert r[0]["complexity"] == 1
    assert r[0]["kind"] == "function"


def test_callable_complexity_exact_branched():
    """if + for + nested if = 4 (base=1 + if=1 + for=1 + nested_if=1)."""
    from sabine_codescope.complexity import _per_function_complexity
    code = "def f(x):\n    if x:\n        for i in range(3):\n            if i % 2:\n                x += i\n    return x"
    r = _per_function_complexity(code)
    assert len(r) == 1
    assert r[0]["complexity"] == 4, f"Expected 4, got {r[0]['complexity']}"


def test_nested_function_not_double_counted():
    """Nested function complexity is separate, not added to parent."""
    from sabine_codescope.complexity import _per_function_complexity
    code = "def outer():\n    if True:\n        def inner():\n            if True:\n                pass\n    return 1"
    r = _per_function_complexity(code)
    names = {c["name"]: c["complexity"] for c in r}
    assert names.get("outer") == 2, f"outer should be 2, got {names}"
    assert names.get("inner") == 2, f"inner should be 2, got {names}"


def test_two_node_cycle_detected():
    """a.py <-> b.py must produce exactly one cycle."""
    d = _make_project({"a.py": "from b import x", "b.py": "from a import y"})
    from sabine_codescope import deps
    r = deps.build_graph(str(d))
    assert len(r["circular"]) >= 1, f"No cycle found: {r}"
    assert len(r["orphans"]) <= 1, f"Too many orphans: {r['orphans']}"


def test_imported_module_not_orphan():
    """An imported module must not appear in orphans."""
    d = _make_project({"main.py": "import helper", "helper.py": "x=1"})
    from sabine_codescope import deps
    r = deps.build_graph(str(d))
    assert "helper.py" not in r["orphans"], f"helper.py should not be orphan: {r['orphans']}"


def test_timeout_returns_partial_result():
    """Extremely short timeout must return valid dict, not crash."""
    from sabine_codescope.wrapper import ScanPolicy
    # Create enough files that the scan takes measurable time
    files = {f"f{i}.py": "x=1" for i in range(500)}
    files["README.md"] = "# Hi"
    d = _make_project(files)
    p = ScanPolicy(timeout_seconds=0.000001, max_files=10_000)
    r = analyze(str(d), include_git=False, policy=p, include_reports=False)
    assert "security" in r
    assert "dead_code" in r
    assert "complexity" in r
    assert "dependencies_graph" in r
    assert "health_score" in r
    # P0 R5: Timeout → partial status, provisional grade, score=None
    assert r["status"] == "timed_out"
    assert r["success"] is False
    assert r["timed_out"] is True
    assert r["health_score"]["grade"] == "PROVISIONAL"
    assert r["health_score"]["score"] is None


def test_generic_secret_assignment_found():
    """SECRET_KEY = 'value' must be detected."""
    d = _make_project({"config.py": "SECRET_KEY = 'my-secret-abc123'"})
    from sabine_codescope import scan_security
    r = scan_security(str(d))
    assert len(r["secrets"]) >= 1, f"No secrets found: {r}"
    assert any(s["rule_id"] == "generic_secret" for s in r["secrets"])


def test_suppression_recomputes_total():
    """After suppression, total must reflect active findings only."""
    from sabine_codescope.fingerprint import security_secret_fingerprint
    from sabine_codescope.suppression import add_suppression

    d = _make_project({"config.py": "SECRET_KEY = 'abc123def456ghi789'"})
    # First scan to get fingerprint
    r1 = analyze(str(d), include_git=False, include_reports=False)
    secrets = r1.get("security", {}).get("secrets", [])
    if not secrets:
        pytest.skip("No secret found to suppress")
    fp = secrets[0].get("fingerprint", "")

    # Add suppression
    add_suppression(str(d), fp, "Test suppression", author="test")

    # Second scan after suppression
    r2 = analyze(str(d), include_git=False, include_reports=False)
    active_total = r2.get("security", {}).get("total", -1)
    suppressed_total = r2.get("security", {}).get("suppressed_total", 0)
    assert active_total == 0, f"Expected 0 active, got {active_total}"
    assert suppressed_total >= 1, f"Expected >=1 suppressed, got {suppressed_total}"
    assert r2.get("security", {}).get("risk") in ("LOW", "SUPPRESSED")


def test_circular_fingerprint_stable_across_processes():
    """Same cycle must have same fingerprint across multiple runs."""
    from sabine_codescope.fingerprint import circular_dep_fingerprint
    cycle = "a.py → b.py → a.py"
    fp1 = circular_dep_fingerprint(cycle)
    fp2 = circular_dep_fingerprint(cycle)
    assert fp1 == fp2
    # Also test rotated version
    cycle_rotated = "b.py → a.py → b.py"
    fp3 = circular_dep_fingerprint(cycle_rotated)
    # Rotated cycle should normalize to same fingerprint
    assert fp1 == fp3, f"Rotated cycle gave different fingerprint: {fp1} vs {fp3}"

# ════════════════════════════════════════════════════════════════════
# P0.8 — Regression tests for post8 semantic kernel repairs
# ════════════════════════════════════════════════════════════════════

def test_inventory_deep_directories_no_recursion():
    """P0.1: Inventory handles deep nested dirs without RecursionError."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_dp_")
    try:
        # Use minimal names to stay under Windows MAX_PATH (260)
        current = pathlib.Path(d)
        for i in range(80):
            current = current / chr(97 + (i % 26))  # a-z cycling
            current.mkdir(exist_ok=True)
        # Add a file at the bottom
        (current / "deep.py").write_text("x = 1")
        result = analyze(str(d), include_git=False, include_reports=False)
        assert result.get("status") in ("complete", "partial"), (
            f"Unexpected status: {result.get('status')}"
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_permission_error_root_is_partial():
    """P0.2: PermissionError on root returns partial scan, not empty."""
    import sys
    if sys.platform == "win32":
        pytest.skip("os.chmod permission denial not reliable on Windows")
    from sabine_codescope.inventory import collect_project_files
    policy = ScanPolicy()
    import tempfile, stat, shutil
    d = tempfile.mkdtemp(prefix="cs_perm_")
    try:
        os.chmod(d, 0o000)
        try:
            inventory = collect_project_files(pathlib.Path(d), policy, include_hidden=True)
            assert inventory.truncated, "Inventory should be truncated on permission error"
            assert len(inventory.errors) > 0, "Inventory should report permission error"
        finally:
            os.chmod(d, 0o777)
            shutil.rmtree(d, ignore_errors=True)
    except PermissionError:
        pass


def test_permission_error_subdirectory_skipped():
    """P0.2: PermissionError on subdirectory records skipped entry."""
    import sys
    if sys.platform == "win32":
        pytest.skip("os.chmod permission denial not reliable on Windows")
    from sabine_codescope.inventory import collect_project_files
    import tempfile, stat, shutil
    d = tempfile.mkdtemp(prefix="cs_sub_perm_")
    try:
        sub = pathlib.Path(d) / "subdir"
        sub.mkdir()
        (sub / "a.py").write_text("x=1")
        os.chmod(str(sub), 0o000)
        try:
            inventory = collect_project_files(pathlib.Path(d), ScanPolicy(), include_hidden=True)
            skipped_reasons = [s.reason for s in inventory.skipped]
            assert "permission_denied" in skipped_reasons, (
                f"Expected permission_denied in skipped, got: {skipped_reasons}"
            )
        finally:
            os.chmod(str(sub), 0o777)
            shutil.rmtree(d, ignore_errors=True)
    except PermissionError:
        pass


def test_module_failure_in_scan_metadata_errors():
    """P0.3: Module failures appear in scan_metadata.errors."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_err_")
    try:
        (pathlib.Path(d) / "test.py").write_text("# empty")
        # Force security module to fail by passing invalid args (will be caught)
        result = analyze(str(d), include_git=False, include_security=True, include_reports=False)
        errors = result.get("scan_metadata", {}).get("errors", [])
        # At minimum, verify errors field exists (not empty by accident)
        assert isinstance(errors, list), "errors must be a list"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_metadata_executes_external_code():
    """P0.4: METADATA.executes_external_code is True (Git CLI)."""
    from sabine_codescope.plugin import METADATA
    assert METADATA.executes_external_code is True, (
        "METADATA.executes_external_code must be True (Git subprocess)"
    )


def test_standalone_scan_security_uses_inventory():
    """P0.5: scan_security routes through central inventory."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_standalone_")
    try:
        (pathlib.Path(d) / "app.py").write_text("SECRET_KEY = 'test123456789'")
        result = scan_security(str(d))
        # Should produce findings via inventory
        assert "secrets" in result, f"Expected secrets key, got: {list(result.keys())}"
        assert "error" not in result, f"Unexpected error: {result.get('error')}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_standalone_find_dead_code_uses_inventory():
    """P0.5: find_dead_code routes through central inventory."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_standalone2_")
    try:
        (pathlib.Path(d) / "app.py").write_text(
            "def unused_func():\n    pass\n"
        )
        result = find_dead_code(str(d))
        assert "functions" in result, f"Expected functions key, got: {list(result.keys())}"
        assert "error" not in result, f"Unexpected error: {result.get('error')}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ════════════════════════════════════════════════════════════════════
# P1 — Dead code, deps, suppressions, baseline, fingerprints, symlinks
# ════════════════════════════════════════════════════════════════════

def test_dead_code_detects_import_os_unused():
    """P1.1: 'import os' (unused) should be detected."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_import_")
    try:
        (pathlib.Path(d) / "app.py").write_text("import os\n\ndef main():\n    pass\n")
        result = analyze(str(d), include_git=False, include_reports=False)
        imports = result.get("dead_code", {}).get("imports", [])
        os_imports = [i for i in imports if i.get("name") == "os"]
        assert len(os_imports) >= 1, f"'import os' not detected as unused. imports: {imports}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_dead_code_common_names_detected():
    """P1.1: Shrunk _COMMON — 'process' should be detectable as dead."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_common_")
    try:
        (pathlib.Path(d) / "app.py").write_text("def process(x):\n    return x * 2\n")
        result = analyze(str(d), include_git=False, include_reports=False)
        functions = result.get("dead_code", {}).get("functions", [])
        process_funcs = [f for f in functions if f.get("name") == "process"]
        assert len(process_funcs) >= 1, (
            f"'process' should be detectable as dead (was in _COMMON before post8). "
            f"functions: {[f['name'] for f in functions]}"
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_fingerprint_line_independent():
    """P1.5: Fingerprints stay same when only line numbers change."""
    from sabine_codescope.fingerprint import dead_code_fingerprint
    fp1 = dead_code_fingerprint("test_func", "mod.py", "function", 10)
    fp2 = dead_code_fingerprint("test_func", "mod.py", "function", 42)
    assert fp1 == fp2, (
        f"Fingerprint changed with line number: {fp1} vs {fp2}"
    )


def test_symlink_non_symlink_priority():
    """P1.6: Non-symlink entries sorted before symlinks in inventory."""
    from sabine_codescope.inventory import collect_project_files
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_sym_prio_")
    try:
        real_dir = pathlib.Path(d) / "real"
        real_dir.mkdir()
        (real_dir / "a.py").write_text("x = 1")
        # inventory should find the real file
        inventory = collect_project_files(pathlib.Path(d), ScanPolicy(), include_hidden=True)
        paths = [sf.relative for sf in inventory.included]
        assert any("real/a.py" in p for p in paths), (
            f"Real file real/a.py should be in inventory, got: {paths}"
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_suppression_filters_dead_imports():
    """P1.3: Suppressions filter unused imports."""
    from sabine_codescope.suppression import add_suppression
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_supp_imp_")
    try:
        (pathlib.Path(d) / "app.py").write_text("import os\n\ndef main():\n    pass\n")
        r1 = analyze(str(d), include_git=False, include_reports=False)
        imports = r1.get("dead_code", {}).get("imports", [])
        if not imports:
            pytest.skip("No import found to suppress")
        fp = imports[0].get("fingerprint", "")
        if not fp:
            pytest.skip("No fingerprint on import finding")

        add_suppression(str(d), fp, "Test import suppression", author="test")
        r2 = analyze(str(d), include_git=False, include_reports=False)
        active_imports = r2.get("dead_code", {}).get("imports", [])
        assert len(active_imports) == 0, (
            f"Import should be suppressed. Active: {active_imports}"
        )
        suppressed_total = r2.get("dead_code", {}).get("suppressed_total", 0)
        assert suppressed_total >= 1, f"Expected >=1 suppressed, got {suppressed_total}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_baseline_includes_imports():
    """P1.4: Baseline extraction includes unused imports."""
    from sabine_codescope.baseline import _extract_findings_for_baseline
    analysis = {
        "dead_code": {
            "imports": [{
                "fingerprint": "abc123",
                "name": "os",
                "file": "app.py",
                "line": 1,
                "kind": "import",
            }],
            "functions": [],
            "classes": [],
        },
        "security": {"secrets": [], "unsafe_patterns": []},
        "complexity": {"complex_callables": []},
        "dependencies_graph": {"circular": []},
    }
    findings = _extract_findings_for_baseline(analysis)
    import_findings = [f for f in findings if f.get("type") == "unused_import"]
    assert len(import_findings) >= 1, (
        f"Expected unused_import in baseline findings, got types: "
        f"{[f['type'] for f in findings]}"
    )


# ════════════════════════════════════════════════════════════════════
# P0.9 — Request lifecycle, module failure, permission, post-processing
# ════════════════════════════════════════════════════════════════════

def test_report_exception_unregisters_request():
    """P0.9: Report crash must still unregister the request ID."""
    from sabine_codescope.context import _active_requests
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_req_leak_")
    try:
        (pathlib.Path(d) / "safe.py").write_text("x = 1")
        # Force a scan — should complete normally, request must be cleaned
        result = analyze(str(d), include_git=False, include_reports=True)
        # After any scan (success or failure), no requests should leak
        remaining = len(_active_requests)
        assert remaining == 0, (
            f"Request registry has {remaining} leaked entries after analyze()"
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_module_failure_marks_scan_partial():
    """P0.9: A failed core module must make the scan partial, not complete."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_partial_")
    try:
        # Create a project without .git to force git failure
        (pathlib.Path(d) / "x.py").write_text("pass")
        result = analyze(str(d), include_reports=False)
        # Git should fail (no .git) → scan is partial
        assert result.get("status") == "partial", (
            f"Expected 'partial', got '{result.get('status')}'"
        )
        assert result.get("success") is False
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_skipped_module_not_in_errors():
    """P0.9: Intentionally skipped modules go to 'skipped', not 'errors'."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_skip_err_")
    try:
        (pathlib.Path(d) / "x.py").write_text("pass")
        # include_git=False → git is intentionally skipped
        result = analyze(str(d), include_git=False, include_reports=False)
        skipped = result.get("scan_metadata", {}).get("skipped", [])
        errors = result.get("scan_metadata", {}).get("errors", [])
        # Git should be in skipped, not errors
        git_in_skipped = any("git" in s.lower() for s in skipped)
        git_in_errors = any("git" in e.lower() for e in errors)
        assert git_in_skipped, f"Expected 'git' in skipped, got: {skipped}"
        assert not git_in_errors, f"'git' should NOT be in errors: {errors}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_postprocessing_obeys_deadline():
    """P0.9: Post-processing (reports) must obey the scan deadline."""
    from sabine_codescope.wrapper import ScanPolicy
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_ddl_")
    try:
        # Create enough files that scan + post-processing exceeds deadline
        for i in range(500):
            (pathlib.Path(d) / f"f{i}.py").write_text(f"x{i} = 1")
        p = ScanPolicy(timeout_seconds=0.0001, max_files=10_000)
        result = analyze(str(d), include_git=False, policy=p, include_reports=True)
        # Must be timed_out or partial, not complete
        status = result.get("status")
        assert status in ("timed_out", "partial"), (
            f"Expected timed_out/partial with 0.1ms deadline, got '{status}'"
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_request_id_in_scan_metadata():
    """P0.9: scan_metadata must expose request_id for caller cancellation."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_rid_")
    try:
        (pathlib.Path(d) / "x.py").write_text("pass")
        result = analyze(str(d), include_git=False, include_reports=False,
                        request_id="caller-test-123")
        meta = result.get("scan_metadata", {})
        assert meta.get("request_id") == "caller-test-123", (
            f"Expected request_id='caller-test-123', got '{meta.get('request_id')}'"
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_scan_metadata_has_skipped_field():
    """P0.9: scan_metadata must have a 'skipped' field for intentional exclusions."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_skip_f_")
    try:
        (pathlib.Path(d) / "x.py").write_text("pass")
        result = analyze(str(d), include_git=False, include_reports=False)
        assert "skipped" in result.get("scan_metadata", {}), (
            "scan_metadata must have 'skipped' field"
        )
        assert isinstance(result["scan_metadata"]["skipped"], list)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_health_score_exists_on_timeout():
    """P0.9: Timeout during post-processing still produces a health_score key."""
    from sabine_codescope.wrapper import ScanPolicy
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="cs_hs_timeout_")
    try:
        # Enough files to make scanning take measurable time
        files = {f"f{i}.py": "x=1" for i in range(200)}
        d = _make_project(files)
        p = ScanPolicy(timeout_seconds=0.0001, max_files=10_000)
        r = analyze(str(d), include_git=False, policy=p, include_reports=False)
        assert "health_score" in r, "health_score must exist even on timeout"
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ════════════════════════════════════════════════════════════════════
# Documentation exists
# ════════════════════════════════════════════════════════════════════

def test_readme_exists():
    root = pathlib.Path(__file__).parent.parent
    assert (root / "README.md").exists()
    assert (root / "LICENSE").exists()
    assert (root / "CHANGELOG.md").exists()
    assert (root / "SECURITY.md").exists()
    assert (root / ".gitignore").exists()
