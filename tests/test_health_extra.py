"""Health score tests — weights, failure handling, coverage and grades."""
import pathlib
import tempfile

import pytest

from sabine_codescope import health


def _root(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_health_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, dict):
            p.mkdir(parents=True, exist_ok=True)
        else:
            p.write_text(content, encoding="utf-8")
    return root


def _full_root(readme_len: int = 2500) -> pathlib.Path:
    return _root({
        "README.md": "x" * readme_len,
        "LICENSE": "MIT",
        ".gitignore": "*.pyc",
        "pyproject.toml": "[project]\nname='x'\n",
        ".github/workflows": {},
    })


ALL_OK = {name: {"status": "success"} for name in
          ("security", "complexity", "dead_code", "deps", "git")}


def _calculate(root, **overrides):
    args = {
        "project_root": str(root),
        "file_stats": {},
        "security_report": {"total": 0, "secrets": []},
        "dead_code_report": {"total": 0},
        "complexity_report": {"avg_complexity": 1, "complex_files": [],
                              "comment_ratio": 0.2},
        "dep_graph": {"circular": [], "orphans": []},
        "git_churn_report": {"risk_score": 0, "bug_rate": 0},
        "module_stats": ALL_OK,
    }
    args.update(overrides)
    return health.calculate(**args)


def test_get_status_variants():
    assert health._get_status(None, "security") == "not_run"
    assert health._get_status({}, "security") == "not_run"
    assert health._get_status({"security": {}}, "security") == "not_run"
    assert health._get_status({"security": {"status": "success"}}, "security") == "success"


def test_verified_gates_detection():
    root = _full_root()
    gates = health._check_verified_gates(root)
    assert gates["package_config_exists"] is True
    assert gates["has_readme"] is True
    assert gates["has_license"] is True
    assert gates["has_gitignore"] is True
    assert gates["package_builds"] is False
    assert gates["clean_install"] is False
    assert gates["package_imports"] is False
    assert gates["tests_pass"] is None
    assert gates["entry_point_discovered"] is False
    assert "actual verification" in gates["note"]

    empty = health._check_verified_gates(pathlib.Path(tempfile.mkdtemp()))
    assert empty["package_config_exists"] is False
    assert empty["has_license"] is False

    setup = _root({"setup.py": "", "README.txt": "", "LICENCE": "", ".gitignore": ""})
    gates = health._check_verified_gates(setup)
    assert gates["package_config_exists"] and gates["has_readme"]
    assert gates["has_license"] and gates["has_gitignore"]


def test_verified_gates_permission_error(monkeypatch):
    def deny(self):
        raise PermissionError("no access")

    monkeypatch.setattr(pathlib.Path, "exists", deny)
    gates = health._check_verified_gates(_full_root())
    assert gates["package_config_exists"] is False
    assert gates["has_readme"] is False
    assert gates["has_license"] is False
    assert gates["has_gitignore"] is False


def test_perfect_project_scores_100_a_plus():
    out = _calculate(_full_root())
    assert out["breakdown"] == {
        "structure": 20, "security": 25, "quality": 25,
        "maintainability": 20, "documentation": 8,
    }
    assert out["score"] == 98
    assert out["grade"] == "A+"
    assert out["provisional_reason"] is None
    assert out["successful_coverage"] == 1.0
    assert out["execution_coverage"] == 1.0
    assert out["release_ready"] is False
    assert out["verified_gates"]["package_builds"] is False
    assert out["heuristic_score"] == 98
    assert out["heuristic_grade"] == "A+"
    assert "heuristic estimation" in out["heuristic_note"]
    assert "Set manually" in out["release_note"]


def test_structure_and_documentation_variants():
    bare_root = pathlib.Path(tempfile.mkdtemp())
    bare = _calculate(bare_root, complexity_report={"comment_ratio": 0.09})
    assert bare["breakdown"]["structure"] == 0
    assert bare["breakdown"]["documentation"] == 2  # comment ratio 0.09

    short = _root({"README.md": "x" * 501, "README.txt": "ignored"})
    r = _calculate(short, complexity_report={"comment_ratio": 0.16})
    assert r["details"]["has_readme"] is True
    assert r["breakdown"]["documentation"] == 6  # 3 readme + 3 comments

    tiny = _root({"README.md": "x"})
    assert _calculate(tiny, complexity_report={"comment_ratio": 0.05})["breakdown"]["documentation"] == 1

    empty_readme = _root({"README.md": ""})
    r2 = _calculate(empty_readme, complexity_report={"comment_ratio": 0.05})
    assert r2["breakdown"]["documentation"] == 0

    other_configs = _root({"Makefile": "", ".gitlab-ci.yml": "", "README.txt": "x" * 600})
    r3 = _calculate(other_configs)
    assert r3["details"]["has_build_config"] is True
    assert r3["details"]["has_ci"] is True
    assert r3["details"]["has_license"] is False
    assert r3["details"]["has_gitignore"] is False


def test_readme_read_error_is_permission_safe(monkeypatch):
    root = _full_root()
    original = pathlib.Path.read_text

    def deny(self, *args, **kwargs):
        if self.name == "README.md":
            raise PermissionError("denied")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "read_text", deny)
    out = _calculate(root)
    assert out["breakdown"]["documentation"] == 3  # comments only


def test_security_penalties_and_issue_messages():
    out = _calculate(_full_root(), security_report={
        "total": 2, "secrets": ["a", "b"]})
    assert out["breakdown"]["security"] == 0  # -10 total, -15 secrets (capped)
    assert out["details"]["security_issues"] == [
        "2 security findings", "2 potential secrets"]

    out = _calculate(_full_root(), security_report={"total": 1, "secrets": ["a"]})
    assert out["breakdown"]["security"] == 10
    assert out["score"] == 83 and out["grade"] == "A"

    out = _calculate(_full_root(), security_report={"total": 5, "secrets": []})
    assert out["breakdown"]["security"] == 0


@pytest.mark.parametrize("status,issue", [
    ("failure", "Security analysis failed — results unavailable"),
    ("not_run", "Security scan not executed — cannot score"),
    ("skipped", "Security scan not executed — cannot score"),
])
def test_security_module_failure_states(status, issue):
    stats = dict(ALL_OK, security={"status": status})
    out = _calculate(_full_root(), module_stats=stats)
    assert out["breakdown"]["security"] == 0
    assert issue in out["details"]["security_issues"]
    # 25% weight not successful -> coverage 0.75 -> still numeric at threshold
    assert out["successful_coverage"] == 0.75
    assert out["score"] is not None
    assert out["execution_coverage"] == (1.0 if status == "failure" else 0.75)
    assert out["module_dimensions"]["security"] == [status]


def test_quality_penalties():
    out = _calculate(
        _full_root(),
        complexity_report={"avg_complexity": 26, "comment_ratio": 0.0,
                           "complex_files": ["a"] * 6},
        dead_code_report={"total": 21},
    )
    assert out["breakdown"]["quality"] == 2  # 25 - 5 - 5 - 5 - 5 - 3
    assert out["details"]["quality_issues"] == [
        "High avg complexity", "Very high complexity", "6 complex files",
        "21 potentially dead symbols", "Very low comment ratio",
    ]
    out = _calculate(
        _full_root(),
        complexity_report={"avg_complexity": 16, "comment_ratio": 0.08,
                           "complex_files": ["a"] * 5},
        dead_code_report={"total": 6},
    )
    assert out["breakdown"]["quality"] == 16  # 25 - 5 avg - 3 dead - 1 comment
    assert out["details"]["quality_issues"] == ["High avg complexity"]


def test_quality_module_failure_states():
    cx_fail = dict(ALL_OK, complexity={"status": "failure"})
    out = _calculate(_full_root(), module_stats=cx_fail)
    assert out["breakdown"]["quality"] == 0
    assert "Complexity analysis not available" in out["details"]["quality_issues"]
    assert out["successful_coverage"] == 0.75

    dc_skip = dict(ALL_OK, dead_code={"status": "skipped"})
    out = _calculate(_full_root(), module_stats=dc_skip)
    assert out["breakdown"]["quality"] == 0
    assert "Dead code analysis not available" in out["details"]["quality_issues"]
    assert out["score"] is not None  # 75% coverage exactly passes threshold


def test_maintainability_metrics():
    out = _calculate(
        _full_root(),
        dep_graph={"circular": ["a → b → a"], "orphans": [f"o{i}.py" for i in range(11)]},
        git_churn_report={"risk_score": 70, "bug_rate": 0.4},
    )
    assert out["breakdown"]["maintainability"] == 0
    issues = out["details"]["maintainability_issues"]
    assert "1 circular dependencies" in issues
    assert "11 orphan files" in issues
    assert "High churn risk" in issues
    assert "High bug rate (40%)" in issues

    out = _calculate(
        _full_root(),
        dep_graph={"circular": [], "orphans": []},
        git_churn_report={"risk_score": 40, "bug_rate": 0.2},
    )
    assert out["breakdown"]["maintainability"] == 13  # 20 - 4 - 3
    assert out["details"]["maintainability_issues"] == []


@pytest.mark.parametrize("status,msg", [
    ("failure", "Git analysis failed — maintainability unknown"),
    ("skipped", "Git analysis not available — maintainability unknown"),
])
def test_maintainability_git_unavailable(status, msg):
    stats = dict(ALL_OK, git={"status": status})
    out = _calculate(_full_root(), module_stats=stats, git_churn_report={})
    assert out["breakdown"]["maintainability"] is None
    assert msg in out["details"]["maintainability_issues"]
    # None dimensions are excluded from possible/earned.
    assert out["successful_coverage"] == 0.8
    assert out["score"] == 98 and out["grade"] == "A+"
    # git penalties skipped entirely (guarded by maint > 0)
    assert "High churn risk" not in out["details"]["maintainability_issues"]


def test_maintainability_deps_unavailable():
    stats = dict(ALL_OK, deps={"status": "failure"})
    out = _calculate(_full_root(), module_stats=stats)
    assert out["breakdown"]["maintainability"] is None
    assert "Dependency analysis failed — maintainability unknown" in \
        out["details"]["maintainability_issues"]

    stats = dict(ALL_OK, deps={"status": "skipped"})
    out = _calculate(_full_root(), module_stats=stats)
    assert "Dependency analysis not available — maintainability unknown" in \
        out["details"]["maintainability_issues"]


def test_no_module_stats_makes_scan_provisional():
    out = _calculate(_full_root(), module_stats=None)
    assert out["score"] is None
    assert out["grade"] == "PROVISIONAL"
    assert "below 75% threshold" in out["provisional_reason"]
    assert out["successful_coverage"] == 0.3  # structure 20 + docs 10
    assert out["execution_coverage"] == 0.3
    assert out["breakdown"]["security"] == 0
    assert out["breakdown"]["quality"] == 0
    assert out["breakdown"]["maintainability"] is None


def test_incomplete_and_timed_out_reasons():
    out = _calculate(_full_root(), analysis_complete=False, timed_out=True)
    assert out["score"] is None and out["grade"] == "PROVISIONAL"
    assert out["provisional_reason"] == "analysis incomplete; scan timed out"
    assert out["analysis_complete"] is False and out["timed_out"] is True

    out = _calculate(_full_root(), timed_out=True)
    assert out["provisional_reason"] == "scan timed out"


def test_grade_thresholds_all_bands():
    # default docs = 8 (README 5 + comments 3)
    assert _calculate(_full_root())["grade"] == "A+"  # 98
    out = _calculate(_full_root(), security_report={"total": 3, "secrets": []})
    assert out["breakdown"]["security"] == 10
    assert out["score"] == 83 and out["grade"] == "A"
    out = _calculate(_full_root(), security_report={"total": 4, "secrets": []})
    assert out["score"] == 78 and out["grade"] == "B"
    out = _calculate(_full_root(), security_report={"total": 5, "secrets": []},
                     complexity_report={"avg_complexity": 26, "comment_ratio": 0.2,
                                        "complex_files": []})
    assert out["breakdown"]["quality"] == 15
    assert out["score"] == 63 and out["grade"] == "C"
    out = _calculate(_full_root(), security_report={"total": 4, "secrets": []},
                     complexity_report={"avg_complexity": 26, "comment_ratio": 0.06,
                                        "complex_files": []})
    assert out["breakdown"]["documentation"] == 5
    assert out["score"] == 64 and out["grade"] == "C"
    out = _calculate(_full_root(), security_report={"total": 5, "secrets": []},
                     complexity_report={"avg_complexity": 26, "comment_ratio": 0.2,
                                        "complex_files": ["a"] * 6},
                     dead_code_report={"total": 0})
    assert out["breakdown"]["quality"] == 10
    assert out["score"] == 58 and out["grade"] == "C"
    out = _calculate(_full_root(), security_report={"total": 5, "secrets": []},
                     complexity_report={"avg_complexity": 26, "comment_ratio": 0.0,
                                        "complex_files": ["a"] * 6},
                     dead_code_report={"total": 21})
    assert out["breakdown"]["quality"] == 2
    assert out["breakdown"]["documentation"] == 5
    assert out["score"] == 47 and out["grade"] == "D"
