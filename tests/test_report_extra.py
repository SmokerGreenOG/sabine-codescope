"""Report formatter tests — terminal, markdown, JSON and SARIF."""
import importlib.metadata
import json

from sabine_codescope import report


def _full_analysis():
    return {
        "project": "demo-project",
        "success": True,
        "analyzed_at": "2026-12-19T10:00:00",
        "health_score": {
            "score": 82, "grade": "B", "max_possible": {"security": 25, "quality": 25},
            "breakdown": {"security": 20, "quality": None},
        },
        "files": {"total": 10, "code_files": 8, "documentation": 2},
        "languages": {"python": 7, "javascript": 1},
        "security": {
            "total": 3, "risk": "CRITICAL", "error": "partial",
            "secrets": [{"file": "a.py", "line": 1, "rule_id": "aws_key"}],
            "unsafe_patterns": [
                {"file": "a.py", "line": 2, "rule_id": "eval_usage", "severity": "high",
                 "context": "eval(x)", "confidence": 0.9},
                {"file": "b.py", "line": 3, "rule_id": "legacy", "speed": "slow",
                 "severity": "medium", "confidence": 0.5},
            ],
        },
        "dead_code": {
            "total": 2,
            "functions": [{"file": "a.py", "line": 4, "name": "unused", "refs": 0,
                           "kind": "function", "confidence": 0.8}],
            "classes": [{"file": "a.py", "line": 5, "name": "Unused"}],
        },
        "complexity": {
            "avg_complexity": 4.2, "total_loc": 100, "files_analyzed": 3,
            "comment_ratio": 0.15,
            "complex_files": [{"file": "heavy.py", "complexity": 33}],
            "complex_callables": [
                {"file": "heavy.py", "line": 1, "name": "fn", "complexity": 33,
                 "grade": "extreme", "kind": "function"},
                {"file": "heavy.py", "line": 9, "name": "mid", "complexity": 12,
                 "grade": "high"},
                {"file": "heavy.py", "line": 19, "name": "low", "complexity": 4,
                 "grade": "low"},
            ],
        },
        "git": {"total_commits": 12, "authors": 2, "risk_level": "LOW",
                "bug_rate": 0.25, "hot_files": [{"file": "a.py", "changes": 5}]},
        "dependencies_graph": {
            "nodes": 5, "edges": 7, "circular": ["a.py → b.py → a.py"],
            "most_depended": [{"file": "core.py", "imported_by": 4}],
        },
    }


def test_get_package_version_and_fallback(monkeypatch):
    assert isinstance(report._get_package_version(), str)

    def missing(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)
    assert report._get_package_version() == "unknown"


def test_to_json_pretty_and_compact():
    analysis = {"a": 1, "label": "café"}
    pretty = report.to_json(analysis)
    compact = report.to_json(analysis, pretty=False)
    assert json.loads(pretty) == analysis
    assert "\n" in pretty and "\n" not in compact
    assert "café" in pretty


def test_to_terminal_minimal_analysis():
    out = report.to_terminal({})
    assert "N/A (PROVISIONAL)" in out
    assert "CODESCOPE ANALYSIS — ?" in out
    assert "Security:" not in out
    assert "Analyzed at:" in out


def test_to_terminal_provisional_with_reason():
    out = report.to_terminal({
        "project": "x" * 50,
        "health_score": {"score": None, "grade": "PROVISIONAL",
                         "provisional_reason": "partial modules failed"},
    })
    assert "N/A (PROVISIONAL) — partial modules failed" in out
    assert "x" * 35 in out and "x" * 36 not in out


def test_to_terminal_full_analysis():
    out = report.to_terminal(_full_analysis())
    assert "82/100  Grade: B" in out
    assert "security" in out and "N/A" in out
    assert "Files: 10 total (8 code, 2 docs)" in out
    assert "Languages: python:7 | javascript:1" in out
    assert "Risk: CRITICAL" in out and "Security scan issue: partial" in out
    assert "potential secrets found" in out
    assert "Dead Code: 2" in out and "a.py:4 — unused()" in out
    assert "Most complex: heavy.py (score 33)" in out
    assert "12 commits, 2 authors, risk: LOW" in out
    assert "Hottest file: a.py (5 changes)" in out
    assert "5 files, 7 imports" in out
    assert "circular dependencies" in out
    assert "Most depended: core.py (by 4 files)" in out


def test_to_terminal_risk_icons_and_git_error():
    for risk, icon in [("CRITICAL", "🔴"), ("HIGH", "🟠"), ("MEDIUM", "🟡"),
                       ("LOW", "🟢"), ("SUPPRESSED", "🟢"), ("UNKNOWN", "⚪"),
                       ("WEIRD", "🟢")]:
        out = report.to_terminal({"security": {"total": 0, "risk": risk},
                                  "git": {"error": "no git"}})
        assert f"{icon} Security:" in out
        assert "Git:" not in out
    no_risk = report.to_terminal({"security": {"total": 0}})
    assert "Risk: LOW" in no_risk
    assert "Most complex:" not in no_risk


def test_to_markdown_minimal_and_full():
    minimal = report.to_markdown({})
    assert minimal.startswith("# CodeScope Analysis: Unknown")
    assert "**Health Score:** N/A (?)" in minimal
    assert "**Comment ratio:** 0.0%" in minimal
    assert "Git Activity" not in minimal

    md = report.to_markdown(_full_analysis())
    assert "**Health Score:** 82 (B)" in md
    assert "| security | 20 | 25 |" in md
    assert "| quality | N/A | 25 |" in md
    assert "Security (CRITICAL)" in md
    assert "| a.py | 2 | eval_usage |" in md
    assert "| b.py | 3 | legacy |" in md
    assert "| a.py | 4 | unused | 0 |" in md
    assert "**Comment ratio:** 15.0%" in md
    assert "- **Commits:** 12" in md
    assert "- **Bug rate:** 25.0%" in md

    no_git = _full_analysis()
    no_git["git"] = {"error": "not a repo"}
    no_git["complexity"]["comment_ratio"] = None
    no_git["complexity"]["complex_callables"] = []
    md2 = report.to_markdown(no_git)
    assert "Git Activity" not in md2
    assert "**Comment ratio:** 0.0%" in md2
    no_unsafe = _full_analysis()
    no_unsafe["security"]["unsafe_patterns"] = []
    assert "| File | Line | Rule |" not in report.to_markdown(no_unsafe)
    type_only = _full_analysis()
    type_only["security"]["unsafe_patterns"] = [
        {"file": "c.py", "line": 8, "type": "legacy_type"}]
    assert "| c.py | 8 | legacy_type |" in report.to_markdown(type_only)


def test_to_sarif_full_and_version_fallback():
    sarif = json.loads(report.to_sarif(_full_analysis()))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "CodeScope"
    assert driver["version"] == report._get_package_version()
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["invocations"][0]["startTimeUtc"] == "2026-12-19T10:00:00"
    rules = {r["name"]: r for r in driver["rules"]}
    assert {"secret_aws_key", "unsafe_eval_usage", "unsafe_legacy",
            "high_complexity", "possibly_unused", "circular_dependency"} == set(rules)
    assert rules["secret_aws_key"]["defaultConfiguration"]["level"] == "error"
    assert rules["unsafe_eval_usage"]["defaultConfiguration"]["level"] == "error"
    assert rules["unsafe_legacy"]["defaultConfiguration"]["level"] == "warning"
    results = run["results"]
    assert len(results) == 1 + 2 + 3 + 1 + 1
    levels = {(r["message"]["text"].split(":")[0], r["level"]) for r in results}
    assert ("Potential secret detected", "error") in levels
    assert ("High complexity", "error") in levels
    assert ("High complexity", "warning") in levels
    assert ("High complexity", "note") in levels
    assert ("Possibly unused function", "note") in levels
    assert ("Circular dependency", "warning") in levels
    # rule IDs are unique and sequential
    ids = [r["ruleId"] for r in results]
    assert "CS0001" in ids and ids == sorted(ids)
    circ = [r for r in results if r["level"] == "warning" and "Circular" in r["message"]["text"]][0]
    assert circ["locations"] == []


def test_to_sarif_metadata_version_and_incomplete_scan():
    analysis = {
        "project": "p", "success": False,
        "scan_metadata": {"scanner_versions": {"codescope": "9.9.9"}, "analysis_complete": False},
        "security": {"secrets": [{"rule_id": "r", "file": "f", "line": 1}]},
    }
    sarif = json.loads(report.to_sarif(analysis))
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["version"] == "9.9.9"
    assert run["invocations"][0]["executionSuccessful"] is False
    secret = run["results"][0]
    assert "***" in secret["message"]["text"]
    assert secret["properties"]["requires_verification"] is True
    assert secret["locations"][0]["physicalLocation"]["region"]["startLine"] == 1

    incomplete = json.loads(report.to_sarif({"success": True, "scan_metadata": {"analysis_complete": False}}))
    assert incomplete["runs"][0]["invocations"][0]["executionSuccessful"] is False
