"""
Smart health scoring — weighted, explainable, and multi-dimensional.
Combines all other analysis modules into a single 0-100 score.

v2.3.post3-r5 — P0: All module failures affect scores, not just security.
"""
from pathlib import Path
import json


def _get_status(module_stats: dict | None, module_name: str) -> str:
    """Get the execution status of a module from module_stats."""
    if not module_stats:
        return "not_run"
    return module_stats.get(module_name, {}).get("status", "not_run")


def calculate(project_root: str, 
              file_stats: dict, 
              security_report: dict,
              dead_code_report: dict,
              complexity_report: dict,
              dep_graph: dict,
              git_churn_report: dict,
              *,
              analysis_complete: bool = True,
              timed_out: bool = False,
              module_stats: dict | None = None) -> dict:
    """Calculate a weighted health score from all analysis dimensions.

    P0 R5: ALL module failures affect scores. failed/not_run/skipped
    dimensions receive 0 points (not default clean scores).

    Weights:
        Structure: 20% (README, LICENSE, config files)
        Security:  25% (no secrets, safe patterns)
        Quality:   25% (complexity, dead code, comment ratio)
        Maintainability: 20% (git churn, dependency health)
        Documentation: 10% (readme, comments ratio)
    """
    scores = {}
    details = {}
    module_dimensions: dict[str, list[str]] = {}  # track which dimensions ran
    
    # 1. Structure (0-20) — always computable, no module dependency
    struct = 0
    root = Path(project_root)

    # P0.13: All file checks are permission-safe
    def _safe_exists(*parts: str) -> bool:
        try:
            return (root.joinpath(*parts)).exists()
        except (PermissionError, OSError):
            return False

    if _safe_exists("README.md") or _safe_exists("README.txt"):
        struct += 5; details["has_readme"] = True
    else:
        details["has_readme"] = False

    try:
        license_files = list(root.glob("LICENSE*")) + list(root.glob("LICENCE*"))
    except (PermissionError, OSError):
        license_files = []
    if license_files:
        struct += 5; details["has_license"] = True
    else:
        details["has_license"] = False

    if _safe_exists(".gitignore"):
        struct += 3; details["has_gitignore"] = True
    else:
        details["has_gitignore"] = False

    configs = ["pyproject.toml", "setup.py", "package.json", "build.gradle",
               "build.gradle.kts", "Cargo.toml", "go.mod", "Makefile",
               "CMakeLists.txt"]
    if any(_safe_exists(c) for c in configs):
        struct += 4; details["has_build_config"] = True
    else:
        details["has_build_config"] = False

    ci_files = [".github/workflows", ".gitlab-ci.yml", "Jenkinsfile",
                "azure-pipelines.yml"]
    if any(_safe_exists(c) for c in ci_files):
        struct += 3
        details["has_ci"] = True
    else:
        details["has_ci"] = False
    
    scores["structure"] = struct
    details["structure_max"] = 20
    module_dimensions["structure"] = ["n/a"]  # always available

    # 2. Security (0-25)
    sec = 25
    sec_issues = []
    sec_status = _get_status(module_stats, "security")
    
    if sec_status in ("failure", "not_run", "skipped"):
        sec = 0
        if sec_status == "failure":
            sec_issues.append("Security analysis failed — results unavailable")
        else:
            sec_issues.append("Security scan not executed — cannot score")
        module_dimensions["security"] = [sec_status]
    else:
        if security_report.get("total", 0) > 0:
            sec -= min(25, security_report["total"] * 5)
            sec_issues.append(f"{security_report['total']} security findings")
        if security_report.get("secrets"):
            sec -= min(15, len(security_report["secrets"]) * 10)
            sec_issues.append(f"{len(security_report['secrets'])} potential secrets")
        module_dimensions["security"] = ["success"]
    
    scores["security"] = max(0, sec)
    details["security_issues"] = sec_issues
    
    # 3. Code Quality (0-25) — depends on complexity + dead_code
    qual = 25
    qual_issues = []
    cx_status = _get_status(module_stats, "complexity")
    dc_status = _get_status(module_stats, "dead_code")
    module_dimensions["quality"] = [cx_status, dc_status]
    
    if cx_status in ("failure", "not_run", "skipped"):
        qual = 0
        qual_issues.append("Complexity analysis not available")
    elif dc_status in ("failure", "not_run", "skipped"):
        qual = 0
        qual_issues.append("Dead code analysis not available")
    else:
        # Complexity penalty
        if complexity_report.get("avg_complexity", 0) > 15:
            qual -= 5; qual_issues.append("High avg complexity")
        if complexity_report.get("avg_complexity", 0) > 25:
            qual -= 5; qual_issues.append("Very high complexity")
        
        complex_count = len(complexity_report.get("complex_files", []))
        if complex_count > 5:
            qual -= 5; qual_issues.append(f"{complex_count} complex files")
        
        # Dead code
        dead_total = dead_code_report.get("total", 0)
        if dead_total > 20:
            qual -= 5; qual_issues.append(f"{dead_total} potentially dead symbols")
        elif dead_total > 5:
            qual -= 3
        
        # Comment ratio
        comment_ratio = complexity_report.get("comment_ratio", 0)
        if comment_ratio < 0.05:
            qual -= 3; qual_issues.append("Very low comment ratio")
        elif comment_ratio < 0.10:
            qual -= 1
    
    scores["quality"] = max(0, qual)
    details["quality_issues"] = qual_issues
    
    # 4. Maintainability (0-20) — depends on deps + git
    maint = 20
    maint_issues = []
    deps_status = _get_status(module_stats, "deps")
    git_status = _get_status(module_stats, "git")
    module_dimensions["maintainability"] = [deps_status, git_status]

    # P0 R6: Git skipped or failed → maintainability can't be assessed
    if git_status in ("failure", "not_run", "skipped"):
        maint = None
        if git_status == "failure":
            maint_issues.append("Git analysis failed — maintainability unknown")
        else:
            maint_issues.append("Git analysis not available — maintainability unknown")
    elif deps_status in ("failure", "not_run", "skipped"):
        maint = None
        if deps_status == "failure":
            maint_issues.append("Dependency analysis failed — maintainability unknown")
        else:
            maint_issues.append("Dependency analysis not available — maintainability unknown")
    else:
        # Circular deps
        circ = dep_graph.get("circular", [])
        if len(circ) > 0:
            maint -= 5; maint_issues.append(f"{len(circ)} circular dependencies")
        
        # Orphans
        orphans = dep_graph.get("orphans", [])
        if len(orphans) > 10:
            maint -= 3; maint_issues.append(f"{len(orphans)} orphan files")
    
    if git_status not in ("failure", "not_run", "skipped") and deps_status not in ("failure", "not_run", "skipped"):
        # Only apply git penalties if BOTH deps and git ran (maint already > 0)
        if maint > 0:
            git_risk = git_churn_report.get("risk_score", 0)
            if git_risk > 60:
                maint -= 8; maint_issues.append("High churn risk")
            elif git_risk > 30:
                maint -= 4
            
            bug_rate = git_churn_report.get("bug_rate", 0)
            if bug_rate > 0.3:
                maint -= 5; maint_issues.append(f"High bug rate ({bug_rate:.0%})")
            elif bug_rate > 0.15:
                maint -= 3
    
    scores["maintainability"] = max(0, maint) if maint is not None else None
    details["maintainability_issues"] = maint_issues
    
    # 5. Documentation (0-10) — always computable
    docs = 0
    comment_ratio = complexity_report.get("comment_ratio", 0)
    if _safe_exists("README.md"):
        try:
            readme = (root / "README.md").read_text(encoding='utf-8', errors='ignore')
            readme_len = len(readme)
        except (PermissionError, OSError, UnicodeError):
            readme_len = 0
        if readme_len > 2000: docs += 5
        elif readme_len > 500: docs += 3
        elif readme_len > 0: docs += 1
    if comment_ratio > 0.15:
        docs += 3
    elif comment_ratio > 0.08:
        docs += 2
    scores["documentation"] = min(10, docs)
    module_dimensions["documentation"] = ["n/a"]

    # P0 R6: Split coverage into execution and successful
    max_possible = {"structure": 20, "security": 25, "quality": 25, "maintainability": 20, "documentation": 10}
    total_max = sum(max_possible.values())
    executed_max = 0
    successful_max = 0
    
    for dim in max_possible:
        dim_statuses = module_dimensions.get(dim, ["not_run"])
        if dim == "structure" or dim == "documentation":
            executed_max += max_possible[dim]
            successful_max += max_possible[dim]
        elif all(s == "success" for s in dim_statuses):
            executed_max += max_possible[dim]
            successful_max += max_possible[dim]
        elif any(s == "failure" for s in dim_statuses):
            executed_max += max_possible[dim]  # executed but failed
            # successful_max unchanged — failure is not success
        # else: not_run — excluded from both

    execution_coverage = round(executed_max / total_max, 2) if total_max else 0
    successful_coverage = round(successful_max / total_max, 2) if total_max else 0
    score_coverage = successful_coverage  # backward compat

    # Final score — P0.11: normalize on successful dimensions only.
    # Skipped/unknown dimensions have score=None and don't contribute
    # to the total. The effective score reflects only what was measured.
    earned = sum(v for v in scores.values() if v is not None)
    possible = sum(
        max_possible[dim] for dim in max_possible
        if scores.get(dim) is not None
    )
    normalized = round(earned / max(possible, 1) * 100) if possible > 0 else 0

    # P0.5 R5: When analysis is incomplete or timed out, suppress the numeric score.
    if not analysis_complete or timed_out:
        effective_score = None
        grade = "PROVISIONAL"
        reason_parts = []
        if not analysis_complete:
            reason_parts.append("analysis incomplete")
        if timed_out:
            reason_parts.append("scan timed out")
        provisional_reason = "; ".join(reason_parts)
    elif successful_coverage < 0.75:
        # P0.11: Low coverage → PROVISIONAL grade (too many dims skipped/failed)
        effective_score = None
        grade = "PROVISIONAL"
        provisional_reason = (
            f"Successful coverage ({successful_coverage:.0%}) below 75% threshold "
            f"— {round((1 - successful_coverage) * 100)}% of weighted dimensions "
            f"were skipped, failed, or not executed"
        )
    else:
        effective_score = normalized
        grade = "A+" if normalized >= 90 else "A" if normalized >= 80 else "B" if normalized >= 65 else "C" if normalized >= 50 else "D"
        provisional_reason = None
    
    return {
        "score": effective_score,
        "grade": grade,
        "breakdown": scores,
        "details": details,
        "analysis_complete": analysis_complete,
        "timed_out": timed_out,
        "provisional_reason": provisional_reason,
        "score_coverage": score_coverage,
        "execution_coverage": execution_coverage,
        "successful_coverage": successful_coverage,
        "module_dimensions": module_dimensions,
        "max_possible": max_possible,
        "heuristic_score": effective_score,
        "heuristic_grade": grade,
        "heuristic_note": (
            "This score is a heuristic estimation based on static analysis. "
            "It does not guarantee buildability, test coverage, dependency health, "
            "or production readiness. Check verified_gates for objective quality signals."
        ),
        "verified_gates": _check_verified_gates(root),
        "release_ready": False,
        "release_note": (
            "release_ready requires ALL hard gates (package_builds=True, "
            "clean_install=True, package_imports=True, tests_pass=True, "
            "entry_point_discovered=True). Set manually after running build/test workflows."
        ),
    }


def _check_verified_gates(root: Path) -> dict:
    """Check objectively verifiable quality gates. Permission-safe."""
    try:
        pkg_cfg = (root / "pyproject.toml").exists() or (root / "setup.py").exists()
    except (PermissionError, OSError):
        pkg_cfg = False
    try:
        has_readme = (root / "README.md").exists() or (root / "README.txt").exists()
    except (PermissionError, OSError):
        has_readme = False
    try:
        has_license = any(
            (root / f).exists()
            for f in ("LICENSE", "LICENSE.md", "LICENCE", "LICENCE.md")
        )
    except (PermissionError, OSError):
        has_license = False
    try:
        has_gitignore = (root / ".gitignore").exists()
    except (PermissionError, OSError):
        has_gitignore = False

    return {
        "package_config_exists": pkg_cfg,
        "has_readme": has_readme,
        "has_license": has_license,
        "has_gitignore": has_gitignore,
        "package_builds": False,
        "clean_install": False,
        "package_imports": False,
        "tests_pass": None,
        "entry_point_discovered": False,
        "note": (
            "package_builds, clean_install, package_imports, tests_pass, and "
            "entry_point_discovered can only be set to True by actual verification."
        ),
    }
