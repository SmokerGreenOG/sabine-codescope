"""
Report generators — JSON, terminal, Markdown, and SARIF output formatters.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
import json
from datetime import datetime
from typing import Optional


def _get_package_version() -> str:
    """Get the installed package version, or a safe fallback."""
    try:
        from importlib.metadata import PackageNotFoundError, version
        return version("sabine-codescope")
    except (PackageNotFoundError, ImportError):
        return "unknown"


def to_json(analysis: dict, pretty: bool = True) -> str:
    """Export full analysis as JSON."""
    indent = 2 if pretty else None
    return json.dumps(analysis, indent=indent, default=str, ensure_ascii=False)


def to_terminal(analysis: dict) -> str:
    """Format analysis for terminal display with colors/boxes."""
    h = analysis.get("health_score", {})
    f = analysis.get("files", {})
    l = analysis.get("languages", {})
    sec = analysis.get("security", {})
    dc = analysis.get("dead_code", {})
    cmp = analysis.get("complexity", {})
    git = analysis.get("git", {})
    dep = analysis.get("dependencies_graph", {})
    
    bar = "═" * 55

    hs = h.get("score")
    if hs is None:
        health_line = f"🏥 Health: N/A ({h.get('grade', 'PROVISIONAL')})"
        if h.get("provisional_reason"):
            health_line += f" — {h['provisional_reason']}"
    else:
        health_line = f"🏥 Health: {hs}/100  Grade: {h.get('grade', '?')}"

    lines = [
        f"╔{bar}╗",
        f"║  CODESCOPE ANALYSIS — {analysis.get('project', '?')[:35].ljust(35)} ║",
        f"╚{bar}╝",
        "",
        health_line,
        "",
    ]
    
    # Breakdown
    bd = h.get("breakdown", {})
    if bd:
        lines.append("  Breakdown:")
        max_w = max(len(k) for k in bd)
        for k, v in bd.items():
            # P0.11: skipped dimensions have score=None — show as "N/A"
            if v is None:
                bar_len = 0
                display = "N/A"
            else:
                bar_len = int(v / max(h.get("max_possible", {}).get(k, 25), 1) * 20)
                display = str(v)
            lines.append(f"    {k.ljust(max_w)}  {'█' * bar_len}{'░' * (20-bar_len)}  {display}")
        lines.append("")
    
    # Files + Languages
    if f:
        lines.append(f"📁 Files: {f.get('total', 0)} total ({f.get('code_files', 0)} code, {f.get('documentation', 0)} docs)")
    if l:
        top_langs = list(l.items())[:5]
        lang_str = " | ".join(f"{name}:{count}" for name, count in top_langs)
        lines.append(f"🔤 Languages: {lang_str}")
    lines.append("")
    
    # Security
    if sec:
        risk = sec.get("risk", "LOW")
        icon = {
            "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
            "LOW": "🟢", "SUPPRESSED": "🟢", "UNKNOWN": "⚪",
        }.get(risk, "🟢")
        lines.append(f"{icon} Security: {sec.get('total', 0)} findings — Risk: {risk}")
        if sec.get("error"):
            lines.append(f"    ⚠️  Security scan issue: {sec['error']}")
        if sec.get("secrets"):
            lines.append(f"    ⚠️  {len(sec['secrets'])} potential secrets found!")
        lines.append("")
    
    # Dead code
    if dc:
        lines.append(f"💀 Dead Code: {dc.get('total', 0)} potentially unused symbols ({len(dc.get('functions',[]))} funcs, {len(dc.get('classes',[]))} classes)")
        if dc.get("functions"):
            for item in dc["functions"][:3]:
                lines.append(f"    {item['file']}:{item['line']} — {item['name']}()")
        lines.append("")
    
    # Complexity
    if cmp:
        lines.append(f"📊 Complexity: avg {cmp.get('avg_complexity', 0)}, {cmp.get('total_loc', 0)} LOC, {cmp.get('files_analyzed', 0)} files")
        if cmp.get("complex_files"):
            cf = cmp["complex_files"][0]
            lines.append(f"    Most complex: {cf['file']} (score {cf['complexity']})")
        lines.append("")
    
    # Git
    if git and "error" not in git:
        lines.append(f"📈 Git: {git.get('total_commits', 0)} commits, {git.get('authors', 0)} authors, risk: {git.get('risk_level', 'N/A')}")
        if git.get("hot_files"):
            hf = git["hot_files"][0]
            lines.append(f"    Hottest file: {hf['file']} ({hf['changes']} changes)")
        lines.append("")
    
    # Deps
    if dep:
        lines.append(f"🔗 Dependencies: {dep.get('nodes', 0)} files, {dep.get('edges', 0)} imports")
        if dep.get("circular"):
            lines.append(f"    ⚠️  {len(dep['circular'])} circular dependencies")
        if dep.get("most_depended"):
            md = dep["most_depended"][0]
            lines.append(f"    Most depended: {md['file']} (by {md['imported_by']} files)")
        lines.append("")
    
    lines.append(f"⏱️  Analyzed at: {analysis.get('analyzed_at', datetime.now().isoformat())}")
    
    return "\n".join(lines)


def to_markdown(analysis: dict) -> str:
    """Export analysis as Markdown report."""
    h = analysis.get("health_score", {})
    sec = analysis.get("security", {})
    dc = analysis.get("dead_code", {})
    cmp = analysis.get("complexity", {})
    git = analysis.get("git", {})
    
    md = [
        f"# CodeScope Analysis: {analysis.get('project', 'Unknown')}",
        f"",
        f"**Health Score:** {h.get('score') if h.get('score') is not None else 'N/A'} ({h.get('grade', '?')})  ",
        f"**Analyzed:** {analysis.get('analyzed_at', '')[:19]}  ",
        f"",
        f"## 📊 Score Breakdown",
        f"",
        f"| Category | Score | Max |",
        f"|----------|-------|-----|",
    ]
    
    for k, v in h.get("breakdown", {}).items():
        mx = h.get("max_possible", {}).get(k, 25)
        md.append(f"| {k} | {v if v is not None else 'N/A'} | {mx} |")
    
    md += [
        f"",
        f"## 🔒 Security ({sec.get('risk', 'LOW')})",
        f"",
        f"- **Total findings:** {sec.get('total', 0)}",
        f"- **Secrets:** {len(sec.get('secrets', []))}",
        f"- **Unsafe patterns:** {len(sec.get('unsafe_patterns', []))}",
        f"",
    ]
    
    if sec.get("unsafe_patterns"):
        md.append("| File | Line | Rule |")
        md.append("|------|------|------|")
        for u in sec["unsafe_patterns"][:10]:
            md.append(f"| {u['file']} | {u['line']} | {u.get('rule_id', u.get('type', '?'))} |")
    
    md += [
        f"",
        f"## 💀 Dead Code ({dc.get('total', 0)} symbols)",
        f"",
    ]
    
    if dc.get("functions"):
        md.append("| File | Line | Symbol | Refs |")
        md.append("|------|------|--------|------|")
        for d in dc["functions"][:10]:
            md.append(f"| {d['file']} | {d['line']} | {d['name']} | {d['refs']} |")
    
    cr = cmp.get("comment_ratio", 0) or 0
    md += [
        f"",
        f"## 📈 Complexity",
        f"",
        f"- **Files analyzed:** {cmp.get('files_analyzed', 0)}",
        f"- **Total LOC:** {cmp.get('total_loc', 0)}",
        f"- **Avg complexity:** {cmp.get('avg_complexity', 0)}",
        f"- **Comment ratio:** {float(cr):.1%}",
        f"",
    ]
    
    if git and "error" not in git:
        md += [
            f"## 📈 Git Activity",
            f"",
            f"- **Commits:** {git.get('total_commits', 0)}",
            f"- **Authors:** {git.get('authors', 0)}",
            f"- **Risk level:** {git.get('risk_level', 'N/A')}",
            f"- **Bug rate:** {git.get('bug_rate', 0):.1%}",
        ]
    
    return "\n".join(md)


def to_sarif(analysis: dict) -> str:
    """Export analysis as SARIF v2.1.0 JSON (Static Analysis Results Interchange Format).

    Compatible with GitHub Code Scanning, Azure DevOps, and other SARIF viewers.
    Maps CodeScope findings to SARIF results with rule IDs, locations, and severity.
    """
    import json
    from datetime import datetime

    project = analysis.get("project", "unknown")
    tool_version = analysis.get("scan_metadata", {}).get("scanner_versions", {}).get(
        "codescope",
        _get_package_version(),  # P0.10: use actual package version, not hardcoded
    )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CodeScope",
                    "version": tool_version,
                    "informationUri": "https://github.com/SmokerGreenOG/sabine-codescope",
                    "rules": [],
                }
            },
            "results": [],
            "invocations": [{
                "executionSuccessful": (
                    analysis.get("success", False) and
                    analysis.get("scan_metadata", {}).get("analysis_complete", True)
                ),
                "startTimeUtc": analysis.get("analyzed_at", datetime.now().isoformat()),
            }],
        }],
    }

    driver = sarif["runs"][0]["tool"]["driver"]
    results = sarif["runs"][0]["results"]
    seen_rules: dict[str, dict] = {}
    rule_idx = {}
    _rule_counter = [0]

    def _get_rule_id(name: str, default_severity: str = "warning") -> str:
        if name not in rule_idx:
            _rule_counter[0] += 1
            rid = f"CS{_rule_counter[0]:04d}"
            rule_idx[name] = rid
            seen_rules[name] = {
                "id": rid,
                "name": name,
                "shortDescription": {"text": name},
                "defaultConfiguration": {"level": default_severity},
            }
        return rule_idx[name]

    # ── Security secrets ─────────────────────────────────────────
    for s in analysis.get("security", {}).get("secrets", []):
        rid = _get_rule_id(f"secret_{s.get('rule_id', 'unknown')}", "error")
        results.append({
            "ruleId": rid,
            "level": "error",
            "message": {
                "text": f"Potential secret detected: {s.get('rule_id', 'unknown')} "
                       f"[{s.get('redacted_hint', s.get('value_hash', '***'))}]",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": s.get("file", "")},
                    "region": {"startLine": s.get("line", 1)},
                }
            }],
            "properties": {
                "confidence": s.get("confidence", 0),
                "value_hash": s.get("value_hash", ""),
                "requires_verification": True,
            },
        })

    # ── Security unsafe patterns ─────────────────────────────────
    for u in analysis.get("security", {}).get("unsafe_patterns", []):
        severity = u.get("severity", "warning")
        sarif_level = "error" if severity == "high" else "warning"
        rid = _get_rule_id(f"unsafe_{u.get('rule_id', 'unknown')}", sarif_level)
        results.append({
            "ruleId": rid,
            "level": sarif_level,
            "message": {
                "text": f"Unsafe pattern: {u.get('rule_id', 'unknown')} — {u.get('context', '')}",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": u.get("file", "")},
                    "region": {"startLine": u.get("line", 1)},
                }
            }],
            "properties": {
                "confidence": u.get("confidence", 0),
                "requires_verification": True,
            },
        })

    # ── Complex callables ────────────────────────────────────────
    for c in analysis.get("complexity", {}).get("complex_callables", []):
        grade = c.get("grade", "moderate")
        sarif_level = "error" if grade in ("very_high", "extreme") else "warning" if grade == "high" else "note"
        rid = _get_rule_id("high_complexity", "warning")
        results.append({
            "ruleId": rid,
            "level": sarif_level,
            "message": {
                "text": f"High complexity: {c.get('name', '?')} has cyclomatic complexity {c.get('complexity', 0)} ({grade})",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": c.get("file", "")},
                    "region": {"startLine": c.get("line", 1)},
                }
            }],
            "properties": {
                "complexity": c.get("complexity", 0),
                "grade": grade,
                "kind": c.get("kind", "function"),
            },
        })

    # ── Dead code ────────────────────────────────────────────────
    for dc in analysis.get("dead_code", {}).get("functions", []):
        rid = _get_rule_id("possibly_unused", "note")
        results.append({
            "ruleId": rid,
            "level": "note",
            "message": {
                "text": f"Possibly unused {dc.get('kind', 'symbol')}: {dc.get('name', '?')} (refs: {dc.get('refs', 0)}, confidence: {dc.get('confidence', 0)})",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": dc.get("file", "")},
                    "region": {"startLine": dc.get("line", 1)},
                }
            }],
            "properties": {
                "confidence": dc.get("confidence", 0),
                "classification": dc.get("classification", "possibly_unused"),
            },
        })

    # ── Circular dependencies ────────────────────────────────────
    for circ in analysis.get("dependencies_graph", {}).get("circular", []):
        rid = _get_rule_id("circular_dependency", "warning")
        results.append({
            "ruleId": rid,
            "level": "warning",
            "message": {"text": f"Circular dependency: {circ}"},
            "locations": [],
        })

    # Finalize rules
    driver["rules"] = list(seen_rules.values())

    return json.dumps(sarif, indent=2, default=str, ensure_ascii=False)
