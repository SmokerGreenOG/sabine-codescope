"""
Baseline and delta analysis — compare scans over time.

Saves current findings as a baseline. On next scan, computes delta:
  - new: findings not in baseline
  - resolved: baseline findings not in current
  - unchanged: findings in both

Requires stable fingerprints (fingerprint.py).

Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


BASELINE_FILE = ".codescope-baseline.json"


def save_baseline(project_root: str | Path, findings: dict[str, Any]) -> Path:
    """Save current findings as baseline. Overwrites existing.

    Returns path to saved baseline file.
    """
    root = Path(project_root)
    path = root / BASELINE_FILE

    baseline = {
        "version": "1.0",
        "created": datetime.now().isoformat(),
        "project": str(root),
        "findings": _extract_findings_for_baseline(findings),
        "summary": {
            "total_secrets": len(findings.get("security", {}).get("secrets", [])),
            "total_unsafe": len(findings.get("security", {}).get("unsafe_patterns", [])),
            "total_dead": findings.get("dead_code", {}).get("total", 0),
            "total_complex_callables": len(
                findings.get("complexity", {}).get("complex_callables", [])
            ),
            "total_circular": len(
                findings.get("dependencies_graph", {}).get("circular", [])
            ),
        },
    }

    _atomic_write_text(path, json.dumps(baseline, indent=2, default=str, ensure_ascii=False))
    return path


def _atomic_write_text(path: Path, text: str) -> None:
    """Write text atomically (temp file in same dir + os.replace).

    os.replace replaces the directory entry itself, so a symlink placed at
    ``path`` is replaced rather than followed to an outside target.
    """
    import os
    import tempfile

    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_baseline(project_root: str | Path) -> dict[str, Any] | None:
    """Load saved baseline. Returns None if no baseline exists."""
    path = Path(project_root) / BASELINE_FILE
    if not path.exists():
        return None

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeError):
        return None
    # Harden against malformed/hostile baseline content: only accept the
    # expected shape so delta computation cannot crash the whole scan.
    if not isinstance(data, dict):
        return None
    findings = data.get("findings")
    if findings is not None and not isinstance(findings, list):
        return None
    return data


def compute_delta(
    current_findings: dict[str, Any],
    baseline: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compare current findings against baseline.

    Returns:
        {
            "has_baseline": bool,
            "new": [...],        # findings NOT in baseline
            "resolved": [...],   # baseline findings NOT in current
            "unchanged": int,    # count of matching fingerprints
            "new_count": int,
            "resolved_count": int,
            "unchanged_count": int,
        }
    """
    if baseline is None:
        return {
            "has_baseline": False,
            "new": [],
            "resolved": [],
            "unchanged": 0,
            "new_count": 0,
            "resolved_count": 0,
            "unchanged_count": 0,
        }

    baseline_fps = _collect_fingerprints(baseline.get("findings", []))
    current_fps = _collect_fingerprints(_extract_findings_for_baseline(current_findings))

    baseline_set = set(baseline_fps.keys())
    current_set = set(current_fps.keys())

    new_fps = current_set - baseline_set
    resolved_fps = baseline_set - current_set
    unchanged = current_set & baseline_set

    new_findings = [current_fps[fp] for fp in new_fps]
    resolved_findings = [baseline_fps[fp] for fp in resolved_fps]

    return {
        "has_baseline": True,
        "new": new_findings,
        "resolved": resolved_findings,
        "unchanged_count": len(unchanged),
        "new_count": len(new_findings),
        "resolved_count": len(resolved_findings),
        "unchanged": len(unchanged),
    }


def _extract_findings_for_baseline(analysis: dict[str, Any]) -> list[dict]:
    """Extract all findings with fingerprints from analysis result."""
    findings: list[dict] = []

    # Security secrets
    for s in analysis.get("security", {}).get("secrets", []):
        if s.get("fingerprint"):
            findings.append({
                "fingerprint": s["fingerprint"],
                "type": f"secret_{s.get('rule_id', 'unknown')}",
                "file": s.get("file", ""),
                "line": s.get("line", 0),
            })

    # Security unsafe
    for u in analysis.get("security", {}).get("unsafe_patterns", []):
        if u.get("fingerprint"):
            findings.append({
                "fingerprint": u["fingerprint"],
                "type": f"unsafe_{u.get('rule_id', 'unknown')}",
                "file": u.get("file", ""),
                "line": u.get("line", 0),
            })

    # Complex callables
    for c in analysis.get("complexity", {}).get("complex_callables", []):
        if c.get("fingerprint"):
            findings.append({
                "fingerprint": c["fingerprint"],
                "type": "high_complexity",
                "file": c.get("file", ""),
                "line": c.get("line", 0),
                "symbol": c.get("name", ""),
            })

    # Dead code
    for dc in analysis.get("dead_code", {}).get("functions", []):
        if dc.get("fingerprint"):
            findings.append({
                "fingerprint": dc["fingerprint"],
                "type": f"dead_{dc.get('kind', 'function')}",
                "file": dc.get("file", ""),
                "line": dc.get("line", 0),
                "symbol": dc.get("name", ""),
            })
    for dc in analysis.get("dead_code", {}).get("classes", []):
        if dc.get("fingerprint"):
            findings.append({
                "fingerprint": dc["fingerprint"],
                "type": "dead_class",
                "file": dc.get("file", ""),
                "line": dc.get("line", 0),
                "symbol": dc.get("name", ""),
            })
    # P0.8: Include unused imports in baseline
    for dc in analysis.get("dead_code", {}).get("imports", []):
        if dc.get("fingerprint"):
            findings.append({
                "fingerprint": dc["fingerprint"],
                "type": "unused_import",
                "file": dc.get("file", ""),
                "line": dc.get("line", 0),
                "symbol": dc.get("name", ""),
            })

    # Circular deps
    from sabine_codescope.fingerprint import circular_dep_fingerprint
    for circ in analysis.get("dependencies_graph", {}).get("circular", []):
        fp = circular_dep_fingerprint(circ)
        findings.append({
            "fingerprint": fp,
            "type": "circular_dependency",
            "evidence": circ,
        })

    return findings


def _collect_fingerprints(findings_list: list[dict]) -> dict[str, dict]:
    """Build {fingerprint: finding} dict."""
    if not isinstance(findings_list, list):
        return {}
    return {
        f["fingerprint"]: f
        for f in findings_list
        if isinstance(f, dict) and isinstance(f.get("fingerprint"), str) and f["fingerprint"]
    }
