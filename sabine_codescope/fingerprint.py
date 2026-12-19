"""
Stable finding fingerprints — deterministic IDs for baseline/delta and suppressions.

Each finding (security, dead_code, complexity, etc.) gets a stable fingerprint
based on its type, location, and normalized evidence. Same finding = same ID
across re-scans, enabling:
  - Baseline comparison (new vs resolved vs unchanged)
  - Suppression tracking (ignore a specific finding permanently)

Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import hashlib
import json
from typing import Any


def fingerprint_finding(
    finding_type: str,
    file_path: str,
    *,
    symbol: str = "",
    line: int = 0,
    evidence: str = "",
    **extra: Any,
) -> str:
    """Create a stable, deterministic fingerprint for a finding.

    Args:
        finding_type: Category (e.g., 'secret_aws_key', 'unsafe_eval', 'high_complexity').
        file_path: Relative file path with forward slashes.
        symbol: Function/class/variable name (empty for line-level findings).
        line: Line number (0 if not applicable).
        evidence: Normalized evidence string (first N chars of match text).
        **extra: Additional context (included in hash for uniqueness).

    Returns:
        16-character hex fingerprint (64-bit, collision-resistant for codebases).
    """
    # Normalize inputs (strip a single leading ./, not every dot/slash char)
    file_path = file_path.replace("\\", "/")
    while file_path.startswith("./"):
        file_path = file_path[2:]
    evidence_norm = _normalize_evidence(evidence)

    # Build canonical representation (P0.8: line-independent for stability)
    parts = [
        f"type:{finding_type}",
        f"file:{file_path}",
    ]
    if symbol:
        parts.append(f"symbol:{symbol}")
    if evidence_norm:
        parts.append(f"evidence:{evidence_norm}")

    # Add sorted extra context
    for key in sorted(extra):
        val = extra[key]
        if isinstance(val, (list, dict)):
            val = json.dumps(val, sort_keys=True, default=str)
        parts.append(f"{key}:{val}")

    canonical = "\n".join(parts)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest[:16]  # 64-bit fingerprint


def _normalize_evidence(evidence: str) -> str:
    """Strip whitespace and truncate evidence for stable fingerprinting."""
    evidence = evidence.strip()
    # Truncate to prevent minor context changes from breaking fingerprints
    if len(evidence) > 80:
        evidence = evidence[:80]
    return evidence


# ── Pre-built fingerprint helpers for each finding type ──────────────


def security_secret_fingerprint(rule_id: str, file_path: str, line: int, match: str) -> str:
    """Fingerprint a security secret finding."""
    return fingerprint_finding(
        f"secret_{rule_id}",
        file_path,
        line=line,
        evidence=match,
    )


def security_unsafe_fingerprint(rule_id: str, file_path: str, line: int, context: str) -> str:
    """Fingerprint a security unsafe-pattern finding."""
    return fingerprint_finding(
        f"unsafe_{rule_id}",
        file_path,
        line=line,
        evidence=context,
    )


def dead_code_fingerprint(symbol: str, file_path: str, kind: str, line: int) -> str:
    """Fingerprint a dead-code finding."""
    return fingerprint_finding(
        f"dead_{kind}",
        file_path,
        symbol=symbol,
        line=line,
    )


def complexity_fingerprint(symbol: str, file_path: str, line: int, complexity: int) -> str:
    """Fingerprint a high-complexity finding."""
    return fingerprint_finding(
        "high_complexity",
        file_path,
        symbol=symbol,
        line=line,
        extra={"cc": complexity},
    )


def circular_dep_fingerprint(cycle: str) -> str:
    """Fingerprint a circular dependency finding.

    Normalizes cycle rotation and direction for stable fingerprints.
    'a.py → b.py → a.py' and 'b.py → a.py → b.py' produce the same ID.
    """
    parts = [p.strip() for p in cycle.split(" → ")]
    if len(parts) <= 1:
        return fingerprint_finding("circular_dependency", "", evidence=cycle)

    # Strip trailing duplicate (cycle repeats start node)
    if len(parts) >= 2 and parts[0] == parts[-1]:
        parts = parts[:-1]

    if len(parts) <= 1:
        return fingerprint_finding("circular_dependency", "", evidence=cycle)

    # Normalize: find the lexicographically smallest rotation
    n = len(parts)
    # Also try reversed direction
    best = parts[:]
    rev = list(reversed(parts))

    for start in range(1, n):
        rotated = parts[start:] + parts[:start]
        if rotated < best:
            best = rotated

    for start in range(1, n):
        rotated = rev[start:] + rev[:start]
        if rotated < best:
            best = rotated

    normalized = " → ".join(best)
    return fingerprint_finding(
        "circular_dependency",
        "",
        evidence=normalized,
    )
