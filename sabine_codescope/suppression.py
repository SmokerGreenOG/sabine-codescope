"""
Finding suppressions — ignore specific findings with justification.

Suppressions are stored in .codescope-suppressions.yaml at the project root.
Each suppression has: fingerprint, reason, author, date.

Suppressed findings are filtered from results and SARIF output.

Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Any


# ── Suppression file format ─────────────────────────────────────────
#
# .codescope-suppressions.yaml
# ────────────────────────────
# # CodeScope suppressions — auto-managed
# suppressions:
#   - fingerprint: "a1b2c3d4e5f6a7b8"
#     reason: "False positive — test fixture"
#     author: "SmokerGreenOG"
#     date: "2026-07-21"
#     category: "dead_function"
#     file: "tests/test_core.py"
#     symbol: "test_helper"


SUPPRESSIONS_FILE = ".codescope-suppressions.yaml"


def load_suppressions(project_root: str | Path) -> dict[str, dict]:
    """Load suppressions from .codescope-suppressions.yaml.

    Returns: {fingerprint: suppression_dict}
    """
    root = Path(project_root)
    path = root / SUPPRESSIONS_FILE

    if not path.exists():
        return {}

    try:
        # Simple YAML-like parsing (no PyYAML dependency)
        text = path.read_text(encoding="utf-8", errors="ignore")
        return _parse_simple_yaml_suppressions(text)
    except (PermissionError, OSError):
        raise
    except Exception:
        return {}


def _yaml_unquote(raw: str) -> str:
    """Parse a simple single/double-quoted or plain YAML scalar."""
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        quote = v[0]
        v = v[1:-1]
        if quote == '"':
            v = (v.replace("\\\\", "\x00").replace('\\"', '"')
                  .replace("\\n", "\n").replace("\x00", "\\"))
        else:
            v = v.replace("''", "'")
    return v


def _parse_simple_yaml_suppressions(text: str) -> dict[str, dict]:
    """Parse suppressions file without external YAML dependency.

    Format:
      suppressions:
        - fingerprint: "abc123"
          reason: "..."
    """
    import re

    result: dict[str, dict] = {}
    current: dict[str, str] = {}
    in_suppressions = False

    for line in text.split("\n"):
        stripped = line.strip()

        if stripped == "suppressions:" or stripped.startswith("suppressions:"):
            in_suppressions = True
            continue

        if not in_suppressions:
            continue

        # New item marker
        if stripped.startswith("- fingerprint:"):
            # Save previous item
            if "fingerprint" in current:
                fp = current.pop("fingerprint")
                result[fp] = dict(current)
            current = {}
            val = _yaml_unquote(stripped.split(":", 1)[1])
            current["fingerprint"] = val
            continue

        # Key-value line
        if ":" in stripped and not stripped.startswith("-") and not stripped.startswith("#"):
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = _yaml_unquote(val)
            if key and val:
                current[key] = val

    # Save last item
    if "fingerprint" in current:
        fp = current.pop("fingerprint")
        result[fp] = dict(current)

    return result


def save_suppressions(project_root: str | Path, suppressions: dict[str, dict]) -> None:
    """Write suppressions to .codescope-suppressions.yaml."""
    root = Path(project_root)
    path = root / SUPPRESSIONS_FILE

    lines = [
        "# CodeScope suppressions — auto-managed",
        "# Each entry suppresses a specific finding across all scans.",
        "# Regenerate with: codescope suppress --add <fingerprint> --reason \"...\"",
        "",
        "suppressions:",
    ]

    for fp, meta in sorted(suppressions.items(), key=lambda x: x[0]):
        lines.append(f'  - fingerprint: "{_yaml_escape(fp)}"')
        for key in ("reason", "author", "date", "category", "file", "symbol"):
            if key in meta and meta[key]:
                lines.append(f'    {key}: "{_yaml_escape(meta[key])}"')

    _atomic_write_text(path, "\n".join(lines) + "\n")


def _yaml_escape(value) -> str:
    """Escape a scalar for a double-quoted YAML string on one line."""
    s = str(value)
    return (s.replace("\\", "\\\\").replace('"', '\\"')
             .replace("\r", " ").replace("\n", " "))


def _atomic_write_text(path: Path, text: str) -> None:
    """Write text atomically (temp file in same dir + os.replace)."""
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


def add_suppression(
    project_root: str | Path,
    fingerprint: str,
    reason: str,
    *,
    author: str = "unknown",
    category: str = "",
    file_path: str = "",
    symbol: str = "",
) -> dict[str, dict]:
    """Add a suppression and save. Returns updated suppressions dict."""
    suppressions = load_suppressions(project_root)

    suppressions[fingerprint] = {
        "reason": reason,
        "author": author,
        "date": datetime.now().strftime("%Y-%m-%d"),
        "category": category,
        "file": file_path,
        "symbol": symbol,
    }

    save_suppressions(project_root, suppressions)
    return suppressions


def remove_suppression(
    project_root: str | Path,
    fingerprint: str,
) -> bool:
    """Remove a suppression by fingerprint. Returns True if found."""
    suppressions = load_suppressions(project_root)
    if fingerprint in suppressions:
        del suppressions[fingerprint]
        save_suppressions(project_root, suppressions)
        return True
    return False


def filter_suppressed(
    findings: list[dict],
    suppressions: dict[str, dict],
    fingerprint_key: str = "fingerprint",
) -> tuple[list[dict], list[dict]]:
    """Split findings into active and suppressed.

    Returns: (active_findings, suppressed_findings)
    """
    active = []
    suppressed = []

    for finding in findings:
        fp = finding.get(fingerprint_key, "")
        if fp and fp in suppressions:
            suppressed.append({
                **finding,
                "suppressed": True,
                "suppression_reason": suppressions[fp].get("reason", ""),
            })
        else:
            active.append(finding)

    return active, suppressed
