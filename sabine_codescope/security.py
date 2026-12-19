"""
Security scanner — finds hardcoded secrets, unsafe patterns, and OWASP top 10 indicators.
Runs without external tools — pure regex analysis.

v2.3 — Optional files parameter for central FileInventory integration.
v2.3-r4 — P0.1: Broad spectrum secret redaction, no hint char leaks.
v2.3-r5 — Accuracy: credential-only connection strings, placeholder/env-ref filtering,
          overlap dedup, comment-line filtering, bisect line numbers, extra token rules.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import bisect
import os
import re
from pathlib import Path
from collections import defaultdict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sabine_codescope.inventory import SourceFile
    from sabine_codescope.context import ScanContext

# High-confidence secret patterns
_SECRET_PATTERNS = {
    "aws_key": (re.compile(r"AKIA[0-9A-Z]{16}"), 0.95),
    "aws_secret": (re.compile(r"(?i)aws.{0,20}secret.{0,5}['\"]([^'\"]{20,})['\"]"), 0.85),
    "private_key": (re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----"), 0.99),
    "google_api": (re.compile(r"AIza[0-9A-Za-z\-_]{35}"), 0.90),
    "github_token": (re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"), 0.95),
    "slack_token": (re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), 0.90),
    "stripe_key": (re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{24,}"), 0.95),
    "npm_token": (re.compile(r"npm_[A-Za-z0-9]{36}"), 0.90),
    "pypi_token": (re.compile(r"pypi-[A-Za-z0-9_-]{50,}"), 0.90),
    # JWT: all three segments must be non-trivial to avoid random base64 noise
    "jwt_token": (re.compile(r"eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}"), 0.60),
    "generic_secret": (re.compile(r"(?i)(?:secret|password|api[_-]?key|token|auth)(?!Method|Provider|Manager|Service|Factory|Handler|Controller)(?:_\w*)?\s*[:=]\s*['\"]([^'\"]{8,})['\"]"), 0.65),
    # Only connection strings that embed credentials are secrets; a plain
    # sqlite:///file or host-only URL is configuration, not a leaked secret.
    "connection_string": (
        re.compile(
            r"(?:mongodb(?:\+srv)?|mysql|postgresql|postgres|redis|amqp|jdbc:[a-z]+)://"
            r"[^:'\"\s/@]+:[^'\"\s/@]+@[^'\"\s]+"
        ),
        0.80,
    ),
}

# Unsafe code patterns — (pattern, confidence, severity)
_UNSAFE_PATTERNS = {
    "eval_usage": (re.compile(r"\beval\s*\("), 0.90, "high"),
    "exec_usage": (re.compile(r"\bexec\s*\("), 0.90, "high"),
    "sql_injection": (re.compile(r"(?:execute|executemany)\s*\(\s*(?:f['\"]|['\"].*%.*['\"]|\+)", re.IGNORECASE), 0.50, "high"),
    "hardcoded_password": (re.compile(r"(?i)password\s*[:=]\s*['\"][^'\"]{3,}['\"]"), 0.75, "high"),
    "debug_enabled": (re.compile(r"(?i)debug\s*[:=]\s*true"), 0.70, "medium"),
    "allow_all_origins": (re.compile(r"Access-Control-Allow-Origin\s*:\s*\*|allow_origins\s*=\s*\[.{0,5}\*"), 0.85, "medium"),
    "insecure_ssl": (re.compile(r"(?i)verify\s*=\s*False|ssl_verify\s*=\s*false|check_hostname\s*=\s*False"), 0.85, "medium"),
    "shell_injection": (re.compile(r"(?:os\.system|subprocess\.call|subprocess\.Popen)\s*\(.*\+"), 0.55, "high"),
    "shell_true": (re.compile(r"\bshell\s*=\s*True\b"), 0.75, "high"),
    "pickle_load": (re.compile(r"\b(?:pickle|cPickle|dill)\.loads?\s*\("), 0.65, "medium"),
    "yaml_unsafe_load": (re.compile(r"\byaml\.load\s*\("), 0.60, "medium"),
}

# P0.1 R4: Broad-spectrum redaction patterns — catches everything the scanner finds
# plus a catch-all for any credential-like assignment (any length).
_REDACT_PATTERNS: list[re.Pattern] = []


def _init_redact_patterns() -> None:
    """Lazy-init the redaction pattern list (after module-level patterns exist)."""
    global _REDACT_PATTERNS
    if _REDACT_PATTERNS:
        return
    # All secret patterns
    for _pat, _conf in _SECRET_PATTERNS.values():
        _REDACT_PATTERNS.append(_pat)
    # hardcoded_password from unsafe patterns (catches short 3+ char passwords)
    hw_pat, _, _ = _UNSAFE_PATTERNS.get("hardcoded_password", (None, None, None))
    if hw_pat:
        _REDACT_PATTERNS.append(hw_pat)
    # Catch-all: any quoted value after credential keywords (no length minimum)
    _REDACT_PATTERNS.append(re.compile(
        r"(?i)(?:password|secret|api[_-]?key|token|auth)\s*[:=]\s*['\"]([^'\"]+)['\"]"
    ))


# ── Placeholder / false-positive filtering ──────────────────────────

_PLACEHOLDER_MARKERS = (
    "example", "placeholder", "your_", "your-", "xxxx", "todo", "changeme",
    "change_me", "change-me", "dummy", "sample", "replace_me", "insert_",
    "redacted", "not_a_real", "fake", "<your",
)

_ENV_REF_RE = re.compile(
    r"^(?:\$\{?|\{\{?|%\(|os\.environ|process\.env|getenv|env\.|System\.getenv)",
    re.IGNORECASE,
)

# Unsafe-pattern hits on pure comment lines are documented false positives.
_COMMENT_PREFIXES = ("#", "//", "/*", "*", "--")


def _is_placeholder_match(match: re.Match, rule_id: str) -> bool:
    """Return True when a regex hit is clearly a placeholder, not a real secret."""
    quoted = match.group(1) if match.re.groups else None
    value = quoted if quoted is not None else match.group(0)
    low = value.lower()
    if any(marker in low for marker in _PLACEHOLDER_MARKERS):
        return True
    if rule_id in ("generic_secret", "aws_secret", "connection_string"):
        stripped = value.strip()
        if _ENV_REF_RE.match(stripped):
            return True
        # Values like '***' or 'aaaa' carry no entropy.
        if len(stripped) >= 3 and len(set(stripped)) <= 2:
            return True
    return False


def _inside_comment(code: str, pos: int) -> bool:
    """True when the match position sits on a comment-only line prefix."""
    line_start = code.rfind("\n", 0, pos) + 1
    prefix = code[line_start:pos].lstrip()
    return prefix.startswith(_COMMENT_PREFIXES)


def _build_line_index(code: str) -> list[int]:
    return [m.start() for m in re.finditer("\n", code)]


def _line_of(newlines: list[int], pos: int) -> int:
    return bisect.bisect_right(newlines, pos) + 1


def _allowed_hidden(part: str) -> bool:
    """Dotenv files (.env, .env.local, ...) are scanned; other dotfiles are skipped."""
    return part == ".env" or part.startswith(".env.")


def scan(
    project_root: str,
    files: 'list[SourceFile] | None' = None,
    context: 'ScanContext | None' = None,
) -> dict:
    """Scan project for secrets and unsafe patterns.

    Args:
        project_root: Path to project root (used when files=None).
        files: Optional pre-collected file inventory. When provided,
               skips the internal filesystem walk.
        context: Optional ScanContext for cooperative cancellation/timeout.

    Returns:
        {"secrets": [...], "unsafe_patterns": [...], "total": int, "risk": str}
    """
    root = Path(project_root)
    secrets = []
    unsafe = []
    files_processed = 0
    bytes_processed = 0
    placeholders_skipped = 0

    skip_dirs = {'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv', '.venv',
                 'target', '.gradle', '.idea'}
    skip_exts = {'.min.js', '.min.css', '.map', '.lock', '.jar', '.png', '.jpg', '.gif',
                 '.ico', '.woff', '.woff2', '.ttf', '.eot', '.exe', '.dll', '.so', '.dylib'}
    warnings = []

    if files is not None:
        for idx, sf in enumerate(files):
            if context and idx % 10 == 0:
                context.checkpoint()
            if sf.ext in skip_exts:
                continue
            rel_parts = Path(sf.relative).parts
            if any(p.startswith('.') and not _allowed_hidden(p) for p in rel_parts):
                continue
            if any(s in rel_parts for s in skip_dirs):
                continue
            if sf.size_bytes > 1_000_000:
                continue

            try:
                code = sf.path.read_text(encoding='utf-8', errors='ignore')
                files_processed += 1
                bytes_processed += sf.size_bytes
            except Exception as e:
                warnings.append({
                    "file": sf.relative, "module": "security",
                    "error": f"Cannot read file: {e}",
                })
                continue

            placeholders_skipped += _scan_file(code, sf.relative, secrets, unsafe)
    else:
        # os.walk with followlinks=False: never escape the project through
        # symlinked directories, and prune skip-dirs before descending.
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in skip_dirs and not d.startswith('.')
            )
            for fname in sorted(filenames):
                if fname.startswith('.') and not _allowed_hidden(fname):
                    continue
                f = Path(dirpath) / fname
                if f.is_symlink() or not f.is_file():
                    continue
                if f.suffix.lower() in skip_exts:
                    continue
                try:
                    st = f.stat()
                    if st.st_size > 1_000_000:
                        continue
                    code = f.read_text(encoding='utf-8', errors='ignore')
                    files_processed += 1
                    bytes_processed += st.st_size
                except Exception as e:
                    rel = str(f.relative_to(root))
                    warnings.append({
                        "file": rel, "module": "security",
                        "error": f"Cannot read file: {e}",
                    })
                    continue

                rel = str(f.relative_to(root))
                placeholders_skipped += _scan_file(code, rel, secrets, unsafe)

    # Deduplicate on the exact finding identity: distinct matches on the same
    # line (different fingerprints) are kept; identical repeats collapse.
    seen = set()
    unique_secrets = []
    for s in secrets:
        key = (s["file"], s["line"], s["rule_id"], s.get("fingerprint"))
        if key not in seen:
            seen.add(key)
            unique_secrets.append(s)

    seen = set()
    unique_unsafe = []
    for u in unsafe:
        key = (u["file"], u["line"], u["rule_id"], u.get("fingerprint"))
        if key not in seen:
            seen.add(key)
            unique_unsafe.append(u)

    total = len(unique_secrets) + len(unique_unsafe)
    risk = "CRITICAL" if len(unique_secrets) > 0 else "HIGH" if len(unique_unsafe) > 5 else "MEDIUM" if len(unique_unsafe) > 0 else "LOW"

    return {
        "secrets": unique_secrets,
        "unsafe_patterns": unique_unsafe,
        "total": total,
        "risk": risk,
        "files_processed": files_processed,
        "bytes_processed": bytes_processed,
        "placeholders_skipped": placeholders_skipped,
        "methodology": "regex_pattern_scan",
        "scanner_type": "lightweight_source_code_pattern_scanner",
        "scanner_note": (
            "This is a lightweight source-code pattern scanner. "
            "It is NOT a replacement for Semgrep, Bandit, Trivy, CodeQL, "
            "Gitleaks, or dependency vulnerability scanning. "
            "Findings indicate patterns that warrant review, not confirmed vulnerabilities. "
            "Secrets shown are masked; false positives are possible with placeholders."
        ),
        "warnings": warnings,
    }


def _redact_secrets_from_text(text: str) -> str:
    """Redact potential secrets from a text string.

    P0.1 R4: Uses broad-spectrum patterns including hardcoded_password and
    a catch-all for any credential assignment (no minimum length).
    Also redacts from unsafe_patterns.context, JSON, SARIF, and terminal/markdown.
    """
    import hashlib
    _init_redact_patterns()
    result = text
    for pattern in _REDACT_PATTERNS:
        result = pattern.sub(
            lambda m: "[REDACTED:" + hashlib.sha256(m.group(0).encode()).hexdigest()[:8] + "]",
            result,
        )
    return result


def _scan_file(code: str, rel: str, secrets: list, unsafe: list) -> int:
    """Scan a single file's content for secrets and unsafe patterns.

    Returns the number of placeholder matches that were deliberately skipped.
    """
    from sabine_codescope.fingerprint import security_secret_fingerprint, security_unsafe_fingerprint
    import hashlib

    newlines = _build_line_index(code)
    placeholders_skipped = 0

    # Secret scanning
    for rule_id, (pattern, confidence) in _SECRET_PATTERNS.items():
        for m in pattern.finditer(code):
            if _is_placeholder_match(m, rule_id):
                placeholders_skipped += 1
                continue
            # password assignments are reported by the dedicated unsafe rule
            if rule_id == "generic_secret" and re.match(r"(?i)password\s*[:=]", m.group(0)):
                continue
            line = _line_of(newlines, m.start())
            match_full = m.group(0)
            # NEVER expose the actual secret in output. Use hash only.
            value_hash = "sha256:" + hashlib.sha256(match_full.encode()).hexdigest()[:12]
            # P0.1 R4: No original characters in hint — only hash fragment
            hint = "[REDACTED:" + hashlib.sha256(match_full.encode()).hexdigest()[:8] + "]"

            secrets.append({
                "file": rel, "line": line, "rule_id": rule_id,
                "value_hash": value_hash,
                "redacted_hint": hint,
                "confidence": round(confidence, 2),
                "requires_verification": True,
                "fingerprint": security_secret_fingerprint(rule_id, rel, line, match_full),
            })

    # Unsafe pattern scanning
    for rule_id, (pattern, confidence, severity) in _UNSAFE_PATTERNS.items():
        for m in pattern.finditer(code):
            if _inside_comment(code, m.start()):
                continue
            line = _line_of(newlines, m.start())
            raw_context = code[max(0, m.start()-30):m.end()+30].replace('\n', ' ')
            # P0.1: Redact potential secrets from context BEFORE storing
            context = _redact_secrets_from_text(raw_context)
            unsafe.append({
                "file": rel, "line": line, "rule_id": rule_id,
                "context": context[:100],
                "confidence": round(confidence, 2),
                "severity": severity,
                "requires_verification": True,
                "fingerprint": security_unsafe_fingerprint(rule_id, rel, line, context),
            })

    return placeholders_skipped
