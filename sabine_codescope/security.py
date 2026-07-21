"""
Security scanner — finds hardcoded secrets, unsafe patterns, and OWASP top 10 indicators.
Runs without external tools — pure regex analysis.

v2.3 — Optional files parameter for central FileInventory integration.
v2.3-r4 — P0.1: Broad spectrum secret redaction, no hint char leaks.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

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
    "jwt_token": (re.compile(r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*"), 0.60),
    "generic_secret": (re.compile(r"(?i)(?:secret|password|api[_-]?key|token|auth)(?!Method|Provider|Manager|Service|Factory|Handler|Controller)(?:_\w*)?\s*[:=]\s*['\"]([^'\"]{8,})['\"]"), 0.65),
    "connection_string": (re.compile(r"(?:mongodb|mysql|postgresql|jdbc|sqlite)://[^'\s\"\)]+"), 0.80),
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
            if any(p.startswith('.') and p != '.env' for p in Path(sf.relative).parts):
                continue
            if any(s in Path(sf.relative).parts for s in skip_dirs):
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

            _scan_file(code, sf.relative, secrets, unsafe)
    else:
        for f in root.rglob("*"):
            if not f.is_file(): continue
            if any(p.startswith('.') and p != '.env' for p in f.parts): continue
            if any(s in f.parts for s in skip_dirs): continue
            if f.suffix.lower() in skip_exts: continue
            if f.stat().st_size > 1_000_000: continue

            try:
                code = f.read_text(encoding='utf-8', errors='ignore')
                files_processed += 1
                bytes_processed += f.stat().st_size
            except Exception as e:
                rel = str(f.relative_to(root))
                warnings.append({
                    "file": rel, "module": "security",
                    "error": f"Cannot read file: {e}",
                })
                continue

            rel = str(f.relative_to(root))
            _scan_file(code, rel, secrets, unsafe)

    # Deduplicate
    seen = set()
    unique_secrets = []
    for s in secrets:
        key = (s["file"], s["line"], s["rule_id"])
        if key not in seen:
            seen.add(key)
            unique_secrets.append(s)

    seen = set()
    unique_unsafe = []
    for u in unsafe:
        key = (u["file"], u["line"], u["rule_id"])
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


def _scan_file(code: str, rel: str, secrets: list, unsafe: list) -> None:
    """Scan a single file's content for secrets and unsafe patterns."""
    from sabine_codescope.fingerprint import security_secret_fingerprint, security_unsafe_fingerprint
    import hashlib

    # Secret scanning
    for rule_id, (pattern, confidence) in _SECRET_PATTERNS.items():
        for m in pattern.finditer(code):
            line = code[:m.start()].count('\n') + 1
            match_full = m.group(0)
            # NEVER expose the actual secret in output. Use hash only.
            value_hash = "sha256:" + hashlib.sha256(match_full.encode()).hexdigest()[:12]
            # P0.1 R4: No original characters in hint — only hash fragment
            hint = "[REDACTED:" + hashlib.sha256(match_full.encode()).hexdigest()[:8] + "]"

            if not any(x in match_full.lower() for x in ('example', 'placeholder', 'your-', 'xxxx', 'todo')):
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
            line = code[:m.start()].count('\n') + 1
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
