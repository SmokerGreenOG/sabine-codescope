# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.3.x   | ✅ Active |
| 2.1.x   | ❌ Superseded |
| 2.0.x   | ❌ Superseded |

## Reporting a Vulnerability

**Do not open a public issue.** Send vulnerability reports to the maintainer directly.

## Security Model

### What CodeScope Does

- Reads source files from a specified directory
- Analyzes file contents using regex patterns and Python AST
- Produces JSON, Markdown, and terminal reports
- Runs git CLI commands for churn analysis

### What CodeScope Does NOT Do

- Execute any analyzed code
- Modify any files
- Access the network (except git commands which access local .git)
- Store or transmit analyzed data externally

### Known Limitations

1. **Regex-based security scanning** is a lightweight pattern matcher only. It cannot replace dedicated SAST tools (Semgrep, Bandit, CodeQL), SCA tools (Trivy, Dependency-Check), or secret scanners (Gitleaks, TruffleHog).

2. **Dead code detection** uses static reference counting. It cannot detect:
   - Framework callbacks
   - Dependency injection patterns
   - Dynamic imports (importlib, `__import__`)
   - Decorator-based registration
   - Reflection-based usage

3. **Complexity metrics** for non-Python languages use regex estimation, not true AST parsing. Results are approximate.

4. **Secrets in output**: The scanner masks matched secrets, but false negatives are possible. Do not rely on this scanner alone for secret detection.

## Safe Usage

- Always resolve project paths with `Path.resolve()` before scanning
- Do not follow symlinks unless explicitly configured (`ScanPolicy(follow_symlinks=True)`)
- Set appropriate file limits for large projects
- Review `scan_metadata.warnings` after each scan for skipped files
- Verify `verified_gates` before considering a project release-ready

## Report a Vulnerability

Contact: SmokerGreenOG
