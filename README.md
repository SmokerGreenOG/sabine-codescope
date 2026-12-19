# Sabine CodeScope

<p align="center">
  <img src="logo.png" alt="Sabine CodeScope" width="500">
  <br><em>Logo by SmokerGreenOG</em>
</p>

---

**Sabine Core — Codebase Intelligence Engine**

Pure-Python multi-dimensional project analysis.

## Quick Start

```bash
# From this repository (the shared tool API dependency is fetched from GitHub):
pip install "git+https://github.com/SmokerGreenOG/sabine-codescope.git"
# Optional AST parsing for Python/JS/TS:
pip install "sabine-codescope[parsers] @ git+https://github.com/SmokerGreenOG/sabine-codescope.git"
```

```python
from sabine_codescope import analyze

result = analyze("./my-project", include_git=False)
print(f"Health: {result['health_score']['score']}/100 ({result['health_score']['grade']})")
```

## What It Analyzes

| Dimension | What | Method |
|-----------|------|--------|
| Complexity | Cyclomatic complexity per file & per function | AST (Python) / regex estimation (other) |
| Dead Code | Potentially unused symbols & imports | Regex-based reference counting |
| Security | Secrets + unsafe patterns | Lightweight pattern scanner |
| Dependencies | Import graph + circular deps | Language-aware import parsing |
| Git Churn | File change frequency + risk | Git CLI analysis (optional) |

## Supported Languages

- **Complexity**: Python (AST McCabe), JS/TS (tree-sitter optional or regex), Java, Kotlin, Go, Rust, PHP, C#, C, C++
- **Dead code**: Python, JS/TS, Java, Kotlin, Go, Rust, PHP, C#, C, C++ (regex-based)
- **Dependency graph** (internal resolution): Python, JS/TS. Pattern detection only: Java, Kotlin, Go, Rust, C#
- **Language detection**: 20+ languages

## Dependencies

- **Runtime**: `sabine-tool-api` (fetched from `https://github.com/SmokerGreenOG/sabine-tool-api`, pinned commit)
- **Optional**: Git CLI (for git churn analysis)
- **Optional extra** `[parsers]`: `tree-sitter`, `tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-typescript` (for AST-level JS/TS/Python parsing — falls back to regex when absent). Python 3.10 resolves an older compatible `tree-sitter` release; Python 3.11+ uses current releases.

## Limitations

- **Complexity**: Only Python uses true AST-based McCabe. JS/TS can use tree-sitter (optional). Other languages use regex estimation.
- **Dead Code**: Cannot detect framework callbacks, decorators, dependency injection, or dynamic imports. Regex-based — strings and comments are stripped, but scope-awareness is limited.
- **Security**: Lightweight pattern scan only. Not a replacement for Semgrep, Bandit, Trivy, or CodeQL.
- **Health Score**: Heuristic estimation. Check `verified_gates` for objective quality signals.
- **Tree-sitter parsers** (`parsers.py`): Optional native dependencies; falls back to regex when absent. Covered by tests (including fallback paths).

## Sabine Core Integration

```python
from importlib.metadata import entry_points

eps = entry_points(group="sabine_core.tools")
codescope = next(ep for ep in eps if ep.name == "codescope")
plugin = codescope.load()()  # → CodeScopePlugin
plugin.execute(ToolRequest(operation="analyze", arguments={"project_path": "."}))
```

## API

```python
from sabine_codescope import analyze, quick_health, scan_security, find_dead_code, version

result = analyze(project_path, include_git=True, include_security=True, request_id="optional-caller-id")
# → dict with health_score, security, dead_code, complexity, dependencies_graph, git, reports, scan_metadata

health = quick_health(project_path)
# → dict with score, grade, breakdown

secrets = scan_security(project_path)
# → dict with secrets, unsafe_patterns, risk

dead = find_dead_code(project_path)
# → dict with functions, classes, imports (with confidence scores)
```

## Performance and caching

- **Shared content cache**: one analysis run keeps decoded source text in a bounded
  in-memory LRU cache (default 64 MiB; configure with
  `ScanPolicy(content_cache_bytes=...)`, `0` disables text storage) and reuses it
  across security, dead-code, complexity and dependency analysis. Text beyond the
  budget is evicted and re-read; results are identical. The budget covers only
  cached decoded text: cache keys, per-file stat signatures and scan structures
  also use memory, so it is not a hard cap on total process memory.
- **File changes during scans**: the inventory records each file's size and
  modification time and rechecks them after analysis. Changed, removed or
  replaced files make the result `partial` (`success=False`), add warnings and
  errors, set security risk to `UNKNOWN` and appear in
  `scan_metadata.files_changed_during_scan` / `files_changed_detail`. The shared
  content cache also records a stat signature on first read and raises
  `File changed during scan` rather than returning a newer version after
  eviction. Detection is metadata-based and best-effort, not a filesystem
  snapshot: edits that preserve size and modification time, and files added
  mid-scan, are not detected by this check.
- **Parallel security scanning**: per-file reads and rule checks use a bounded
  thread pool (automatic, up to 8 threads; `security_workers=1` forces sequential).
  Output is merged in inventory order, so findings and fingerprints are identical
  to sequential scanning. Cancellation and timeouts are checked cooperatively.
- **Optional security cache**: `ScanPolicy(security_cache=True)` reuses per-file
  findings keyed by relative path, the SHA-256 of the decoded content and a digest
  of every active rule/redaction setting. Changed files or changed rules always
  miss; cached findings contain only the same redacted hashes and snippets as a
  normal scan, never raw secrets. Cache files carry an HMAC-SHA256 integrity seal
  whose key is stored separately per user (outside the cache file; a sibling key
  file for explicit `cache_dir`, or `CODEScope_CACHE_KEY_PATH`). Externally
  edited, truncated or old-format cache files are ignored and rescanned, never
  trusted as clean. A local process running with the same user's rights can read
  the key file, so this protects the cache file itself, not a compromised user
  account. Saves use a cross-platform lock file, merge valid entries from other
  processes under that lock and then replace atomically, so concurrent scans of
  the same project keep each other's entries. Files are written outside the
  analysed project (`%LOCALAPPDATA%\sabine-codescope` on Windows, `~/.cache` or
  `$XDG_CACHE_HOME` elsewhere; override with `cache_dir=` or
  `CODEScope_CACHE_DIR`). Corrupt, unwritable, mismatched or unverified cache
  files are ignored with a warning and never fail a scan. The cache is off by
  default.
- **Exact-output prefilters**: rule literals are checked before running their
  regex; rules are skipped only when a match is impossible. A differential check
  against the previous scanner over repository and generated files produced
  byte-identical findings and placeholder counts.

## Development

```bash
pip install -e ".[dev,parsers]"
pytest -q --cov=sabine_codescope --cov-report=term-missing --cov-fail-under=90
```

CI runs on Windows and Linux with Python 3.10, 3.11, 3.12 and 3.13, both without and
with the `[parsers]` extra. A separate benchmark smoke job runs the reproducible
synthetic benchmark. See [benchmarks/README.md](benchmarks/README.md).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 SmokerGreenOG.
