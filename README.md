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
# Requires sabine-tool-api (Sabine Core shared dependency):
pip install sabine-tool-api>=1.0
pip install sabine-codescope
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

- **Runtime**: `sabine-tool-api>=1.0,<2.0` (Sabine Core plugin protocol)
- **Optional**: Git CLI (for git churn analysis)
- **Optional extra**: `tree-sitter`, `tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-typescript` (for AST-level JS/TS/Python parsing — falls back to regex when absent)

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

## Development

```bash
pip install -e ".[dev]"
pytest  # 258 tests (256 passed, 2 skipped on Windows)
```

## Author

SmokerGreenOG — Sabine Core Tools Suite

## License

MIT
