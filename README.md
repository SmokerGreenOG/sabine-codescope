# Sabine CodeScope

Locate a function and check its definition against the source.

**First run** · Python 3.10+ and a writable private sibling directory for the index. From the source checkout in an activated environment run `python -m pip install .`. Then use the commands below in the [sample shop](https://github.com/SmokerGreenOG/SmokerGreenOG/blob/main/docs/WALKTHROUGH.md) or a fresh copy of a project you trust. PowerShell and POSIX shells use the same commands.

```sh
codescope index . --cache-dir ../idx
codescope symbols . --symbol total --cache-dir ../idx
```

The shop returns `"file":"prices.py","name":"total"` on line 1. Check the function body before editing callers. Only indexed files are covered.

Keep local reports and caches private. To report a problem, include your OS, tool version and a sanitized reproducer. Run the linked example after changing the integration. See [LICENSE](LICENSE) for terms.

[Choose a tool](https://github.com/SmokerGreenOG/SmokerGreenOG/blob/main/docs/ECOSYSTEM.md) · [Run the four-file example](https://github.com/SmokerGreenOG/SmokerGreenOG/blob/main/docs/WALKTHROUGH.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/SmokerGreenOG/sabine-codescope/356adda9740d8381b1a000b4a2716351b5e9da54/logo.png" alt="Sabine CodeScope" width="500">
  <br><em>Logo by SmokerGreenOG</em>
</p>

---

**Sabine Core — Codebase Intelligence Engine**

Pure-Python multi-dimensional project analysis.

## Optional offline learning

Run `codescope learn . --cache-dir <trusted-external-directory>` to
evaluate local retrieval policies. No model or network is required.
See [offline learning and validation](DEVELOPMENT.md#offline-learning-and-validation)
for modes, budgets, trusted references, inspection and rollback.

## Version 2.5.0

Download the wheel or source archive from the
[GitHub release](https://github.com/SmokerGreenOG/sabine-codescope/releases/tag/v2.5.0).
See [DEVELOPMENT.md](DEVELOPMENT.md) for indexing, graph analysis, FiveM
checks, context budgets and limitations.

### Offline repair

Repair suggestions are experimental and opt-in. Keep independent validation
and human review in the loop. CodeScope may decline ambiguous changes or
redact a sensitive field. An accepted suggestion still needs project tests.

Use `project.agent_task(symbol).repair_keyword(validate, stage)` for a single
invalid Python keyword argument. The checker reads the indexed signature,
checks possible bindings and can learn from valid calls in the same scope.
Use `task.repair_diagnostic(validate, stage)` for a missing Python f-string
prefix in a diagnostic. Check the message and its privacy implications before
staging. Use `task.infer_return(validate, stage, examples=observations)` to propose
return expressions from trusted observations without a model. See
[limits and host responsibilities](DEVELOPMENT.md#offline-repair-validation).

### Reviewing agent edits

Every submission through `project.agent_task(original_symbol).submit` checks
the proposed path and complete file bytes before calling the staging host.
The CLI and Sabine plugin also reject unverified proposals.
See `DEVELOPMENT.md` for the host settings, hash checks and regression tests.
CodeScope cannot intercept direct editor writes outside these interfaces.

For a unique Python function with a single return expression, a trusted local
host can call `task.repair_return(propose, validate, stage, attempts=1)`.
The proposer receives the function text (up to 4096 characters) and the last
refusal reason. Keep this callback local and apply timeouts. Return one line
of expression text. CodeScope tries that expression and up to twelve local
variants per attempt (one to three attempts). Both host callbacks receive
the indexed path, immutable file bytes and a structural review receipt.
Only a literal True from the isolated validator permits a fresh review and
staging. Exceptions abort the operation. Treat every candidate as untrusted.

For known constant-return defects, opt in with `mask_constant=True`.
The proposer sees `None` in place of a scalar literal or a flat literal
list or tuple with at most two elements. Before the model answer, CodeScope
can check a matching min/max reduction and bounded hypotheses based on
parameter names, documentation and local syntax. For join expressions it
can inspect up to 12 indexed Python files below the same directory (1 MB
total) for an unambiguous empty-state label. The same read limits apply when matching
key suffixes or display aliases in a sibling package. All of these
lookups verify the indexed digest. Their contents stay local.
For two consistent numeric observations with a precision argument,
CodeScope may also propose a rounded scale factor. For indexed offsets,
two varying coordinates must independently agree on a single power-of-two
stride before it is proposed. For interval results the start must also be
identical. A numeric threshold between two sample inputs that merely
selects their literal output pairs is skipped in masked mode. All proposals
still require host validation.
When masking a known constant-return defect in a parameterized function,
CodeScope skips expressions with no parameter read, including simplified
model suggestions. The check ignores shadowed names and statically dead
branches and rejects simple integer cancellations such as `n - n` for
parameters annotated as `int`. For explicit transformation names such as `normalize` or `escape`,
or when a function has multiple required parameters, CodeScope skips bare
parameter reads even if the examples happen to be unchanged. It also
rejects bare reads produced by pruning a failed calculation. For annotated
integers a contiguous low-bit clear can be expressed using floor division
before pruning. This alternative still requires independent validation.
A parameter reference alone cannot prove that the
result depends on the input. The mask changes only the proposal context.
Only enable this mode with an independent validator. Conventions can be
ambiguous and a matching example alone cannot establish correctness.
With exactly two distinct trusted string observations, this mode also
recognizes short fixed wrappers around an unchanged argument and whitespace
splitting with an empty or multi-word result. Limited separator changes for
split and rsplit are included within the same variant budget. These are
hypotheses only. Validate independently before accepting a change.

### Planning repair requests

Adaptive context is the default for return repair. Existing two-argument
text callbacks receive an adaptive string. Use `context_mode="legacy"` for
the previous target-only string. Explicit `"adaptive"`, `"compact"` and
`"full"` modes pass a structured plan. CodeScope does not contact a model.
The host owns the provider, permissions, model configuration and billing.

```python
from sabine_codescope import RepairResponse

def propose(plan, reason):
    reply = host_chat(source=plan.context, max_tokens=plan.max_tokens)
    return RepairResponse.from_chat_completion(reply)

task.repair_return(propose, validate, stage, context_mode="adaptive")
```

`host_chat`, `validate` and `stage` are host callbacks. The provider must return
a single non-streaming chat choice. For another protocol construct
`RepairResponse(text, finish_reason)` directly. Only a nonempty answer
with finish status `stop` can proceed. A length stop raises `EditRejected`
with reason `truncated_response` before any validation or fallback. No
automatic billable retry occurs. A plain string cannot convey completion
status and is supported only by the text callback interface.

Inspect `task.plan_return(mode="adaptive")` before sending source. Compact
mode keeps the original function. Adaptive mode adds decorators, bounded transitive
definitions, indexed module aliases and re-exports, caller statements and
typed peers. Shared compound parameter names help find relevant operations
in other functions. Long callers, including methods inside large classes,
contribute the call, branch conditions, nearby input assignments and the
first local use of the result when available. For masked functions,
distinctive identifiers in the target can also pull in up to four matching
operations on string literals from the module and verified callers. Sparse functions can
also pull in related named constants or short production peers. Masked
requests preserve the module path and adjacent contract comments when
space permits. The planner reads up to eight extra files totalling at most 1 MB
with digest checks. It is a static approximation. Dynamic imports and
indirect runtime relationships may be absent. Review `included` and
`omitted` for selected and skipped blocks. Full mode includes the target
file. Adaptive plans expose unresolved bindings and gaps in `missing`,
sampled caller locations in `impacted` and dependency digests in `evidence`.
These are static diagnostics. Hosts should test impacted callers and check
boundary inputs independently. The validation receipt exposes sampled
callers via `impacted` and gaps via `missing_context`. With validated masked
examples, `observation_gaps` can flag fixed inputs, absent falsy values or
uniform expected results. Plain scalar parameter annotations also allow
the host to spot incompatible observations. Annotations are never evaluated
and no checks are removed. These warnings do not prove an error. Changed
evidence blocks staging. No model
retry is triggered by missing context. All three respect `mask_constant`. Existing target eligibility limits
still apply. Increase `context_bytes` (default 16384, maximum 1000000)
for large files. The planner refuses to slice the target to fit.

A response can contain one expression in inline backticks or a single Python
code fence. If a function is returned, its declaration, docstring and body
must match the target structurally except for the return expression.
Only the expression is eligible for validation. No supplied declaration is
staged. Masked proposals with direct dynamic import or execution calls are
rejected. These checks do not replace isolated host validation.

The output budget is separate from the input byte limit. It varies with
arity, documentation, return annotation and omissions, capped by
`output_limit` (default 16384 tokens). For a separately authorized retry,
`task.plan_return(previous_truncated=True)` requests more headroom within
that limit. Check provider context capacity and data disclosure rules in the
host. Treat source as untrusted data and keep independent validation enabled.

Hosts with trusted, synthetic regression cases may supply
`examples=[({"x": 1}, 3), ({"x": 2}, 6), ({"x": 4}, 12)]` for a function
of x. Use up to 256 examples with small scalar inputs and scalar results or flat tuples or lists of up to two small scalars. Empty lists are accepted. After the model proposals fail,
CodeScope can infer up to eight additional expressions from simple string,
integer and conditional patterns. This takes no additional model call.
Examples stay out of the model callback, but inferred literals may become
part of a proposed edit. Never use secrets or production records. Keep
independent test cases outside this set. Every inferred proposal passes
through the same review and isolated validation before staging.

The host must run independent tests, reject unsupported behavior, and
recheck digests under a write lock before committing any change. CodeScope
does not run generated code or write a repair. This Python helper is opt-in.

## Quick Start

```bash
# Offline installation of the release wheel
python -m pip install --no-index ./sabine_codescope-2.5.0-py3-none-any.whl

# Public default branch (may differ from the release)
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

- **Runtime** uses the standard library. The plugin prefers the installed host `sabine_tool_api` and otherwise uses a private MIT copy at `ddf31d4036440e4fc4b86c51526c85d952a4ea82`. The wheel installs offline with `python -m pip install --no-index path/to/sabine_codescope-2.5.0-py3-none-any.whl`.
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
synthetic benchmark. See `benchmarks/README.md` in the source archive.

## License

MIT — see [LICENSE](https://github.com/SmokerGreenOG/sabine-codescope/blob/master/LICENSE). Copyright (c) 2026 SmokerGreenOG.
