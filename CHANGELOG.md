# Changelog

## [2.5.0] — 2026-12-28

- Add opt-in offline proposals for Python keyword corrections, diagnostic
  interpolation, value interpolation and return expressions.
- Use evidence from local control flow, call sites and file operations to
  check proposals. Recheck source dependencies before staging changes.
- Add optional learning from approved modules with separate validation
  projects. Independent host checks remain mandatory.
- Support location-scoped diagnostic review and static redaction without
  evaluating sensitive expressions.
- Add context measurements and optional token receipt accounting.

The repair APIs are experimental. A proposal may require review or be
declined. The caller remains responsible for testing and applying changes.

## [2.4.0] — 2026-12-22

- Stable release of 2.4.0rc1. Runtime changes since the candidate are limited to version metadata.

## [2.4.0rc1] — 2026-12-22

- Added optional offline retrieval learning with validation and rollback.
- Improved file selection for ambiguous Python symbols and compact context
  pages. Use the bundled reader for compressed pages with inline suffixes.
- Added adaptive repair context and read-only checks for proposed edits.

- Enforced review before staging in AgentTask.submit and added read-only CLI,
  Sabine plugin and digest-based ToolCase review interfaces.
- Added Project.review_symbol_edit for read-only review of single-function Python
  edits. Keep the original task symbol fixed across secondary context lookups
  and check the returned matches flag before staging or running tests.
- Removed the mandatory Git download. Standalone installs use the pinned MIT
  API fallback while hosts retain their shared API types.
- Added local Git object comparisons, scoped Python aliases, signature shape
  changes, symbol caller chains, configuration links, NUI script links and
  grouped FiveM dependencies, globs and callbacks.
- Added Markdown and SARIF observations, retrieval replay and regression tests.
- Verified the bytes parsed from snapshots, constrained link traversal and
  filtered sensitive structural names. Refresh dev1 indexes with update.
- Added an independent adapter test lane in the companion development branch.

## [2.4.0.dev1] — Unreleased

- Added optional authenticated schema 1 structural snapshots, bounded file
  reads, incremental parsing, move hints, generation comparison and recovery.
- Added local dependency, impact, test selection, architecture, FiveM,
  redacted context and JSON CLI operations. See DEVELOPMENT.md for limits.
- Added benchmark and installed ToolCase smoke scripts. Existing analyzers,
  plugin contracts, security cache and dependencies remain separate.
- Adapter 0.1.0 contains an integration assertion pinned to 2.3.0.post21.
  The development version deliberately reports its actual package version.

## [2.3.0.post21] — 2026-12-19

### Hardening: cache trust, concurrent cache use, memory and mid-scan changes (post21)

- **Authenticated security cache**: cache format v2 signs the canonical payload with HMAC-SHA256; the key lives in a separate per-user file outside the cache (`%APPDATA%\sabine-codescope\cache.key` on Windows, `~/.config` or `$XDG_CONFIG_HOME` elsewhere; a sibling of an explicit `cache_dir` or `CODEScope_CACHE_KEY_PATH`). Externally edited, truncated, malformed or older-format cache files are ignored and rescanned, so a forged "clean" entry cannot suppress findings. Key files shared under the same user account are documented as outside this trust boundary
- **Multi-process cache safety**: saves take a cross-platform sibling lock file (`msvcrt`/`fcntl`) with a bounded wait, re-read and merge valid entries from other processes, then replace atomically; stale entries are pruned only for files loaded by that cache instance. A two-process test holds the lock while both workers save and verifies both entries survive
- **Memory controls and measurement**: new `ScanPolicy(content_cache_bytes=...)` (default 64 MiB, `0` disables decoded-text caching, maximum 1,000,000,000) and benchmark `--content-cache-bytes`; benchmark output adds best-effort `process_peak_rss_mb` (OS peak working set / RSS) alongside `tracemalloc`. Documentation states the budget limits only cached decoded text, not total process memory (cache keys, stat signatures, inventory and findings remain outside it); `content_cache.stats()` reports `tracked_files`
- **File changes during scans**: inventory records `mtime_ns`; new `inventory.find_changed_files()` rechecks size, mtime and presence after analysis. Any change marks the result `partial` (`success=False`), raises warnings/errors, sets security risk to `UNKNOWN` and exposes `files_changed_during_scan`/`files_changed_detail`. The shared content cache records each file's stat signature and refuses to return a newer version (raising `File changed during scan`) once a file has changed; metadata checks are best-effort, not a filesystem snapshot
- **Tests and version**: 9 new tests (283 passed, 2 skipped; coverage 93.76%); package, plugin fallback and wrapper fallback bumped to `2.3.0.post21`

## [2.3.0.post20] — 2026-12-19

### Performance: faster security scanning without changing findings (post20)

- **Shared content cache**: new bounded (64 MiB) thread-safe in-memory LRU cache (`content_cache.py`) reuses decoded source text across security, dead-code, complexity and dependency modules during one `analyze()` run; modules keep their standalone `files=None` fallback
- **Parallel security scan**: per-file reads and scans overlap in a bounded thread pool (`ScanPolicy.security_workers`, default automatic up to 8, `1` sequential) with deterministic inventory-ordered merging and cooperative cancellation/timeouts; findings and fingerprints are unchanged
- **Optional security cache**: new `ScanPolicy.security_cache=True` with `cache_dir`/`CODEScope_CACHE_DIR` support; content-addressed by relative path + SHA-256 of decoded text + active rule/redaction fingerprint, atomic JSON writes, corrupt/unwritable cache ignored with a warning, redacted findings only (never raw secrets); off by default
- **Scanner internals**: exact-output literal prefilters skip regexes only when no match is possible; line index built lazily; `security.scan` reports `timings_ms` and `cache_stats` and `scan_metadata` reports content-cache statistics
- **Benchmarks**: cold first scan and warm rescans reported separately, plus security worker read/scan timing and cache statistics; measured with seed 1337: 1,000 files 1.3 s cold / 1.0 s warm (was 4.4 s), 10,000 files 16.5 s cold / 9.6 s warm (was 72.1 s), 100,000 files 175.7 s cold (was 729.8 s; security 92.5 s vs 606.9 s); identical benchmark counts (104,000 files, health 52/C, 2,303,460 LOC)
- **Accuracy evidence**: differential check against the post19 scanner over 1,288 repository, crafted-rule and generated files produced byte-identical findings, severities, fingerprints and placeholder counts; 11 new tests (274 passed, 2 skipped; coverage 95.29%); wheel and sdist built with the new modules included
- **Version**: package, plugin fallback and wrapper fallback bumped to `2.3.0.post20`

## [2.3.0.post19] — 2026-12-19

### Python 3.13 CI coverage and larger benchmark matrix (post19)

- **CI matrix**: added Python 3.13 alongside 3.10, 3.11 and 3.12 on Windows and Linux, for both minimal and `[parsers]` dependency sets
- **Benchmarks**: executed the reproducible benchmark at 1,000, 10,000 and 100,000 requested files with seed 1337 (4.4 s, 72.1 s and 729.8 s; 104,000 generated files at 100k). Benchmark runs now set an explicit large-tree `ScanPolicy` (1,000,000 files, 3,600 s) so the 100k measurement can finish; default limits remain unchanged

## [2.3.0.post18] — 2026-12-19

### CI, optional dependencies, benchmarks and license metadata (post18)

- **GitHub Actions**: new `CI` workflow testing Windows and Linux on Python 3.10, 3.11 and 3.12, with both minimal and full (`[parsers]`) dependency sets; coverage gate set at 90%
- **Tree-sitter extra**: `parsers` optional dependency group added to `pyproject.toml` with Python 3.10 compatible version bounds
- **External dependency tests**: full CI job sets `CODEScope_REQUIRE_OPTIONAL_DEPS=1`, so missing tree-sitter packages fail instead of being skipped
- **Benchmarks**: reproducible synthetic-repository benchmark script with fixed seed, SHA-256 manifest, timings, module durations and optional peak-memory measurement; CI smoke job uploads the JSON result
- **Release gate**: tag-triggered workflow checks tag vs package version, runs tests with mandatory 90% coverage gate, builds wheel/sdist, smoke-tests a clean wheel install and uploads release assets
- **Packaging**: runtime dependency now points to the public pinned `sabine-tool-api` GitHub commit (PyPI has no release); MIT license file was already present and the MIT metadata remains intact

## [2.3.0.post17] — 2026-12-19

### Reliability, accuracy and test coverage (post17)

- **Tests**: 15 new module test files added (`test_<module>_extra.py`); suite now 256 passed, 2 skipped (Windows permission tests), total coverage 96%
- **Inventory**: `.github` directories are no longer skipped as `.git`; symlink, permission, byte-budget and hidden-file paths covered by tests
- **Dependencies**: relative Python imports (`from .helper`, `from ..parent`) now resolve to the package instead of producing bogus external edges; `submodule`/`absolute` patterns no longer fire on relative imports
- **Security**: active-risk recomputation keeps `risk=UNKNOWN` when files could not be read instead of downgrading to `LOW`
- **Health**: grade bands A+/A/B/C and documentation weights verified; report/terminal/JSON/SARIF output covered
- **Git churn**: real temporary-repository tests cover churn rate, bug rate, risk scoring and author counts
- **Wrapper/plugin**: cancellation, timeout, partial/failed status mapping, policy validation and cleanup paths covered
- **Version**: package, plugin fallback and wrapper fallback bumped to `2.3.0.post17`

## [2.3.0.post13] — 2026-07-21

### P0 Execution Identity + Permission Safety (post13)

- **cancel_request race fixed**: Uses `get()` not `pop()` — context stays registered until scan completion
- **unregister identity-check**: `unregister_request(id, expected)` only removes if context matches — prevents cross-scan registry corruption
- **Standalone false clean**: `scan_security`/`find_dead_code` check `inventory.truncated`/`errors` — never report `risk=LOW` when nothing was read
- **quick_health permission-safe**: Catches `PermissionError`, returns structured `PERMISSION_DENIED`/`INVENTORY_INCOMPLETE`
- **health.calculate permission-safe**: All file checks wrapped in `try/except (PermissionError, OSError)`
- **Lightweight failure reports**: Late timeout/cancel only generates minimal JSON, deletes stale heavy reports
- **Docs**: CHANGELOG post13, LLM_CONTEXT, `__init__` docstring updated

## [2.3.0.post12] — 2026-07-21

### P0 Execution Control + Semantic Fixes (post12)

- **Final renderer deadline**: Post-SARIF checkpoint catches deadline/cancellation after the last report renderer
- **Git cancellable**: `git_churn.analyze` now receives `ScanContext` and uses `Popen`/`poll` for cooperative cancellation
- **cleanup() implemented**: Cancels all active registered requests on plugin unload/shutdown
- **Package import normalization**: `from pkg import sub` produces ONE edge (submodule preferred, no false self-cycle)
- **Health scoring**: Skipped dimensions use `score=None`; normalized scoring; PROVISIONAL grade when coverage < 75%
- **Java semicolon**: Trailing `;` stripped from Java/C# import identifiers
- **Request-ID collision**: `register_request` returns `False` for duplicate IDs instead of silently overwriting
- **Docs**: LLM_CONTEXT → post11, SECURITY table fixed, CHANGELOG claims qualified

## [2.3.0.post11] — 2026-07-21

### P0 Execution Lifecycle Fixes (post11)

- **Report lifecycle**: Per-renderer checkpoints — deadline/cancellation enforced between JSON, Markdown, terminal, and SARIF generation
- **Exception → metadata sync**: `except` branches now update `scan_metadata` atomically — `analysis_complete` is always consistent with `status`
- **Policy validation**: Non-mapping policy values (list, string, int) caught before `ScanPolicy(**kwargs)` — returns `INVALID_POLICY` instead of `TypeError`
- **Partial results preserved**: Failure branch now includes all successfully completed module data (security, dead_code, complexity, deps, git)
- **Import deduplication**: Single `import os` produces exactly 1 finding (was 2 due to `import_direct` + `import_direct_multi` double-match)
- **Package submodule resolution**: `from pkg import sub` keeps submodule self-edge to prevent false orphan status
- **Plugin fallback version**: `post9` → `post11` across all fallback paths (wrapper, plugin, pyproject)
- **SARIF fallback**: Uses actual package version via `importlib.metadata` instead of hardcoded `2.3.0`
- **Docs**: SECURITY.md (2.3.x), LLM_CONTEXT (.json not .yaml), wrapper docstring (removed "zero external deps" claim)

## [2.3.0.post10] — 2026-07-21

### P1 Analysis Precision Fixes (post10)

- **JS side-effect imports**: Bare `import './b.js'` patterns now detected in dependency graph
- **Python self-cycle fix**: `from pkg import sub` in `pkg/sub.py` no longer creates false self-cycle
- **Dead code — string stripping**: String literals (`"os"`, `'os'`) no longer counted as references
- **Dead code — inline comments**: `# os` in inline comments no longer counted as reference
- **Dead code — definition lines**: Definition lines (`def foo():`) no longer counted as self-references
- **Module stats**: All modules now report real `files_processed` and `bytes_processed` (actual bytes read, not LOC)
- **Tree-sitter parsers**: Documented as optional module with 0% coverage by design (`parsers.py`)
- **Documentation**: README, CHANGELOG, LLM_CONTEXT updated to reflect post9/post10 reality

## [2.3.0.post9] — 2026-07-21

### Fixed (P0 Execution Lifecycle)
- `unregister_request` in outer `finally` — no request leaks
- Module failure → `analysis_complete=False`, `status=partial`
- Skipped modules tracked in `scan_metadata.skipped` (not errors)
- Post-processing checkpoints for deadline/cancellation
- Permission-safe `load_suppressions`/`load_baseline`
- Caller `request_id` via plugin → engine → scan_metadata
- Thread-safe request registry (`threading.Lock`)

### Added
- `request_id` parameter on `analyze()` for external cancellation
- `skipped` field in `scan_metadata` for intentional module exclusions
- `module_stats` with per-module status, duration_ms, files_processed, error
- Iterative cycle detection (no `RecursionError`)
- Stable fingerprints (line-independent)
- Broader suppression/baseline coverage (all finding types)
- Secret redaction in all output formats

### Tests
- 62 tests (60 passed, 2 skipped — permission tests require non-root)

## [2.3.0] — 2026-07-21

### Added
- `ScanPolicy` wired into `analyze()` — file limits, byte limits, timeout enforced
- `quick_health()` is now truly lightweight (no reports, no git, no security)
- `include_reports` parameter for fast scans
- `.gitignore` file
- `sabine-tool-api` declared as runtime dependency
- `sabine_core.tools` entry point for Sabine Core plugin discovery
- Plugin version now reads from package metadata (single source of truth)
- AST-based McCabe cyclomatic complexity for Python files
- Per-function/method McCabe complexity (Python AST)
- `methodology` field in complexity output distinguishing AST from regex estimation
- Confidence scores and reasons in dead code findings
- `scanner_type` and `scanner_note` in security output
- `verified_gates` and `release_ready` in health score output
- `scan_metadata` with warnings, errors, files_skipped, and duration
- Proper warning collection replacing all silent `except Exception: continue`
- `ScanPolicy` class with configurable limits and symlink safety
- Central `FileInventory` with iterative walk, realpath dedup, permission reporting
- `ScanContext` with cooperative cancellation/timeout
- `ModuleExecution` with isolation and error capture
- Centralized ignore-policy (`_SKIP_DIRS`)
- README.md, LICENSE, CHANGELOG.md, SECURITY.md

### Fixed
- Git churn `--grep` logic (was AND, now OR: `fix|bug|hotfix|patch`)
- Java/Kotlin import normalization (no more false "com" dependencies)
- Version consistency: package, plugin, and wrapper all report same version
- `release_ready` always `False` unless explicitly verified
- Symlink policy applied during file discovery
- `analysis_complete` accounts for timeout and truncation

### Changed
- Dead code detection expanded to 12 languages (from 4)
- Dependency graph expanded to 7 languages (from 4)
- Health score now explicitly labeled as heuristic

## [2.1.0] — 2026-07-21 (intermediate)

- Expanded language support
- Fixed dead code unused import detection
- Fixed common names filter (13 → 129)

## [2.0.0] — 2026-07-20

- Initial modular release
- 5 analysis dimensions
- 3 report formats
- Plugin protocol (SabineToolPlugin)
