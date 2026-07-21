# CodeScope v2.3.post13 — LLM Context

## Overview
CodeScope is Sabine's eigen codebase intelligence engine. Analyseert projecten in 5 dimensies: security, dead code, complexity, dependencies, en git churn. Output in JSON, Markdown, terminal, en SARIF.

## v2.3.post10 Changelog (P1 Analysis Precision)
- **JS side-effect imports**: `import './b.js'` now parsed (was only `import ... from`)
- **Python self-cycle fix**: `from pkg import sub` in own submodule no longer false self-cycle
- **Dead code**: String literals, inline comments, and definition lines excluded from reference counting
- **Module stats**: Real `files_processed` and `bytes_processed` per module (not LOC-based)
- **Tree-sitter**: Documented as optional extra (`parsers.py`), 0% coverage by design
- **Docs**: README/CHANGELOG/SECURITY/LLM_CONTEXT updated

## v2.3.post9 Changelog (P0 Execution Lifecycle)
- Caller `request_id` via `analyze(request_id=...)` → scan_metadata
- `unregister_request` in outer `finally` — no request leaks
- Module failure → `analysis_complete=False`, `status=partial`
- Skipped modules tracked in `scan_metadata.skipped` (not errors)
- Post-processing checkpoints for deadline/cancellation
- Permission-safe `load_suppressions`/`load_baseline`
- Thread-safe request registry (`threading.Lock`)
- Iterative cycle detection (no RecursionError)
- Stable fingerprints (line-independent)
- Broader suppression/baseline coverage

## Module Map

```
sabine_codescope/
├── __init__.py          Export: analyze, quick_health, scan_security, find_dead_code
├── wrapper.py           Hoofd-API: analyze() → coördineert alle modules
├── dead_code.py         Vindt ongebruikte functies/classes/imports via regex
├── deps.py              Bouwt dependency graph, detecteert circular deps + orphans
├── git_churn.py         Git history analyse: hot files, bug rate, risk score
├── security.py          Secrets scanner + OWASP unsafe patterns (8 checks)
├── complexity.py        Cyclomatic complexity, LOC, comment ratio per file
├── health.py            Gewogen 5-dimensionale health score (0-100, A+ tot D)
├── report.py            Output formatters: to_json(), to_terminal(), to_markdown(), to_sarif()
├── context.py           ScanContext, ModuleExecution, request registry
├── inventory.py         FileInventory: iteratieve walk, realpath dedup, permission reporting
├── suppression.py       Finding suppression via .codescope-suppressions.yaml
├── baseline.py          Baseline/delta tracking via .codescope-baseline.json
├── fingerprint.py       SHA-256 based stable fingerprints (line-independent)
├── parsers.py           Tree-sitter optional parsers (JS/TS/Python AST)
└── plugin.py            Sabine Core plugin: CodeScopePlugin
```

## API

### `analyze(project_path, include_git=True, include_security=True, policy=None, include_reports=True, request_id=None) → dict`
Volledige multi-dimensionale analyse. Returns dict met:
- `health_score`: {score, grade, breakdown, details, score_coverage}
- `files`: {total, code_files, documentation, config_files, other}
- `languages`: {lang: count}
- `security`: {secrets, unsafe_patterns, total, risk, files_processed, bytes_processed}
- `dead_code`: {functions, classes, imports, total, files_processed, bytes_processed}
- `complexity`: {files_analyzed, total_loc, avg_complexity, complex_files, complex_callables, files_processed, bytes_processed}
- `dependencies_graph`: {nodes, edges, circular, orphans, most_depended, import_categories, files_processed, bytes_processed}
- `git`: {hot_files, churn_rate, risk_score, bug_rate, authors}
- `scan_metadata`: {analysis_complete, timed_out, cancelled, module_stats, warnings, errors, skipped, duration_ms, request_id}
- `delta`: {new, resolved, unchanged} (vs baseline)
- `report_json`, `report_markdown`, `report_terminal`, `report_sarif`

### `quick_health(project_path) → dict`
Snelle health check (zonder git/security). Returns alleen health_score.

### `scan_security(project_path) → dict`
Security-only scan via centrale inventory.

### `find_dead_code(project_path) → dict`
Dead-code-only scan via centrale inventory.

## Belangrijke implementatiedetails

### Dead code detectie
- Regex-gebaseerd (geen tree-sitter dependency)
- Twee-fase: eerst definities verzamelen, dan referenties tellen
- **P1**: Strings, inline comments, en definitie-regels uitgesloten van reference counting
- Filtert common names (18 universele Python/framework namen)
- Klasse-detectie: naam moet met hoofdletter beginnen
- Confidence scores: 0.9 (private, 0 refs), 0.5 (public, 0 refs), 0.3 (some refs)

### Security scanner
- 8 high-confidence secret patterns (AWS, GitHub, JWT, private keys, connection strings)
- 8 unsafe code patterns (eval, exec, SQL injection, hardcoded passwords, debug, CORS, SSL, shell injection)
- Secrets redacted in all output formats (hash-only, no raw values)
- Placeholder-filter: 'example', 'placeholder', 'your-', 'xxxx', 'todo' worden genegeerd

### Complexity metrics
- Python: AST-based McCabe per file + per function/method
- JS/TS: Tree-sitter (optional) of regex estimation
- Extended McCabe: +1 per if/elif/while/for/except/with-item/assert/raise/if-expr, +n-1 per BoolOp
- Nested functions have separate complexity (not double-counted in parent)
- Skip files > max_file_bytes

### Health scoring (gewogen)
| Categorie | Max | Criteria |
|-----------|-----|----------|
| Structure | 20 | README, LICENSE, .gitignore, build config, CI/CD |
| Security | 25 | 0 bevindingen = 25, elke finding -5, secrets -10 each |
| Quality | 25 | Complexity, dead code, comment ratio |
| Maintainability | 20 | Git risk, bug rate, circular deps, orphans |
| Documentation | 10 | README lengte + comment ratio |

### Dependency graph
- Python: `from .x import`, `from x import y`, `import x`, `import x as y`
- Python submodule resolution: `from pkg import sub` → `pkg.sub` → `pkg/sub.py`
- **P1**: Self-edges (submodule importing itself) skipped
- JS/TS: `import ... from`, `require(...)`, **P1**: bare `import './x'`
- Java/Kotlin: `import` statements
- Go: `import` declarations
- Rust: `use` and `extern crate`
- **Iterative DFS** cycle detection (geen recursion limit meer)
- Orphan detection: bestanden zonder incoming internal imports

### Git churn
- 90-dagen window (configureerbaar)
- Bug-fix rate: commits met fix/bug/hotfix/patch in message
- Risk score: combineert commit frequency, bug rate, deletion ratio, file churn

### Execution context
- `ScanContext` met cooperative cancellation/timeout
- `ModuleExecution` met isolation: failures → partial results, cancellations → propagate
- Thread-safe request registry voor externe cancellation
- Post-processing checkpoints tussen elke fase

## Bekende beperkingen
- Dead code: regex-gebaseerd, geen echte scope-analyse → false positives mogelijk
- JS/TS graph: Geen namespace/default/dynamic import resolutie
- Java/Kotlin imports: module-niveau, niet file-niveau
- Cross-language graph resolutie: alleen Python en JS/TS hebben volledige internal resolution
- Git: vereist git CLI op PATH
- Tree-sitter parsers: optioneel, 0% coverage
- Geen ondersteuning voor: Rust macros, C++ templates, decorator patterns
