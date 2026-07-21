# CodeScope v2 — Dependency Graph

```
sabine_codescope (package root)
├── __init__.py ──────────────────────────────────────────────────
│   └── imports: wrapper, report
│
├── wrapper.py (123 lines) ───────────────────────────────────────
│   ├── imports: dead_code, deps, git_churn, security, complexity, health, report
│   ├── analyze() ──► dead_code.find_unused()
│   │              ──► deps.build_graph()
│   │              ──► git_churn.analyze()
│   │              ──► security.scan()
│   │              ──► complexity.analyze()
│   │              ──► health.calculate()
│   │              ──► report.to_json / to_terminal / to_markdown
│   ├── quick_health() ──► analyze() (light)
│   └── scan_security() ──► security.scan()
│
├── dead_code.py (137 lines) ─────────────────────────────────────
│   └── find_unused() — regex-based, 4 languages, 2-phase
│
├── deps.py (107 lines) ─────────────────────────────────────────
│   └── build_graph() — import parsing, DFS cycle detection
│
├── git_churn.py (85 lines) ──────────────────────────────────────
│   └── analyze() — git log/shortlog/diff parsing
│
├── security.py (112 lines) ──────────────────────────────────────
│   ├── _SECRET_PATTERNS (8 patterns)
│   └── _UNSAFE_PATTERNS (8 patterns)
│
├── complexity.py (115 lines) ────────────────────────────────────
│   ├── _count_loc() — SLOC/comment/blank counter
│   └── _cyclomatic_complexity() — McCabe branch counter
│
├── health.py (166 lines) ────────────────────────────────────────
│   └── calculate() — 5-dimension weighted scoring
│
└── report.py (177 lines) ────────────────────────────────────────
    ├── to_json() — JSON export
    ├── to_terminal() — box-drawing terminal output
    └── to_markdown() — GitHub-compatible markdown tables
```

## Data Flow

```
project_path
    │
    ▼
analyze()
    ├──► _detect_languages() ──► {Python: 10, ...}
    ├──► _count_files() ──► {total: 50, code: 20, ...}
    ├──► security.scan() ──► {secrets: [...], risk: "LOW"}
    ├──► dead_code.find_unused() ──► {functions: [...], total: 5}
    ├──► complexity.analyze() ──► {files_analyzed: 20, avg_complexity: 3.1}
    ├──► deps.build_graph() ──► {nodes: 20, edges: 45, circular: []}
    ├──► git_churn.analyze() ──► {risk_score: 25, hot_files: [...]}
    │
    ▼
health.calculate(all_reports)
    │
    ├──► structure: 0-20
    ├──► security: 0-25
    ├──► quality: 0-25
    ├──► maintainability: 0-20
    └──► documentation: 0-10
    │
    ▼
report.to_terminal / to_json / to_markdown
```

## Cross-module dependencies
- `wrapper.py` → alle 7 submodules (orchestrator)
- `health.py` → gebruikt output van ALLE andere modules
- `dead_code.py`, `deps.py`, `security.py`, `complexity.py`, `git_churn.py` → standalone, geen cross-deps
- `report.py` → gebruikt alleen de geaggregeerde dict, geen directe module-deps
