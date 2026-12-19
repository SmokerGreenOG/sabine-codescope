"""
Dependency graph — maps which files import which other files.
Detects circular dependencies and orphan files.

v2.1 — expanded language support (TS, Go, Rust, C#), smarter Java/Kotlin import handling.
v2.3 — Optional files parameter for central FileInventory integration.
v2.3-r3 — P1.2: Deduplicated JS patterns, iterative DFS, correct category counting.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import re
from pathlib import Path
from collections import defaultdict
from typing import TYPE_CHECKING

from .content_cache import read_text as _read_source_text

if TYPE_CHECKING:
    from sabine_codescope.inventory import SourceFile
    from sabine_codescope.context import ScanContext
    from sabine_codescope.content_cache import FileContentCache

# ── JavaScript/TypeScript patterns (shared, deduplicated P1.2) ──────

_JS_PATTERNS = [
    (re.compile(r"(?:import\s+.*?from\s+['\"](\.[/'][^'\"]+)['\"])", re.MULTILINE), "relative"),
    (re.compile(r"(?:import\s+.*?from\s+['\"]([^.@'\"][^'\"]+)['\"])", re.MULTILINE), "absolute"),
    # P1: side-effect imports — bare `import './b.js'` (no `from`)
    (re.compile(r"import\s+['\"](\.[/'][^'\"]+)['\"]", re.MULTILINE), "relative"),
    (re.compile(r"import\s+['\"]([^.@'\"][^'\"]+)['\"]", re.MULTILINE), "absolute"),
    (re.compile(r"require\s*\(\s*['\"](\.[/'][^'\"]+)['\"]", re.MULTILINE), "relative"),
    (re.compile(r"require\s*\(\s*['\"]([^.@'\"][^'\"]+)['\"]", re.MULTILINE), "absolute"),
]

# ── Import patterns per language ────────────────────────────────────

_IMPORT_PATTERNS = {
    ".py": [
        (re.compile(r"^\s*from\s+(\.\S+)\s+import", re.MULTILINE), "relative"),
        (re.compile(r"^\s*from\s+(\S+)\s+import\s+(\w+)", re.MULTILINE), "submodule"),  # P0.8: from pkg import sub → pkg.sub
        (re.compile(r"^\s*from\s+(\S+)\s+import", re.MULTILINE), "absolute"),
        (re.compile(r"^\s*import\s+(\S+)", re.MULTILINE), "import"),
    ],
    ".js": _JS_PATTERNS,
    ".ts": _JS_PATTERNS,
    ".tsx": _JS_PATTERNS,
    ".mjs": _JS_PATTERNS,
    ".cjs": _JS_PATTERNS,
    ".kt": [
        (re.compile(r"^\s*import\s+(\S+)", re.MULTILINE), "import"),
    ],
    ".kts": [
        (re.compile(r"^\s*import\s+(\S+)", re.MULTILINE), "import"),
    ],
    ".java": [
        (re.compile(r"^\s*import\s+(\S+)", re.MULTILINE), "import"),
    ],
    ".go": [
        # P0.8: Match Go import paths only within import declarations
        (re.compile(r"""import\s+(?:\w+\s+)?\"([^\"]+)\"""", re.MULTILINE), "import"),
        (re.compile(r"""import\s*\(\s*((?:\s*(?:\w+\s+)?\"[^\"]+\"\s*)+)\s*\)""", re.MULTILINE), "import_block"),
    ],
    ".rs": [
        (re.compile(r"^\s*use\s+(\S+)", re.MULTILINE), "use"),
        (re.compile(r"^\s*extern\s+crate\s+(\w+)", re.MULTILINE), "extern"),
    ],
    ".cs": [
        (re.compile(r"^\s*using\s+(\S+)", re.MULTILINE), "using"),
    ],
}


# ── Module index builder ────────────────────────────────────────────


def _build_module_index(nodes: set[str]) -> dict[str, str]:
    """Build a lookup from module identifier to file path for Python projects.

    Maps:
      a.py → a
      pkg/__init__.py → pkg
      pkg/mod.py → pkg.mod

    Returns: {module_id: file_path}
    """
    index: dict[str, str] = {}

    for node in sorted(nodes):
        if not node.endswith('.py'):
            continue

        # Strip .py extension
        path_no_ext = node[:-3] if node.endswith('.py') else node
        parts = path_no_ext.replace('\\', '/').split('/')

        if parts[-1] == '__init__':
            # Package: pkg/__init__.py → pkg
            module_id = '.'.join(parts[:-1]) if len(parts) > 1 else parts[0] if parts else ''
            if module_id:
                index[module_id] = node
        else:
            # Regular module: pkg/mod.py → pkg.mod
            module_id = '.'.join(parts)
            index[module_id] = node

    return index


def _resolve_import_to_file(
    imported: str,
    from_file: str,
    ext: str,
    module_index: dict[str, str],
) -> tuple[str, str]:
    """Resolve an import to a project file path and category.

    Returns: (target_file_or_id, category)
    Categories: stdlib, internal, external
    """
    # stdlib check for Python
    stdlib = frozenset({
        'os', 'sys', 're', 'json', 'math', 'time', 'datetime', 'collections',
        'itertools', 'functools', 'pathlib', 'typing', 'io', 'logging',
        'abc', 'copy', 'enum', 'hashlib', 'inspect', 'random', 'shutil',
        'socket', 'sqlite3', 'string', 'subprocess', 'tempfile', 'threading',
        'unittest', 'uuid', 'warnings', 'xml', 'zipfile', 'ast', 'asyncio',
        'base64', 'csv', 'ctypes', 'decimal', 'email', 'fnmatch', 'gc',
        'gettext', 'glob', 'gzip', 'html', 'http', 'importlib', 'marshal',
        'multiprocessing', 'operator', 'pickle', 'platform', 'pprint',
        'queue', 'select', 'signal', 'statistics', 'struct', 'textwrap',
        'traceback', 'tracemalloc', 'unicodedata', 'urllib', 'venv',
        'weakref', 'webbrowser', 'zlib', 'types', 'dataclasses', 'contextlib',
    })

    if ext == '.py':
        top = imported.split('.')[0]
        if top in stdlib:
            return (imported, "stdlib")

    # Relative imports: resolve against from_file's package
    if ext == '.py' and imported.startswith('.'):
        dots = len(imported) - len(imported.lstrip('.'))
        rest = imported.lstrip('.')

        # Get the package path of from_file:
        #   pkg/mod.py      → package pkg   (level 1 = pkg)
        #   pkg/__init__.py → package pkg   (level 1 = pkg)
        # Each extra dot goes one level up from that package.
        from_parts = from_file.replace('\\', '/')
        if from_parts.endswith('.py'):
            from_parts = from_parts[:-3]
        from_parts = from_parts.split('/')
        if from_parts and from_parts[-1] == '__init__':
            from_parts = from_parts[:-1]
        elif from_parts:
            from_parts = from_parts[:-1]  # drop the module file name

        up = dots - 1
        base = from_parts[:len(from_parts) - up] if up <= len(from_parts) else []
        target_parts = base + (rest.split('.') if rest else [])
        target_module = '.'.join(p for p in target_parts if p)
        if target_module in module_index:
            return (module_index[target_module], "internal")
        if target_module + '.__init__' in module_index:
            return (module_index[target_module + '.__init__'], "internal")

    # Absolute import: try to find in module index
    if ext == '.py':
        # Try exact match
        if imported in module_index:
            return (module_index[imported], "internal")
        # Try with __init__.py
        init_module = imported + '.__init__'
        if init_module in module_index:
            return (module_index[init_module], "internal")
        # Try top-level only
        top = imported.split('.')[0]
        if top in module_index:
            return (module_index[top], "internal")

    # Not found in project — external
    return (imported, "external")


def _resolve_js_relative(
    imported: str,
    from_file: str,
    nodes: set[str],
) -> str | None:
    """Resolve a JS/TS relative import to a project file path.

    P0.8: './foo' or '../bar' from a source file is resolved against
    the source file's directory, trying .ts, .tsx, .js, .jsx, /index.* extensions.
    """
    if not imported.startswith('.'):
        return None

    # Get the directory of from_file
    from_dir = from_file.replace('\\', '/').rsplit('/', 1)[0] if '/' in from_file else ''

    # Build relative path
    parts = from_dir.split('/') if from_dir else []
    import_path = imported

    # Handle '../' traversal
    while import_path.startswith('../'):
        if parts:
            parts.pop()
        import_path = import_path[3:]

    # Handle './'
    if import_path.startswith('./'):
        import_path = import_path[2:]

    # Build target path
    target_parts = parts + ([import_path] if import_path else [])
    base_target = '/'.join(target_parts)

    # Try various extensions in priority order
    exts = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '']
    for ext in exts:
        candidate = base_target + ext
        if candidate in nodes:
            return candidate
        # Try index.* for directory imports
        index_candidate = base_target + '/index' + ext
        if index_candidate in nodes:
            return index_candidate

    return None


# ── Main API ────────────────────────────────────────────────────────

def build_graph(
    project_root: str,
    files: 'list[SourceFile] | None' = None,
    context: 'ScanContext | None' = None,
    *,
    content_cache: 'FileContentCache | None' = None,
) -> dict:
    """Build a dependency graph for the project."""
    root = Path(project_root)
    raw_edges: list[tuple[str, str, str]] = []
    nodes: set[str] = set()
    files_processed = 0
    bytes_processed = 0

    skip_dirs = {'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv',
                 '.venv', 'target', '.gradle', '.idea', 'vendor', 'bower_components'}
    warnings = []

    if files is not None:
        for idx, sf in enumerate(files):
            if context and idx % 10 == 0:
                context.checkpoint()
            if sf.ext not in _IMPORT_PATTERNS:
                continue
            if any(p.startswith('.') for p in Path(sf.relative).parts):
                continue
            if any(s in Path(sf.relative).parts for s in skip_dirs):
                continue

            nodes.add(sf.relative)

            try:
                code = _read_source_text(sf.path, content_cache)
                files_processed += 1
                bytes_processed += sf.size_bytes
            except Exception as e:
                warnings.append({"file": sf.relative, "module": "deps",
                                 "error": f"Cannot read file: {e}"})
                continue

            _extract_raw_edges(code, sf.relative, sf.ext, raw_edges)
    else:
        import os
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if context:
                context.checkpoint()
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in skip_dirs and not d.startswith('.')
                and not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                if fname.startswith('.'):
                    continue
                f = Path(dirpath) / fname
                if f.is_symlink() or not f.is_file():
                    continue
                ext = f.suffix.lower()
                if ext not in _IMPORT_PATTERNS:
                    continue
                rel = f.relative_to(root).as_posix()
                nodes.add(rel)
                try:
                    code = _read_source_text(f, content_cache)
                    files_processed += 1
                    bytes_processed += f.stat().st_size
                except Exception as e:
                    warnings.append({"file": rel, "module": "deps",
                                     "error": f"Cannot read file: {e}"})
                    continue
                _extract_raw_edges(code, rel, ext, raw_edges)

    # ── Build module index and resolve imports ──────────────────────
    module_index = _build_module_index(nodes)
    resolved_edges: list[tuple[str, str, str]] = []

    # P0.12: Normalize Python `from pkg import sub` — a single import
    # statement must produce at most ONE edge. Submodule edges take
    # precedence over absolute edges. Self-referencing imports
    # (pkg/sub.py doing `from pkg import sub`) are skipped entirely;
    # the package __init__.py edge (from the absolute pattern) provides
    # the correct dependency context.
    submodule_resolved: set[tuple[str, str]] = set()  # (from_file, package)

    for from_file, imported_raw, imp_type in raw_edges:
        ext = from_file[from_file.rfind('.'):].lower() if '.' in from_file else '.py'

        # JS/TS relative import resolution
        if imported_raw.startswith('.') and ext in ('.js', '.ts', '.tsx', '.mjs', '.cjs', '.jsx'):
            resolved = _resolve_js_relative(imported_raw, from_file, nodes)
            if resolved:
                resolved_edges.append((from_file, resolved, "internal"))
            continue

        if imp_type == "submodule":
            target, category = _resolve_import_to_file(imported_raw, from_file, ext, module_index)
            if target:
                pkg = imported_raw.split('.')[0]
                if target == from_file:
                    # Self-reference: the submodule IS the target file.
                    # Skip — the absolute pattern will handle the package edge.
                    pass
                else:
                    resolved_edges.append((from_file, target, category))
                    submodule_resolved.add((from_file, pkg))
        elif imp_type == "absolute":
            pkg = imported_raw.split('.')[0]
            if (from_file, pkg) in submodule_resolved:
                continue  # submodule edge already provides the dependency
            target, category = _resolve_import_to_file(imported_raw, from_file, ext, module_index)
            if target and target != from_file:
                resolved_edges.append((from_file, target, category))
        else:
            # import, relative, use, extern, using patterns
            target, category = _resolve_import_to_file(imported_raw, from_file, ext, module_index)
            if target and target != from_file:
                resolved_edges.append((from_file, target, category))

    # P1.2: Deduplicate BEFORE counting categories
    resolved_edges = list(set(resolved_edges))

    # Count categories on deduplicated edges
    categories: dict[str, int] = defaultdict(int)
    for _, _, category in resolved_edges:
        categories[category] += 1

    # Most depended-on
    depended = defaultdict(int)
    for _, to_module, _ in resolved_edges:
        depended[to_module] += 1
    most_depended = sorted(depended.items(), key=lambda x: -x[1])[:15]
    most_depended = [{"file": k, "imported_by": v} for k, v in most_depended]

    # Orphans: files that no other internal file imports
    imported_by_internal = set()
    for frm, to, cat in resolved_edges:
        if cat == "internal":
            imported_by_internal.add(to)
    orphans = [n for n in sorted(nodes) if n not in imported_by_internal
               and not n.endswith("__init__.py")]

    # ── P1.2: Iterative cycle detection (no RecursionError) ─────────
    adj: dict[str, set[str]] = defaultdict(set)
    for frm, to, cat in resolved_edges:
        if cat == "internal" and frm in nodes and to in nodes:
            adj[frm].add(to)

    circular = _find_cycles_iterative(adj, nodes)

    return {
        "nodes": len(nodes),
        "edges": len(resolved_edges),
        "circular": list(dict.fromkeys(circular))[:10],
        "orphans": orphans[:20],
        "most_depended": most_depended,
        "import_categories": dict(categories),
        "files_processed": files_processed,
        "bytes_processed": bytes_processed,
        "warnings": warnings,
    }


def _find_cycles_iterative(
    adj: dict[str, set[str]],
    nodes: set[str],
) -> list[str]:
    """Find directed cycles using iterative DFS with state tracking.

    P1.2: Replaces recursive DFS to avoid RecursionError on deep import chains.
    Uses explicit stack with back-tracking to reconstruct cycle paths.
    """
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    parent: dict[str, str | None] = {}
    cycles: list[str] = []

    for start_node in sorted(nodes):
        if state.get(start_node, 0) != 0:
            continue

        # Stack: (node, neighbor_iterator, parent_node)
        stack: list[tuple[str, object, str | None]] = [(start_node, None, None)]
        state[start_node] = 1

        while stack:
            node, iterator, p = stack[-1]

            if iterator is None:
                # First visit: create neighbor iterator
                neighbors = sorted(adj.get(node, set()))
                stack[-1] = (node, iter(neighbors), p)
                continue  # re-read from stack with new iterator

            try:
                neighbor = next(iterator)  # type: ignore[arg-type]
            except StopIteration:
                # All neighbors explored
                state[node] = 2
                stack.pop()
                continue

            n_state = state.get(neighbor, 0)
            if n_state == 1:
                # Found cycle: backtrack through stack to find the cycle path
                cycle_path = [neighbor]
                for s_node, _, s_parent in reversed(stack):
                    cycle_path.append(s_node)
                    if s_node == neighbor:
                        break
                cycle_path.reverse()
                cycles.append(" → ".join(cycle_path))
            elif n_state == 0:
                state[neighbor] = 1
                parent[neighbor] = node
                stack.append((neighbor, None, node))
            # else n_state == 2: already fully processed, skip

    return cycles


def _extract_raw_edges(
    code: str,
    from_rel: str,
    ext: str,
    edges: list,
) -> None:
    """Extract raw import edges from a file (before module resolution)."""
    patterns = _IMPORT_PATTERNS.get(ext)
    if not patterns:
        return

    for pattern, _imp_type in patterns:
        for m in pattern.finditer(code):
            imported = next((g for g in m.groups() if g), None)
            if not imported:
                continue
            if imported.startswith('#') or imported.startswith('//'):
                continue
            # Relative imports are handled by the dedicated "relative" pattern;
            # letting "submodule"/"absolute" also fire would emit bogus
            # edges such as ".helper.thing" or ".".
            if _imp_type in ("submodule", "absolute") and imported.startswith("."):
                continue
            # P0.11: Strip trailing semicolon from Java/C# imports
            imported = imported.rstrip(';')
            # P0.8: 'submodule' type → construct full pkg.sub path
            if _imp_type == "submodule" and len(m.groups()) >= 2 and m.group(2):
                imported = f"{m.group(1)}.{m.group(2)}"
            # P0.8: Go import_block → extract all quoted paths from block
            if _imp_type == "import_block":
                import re as _re
                for path_match in _re.finditer(r'"([^"]+)"', m.group(1)):
                    edges.append((from_rel, path_match.group(1), "import"))
                continue
            edges.append((from_rel, imported, _imp_type))
