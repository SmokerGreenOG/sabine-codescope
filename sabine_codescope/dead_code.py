"""
Dead code detection — finds likely-unused code via static analysis.
Uses regex patterns (no tree-sitter dependency — runs anywhere).

v2.1 — expanded language support, unused imports, improved false-positive filter.
v2.2 — confidence scores, reasons, and proper warning collection.
v2.3 — Optional files parameter for central FileInventory integration.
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

# ── Patterns per language ──────────────────────────────────────────

_PATTERNS = {
    ".py": {
        "function": re.compile(r"^\s*def\s+(\w+)\s*\(", re.MULTILINE),
        "class": re.compile(r"^\s*class\s+(\w+)", re.MULTILINE),
        "import_single": re.compile(r"^from\s+\S+\s+import\s+(\w+)", re.MULTILINE),
        "import_multi": re.compile(r"^from\s+\S+\s+import\s+\(([^)]+)\)", re.MULTILINE),
        "import_split": re.compile(r"(\w+)(?:\s+as\s+\w+)?[,)]"),
        # P0.8: 'import x' / 'import x as y' patterns
        "import_direct": re.compile(r"^import\s+(\w+)(?:\s+as\s+(\w+))?", re.MULTILINE),
        "import_direct_multi": re.compile(r"^import\s+(\w+(?:\s*,\s*\w+)*)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".js": {
        "function": re.compile(r"(?:function\s+(\w+)\s*\(|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\()", re.MULTILINE),
        "class": re.compile(r"class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".ts": {
        "function": re.compile(r"(?:function\s+(\w+)\s*\(|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\()", re.MULTILINE),
        "class": re.compile(r"class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".tsx": {
        "function": re.compile(r"(?:function\s+(\w+)\s*\(|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\()", re.MULTILINE),
        "class": re.compile(r"class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".java": {
        "method": re.compile(r"(?:public|private|protected|static|\s)+\s+\w+\s+(\w+)\s*\([^)]*\)\s*\{", re.MULTILINE),
        "class": re.compile(r"class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".kt": {
        "function": re.compile(r"fun\s+(\w+)\s*\(", re.MULTILINE),
        "class": re.compile(r"class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".kts": {
        "function": re.compile(r"fun\s+(\w+)\s*\(", re.MULTILINE),
        "class": re.compile(r"class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".go": {
        "function": re.compile(r"func\s+(?:\(\w+\s+\*?\w+\)\s+)?(\w+)\s*\(", re.MULTILINE),
        "class": re.compile(r"type\s+(\w+)\s+struct", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".rs": {
        "function": re.compile(r"(?:pub\s+)?fn\s+(\w+)\s*[<(]", re.MULTILINE),
        "class": re.compile(r"(?:pub\s+)?(?:struct|enum|trait)\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".php": {
        "function": re.compile(r"(?:public\s+|private\s+|protected\s+|static\s+)*function\s+(\w+)\s*\(", re.MULTILINE),
        "class": re.compile(r"(?:abstract\s+)?class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".cs": {
        "method": re.compile(r"(?:public|private|protected|internal|static|\s)+\s+\w+\s+(\w+)\s*\([^)]*\)", re.MULTILINE),
        "class": re.compile(r"(?:public\s+|private\s+|internal\s+)?class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".cpp": {
        "function": re.compile(r"\w+\s+(\w+)\s*\([^)]*\)\s*(?:const\s*)?\{", re.MULTILINE),
        "class": re.compile(r"class\s+(\w+)", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
    ".c": {
        "function": re.compile(r"(?:\w+\s+)??(\w+)\s*\([^)]*\)\s*\{", re.MULTILINE),
        "reference": re.compile(r"\b(\w+)\b"),
    },
}

# ── Language detection by extension ─────────────────────────────────

_LANG_MAP = {
    "python":    {".py"},
    "javascript":{".js", ".mjs", ".cjs"},
    "typescript":{".ts", ".tsx"},
    "java":      {".java"},
    "kotlin":    {".kt", ".kts"},
    "go":        {".go"},
    "rust":      {".rs"},
    "php":       {".php", ".php4", ".php5", ".phtml"},
    "csharp":    {".cs"},
    "cpp":       {".cpp", ".cc", ".cxx", ".hpp", ".hxx", ".h"},
    "c":         {".c"},
}


def _detect_lang(ext: str) -> str:
    for lang, exts in _LANG_MAP.items():
        if ext in exts:
            return lang
    return ""


def _make_dc_fingerprint(name: str, file_path: str, kind: str, line: int) -> str:
    """Create stable fingerprint for a dead-code finding."""
    from sabine_codescope.fingerprint import dead_code_fingerprint
    return dead_code_fingerprint(name, file_path, kind, line)


# ── Common names — words that are almost never "dead" ────────────────

_COMMON = frozenset({
    # Python magic methods (truly universal — never "dead")
    "__init__", "__str__", "__repr__", "__call__", "__new__",
    "__enter__", "__exit__", "__iter__", "__next__", "__len__",
    "__getitem__", "__setitem__", "__contains__", "__post_init__",
    # Standard lifecycle / framework hooks
    "main", "init", "run", "setUp", "tearDown", "setUpClass", "tearDownClass",
    # Python built-in / widely-used dunder patterns
    "self", "cls",
    # Test entry points
    "test_runner",
})


# ── String and comment stripping for clean reference counting ──────

def _strip_strings_and_comments(code: str, ext: str) -> str:
    """Strip string literals and comments for clean reference counting.

    P1: Strings like `print("os")` and inline comments like `# os`
    previously caused false positive reference matches. This function
    strips both so only actual code references are counted.
    """
    result = code

    # Phase 1: strip multi-line constructs (greedy-quantified for performance)
    result = re.sub(r'""".*?"""', ' ', result, flags=re.DOTALL)
    result = re.sub(r"'''.*?'''", ' ', result, flags=re.DOTALL)
    result = re.sub(r'/\*.*?\*/', ' ', result, flags=re.DOTALL)  # C-style block comments

    # Phase 2: process line-by-line for inline comments and strings
    lines = result.split('\n')
    cleaned = []
    for line in lines:
        if ext in ('.py',):
            # Strip Python string literals (including f/r/b/u prefixes)
            line = re.sub(r'(?i)[bfru]?"(?:[^"\\\n]|\\.)*"', ' ', line)
            line = re.sub(r"(?i)[bfru]?'(?:[^'\\\n]|\\.)*'", ' ', line)
            # Strip inline # comment (strings already removed, safe to split)
            if '#' in line and not line.lstrip().startswith('#'):
                line = line.split('#')[0]
        else:
            # JS/TS/Java/C/etc: strip string literals
            line = re.sub(r'"(?:[^"\\\n]|\\.)*"', ' ', line)
            line = re.sub(r"'(?:[^'\\\n]|\\.)*'", ' ', line)
            line = re.sub(r'`(?:[^`\\\n]|\\.)*`', ' ', line)  # template literals
            # Strip // comment
            if '//' in line:
                line = line.split('//')[0]

        cleaned.append(line)

    return '\n'.join(cleaned)


# ── File-level pattern analysis ─────────────────────────────────────

_PY_FROM_PAREN_RE = re.compile(
    r"^[ \t]*from[ \t]+(\S+)[ \t]+import[ \t]+\(([^)]*)\)", re.MULTILINE)
_PY_FROM_LINE_RE = re.compile(
    r"^[ \t]*from[ \t]+(\S+)[ \t]+import[ \t]+([^\n(#]+)", re.MULTILINE)
_PY_DIRECT_RE = re.compile(r"^[ \t]*import[ \t]+([^\n#]+)", re.MULTILINE)
_PY_IMPORT_ITEM_RE = re.compile(r"^(\w+)(?:\s+as\s+(\w+))?$")
_PY_DIRECT_ITEM_RE = re.compile(r"^([\w.]+)(?:\s+as\s+(\w+))?$")


def _line_index(code: str) -> list[int]:
    return [i for i, ch in enumerate(code) if ch == "\n"]


def _line_at(newlines: list[int], pos: int) -> int:
    from bisect import bisect_right
    return bisect_right(newlines, pos) + 1


def _split_import_items(block: str) -> list[str]:
    return [part.strip() for part in block.replace("\\", " ").split(",")]


def _process_dead_code_file(
    code: str,
    rel: str,
    ext: str,
    patterns: dict,
    definitions: defaultdict,
    references: defaultdict,
    imports: defaultdict,
) -> None:
    """Extract definitions, imports, and references from a single file."""
    # P0.10: Deduplicate imports — a single statement can match several
    # patterns. Track per-file+name to avoid double-counting.
    seen_imports: set[tuple[str, str]] = set()
    newlines = _line_index(code)

    # Phase 1a: find definitions
    for key in ("function", "method"):
        if key in patterns:
            for m in patterns[key].finditer(code):
                name = next((g for g in m.groups() if g), None)
                # P1.1: Don't filter private symbols at collection time —
                # let confidence scoring handle them (with proper reasons)
                if name and len(name) > 1:
                    definitions[name.lower()].append(
                        (rel, _line_at(newlines, m.start()), key))

    if "class" in patterns:
        for m in patterns["class"].finditer(code):
            name = next((g for g in m.groups() if g), None)
            if name and len(name) > 1 and name[0].isupper():
                definitions[name.lower()].append(
                    (rel, _line_at(newlines, m.start()), "class"))

    # Phase 1b: collect imports (with alias detection P1.1)
    def _add_import(import_name: str, line_no: int, stmt: str) -> None:
        if not import_name or len(import_name) <= 1:
            return
        key = (rel, import_name.lower())
        if key in seen_imports:
            return
        seen_imports.add(key)
        imports[import_name.lower()].append((rel, line_no, stmt))

    # `from x import a, b as c` and parenthesized multi-line variants.
    for pat in ((_PY_FROM_PAREN_RE, _PY_FROM_LINE_RE) if ext == ".py" else ()):
        for m in pat.finditer(code):
            module = m.group(1)
            if module == "__future__":
                continue  # compiler directive, not a runtime import
            line_no = _line_at(newlines, m.start())
            for item in _split_import_items(m.group(2)):
                im = _PY_IMPORT_ITEM_RE.match(item)
                if not im:
                    continue
                original, alias = im.group(1), im.group(2)
                stmt = f"from {module} import {original}" + (f" as {alias}" if alias else "")
                _add_import(alias or original, line_no, stmt)

    # P0.8: Handle 'import x' / 'import x as y' / 'import a, b as c'.
    for m in (_PY_DIRECT_RE.finditer(code) if ext == ".py" else ()):
        line_no = _line_at(newlines, m.start())
        for item in _split_import_items(m.group(1)):
            im = _PY_DIRECT_ITEM_RE.match(item)
            if not im:
                continue
            module_name, alias = im.group(1), im.group(2)
            bound = alias or module_name.split(".")[0]
            stmt = f"import {module_name}" + (f" as {alias}" if alias else "")
            _add_import(bound, line_no, stmt)

    # Phase 2: count all references with strings and comments stripped.
    # P1: `print("os")`, `# os`, and `x = 1  # os` no longer create
    # false reference matches because strings and inline comments are removed.
    ref_code = _strip_strings_and_comments(code, ext)
    if "reference" in patterns:
        for m in patterns["reference"].finditer(ref_code):
            name = m.group(1)
            if len(name) > 1:
                references[name.lower()] += 1


# ── Main API ────────────────────────────────────────────────────────

def find_unused(
    project_root: str,
    min_refs: int = 1,
    files: 'list[SourceFile] | None' = None,
    context: 'ScanContext | None' = None,
    *,
    content_cache: 'FileContentCache | None' = None,
) -> dict:
    """Find potentially unused functions, classes, and imports.

    Args:
        project_root: Path to project root (used when files=None).
        min_refs: Minimum reference count to consider a symbol "used".
        files: Optional pre-collected file inventory. When provided,
               skips the internal filesystem walk.
        context: Optional ScanContext for cooperative cancellation/timeout.

    Returns:
        {"functions": [...], "classes": [...], "imports": [...], "total": N}
    """
    root = Path(project_root)
    warnings = []  # collected warnings (never silently swallowed)
    definitions = defaultdict(list)   # name -> [(file, line, type)]
    references = defaultdict(int)      # name -> count
    imports = defaultdict(list)        # name -> [(file, line, module)]
    files_processed = 0
    bytes_processed = 0

    skip_dirs = {'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv',
                 '.venv', 'target', '.gradle', '.idea', 'vendor', 'bower_components'}

    if files is not None:
        for idx, sf in enumerate(files):
            if context and idx % 10 == 0:
                context.checkpoint()
            if sf.ext not in _PATTERNS:
                continue
            if any(p.startswith('.') for p in Path(sf.relative).parts):
                continue
            if any(s in Path(sf.relative).parts for s in skip_dirs):
                continue

            try:
                code = _read_source_text(sf.path, content_cache)
                files_processed += 1
                bytes_processed += sf.size_bytes
            except Exception as e:
                warnings.append({
                    "file": sf.relative, "module": "dead_code",
                    "error": f"Cannot read file: {e}",
                })
                continue

            _process_dead_code_file(
                code, sf.relative, sf.ext, _PATTERNS[sf.ext],
                definitions, references, imports,
            )
    else:
        import os
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            rel_dir = Path(dirpath).relative_to(root) if Path(dirpath) != root else Path()
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in skip_dirs
                and not d.startswith('.')
                and not Path(dirpath, d).is_symlink()
            )
            for fname in sorted(filenames):
                if fname.startswith('.'):
                    continue
                f = Path(dirpath) / fname
                if f.is_symlink() or not f.is_file():
                    continue
                ext = f.suffix.lower()
                patterns = _PATTERNS.get(ext)
                if not patterns:
                    continue
                rel = (rel_dir / fname).as_posix()

                try:
                    code = _read_source_text(f, content_cache)
                    files_processed += 1
                    bytes_processed += f.stat().st_size
                except Exception as e:
                    warnings.append({
                        "file": rel, "module": "dead_code",
                        "error": f"Cannot read file: {e}",
                    })
                    continue

                _process_dead_code_file(
                    code, rel, ext, patterns,
                    definitions, references, imports,
                )

    # ── Phase 3: flag unused definitions ────────────────────────────
    unused_funcs = []
    unused_classes = []
    unused_imports = []

    for name, defs in definitions.items():
        if name in _COMMON:
            continue
        ref_count = references.get(name, 0)
        # P1: definition lines match \b(name)\b — subtract for true usage count.
        # `def foo()` contributes 1 to the reference count for "foo"; a truly
        # unused function should have effective_refs == 0.
        effective_refs = max(0, ref_count - len(defs))
        if effective_refs <= 0:
            for file_path, line, kind in defs:
                is_public = not name.startswith('_')
                # Confidence: lower for public symbols (could be framework entry points)
                if effective_refs == 0 and not is_public:
                    confidence = 0.9
                elif effective_refs == 0 and is_public:
                    confidence = 0.5
                else:
                    confidence = 0.3

                reasons = []
                if effective_refs == 0:
                    reasons.append("No static references found from other files")
                else:
                    reasons.append(f"Only {effective_refs} static reference(s) found")
                if is_public and effective_refs == 0:
                    reasons.append("Public symbol — framework or external usage cannot be excluded")
                if kind in ("function", "method"):
                    reasons.append("Regex-based detection — decorator or dynamic references are invisible")

                entry = {
                    "name": name, "file": file_path, "line": line,
                    "kind": kind, "refs": effective_refs,
                    "classification": "possibly_unused",
                    "confidence": round(confidence, 2),
                    "reasons": reasons,
                    "fingerprint": _make_dc_fingerprint(name, file_path, kind, line),
                }
                if kind == "class":
                    unused_classes.append(entry)
                elif kind in ("function", "method"):
                    unused_funcs.append(entry)

    # ── Phase 3b: flag unused imports ───────────────────────────────
    for name, imp_list in imports.items():
        if name in _COMMON:
            continue
        ref_count = references.get(name, 0)
        # P1: import statement line matches \b(name)\b — subtract it.
        # `import os` contributes 1 to the reference count for "os".
        effective_refs = max(0, ref_count - len(imp_list))
        if effective_refs <= 0:
            for file_path, line, import_stmt in imp_list[:3]:
                unused_imports.append({
                    "name": name, "file": file_path, "line": line,
                    "kind": "import", "refs": effective_refs,
                    "import": import_stmt,
                    # P1.1: fingerprint for stable suppression/baseline
                    "fingerprint": _make_dc_fingerprint(name, file_path, "import", line),
                })

    return {
        "functions": sorted(unused_funcs, key=lambda x: x["refs"])[:50],
        "classes": sorted(unused_classes, key=lambda x: x["refs"])[:20],
        "imports": sorted(unused_imports, key=lambda x: x["refs"])[:20],
        "total": len(unused_funcs) + len(unused_classes) + len(unused_imports),
        "files_processed": files_processed,
        "bytes_processed": bytes_processed,
        "methodology": "regex_based_static_reference_counting",
        "methodology_note": (
            "Regex-based reference counting cannot detect framework callbacks, "
            "dependency injection, decorators, dynamic imports, or reflection. "
            "Findings indicate potentially unreferenced symbols, not proven dead code."
        ),
        "warnings": warnings,
    }
