"""
Tree-sitter language parsers — optional JS/TS/Python AST parsing.

**OPTIONAL MODULE — 0% test coverage by design.**
Tree-sitter (`tree-sitter`, `tree-sitter-python`, `tree-sitter-javascript`,
`tree-sitter-typescript`) is an optional extra dependency not included in
the base install. Parsing falls back to regex when tree-sitter is absent.

This module is NOT covered by the test suite because:
1. Tree-sitter packages are not part of the mandatory dependency chain.
2. Installing them requires platform-specific native compilation.
3. All public functions gracefully return None/[] when unavailable.

To enable: `pip install tree-sitter tree-sitter-python tree-sitter-javascript tree-sitter-typescript`

Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

from typing import Any


# ── Lazy-loaded tree-sitter state ───────────────────────────────────

_TS_AVAILABLE = False
_TS_LANGUAGES: dict[str, Any] = {}


def _init_tree_sitter() -> None:
    """Lazy-initialize tree-sitter. Called once on first use."""
    global _TS_AVAILABLE, _TS_LANGUAGES
    if _TS_LANGUAGES:  # already initialized
        return

    try:
        import tree_sitter_python as tspy
        import tree_sitter_javascript as tsjs
        import tree_sitter_typescript as tsts

        _TS_LANGUAGES = {
            ".py": tspy.language(),
            ".js": tsjs.language(),
            ".mjs": tsjs.language(),
            ".cjs": tsjs.language(),
            ".ts": tsts.language_typescript(),
            ".tsx": tsts.language_tsx(),
        }
        _TS_AVAILABLE = True
    except ImportError:
        _TS_AVAILABLE = False


def is_available() -> bool:
    """Check if tree-sitter is installed and usable."""
    _init_tree_sitter()
    return _TS_AVAILABLE


# ── Complexity analysis ─────────────────────────────────────────────


def ts_cyclomatic_complexity(code: str, ext: str) -> int | None:
    """Compute McCabe-like cyclomatic complexity using tree-sitter.

    Returns None if tree-sitter is unavailable or parsing fails.
    """
    _init_tree_sitter()
    if not _TS_AVAILABLE:
        return None

    lang = _TS_LANGUAGES.get(ext)
    if lang is None:
        return None

    try:
        import tree_sitter
        parser = tree_sitter.Parser(lang)
        tree = parser.parse(code.encode("utf-8"))
    except Exception:
        return None

    # Branch-counting node types (language-agnostic)
    # P1.3: binary_expression removed — arithmetic is NOT a branch.
    # Only && and || operators count (handled separately below).
    branch_types = {
        "if_statement", "else_clause", "for_statement", "while_statement",
        "switch_case", "catch_clause", "ternary_expression",
        "do_statement", "try_statement",
    }

    complexity = 1  # base path

    def _count_branches(node) -> None:
        nonlocal complexity
        if node.type in branch_types:
            complexity += 1
        # P1.3: Count logical AND/OR separately, not arithmetic
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            if op and op.type in ("&&", "||"):
                complexity += 1
        for child in node.children:
            _count_branches(child)

    _count_branches(tree.root_node)
    return complexity


def ts_per_function_complexity(code: str, ext: str) -> list[dict]:
    """Return per-function complexity using tree-sitter.

    Returns list of {name, line, complexity, kind, grade} dicts.
    Empty list if tree-sitter unavailable.
    """
    _init_tree_sitter()
    if not _TS_AVAILABLE:
        return []

    lang = _TS_LANGUAGES.get(ext)
    if lang is None:
        return []

    try:
        import tree_sitter
        parser = tree_sitter.Parser(lang)
        tree = parser.parse(code.encode("utf-8"))
    except Exception:
        return []

    results: list[dict] = []

    # Function definition node types per language
    func_types_js = {"function_declaration", "function_expression",
                     "arrow_function", "method_definition"}
    func_types_ts = func_types_js | {"method_signature"}

    func_types: set[str]
    if ext in (".ts", ".tsx"):
        func_types = func_types_ts
    else:
        func_types = func_types_js

    def _visit(node) -> None:
        if node.type in func_types:
            name_node = node.child_by_field_name("name")
            name = name_node.text.decode("utf-8") if name_node else "<anonymous>"
            line = node.start_point[0] + 1

            # Compute complexity for this function's subtree
            cc = _compute_node_complexity(node)
            grade = "low" if cc <= 5 else "moderate" if cc <= 10 else \
                    "high" if cc <= 20 else "very_high" if cc <= 50 else "extreme"

            results.append({
                "name": name,
                "line": line,
                "complexity": cc,
                "kind": "function",
                "grade": grade,
                "args": 0,  # would need deeper traversal
            })

        for child in node.children:
            _visit(child)

    _visit(tree.root_node)
    return results


def _compute_node_complexity(node) -> int:
    """Compute cyclomatic complexity for a subtree."""
    branch_types = {
        "if_statement", "for_statement", "while_statement",
        "switch_case", "catch_clause", "ternary_expression",
        "do_statement",
    }

    cc = 1

    def _count(node) -> None:
        nonlocal cc
        if node.type in branch_types:
            cc += 1
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            if op and op.type in ("&&", "||"):
                cc += 1
        for child in node.children:
            _count(child)

    _count(node)
    return cc


# ── Dead-code: definition extraction ────────────────────────────────


def ts_extract_definitions(code: str, ext: str) -> dict[str, list[dict]]:
    """Extract function/class definitions using tree-sitter.

    Returns: {"functions": [...], "classes": [...]}
    Each: {"name": str, "line": int}
    """
    _init_tree_sitter()
    if not _TS_AVAILABLE:
        return {"functions": [], "classes": []}

    lang = _TS_LANGUAGES.get(ext)
    if lang is None:
        return {"functions": [], "classes": []}

    try:
        import tree_sitter
        parser = tree_sitter.Parser(lang)
        tree = parser.parse(code.encode("utf-8"))
    except Exception:
        return {"functions": [], "classes": []}

    funcs = []
    classes = []

    func_types = {"function_declaration", "function_expression",
                  "arrow_function", "method_definition"}
    if ext in (".ts", ".tsx"):
        func_types.add("method_signature")

    class_types = {"class_declaration", "class_expression"}

    def _visit(node) -> None:
        name_node = node.child_by_field_name("name")
        name = name_node.text.decode("utf-8") if name_node else None

        if node.type in func_types and name:
            funcs.append({"name": name, "line": node.start_point[0] + 1})
        elif node.type in class_types and name:
            classes.append({"name": name, "line": node.start_point[0] + 1})

        # Don't recurse into nested functions (they're separate definitions)
        if node.type not in func_types:
            for child in node.children:
                _visit(child)

    _visit(tree.root_node)
    return {"functions": funcs, "classes": classes}
