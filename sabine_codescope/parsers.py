"""
Tree-sitter language parsers — optional JS/TS/Python AST parsing.

Tree-sitter (`tree-sitter`, `tree-sitter-python`, `tree-sitter-javascript`,
`tree-sitter-typescript`) is an optional extra dependency. Parsing falls back
to regex when tree-sitter is absent or incompatible.

Version compatibility: modern tree-sitter (>=0.25) returns a PyCapsule from
``language()`` and requires ``tree_sitter.Language(capsule)``; older releases
return a Language object directly. Both are normalized here, and parser
construction tries the constructor argument first.
To enable: `pip install tree-sitter tree-sitter-python tree-sitter-javascript tree-sitter-typescript`

Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

from typing import Any


# ── Lazy-loaded tree-sitter state ───────────────────────────────────

_TS_AVAILABLE = False
_TS_LANGUAGES: dict[str, Any] = {}


def _wrap_language(raw: Any) -> Any:
    """Normalize a language pointer/capsule/Language across tree-sitter versions."""
    try:
        import tree_sitter
        language_cls = getattr(tree_sitter, "Language", None)
        if language_cls is None:
            return raw
        try:
            return language_cls(raw)
        except Exception:
            return raw
    except ImportError:
        return raw


def _build_parser(lang: Any):
    """Create a Parser for a language across old and new tree-sitter releases."""
    import tree_sitter
    try:
        return tree_sitter.Parser(lang)
    except Exception:
        parser = tree_sitter.Parser()
        if hasattr(parser, "set_language"):
            try:
                parser.set_language(lang)
                return parser
            except Exception:
                pass
        parser.language = lang
        return parser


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
            ".py": _wrap_language(tspy.language()),
            ".js": _wrap_language(tsjs.language()),
            ".mjs": _wrap_language(tsjs.language()),
            ".cjs": _wrap_language(tsjs.language()),
            ".ts": _wrap_language(tsts.language_typescript()),
            ".tsx": _wrap_language(tsts.language_tsx()),
        }
        _TS_AVAILABLE = True
    except Exception:
        _TS_AVAILABLE = False


def is_available() -> bool:
    """Check if tree-sitter is installed and usable."""
    _init_tree_sitter()
    return _TS_AVAILABLE


def _parse_tree(code: str, ext: str):
    """Parse source text into a tree-sitter tree, or None when unavailable."""
    _init_tree_sitter()
    if not _TS_AVAILABLE:
        return None

    lang = _TS_LANGUAGES.get(ext)
    if lang is None:
        return None

    try:
        parser = _build_parser(lang)
        return parser.parse(code.encode("utf-8"))
    except Exception:
        return None


# ── Complexity analysis ─────────────────────────────────────────────


def ts_cyclomatic_complexity(code: str, ext: str) -> int | None:
    """Compute McCabe-like cyclomatic complexity using tree-sitter.

    Returns None if tree-sitter is unavailable or parsing fails.
    """
    tree = _parse_tree(code, ext)
    if tree is None:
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
    tree = _parse_tree(code, ext)
    if tree is None:
        return []

    results: list[dict] = []

    # Function definition node types per language
    if ext == ".py":
        func_types: set[str] = {"function_definition"}
    elif ext in (".ts", ".tsx"):
        func_types = {"function_declaration", "function_expression",
                      "arrow_function", "method_definition", "method_signature"}
    else:
        func_types = {"function_declaration", "function_expression",
                      "arrow_function", "method_definition"}

    def _visit(node) -> None:
        if node.type in func_types:
            name_node = node.child_by_field_name("name")
            name = name_node.text.decode("utf-8") if name_node else "<anonymous>"
            line = node.start_point[0] + 1

            # Compute complexity for this function's subtree
            cc = _compute_node_complexity(node)
            grade = _grade(cc)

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


def _grade(cc: int) -> str:
    if cc <= 5:
        return "low"
    if cc <= 10:
        return "moderate"
    if cc <= 20:
        return "high"
    if cc <= 50:
        return "very_high"
    return "extreme"


def _compute_node_complexity(node) -> int:
    """Compute cyclomatic complexity for a subtree."""
    branch_types = {
        "if_statement", "for_statement", "while_statement",
        "switch_case", "catch_clause", "ternary_expression",
        "do_statement",
    }

    cc = 1

    def _count(n) -> None:
        nonlocal cc
        if n.type in branch_types:
            cc += 1
        if n.type == "binary_expression":
            op = n.child_by_field_name("operator")
            if op and op.type in ("&&", "||"):
                cc += 1
        for child in n.children:
            _count(child)

    _count(node)
    return cc


# ── Dead-code: definition extraction ────────────────────────────────


def ts_extract_definitions(code: str, ext: str) -> dict[str, list[dict]]:
    """Extract function/class definitions using tree-sitter.

    Returns: {"functions": [...], "classes": [...]}
    Each: {"name": str, "line": int}
    """
    tree = _parse_tree(code, ext)
    if tree is None:
        return {"functions": [], "classes": []}

    funcs = []
    classes = []

    if ext == ".py":
        func_types = {"function_definition"}
        class_types = {"class_definition"}
    else:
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
