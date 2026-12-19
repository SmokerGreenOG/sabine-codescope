"""
Code complexity metrics — cyclomatic complexity, lines of code, function length.

v2.2 — AST-based Python complexity, regex estimation for other languages with
explicit methodology labeling and proper warning collection.
v2.3 — Optional files parameter for central FileInventory integration.
v2.3 — Per-function/Method McCabe complexity (Python AST).
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from collections import defaultdict
from typing import TYPE_CHECKING

from .content_cache import read_text as _read_source_text

if TYPE_CHECKING:
    from sabine_codescope.inventory import SourceFile
    from sabine_codescope.context import ScanContext
    from sabine_codescope.content_cache import FileContentCache


# ── AST-based Python complexity (McCabe) ────────────────────────────

def _python_cyclomatic(code: str) -> int:
    """Compute true McCabe cyclomatic complexity using Python AST."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return -1

    class McCabeVisitor(ast.NodeVisitor):
        def __init__(self):
            self.complexity = 1
        def visit_If(self, node):        self.complexity += 1; self.generic_visit(node)
        def visit_While(self, node):     self.complexity += 1; self.generic_visit(node)
        def visit_For(self, node):       self.complexity += 1; self.generic_visit(node)
        def visit_ExceptHandler(self, n): self.complexity += 1; self.generic_visit(n)
        def visit_With(self, node):       self.complexity += len(node.items); self.generic_visit(node)
        def visit_BoolOp(self, node):
            self.complexity += len(node.values) - 1
            self.generic_visit(node)
        def visit_IfExp(self, node):     self.complexity += 1; self.generic_visit(node)
        def visit_Assert(self, node):    self.complexity += 1; self.generic_visit(node)
        def visit_Raise(self, node):     self.complexity += 1; self.generic_visit(node)

    v = McCabeVisitor()
    v.visit(tree)
    return v.complexity


# ── Per-function/method McCabe complexity (Python AST) ──────────────


def _per_function_complexity(code: str, file_path: str = "") -> list[dict]:
    """Return per-callable McCabe complexity for Python source.

    Each result: {"name": str, "line": int, "complexity": int, "kind": str,
                  "grade": str, "args": int}

    Nested functions are NOT double-counted in parent complexity.
    The file-level total is the SUM of all callable complexities.

    Complexity formula (CodeScope Extended McCabe):
      Base = 1 (every function has at least one path)
      +1 for each: if, elif, while, for, except, with-item,
                   assert, raise, if-expression (x if C else y)
      +1 for each additional BoolOp operand beyond the first
        (e.g., 'a and b and c' adds 2)
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []

    results: list[dict] = []

    class FuncCollector(ast.NodeVisitor):
        def __init__(self):
            self._class_stack: list[str] = []
            
        def _add_callable(self, node, kind):
            complexity = _compute_callable_complexity(node)
            grade = _complexity_grade(complexity)
            args = len(node.args.args) + len(node.args.posonlyargs)
            if node.args.vararg: args += 1
            if node.args.kwarg: args += 1
            args += len(node.args.kwonlyargs)
            # P1.3: Qualified name for methods + kind=method inside classes
            if self._class_stack:
                name = ".".join(self._class_stack) + "." + node.name
                kind = "method"
            else:
                name = node.name
            results.append({
                "name": name,
                "line": node.lineno,
                "complexity": complexity,
                "kind": kind,
                "grade": grade,
                "args": args,
                "fingerprint": _make_cx_fingerprint(name, file_path, node.lineno, complexity),
            })

        def visit_FunctionDef(self, node):
            self._add_callable(node, "function")
            # Visit non-function children only (no double-count)
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self.visit(stmt)  # recurse for nested functions/classes
                else:
                    self.generic_visit(stmt)

        def visit_AsyncFunctionDef(self, node):
            self._add_callable(node, "async_function")
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self.visit(stmt)
                else:
                    self.generic_visit(stmt)

        def visit_ClassDef(self, node):
            # P1.3: Track class for qualified names + kind=method
            self._class_stack.append(node.name)
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self.visit(stmt)
            self._class_stack.pop()

    FuncCollector().visit(tree)
    return results


def _compute_callable_complexity(func_node: ast.AST) -> int:
    """Compute McCabe complexity for a single function/method body.

    Visits the BODY statements of the function, not the function node itself.
    Skips nested FunctionDef/AsyncFunctionDef to avoid double-counting.
    """
    class ScopedMcCabe(ast.NodeVisitor):
        def __init__(self):
            self.complexity = 1  # base path

        def visit_If(self, node):
            self.complexity += 1
            self.generic_visit(node)

        def visit_While(self, node):
            self.complexity += 1
            self.generic_visit(node)

        def visit_For(self, node):
            self.complexity += 1
            self.generic_visit(node)

        def visit_ExceptHandler(self, node):
            self.complexity += 1
            self.generic_visit(node)

        def visit_With(self, node):
            self.complexity += len(node.items)
            self.generic_visit(node)

        def visit_BoolOp(self, node):
            self.complexity += len(node.values) - 1
            self.generic_visit(node)

        def visit_IfExp(self, node):
            self.complexity += 1
            self.generic_visit(node)

        def visit_Assert(self, node):
            self.complexity += 1
            self.generic_visit(node)

        def visit_Raise(self, node):
            self.complexity += 1
            self.generic_visit(node)

        # Skip nested callables — their complexity is counted separately
        def visit_FunctionDef(self, node):
            return

        def visit_AsyncFunctionDef(self, node):
            return

    v = ScopedMcCabe()
    # Visit each statement in the function body individually.
    # This avoids hitting visit_FunctionDef on the root node.
    for stmt in func_node.body:  # type: ignore[attr-defined]
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue  # nested function — counted separately by FuncCollector
        v.visit(stmt)
    return v.complexity


def _complexity_grade(cc: int) -> str:
    """Human-readable grade for cyclomatic complexity."""
    if cc <= 5:
        return "low"
    elif cc <= 10:
        return "moderate"
    elif cc <= 20:
        return "high"
    elif cc <= 50:
        return "very_high"
    else:
        return "extreme"


def _make_cx_fingerprint(name: str, file_path: str, line: int, complexity: int) -> str:
    """Create stable fingerprint for a complexity finding."""
    from sabine_codescope.fingerprint import complexity_fingerprint
    return complexity_fingerprint(name, file_path, line, complexity)


# ── Tree-sitter fallback helpers ────────────────────────────────────


def _try_ts_complexity(code: str, ext: str) -> int | None:
    """Try tree-sitter complexity. Returns None if unavailable/failed."""
    try:
        from sabine_codescope.parsers import ts_cyclomatic_complexity
        return ts_cyclomatic_complexity(code, ext)
    except Exception:
        return None


def _try_ts_per_func(code: str, ext: str) -> list[dict]:
    """Try tree-sitter per-function complexity."""
    try:
        from sabine_codescope.parsers import ts_per_function_complexity
        return ts_per_function_complexity(code, ext)
    except Exception:
        return []


# ── Regex-based complexity estimation (non-Python languages) ─────────

def _regex_complexity(code: str, ext: str) -> int:
    """Estimate complexity via branch keyword counting. Labeled 'estimated'."""
    branches = [
        r"\bif\b", r"\belif\b", r"\belse\b", r"\bfor\b", r"\bwhile\b",
        r"\bcase\b", r"\bcatch\b", r"\band\b", r"\bor\b",
        r"\?\s*[^:]+:", r"&&", r"\|\|",
    ]
    count = 1
    for pattern in branches:
        count += len(re.findall(pattern, code))
    return count


# ── LOC counting ────────────────────────────────────────────────────

def _loc_from_text(text: str, ext: str) -> dict:
    """Count lines of code, blanks, comments from already-read file text."""
    lines = text.split('\n')
    total = len(lines)
    blank = sum(1 for l in lines if not l.strip())

    comment = 0
    in_block = False
    for line in lines:
        stripped = line.strip()
        if ext in ('.py', '.sh', '.rb', '.yml', '.yaml'):
            if stripped.startswith('#'): comment += 1
        elif ext in ('.js', '.ts', '.tsx', '.java', '.kt', '.cpp', '.c', '.cs',
                     '.go', '.rs', '.swift', '.dart', '.php'):
            if in_block:
                comment += 1
                if '*/' in stripped: in_block = False
            elif stripped.startswith('//'): comment += 1
            elif stripped.startswith('/*'):
                comment += 1
                if '*/' not in stripped: in_block = True

    code = total - blank - comment
    return {"total": total, "code": code, "blank": blank, "comment": comment}


def _count_loc(filepath: Path) -> dict:
    """Count lines of code, blanks, comments."""
    try:
        text = filepath.read_text(encoding='utf-8', errors='ignore')
    except (OSError, UnicodeError, PermissionError):
        return {"total": 0, "code": 0, "blank": 0, "comment": 0}
    return _loc_from_text(text, filepath.suffix.lower())


# ── Main analysis ───────────────────────────────────────────────────

def analyze(project_root: str, files: 'list[SourceFile] | None' = None, context: 'ScanContext | None' = None, max_file_bytes: int = 500_000, *, content_cache: 'FileContentCache | None' = None) -> dict:
    """Analyze code complexity across the project.

    Args:
        project_root: Path to project root (used when files=None).
        files: Optional pre-collected file inventory. When provided,
               skips the internal filesystem walk.
        context: Optional ScanContext for cooperative cancellation/timeout.
        max_file_bytes: Skip individual files larger than this (for complexity analysis).
                        Should match ScanPolicy.max_file_bytes for consistency.

    Returns:
        Complexity analysis dict with file_results, totals, and methodology.
    """
    root = Path(project_root)
    file_results = []
    total_loc = 0
    total_code = 0
    total_blank = 0
    total_comment = 0
    total_bytes_read = 0
    warnings = []

    code_exts = {'.py', '.js', '.ts', '.tsx', '.java', '.kt', '.c', '.cpp',
                 '.go', '.rs', '.rb', '.php', '.swift', '.dart', '.cs'}

    # ── File source: either pre-collected inventory or walk ──────
    if files is not None:
        _analyze_from_inventory(
            files, root, file_results, code_exts, warnings,
            total_loc_ref := [0], total_code_ref := [0],
            total_blank_ref := [0], total_comment_ref := [0],
            total_bytes_ref := [0],
            context=context, max_file_bytes=max_file_bytes,
            content_cache=content_cache,
        )
        total_loc = total_loc_ref[0]
        total_code = total_code_ref[0]
        total_blank = total_blank_ref[0]
        total_comment = total_comment_ref[0]
        total_bytes_read = total_bytes_ref[0]
    else:
        total_bytes_ref = [0]
        _analyze_from_walk(
            root, file_results, code_exts, warnings,
            total_loc_ref := [0], total_code_ref := [0],
            total_blank_ref := [0], total_comment_ref := [0],
            context=context, max_file_bytes=max_file_bytes,
            total_bytes=total_bytes_ref,
            content_cache=content_cache,
        )
        total_loc = total_loc_ref[0]
        total_code = total_code_ref[0]
        total_blank = total_blank_ref[0]
        total_comment = total_comment_ref[0]
        total_bytes_read = total_bytes_ref[0]

    file_results.sort(key=lambda x: -(x["complexity"] or 0))
    complex_files = [f for f in file_results if (f["complexity"] or 0) > 20][:15]

    valid = [f for f in file_results if f["complexity"] is not None]
    avg_complexity = round(
        sum(f["complexity"] for f in valid) / max(len(valid), 1), 1
    )
    comment_ratio = round(total_comment / max(total_loc, 1), 2)

    # Collect complex callables across all Python files
    all_callables = []
    for fr in file_results:
        for c in fr.get("callables", []):
            fp = _make_cx_fingerprint(c["name"], fr["file"], c["line"], c["complexity"])
            all_callables.append({**c, "file": fr["file"], "fingerprint": fp})
    all_callables.sort(key=lambda x: -x["complexity"])
    complex_callables = [c for c in all_callables if c["complexity"] > 10][:30]

    return {
        "files_analyzed": len(file_results),
        "total_loc": total_loc,
        "code_lines": total_code,
        "blank_lines": total_blank,
        "comment_lines": total_comment,
        "comment_ratio": comment_ratio,
        "avg_complexity": avg_complexity,
        "complex_files": complex_files[:10],
        "complex_callables": complex_callables,
        "files_processed": len(file_results),
        "bytes_processed": total_bytes_read,
        "largest_files": sorted(file_results, key=lambda x: -(x["loc"] or 0))[:5],
        "methodology": {
            "python": "ast_mccabe",
            "python_per_callable": "scoped_mccabe_per_function_method",
            "javascript_typescript": "tree_sitter_or_regex_estimated",
            "other_languages": "regex_branch_estimation",
            "formula": (
                "CodeScope Extended McCabe: base=1, +1 per if/elif/while/for/"
                "except/with-item/assert/raise/if-expr, +n-1 per BoolOp with n operands. "
                "Nested functions have their own complexity counted separately."
            ),
            "note": "Only Python complexity uses AST-based McCabe. All other "
                    "languages use heuristic regex branch counting (estimated).",
        },
        "warnings": warnings,
    }


def _assign_cx_fingerprints(callables: list[dict], rel: str) -> None:
    for c in callables:
        c["fingerprint"] = _make_cx_fingerprint(
            c["name"], rel, c["line"], c["complexity"])


def _evaluate_code(code: str, ext: str, rel: str) -> tuple[dict, dict]:
    """Analyze one file from text already read (single read, single decode)."""
    loc = _loc_from_text(code, ext)
    per_func: list[dict] = []
    if ext == '.py':
        complexity_val = _python_cyclomatic(code)
        method = "ast" if complexity_val >= 0 else "ast_parse_error"
        if complexity_val < 0:
            complexity_val = _regex_complexity(code, ext)
        per_func = _per_function_complexity(code, rel)
        _assign_cx_fingerprints(per_func, rel)
    elif ext in ('.js', '.mjs', '.cjs', '.ts', '.tsx'):
        # Try tree-sitter first, fall back to regex
        ts_cc = _try_ts_complexity(code, ext)
        if ts_cc is not None:
            complexity_val = ts_cc
            method = "tree_sitter"
            per_func = _try_ts_per_func(code, ext)
            _assign_cx_fingerprints(per_func, rel)
        else:
            complexity_val = _regex_complexity(code, ext)
            method = "regex_estimated"
            per_func = []
    else:
        complexity_val = _regex_complexity(code, ext)
        method = "regex_estimated"
        per_func = []

    entry = {
        "file": rel,
        "loc": loc["code"],
        "total": loc["total"],
        "complexity": complexity_val,
        "comment_ratio": round(loc["comment"] / max(loc["total"], 1), 2),
        "method": method,
        "callables": per_func,
        "callable_count": len(per_func),
        "max_callable_complexity": max((c["complexity"] for c in per_func), default=0),
    }
    return loc, entry


def _accumulate_loc(loc: dict, total_loc: list[int], total_code: list[int],
                    total_blank: list[int], total_comment: list[int]) -> None:
    total_loc[0] += loc["total"]
    total_code[0] += loc["code"]
    total_blank[0] += loc["blank"]
    total_comment[0] += loc["comment"]


def _skip_parts(rel_parts: tuple[str, ...], skip_dirs: set[str]) -> bool:
    if any(p.startswith('.') for p in rel_parts):
        return True
    return any(s in skip_dirs for s in rel_parts)


def _analyze_from_inventory(
    files: 'list[SourceFile]',
    root: Path,
    file_results: list,
    code_exts: set,
    warnings: list,
    total_loc: list[int],
    total_code: list[int],
    total_blank: list[int],
    total_comment: list[int],
    total_bytes: list[int],
    context: 'ScanContext | None' = None,
    max_file_bytes: int = 500_000,
    content_cache: 'FileContentCache | None' = None,
) -> None:
    """Analyze complexity from a pre-collected FileInventory."""
    skip_dirs = {'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv',
                 '.venv', 'target', '.gradle', '.idea', 'vendor'}

    for idx, sf in enumerate(files):
        # Cooperative checkpoint every 10 files
        if context and idx % 10 == 0:
            context.checkpoint()
        if sf.ext not in code_exts:
            continue
        if _skip_parts(Path(sf.relative).parts, skip_dirs):
            continue

        f_path = sf.path
        rel = sf.relative

        if sf.size_bytes > max_file_bytes:
            file_results.append({
                "file": rel, "loc": 0, "total": 0, "complexity": None,
                "comment_ratio": 0, "method": "skipped",
                "skip_reason": f"file too large (>{max_file_bytes}B)",
            })
            continue

        try:
            code = _read_source_text(f_path, content_cache)
            total_bytes[0] += sf.size_bytes
        except Exception as e:
            warnings.append({
                "file": rel, "module": "complexity",
                "error": f"Cannot read file: {e}",
            })
            file_results.append({
                "file": rel, "loc": 0, "total": 0, "complexity": None,
                "comment_ratio": 0, "method": "skipped",
                "skip_reason": "unreadable",
            })
            continue

        loc, entry = _evaluate_code(code, sf.ext, rel)
        _accumulate_loc(loc, total_loc, total_code, total_blank, total_comment)
        file_results.append(entry)


def _analyze_from_walk(
    root: Path,
    file_results: list,
    code_exts: set,
    warnings: list,
    total_loc: list[int],
    total_code: list[int],
    total_blank: list[int],
    total_comment: list[int],
    context: 'ScanContext | None' = None,
    max_file_bytes: int = 500_000,
    total_bytes: list[int] | None = None,
    content_cache: 'FileContentCache | None' = None,
) -> None:
    """Walk-based complexity analysis (backward compat for files=None)."""
    import os
    skip_dirs = {'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv',
                 '.venv', 'target', '.gradle', '.idea', 'vendor'}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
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
            if ext not in code_exts:
                continue
            if context:
                context.checkpoint()
            rel = f.relative_to(root).as_posix()

            try:
                st = f.stat()
            except OSError:
                warnings.append({
                    "file": rel, "module": "complexity",
                    "error": "Cannot stat file",
                })
                continue
            if st.st_size > max_file_bytes:
                file_results.append({
                    "file": rel, "loc": 0, "total": 0, "complexity": None,
                    "comment_ratio": 0, "method": "skipped",
                    "skip_reason": f"file too large (>{max_file_bytes})",
                })
                continue

            try:
                code = _read_source_text(f, content_cache)
            except Exception as e:
                warnings.append({
                    "file": rel, "module": "complexity",
                    "error": f"Cannot read file: {e}",
                })
                file_results.append({
                    "file": rel, "loc": 0, "total": 0, "complexity": None,
                    "comment_ratio": 0, "method": "skipped",
                    "skip_reason": "unreadable",
                })
                continue

            loc, entry = _evaluate_code(code, ext, rel)
            _accumulate_loc(loc, total_loc, total_code, total_blank, total_comment)
            if total_bytes is not None:
                total_bytes[0] += st.st_size
            file_results.append(entry)
