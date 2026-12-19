"""Additional complexity analyzer tests — AST metrics, fallbacks, paths."""
import pathlib
import tempfile

import pytest

from sabine_codescope import complexity
from sabine_codescope.context import ScanCancelledError, ScanContext, ScanTimeoutError
from sabine_codescope.inventory import SourceFile


def _project(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_cx_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def _sf(root: pathlib.Path, name: str, content: str = "", size=None, ext=None):
    p = root / name
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return SourceFile(
        path=p, relative=name, ext=ext or p.suffix.lower(),
        language="test", size_bytes=size if size is not None else p.stat().st_size,
    )


def test_python_cyclomatic_counts_every_branch_type():
    code = (
        "def f(a, b):\n"
        "    if a and b or a:\n"       # if + BoolOp(3 operands -> +2), BoolOp(2 -> +1)
        "        pass\n"
        "    while a:\n"               # +1
        "        for i in b:\n"         # +1
        "            with open(a) as x, open(b) as y:\n"  # +2
        "                pass\n"
        "    try:\n"
        "        assert a\n"            # +1
        "    except ValueError:\n"      # +1
        "        raise\n"               # +1
        "    return 1 if a else 2\n"    # +1
    )
    expected = 1 + 1 + 2 + 1 + 1 + 1 + 2 + 1 + 1 + 1
    assert complexity._python_cyclomatic(code) == expected
    assert complexity._python_cyclomatic("def broken(:\n") == -1


def test_per_function_qualified_names_args_and_nesting():
    code = (
        "class Outer:\n"
        "    class Inner:\n"
        "        def deep(self, x):\n"
        "            return x\n"
        "    async def run(self, a, /, b, *args, c=1, **kwargs):\n"
        "        def nested(v):\n"
        "            if v:\n"
        "                return 1\n"
        "            return 0\n"
        "        return nested(a)\n"
        "def top(a, b, c):\n"
        "    if a or b or c:\n"
        "        return 1\n"
        "    return 2\n"
    )
    calls = {c["name"]: c for c in complexity._per_function_complexity(code, "m.py")}
    assert "Outer.Inner.deep" in calls
    assert calls["Outer.Inner.deep"]["kind"] == "method"
    run = calls["Outer.run"]
    assert run["kind"] == "method"
    assert run["args"] == 6  # self, a, b, *args, c, **kwargs
    assert run["complexity"] == 1  # nested function not double-counted
    nested = calls["Outer.nested"]
    assert nested["kind"] == "method"
    assert nested["complexity"] == 2
    assert calls["top"]["complexity"] == 4  # base 1 + if 1 + (a or b or c adds 2)
    assert all(len(c["fingerprint"]) == 16 for c in calls.values())
    assert complexity._per_function_complexity("def broken(:\n") == []


def test_complexity_grade_and_fingerprint():
    assert complexity._complexity_grade(1) == "low"
    assert complexity._complexity_grade(5) == "low"
    assert complexity._complexity_grade(6) == "moderate"
    assert complexity._complexity_grade(10) == "moderate"
    assert complexity._complexity_grade(11) == "high"
    assert complexity._complexity_grade(20) == "high"
    assert complexity._complexity_grade(21) == "very_high"
    assert complexity._complexity_grade(50) == "very_high"
    assert complexity._complexity_grade(51) == "extreme"
    a = complexity._make_cx_fingerprint("f", "a.py", 3, 7)
    b = complexity._make_cx_fingerprint("f", "a.py", 99, 7)
    assert a == b and len(a) == 16


def test_ts_wrapper_exception_fallbacks(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("no parser")

    import sabine_codescope.parsers as parsers
    monkeypatch.setattr(parsers, "ts_cyclomatic_complexity", boom)
    monkeypatch.setattr(parsers, "ts_per_function_complexity", boom)
    assert complexity._try_ts_complexity("x", ".js") is None
    assert complexity._try_ts_per_func("x", ".js") == []


def test_regex_complexity_and_loc_helpers():
    code = "if (a && b || c) { x ? y : z; } else { for (;;) { case 1: catch } }\n"
    assert complexity._regex_complexity(code, ".js") > 5

    py = "a = 1\n\n# comment\nb = 2\n"
    loc = complexity._loc_from_text(py, ".py")
    assert loc == {"total": 5, "code": 2, "blank": 2, "comment": 1}

    js = "// one\n/* two\nthree */\ncode();\n/* inline */ code2();\n"
    loc = complexity._loc_from_text(js, ".js")
    loc_js = loc
    assert loc_js["comment"] == 4
    assert loc_js["code"] == 1
    loc_unknown = complexity._loc_from_text(js, ".txt")
    assert loc_unknown["comment"] == 0
    assert loc_js["total"] == 6

    missing = complexity._count_loc(pathlib.Path(tempfile.gettempdir()) / "cs_no_such_file_xyz.py")
    assert missing == {"total": 0, "code": 0, "blank": 0, "comment": 0}


def test_evaluate_code_variants(monkeypatch):
    loc, entry = complexity._evaluate_code("def f(x):\n    if x:\n        return 1\n    return 0\n", ".py", "a.py")
    assert entry["method"] == "ast"
    assert entry["callable_count"] == 1
    assert entry["max_callable_complexity"] == 2
    assert entry["callables"][0]["fingerprint"]
    assert loc["code"] == 4

    loc, broken = complexity._evaluate_code("def broken(:\n    if\n", ".py", "bad.py")
    assert broken["method"] == "ast_parse_error"
    assert broken["complexity"] >= 1

    _, js = complexity._evaluate_code(
        "function f(a) { if (a) { return 1; } return 0; }\n", ".js", "a.js")
    assert js["method"] in ("tree_sitter", "regex_estimated")
    assert js["complexity"] >= 2

    monkeypatch.setattr(complexity, "_try_ts_complexity", lambda code, ext: None)
    _, js_fallback = complexity._evaluate_code(
        "function f(a) { if (a) { return 1; } return 0; }\n", ".js", "a.js")
    assert js_fallback["method"] == "regex_estimated"
    assert js_fallback["callables"] == []

    _, java = complexity._evaluate_code(
        "class A { void m() { if (x) { while (y) {} } } }\n", ".java", "A.java")
    assert java["method"] == "regex_estimated"


def test_analyze_inventory_paths_and_warnings():
    big_fn = "def heavy(x):\n" + "".join(
        f"    if x == {i}:\n        x += 1\n" for i in range(12)
    ) + "    return x\n"
    root = _project({
        "good.py": "def f(a):\n    if a:\n        return 1\n    return 0\n",
        "heavy.py": big_fn,
        "style.css": "body { color: red; }\n",
        ".hidden.py": "x = 1\n",
        "node_modules/pkg.js": "function a() {}\n",
        "huge.py": "def h():\n    pass\n",
    })
    files = [
        _sf(root, "good.py"),
        _sf(root, "heavy.py"),
        _sf(root, "style.css"),
        _sf(root, ".hidden.py"),
        _sf(root, "node_modules/pkg.js"),
        _sf(root, "huge.py", size=999_999),
        SourceFile(path=root / "missing.py", relative="missing.py",
                   ext=".py", language="python", size_bytes=10),
    ]
    ctx = ScanContext(request_id="cx")
    r = complexity.analyze(str(root), files=files, context=ctx)
    assert r["files_processed"] == 4  # good, heavy, huge(skipped), missing(unreadable)
    assert r["warnings"] and r["warnings"][0]["module"] == "complexity"
    assert r["complex_callables"], "12-branch function must be reported"
    assert r["complex_callables"][0]["name"] == "heavy"
    assert r["complex_callables"][0]["grade"] in ("high", "very_high")
    assert r["bytes_processed"] > 0
    assert r["methodology"]["python"] == "ast_mccabe"
    assert r["comment_ratio"] == 0.0


def test_analyze_walk_paths_and_context():
    big_fn = "def heavy(x):\n" + "".join(
        f"    if x == {i}:\n        x += 1\n" for i in range(25)
    ) + "    return x\n"
    root = _project({
        "a.py": "def f():\n    return 1\n",
        "dir/b.js": "function b(x) { if (x) { return 1; } return 0; }\n",
        ".hidden/x.py": "def hidden():\n    pass\n",
        ".dotfile.py": "def d():\n    pass\n",
        "notes.txt": "no code\n",
    })
    r = complexity.analyze(str(root))
    assert r["files_analyzed"] == 2
    assert r["avg_complexity"] > 0

    huge = _project({"h.py": "def f():\n    pass\n"})
    r2 = complexity.analyze(str(huge), max_file_bytes=5)
    assert r2["files_analyzed"] == 1
    assert r2["avg_complexity"] == 0.0  # only skipped entries -> None excluded

    complex_root = _project({"big.py": big_fn})
    r3 = complexity.analyze(str(complex_root))
    assert r3["complex_files"] and r3["complex_files"][0]["file"] == "big.py"
    assert r3["complex_callables"]

    ctx = ScanContext(request_id="walk")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        complexity.analyze(str(root), context=ctx)

    expired = ScanContext(request_id="walk-t", deadline=0.0)
    with pytest.raises(ScanTimeoutError):
        complexity.analyze(str(root), context=expired)


def test_inventory_checkpoint_cancel():
    root = _project({"a.py": "x = 1\n"})
    files = [_sf(root, f"f{i}.css", "body{}\n") for i in range(11)]
    ctx = ScanContext(request_id="cx-ck")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        complexity.analyze(str(root), files=files, context=ctx)


def test_skip_parts_and_accumulate():
    assert complexity._skip_parts((".git", "x.py"), {"node_modules"}) is True
    assert complexity._skip_parts(("src", "node_modules", "x.py"), {"node_modules"}) is True
    assert complexity._skip_parts(("src", "x.py"), {"node_modules"}) is False
    refs = [[0], [0], [0], [0]]
    complexity._accumulate_loc({"total": 5, "code": 3, "blank": 1, "comment": 1}, *refs)
    assert [r[0] for r in refs] == [5, 3, 1, 1]
