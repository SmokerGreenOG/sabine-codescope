"""Tree-sitter parser tests with optional-dependency fallbacks."""
import sys
import types

import pytest

from sabine_codescope import parsers


def test_grade_boundaries():
    assert parsers._grade(1) == "low"
    assert parsers._grade(5) == "low"
    assert parsers._grade(6) == "moderate"
    assert parsers._grade(10) == "moderate"
    assert parsers._grade(11) == "high"
    assert parsers._grade(20) == "high"
    assert parsers._grade(21) == "very_high"
    assert parsers._grade(50) == "very_high"
    assert parsers._grade(51) == "extreme"


def test_wrap_language_versions(monkeypatch):
    raw = object()
    # No Language class at all -> raw returned.
    monkeypatch.setitem(sys.modules, "tree_sitter", types.SimpleNamespace(Language=None))
    assert parsers._wrap_language(raw) is raw

    class Good:
        def __init__(self, value):
            self.value = value

    monkeypatch.setitem(sys.modules, "tree_sitter", types.SimpleNamespace(Language=Good))
    wrapped = parsers._wrap_language(raw)
    assert isinstance(wrapped, Good) and wrapped.value is raw

    class Bad:
        def __init__(self, value):
            raise TypeError("old API")

    monkeypatch.setitem(sys.modules, "tree_sitter", types.SimpleNamespace(Language=Bad))
    assert parsers._wrap_language(raw) is raw

    monkeypatch.setitem(sys.modules, "tree_sitter", None)
    assert parsers._wrap_language(raw) is raw


def test_build_parser_compat_paths(monkeypatch):
    lang = object()

    class NewParser:
        def __init__(self, language=None):
            if language is None:
                raise TypeError("needs language")
            self.language = language

    monkeypatch.setitem(sys.modules, "tree_sitter", types.SimpleNamespace(Parser=NewParser))
    assert parsers._build_parser(lang).language is lang

    class OldParser:
        def __init__(self):
            self.language = None
            self.set_called = False

        def set_language(self, language):
            self.set_called = True
            raise ValueError("bad capsule")

    monkeypatch.setitem(sys.modules, "tree_sitter", types.SimpleNamespace(Parser=OldParser))
    out = parsers._build_parser(lang)
    assert out.set_called and out.language is lang


def test_unavailable_paths(monkeypatch):
    monkeypatch.setattr(parsers, "_TS_AVAILABLE", False)
    monkeypatch.setattr(parsers, "_TS_LANGUAGES", {})
    monkeypatch.setattr(parsers, "_init_tree_sitter", lambda: None)
    assert parsers.is_available() is False
    assert parsers.ts_cyclomatic_complexity("def f():\n    pass\n", ".py") is None
    assert parsers.ts_per_function_complexity("function f() {}", ".js") == []
    assert parsers.ts_extract_definitions("function f() {}", ".js") == {
        "functions": [], "classes": []
    }
    assert parsers._parse_tree("x", ".py") is None


def test_unknown_extension_returns_none(monkeypatch):
    monkeypatch.setattr(parsers, "_TS_AVAILABLE", True)
    monkeypatch.setattr(parsers, "_TS_LANGUAGES", {".py": object()})
    assert parsers._parse_tree("x", ".rb") is None
    assert parsers.ts_cyclomatic_complexity("x", ".rb") is None


def test_parse_failure_returns_none(monkeypatch):
    class BrokenParser:
        def __init__(self, language):
            raise RuntimeError("boom")

    fake = types.SimpleNamespace(Parser=BrokenParser)
    monkeypatch.setitem(sys.modules, "tree_sitter", fake)
    monkeypatch.setattr(parsers, "_TS_AVAILABLE", True)
    monkeypatch.setattr(parsers, "_TS_LANGUAGES", {".py": object()})
    assert parsers._parse_tree("x", ".py") is None


@pytest.mark.skipif(not parsers.is_available(), reason="tree-sitter not installed")
def test_python_complexity_and_definitions():
    code = (
        "class Widget:\n"
        "    def method(self, a, b=1):\n"
        "        if a and b or a:\n"
        "            return a\n"
        "        return b\n"
        "def helper(x):\n"
        "    for i in x:\n"
        "        if i:\n"
        "            pass\n"
        "    return x\n"
        "value = 1 + 2\n"
    )
    cc = parsers.ts_cyclomatic_complexity(code, ".py")
    assert cc is not None and cc >= 4
    per = parsers.ts_per_function_complexity(code, ".py")
    names = [f["name"] for f in per]
    assert "method" in names and "helper" in names
    assert all(f["grade"] in ("low", "moderate", "high", "very_high", "extreme") for f in per)
    assert all(f["kind"] == "function" and f["args"] == 0 for f in per)

    defs = parsers.ts_extract_definitions(code, ".py")
    assert {d["name"] for d in defs["functions"]} >= {"method", "helper"}
    assert any(c["name"] == "Widget" for c in defs["classes"])
    assert all(isinstance(d["line"], int) and d["line"] >= 1 for d in defs["functions"])


@pytest.mark.skipif(not parsers.is_available(), reason="tree-sitter not installed")
def test_javascript_and_typescript_parsing():
    js = (
        "class Service {\n"
        "  run(a) { if (a && a.ok) { return 1; } return 0; }\n"
        "}\n"
        "function top(x) { return x ? 1 : 2; }\n"
        "const arrow = (y) => { return y; };\n"
    )
    cc = parsers.ts_cyclomatic_complexity(js, ".js")
    assert cc is not None and cc >= 4
    per = parsers.ts_per_function_complexity(js, ".js")
    names = {f["name"] for f in per}
    assert "run" in names and "top" in names
    assert "<anonymous>" in names
    defs = parsers.ts_extract_definitions(js, ".js")
    assert any(c["name"] == "Service" for c in defs["classes"])
    assert any(f["name"] == "top" for f in defs["functions"])

    ts = "interface I { m(): void; }\nfunction typed(a: number): number { return a; }\n"
    per_ts = parsers.ts_per_function_complexity(ts, ".ts")
    assert any(f["name"] == "typed" for f in per_ts)
    defs_ts = parsers.ts_extract_definitions(ts, ".ts")
    assert any(f["name"] == "typed" for f in defs_ts["functions"])


@pytest.mark.skipif(not parsers.is_available(), reason="tree-sitter not installed")
def test_parse_errors_do_not_crash():
    broken = "def broken(:\n    if\n"
    assert parsers.ts_cyclomatic_complexity(broken, ".py") is not None
    assert isinstance(parsers.ts_per_function_complexity(broken, ".py"), list)
    assert set(parsers.ts_extract_definitions(broken, ".py")) == {"functions", "classes"}
