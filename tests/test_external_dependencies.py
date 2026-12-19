"""External optional-dependency tests.

The full CI job sets CODEScope_REQUIRE_OPTIONAL_DEPS=1 after installing
``.[dev,parsers]``. In that mode a missing tree-sitter installation must fail
the suite instead of silently skipping the parser tests.
"""
import importlib.metadata as metadata
import os

from sabine_codescope import parsers

REQUIRED_PACKAGES = (
    "tree-sitter",
    "tree-sitter-python",
    "tree-sitter-javascript",
    "tree-sitter-typescript",
)
REQUIRE_OPTIONAL = os.environ.get("CODEScope_REQUIRE_OPTIONAL_DEPS") == "1"


def test_optional_tree_sitter_installed_when_required():
    available = parsers.is_available()
    if REQUIRE_OPTIONAL:
        assert available is True, (
            "CODEScope_REQUIRE_OPTIONAL_DEPS=1 but tree-sitter is not usable"
        )
        for name in REQUIRED_PACKAGES:
            assert metadata.version(name)
    else:
        assert isinstance(available, bool)


def test_optional_tree_sitter_parse_paths_when_available():
    if not parsers.is_available():
        return
    py = "def f(x):\n    if x and x > 1:\n        return 1\n    return 0\n"
    js = "function f(x) { if (x && x > 1) { return 1; } return 0; }\n"
    ts = "function f(x: number): number { if (x && x > 1) { return 1; } return 0; }\n"
    for code, ext in ((py, ".py"), (js, ".js"), (ts, ".ts")):
        cc = parsers.ts_cyclomatic_complexity(code, ext)
        assert cc is not None and cc >= 2
        assert parsers.ts_extract_definitions(code, ext)["functions"]
