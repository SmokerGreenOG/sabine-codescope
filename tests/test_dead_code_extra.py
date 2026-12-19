"""Dead-code detector tests — languages, reference counting and modes."""
from collections import defaultdict
import pathlib
import tempfile

import pytest

from sabine_codescope import dead_code
from sabine_codescope.context import ScanCancelledError, ScanContext
from sabine_codescope.inventory import SourceFile


def _project(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_dead_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def _sf(root: pathlib.Path, name: str, content: str | None = None):
    p = root / name
    if content is not None:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return SourceFile(path=p, relative=name, ext=p.suffix.lower(),
                      language="test", size_bytes=p.stat().st_size if p.exists() else 1)


def test_language_detection_and_fingerprint():
    assert dead_code._detect_lang(".py") == "python"
    assert dead_code._detect_lang(".mjs") == "javascript"
    assert dead_code._detect_lang(".tsx") == "typescript"
    assert dead_code._detect_lang(".h") == "cpp"
    assert dead_code._detect_lang(".phtml") == "php"
    assert dead_code._detect_lang(".xyz") == ""
    assert len(dead_code._make_dc_fingerprint("f", "a.py", "function", 1)) == 16


def test_strip_strings_and_comments_python_and_js():
    py = 'x = "os"\ny = \'sys\'  # import re\n"""doc os"""\nz = 1\n'
    out = dead_code._strip_strings_and_comments(py, ".py")
    assert "os" not in out and "sys" not in out and "import re" not in out
    assert "doc os" not in out
    assert "z = 1" in out
    # A line that starts with # is kept as-is (comment line stays, harmless).
    assert "# full line" in dead_code._strip_strings_and_comments("# full line\n", ".py")

    js = "const a = \"foo\"; // bar\nconst b = `baz`;\n/* block\ncomment */\nconst c = 'qux';\n"
    out_js = dead_code._strip_strings_and_comments(js, ".js")
    assert "foo" not in out_js and "bar" not in out_js and "baz" not in out_js
    assert "block" not in out_js and "qux" not in out_js
    assert "const c" in out_js


def test_line_helpers():
    code = "a\nbb\nccc"
    idx = dead_code._line_index(code)
    assert idx == [1, 4]
    assert dead_code._line_at(idx, 0) == 1
    assert dead_code._line_at(idx, 2) == 2
    assert dead_code._line_at(idx, 5) == 3
    assert dead_code._split_import_items("a, b as c, \\\n d") == ["a", "b as c", "d"]


def test_process_file_collects_defs_and_imports():
    code = (
        "from __future__ import annotations\n"
        "from lib import (alpha,\n    beta as b2)\n"
        "from other import gamma, delta as d\n"
        "import os.path\n"
        "import sys, json as j\n"
        "import a\n"
        "from mod import x, x\n"
        "class Widget:\n"
        "    def _secret(self):\n"
        "        pass\n"
        "def public_fn():\n"
        "    return 'unused_string'\n"
        "def f(a):\n"
        "    x = 1\n"
    )
    defs, refs, imports = defaultdict(list), defaultdict(int), defaultdict(list)
    dead_code._process_dead_code_file(
        code, "m.py", ".py", dead_code._PATTERNS[".py"], defs, refs, imports)
    assert "widget" in defs and defs["widget"][0][2] == "class"
    assert "public_fn" in defs and "f" not in defs  # single-char ignored
    assert "_secret" in defs and defs["_secret"][0][2] == "function"
    # __future__ skipped, aliases use bound name, single-char / dotted bound names
    assert "annotations" not in imports
    assert "alpha" in imports and "b2" in imports
    assert "gamma" in imports
    assert "os" in imports and imports["os"][0][2] == "import os.path"
    assert "sys" in imports and "j" not in imports  # single-char alias skipped
    assert "a" not in imports  # len(name) <= 1 skipped
    assert len(imports["x"]) == 0  # single-char imported name skipped
    assert imports["alpha"][0][1] == 2  # line number of multi-line import
    assert "unused_string" not in refs  # stripped string literal


@pytest.mark.parametrize("ext,code,expected_defs", [
    (".js", "function jsFn() {}\nconst arrow = () => 1;\nclass JsClass {}", {"jsfn", "arrow", "jsclass"}),
    (".ts", "function tsFn() {}\nlet lam = () => 1;\nclass TsClass {}", {"tsfn", "lam", "tsclass"}),
    (".tsx", "function tsxFn() {}\nclass TsxClass {}", {"tsxfn", "tsxclass"}),
    (".java", "public class Demo { public void doThing() { } }", {"demo", "dothing"}),
    (".kt", "fun calc(x: Int) { }\nclass Thing", {"calc", "thing"}),
    (".kts", "fun build(x: Int) { }\nclass Script", {"build", "script"}),
    (".go", "func (s *Srv) Serve() {}\ntype Thing struct{}", {"serve", "thing"}),
    (".rs", "pub fn helper() {}\nstruct Holder;", {"helper", "holder"}),
    (".php", "function helper() {}\nclass Foo {}", {"helper", "foo"}),
    (".cs", "public class Foo { public void DoIt() { } }", {"foo", "doit"}),
    (".cpp", "void calc() {}\nclass Bar {}", {"calc", "bar"}),
    (".c", "int do_work() { return 1; }", {"do_work"}),
])
def test_patterns_cover_all_supported_languages(ext, code, expected_defs):
    defs, refs, imports = defaultdict(list), defaultdict(int), defaultdict(list)
    dead_code._process_dead_code_file(code, "m" + ext, ext, dead_code._PATTERNS[ext],
                                      defs, refs, imports)
    assert expected_defs <= set(defs)


def test_find_unused_python_end_to_end():
    root = _project({
        "lib.py": (
            "def used_by_other():\n    return 1\n"
            "def public_unused():\n    return 2\n"
            "def _private_unused():\n    return 3\n"
            "def main():\n    pass\n"
            "class UnusedClass:\n    pass\n"
            "class UsedClass:\n    pass\n"
            "from os import path\n"
            "import sys\n"
            "import json\n"
            "def uses():\n"
            "    print(json.dumps({}))\n"
        ),
        "app.py": (
            "from lib import used_by_other, UsedClass\n"
            "used_by_other()\n"
            "u = UsedClass()\n"
        ),
    })
    r = dead_code.find_unused(str(root))
    funcs = {f["name"]: f for f in r["functions"]}
    assert "used_by_other" not in funcs
    assert funcs["public_unused"]["confidence"] == 0.5
    assert any("Public symbol" in why for why in funcs["public_unused"]["reasons"])
    assert funcs["_private_unused"]["confidence"] == 0.9
    assert any("Regex-based" in why for why in funcs["_private_unused"]["reasons"])
    assert all("fingerprint" in f and f["classification"] == "possibly_unused"
               for f in r["functions"])
    assert "main" not in funcs  # common name skipped
    classes = {c["name"]: c for c in r["classes"]}
    assert "unusedclass" in classes and "usedclass" not in classes
    imports = {i["name"]: i for i in r["imports"]}
    assert "sys" in imports and "json" not in imports
    assert imports["sys"]["import"] == "import sys"
    assert r["total"] == len(r["functions"]) + len(r["classes"]) + len(r["imports"])
    assert r["files_processed"] == 2
    assert r["bytes_processed"] > 0
    assert r["methodology"] == "regex_based_static_reference_counting"
    assert "cannot detect" in r["methodology_note"]
    assert r["warnings"] == []


def test_aliased_imports_and_string_refs_do_not_hide_dead_code():
    root = _project({
        "a.py": (
            "from lib import alpha as al, beta\n"
            "import os.path\n"
            "print('al beta os')\n"
        ),
    })
    r = dead_code.find_unused(str(root))
    names = {i["name"] for i in r["imports"]}
    assert {"al", "beta", "os"} <= names


def test_find_unused_files_mode_filters_and_warnings():
    root = _project({
        "ok.py": "def lonely():\n    pass\n",
        "skip.py": "def skipped():\n    pass\n",
        "node_modules/x.py": "def shown():\n    pass\n",
        ".hidden.py": "def hidden():\n    pass\n",
        "notes.md": "def md():\n    pass\n",
    })
    missing = root / "gone.py"
    files = [
        _sf(root, "ok.py"),
        _sf(root, "skip.py"),
        _sf(root, "node_modules/x.py"),
        _sf(root, ".hidden.py"),
        _sf(root, "notes.md"),
        SourceFile(path=missing, relative="skip/gone.py", ext=".py",
                   language="python", size_bytes=3),
    ]
    r = dead_code.find_unused(str(root), files=files)
    assert r["files_processed"] == 2  # ok.py + skip.py
    names = {f["name"] for f in r["functions"]}
    assert "lonely" in names and "skipped" in names
    assert "shown" not in names and "hidden" not in names
    assert len(r["warnings"]) == 1 and r["warnings"][0]["module"] == "dead_code"


def test_find_unused_files_mode_context_checkpoint():
    root = _project({"a.py": "x = 1\n"})
    ctx = ScanContext(request_id="dead")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        dead_code.find_unused(str(root), files=[_sf(root, "a.py")], context=ctx)


def test_find_unused_walk_mode():
    root = _project({
        "pkg/a.py": "def unreferenced():\n    pass\n",
        ".hidden/b.py": "def nope():\n    pass\n",
        ".dot.py": "def nope2():\n    pass\n",
        "node_modules/c.py": "def nope3():\n    pass\n",
        "binary.dat": "def nope4():\n    pass\n",
    })
    r = dead_code.find_unused(str(root))
    assert r["files_processed"] == 1
    names = {f["name"] for f in r["functions"]}
    assert names == {"unreferenced"}


def test_import_cap_and_limits():
    files = {f"m{i}.py": "import unused_pkg\n" for i in range(5)}
    files.update({f"f{i}.py": f"def unused_func_{i}():\n    pass\n" for i in range(3)})
    root = _project(files)
    r = dead_code.find_unused(str(root))
    imports_unused = [i for i in r["imports"] if i["name"] == "unused_pkg"]
    # Effective refs 0, but only the first 3 import sites are reported.
    assert len(imports_unused) == 3
    assert r["total"] == len(r["functions"]) + len(r["classes"]) + len(r["imports"])
