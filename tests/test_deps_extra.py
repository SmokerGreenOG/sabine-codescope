"""Dependency graph tests — resolution, languages, cycles and paths."""
import pathlib
import tempfile

import pytest

from sabine_codescope import deps
from sabine_codescope.context import ScanCancelledError, ScanContext
from sabine_codescope.inventory import SourceFile


def _project(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_deps_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def _sf(root: pathlib.Path, name: str, content: str | None = None, ext: str | None = None):
    p = root / name
    if content is not None:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return SourceFile(path=p, relative=name, ext=ext or p.suffix.lower(),
                      language="test", size_bytes=p.stat().st_size if p.exists() else 1)


def test_module_index_and_python_resolution():
    nodes = {"a.py", "pkg/__init__.py", "pkg/mod.py", "pkg/sub/deep.py", "__init__.py"}
    idx = deps._build_module_index(nodes)
    assert idx == {
        "a": "a.py",
        "pkg": "pkg/__init__.py",
        "pkg.mod": "pkg/mod.py",
        "pkg.sub.deep": "pkg/sub/deep.py",
        "__init__": "__init__.py",
    }
    assert deps._resolve_import_to_file("os", "a.py", ".py", idx) == ("os", "stdlib")
    assert deps._resolve_import_to_file("pkg.mod", "a.py", ".py", idx) == ("pkg/mod.py", "internal")
    assert deps._resolve_import_to_file("pkg", "a.py", ".py", idx) == ("pkg/__init__.py", "internal")
    assert deps._resolve_import_to_file("pkg.nope", "a.py", ".py", idx) == ("pkg/__init__.py", "internal")
    assert deps._resolve_import_to_file("requests", "a.py", ".py", idx) == ("requests", "external")
    # Relative imports: ./ and ../
    assert deps._resolve_import_to_file(".mod", "pkg/other.py", ".py", idx) == ("pkg/mod.py", "internal")
    assert deps._resolve_import_to_file(".deep", "pkg/sub/x.py", ".py", idx) == ("pkg/sub/deep.py", "internal")
    assert deps._resolve_import_to_file("..mod", "pkg/sub/deep.py", ".py", idx) == ("pkg/mod.py", "internal")
    assert deps._resolve_import_to_file("...beyond", "pkg/sub/deep.py", ".py", idx) == ("...beyond", "external")
    assert deps._resolve_import_to_file(".x", "pkg/__init__.py", ".py", idx) == (".x", "external")


def test_js_relative_resolution():
    nodes = {"src/util.ts", "src/lib/index.js", "src/nested/x.tsx", "shared.js", "src/a.mjs"}
    assert deps._resolve_js_relative("./util", "src/app.js", nodes) == "src/util.ts"
    assert deps._resolve_js_relative("./lib", "src/app.js", nodes) == "src/lib/index.js"
    assert deps._resolve_js_relative("../../shared", "src/nested/x.tsx", nodes) == "shared.js"
    assert deps._resolve_js_relative("../shared", "src/nested/x.tsx", nodes) is None
    assert deps._resolve_js_relative("./a", "src/app.js", nodes) == "src/a.mjs"
    assert deps._resolve_js_relative("./missing", "src/app.js", nodes) is None
    assert deps._resolve_js_relative("react", "src/app.js", nodes) is None
    assert deps._resolve_js_relative("../../shared", "top.js", nodes) == "shared.js"


def test_extract_raw_edges_per_language():
    edges = []
    deps._extract_raw_edges("import os\nfrom pkg import mod\nfrom .helper import thing\nfrom ..parent import x\n", "a.py", ".py", edges)
    assert ("a.py", "os", "import") in edges
    assert ("a.py", "pkg.mod", "submodule") in edges
    assert ("a.py", ".helper", "relative") in edges
    assert ("a.py", "..parent", "relative") in edges

    edges = []
    deps._extract_raw_edges(
        "import x from './b'\nimport React from 'react'\n"
        "import './side'\nimport 'fs'\nrequire('./c')\nrequire('lib')\n",
        "a.js", ".js", edges)
    targets = [e[1] for e in edges]
    assert "./b" in targets and "react" in targets and "./side" in targets
    assert "./c" in targets and "lib" in targets

    edges = []
    deps._extract_raw_edges('import "fmt"\nimport (\n  "os"\n  alias "net/http"\n)\n',
                            "main.go", ".go", edges)
    assert [e[1] for e in edges] == ["fmt", "os", "net/http"]

    edges = []
    deps._extract_raw_edges("use std::io;\nextern crate serde;\n", "lib.rs", ".rs", edges)
    assert ("lib.rs", "std::io", "use") in edges
    assert ("lib.rs", "serde", "extern") in edges

    edges = []
    deps._extract_raw_edges("using System.Text;\nusing static Foo;\n", "a.cs", ".cs", edges)
    assert ("a.cs", "System.Text", "using") in edges

    edges = []
    deps._extract_raw_edges("import java.util.List;\n", "A.java", ".java", edges)
    assert edges == [("A.java", "java.util.List", "import")]

    edges = []
    deps._extract_raw_edges("import kotlin.math.PI\n", "A.kt", ".kt", edges)
    assert edges == [("A.kt", "kotlin.math.PI", "import")]

    edges = []
    deps._extract_raw_edges("#import os\n// import sys\nimport json\n", "x.py", ".py", edges)
    assert [e[1] for e in edges] == ["json"]

    edges = []
    deps._extract_raw_edges("import os\n", "a.py", ".zz", edges)
    assert edges == []


def test_build_graph_python_and_js():
    root = _project({
        "pkg/__init__.py": "",
        "pkg/mod.py": "from .helper import thing\nfrom pkg import sub\nimport os\n",
        "pkg/helper.py": "def thing():\n    return 1\n",
        "pkg/sub.py": "from pkg import mod\n",
        "main.py": "from pkg.mod import thing\nfrom pkg import helper\n",
        "src/app.ts": "import { u } from './util';\nimport React from 'react';\n",
        "src/util.ts": "export const u = 1;\n",
        "src/style.css": "body {}\n",
        "style.js": "export default 1;\n",
        "node_modules/x/a.js": "require('./b')\n",
        ".hidden/x.py": "import os\n",
        "README.md": "# x\n",
    })
    g = deps.build_graph(str(root))
    assert g["files_processed"] == 8
    assert g["nodes"] == 8
    assert g["import_categories"].get("stdlib") == 1
    assert g["import_categories"].get("internal", 0) >= 4
    assert g["import_categories"].get("external") == 1
    assert "style.js" in g["orphans"]
    assert "pkg/__init__.py" not in g["orphans"]
    md = g["most_depended"]
    assert isinstance(md, list) and md and "file" in md[0] and "imported_by" in md[0]
    assert g["bytes_processed"] > 0
    assert g["warnings"] == []
    assert g["circular"], "pkg.mod and pkg.sub import each other"
    assert isinstance(g["edges"], int)


def test_build_graph_cycles_and_orphans():
    root = _project({
        "a.py": "import b\n",
        "b.py": "import c\n",
        "c.py": "import a\n",
        "orphan.py": "x = 1\n",
    })
    g = deps.build_graph(str(root))
    assert g["circular"], "a→b→c→a must be detected"
    assert " → " in g["circular"][0]
    assert "orphan.py" in g["orphans"]
    assert g["import_categories"]["internal"] == 3


def test_build_graph_js_relative_and_bare():
    root = _project({
        "src/index.js": "import './util';\nconst x = require('./lib');\nimport fs from 'fs';\n",
        "src/util.js": "export default 1;\n",
        "src/lib.js": "module.exports = 2;\n",
    })
    g = deps.build_graph(str(root))
    assert g["import_categories"].get("internal") == 2
    assert g["import_categories"].get("external") == 1
    assert g["orphans"] == ["src/index.js"] or "src/index.js" in g["orphans"]


def test_build_graph_inventory_mode_filters_and_warnings():
    root = _project({
        "a.py": "import os\nimport missing_mod\n",
        "skip/b.py": "import os\n",
        "notes.txt": "import os\n",
        ".hidden.py": "import os\n",
        "gone.py": "import os\n",
    })
    gone = root / "gone.py"
    gone.unlink()
    files = [
        _sf(root, "a.py"),
        _sf(root, "skip/b.py", ext=".py"),
        _sf(root, ".hidden.py"),
        _sf(root, "notes.txt", ext=".txt"),
        SourceFile(path=gone, relative="skip/gone.py", ext=".py",
                   language="python", size_bytes=4),
    ]
    g = deps.build_graph(str(root), files=files)
    # a.py and skip/b.py are processed; .hidden.py is hidden, notes.txt has no patterns
    assert g["files_processed"] == 2
    assert len(g["warnings"]) == 1
    assert "Cannot read file" in g["warnings"][0]["error"]
    assert g["warnings"][0]["module"] == "deps"


def test_build_graph_inventory_skips_node_modules_and_dunder():
    root = _project({"a.py": "import os\n", "node_modules/x.py": "import os\n"})
    files = [_sf(root, "a.py"), _sf(root, "node_modules/x.py")]
    g = deps.build_graph(str(root), files=files)
    assert g["nodes"] == 1


def test_build_graph_inventory_cancel():
    root = _project({"a.py": "import os\n"})
    ctx = ScanContext(request_id="deps")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        deps.build_graph(str(root), files=[_sf(root, "a.py")], context=ctx)


def test_find_cycles_iterative_deep_and_diamond():
    n = 2500
    nodes = {f"m{i}" for i in range(n)}
    adj = {f"m{i}": {f"m{i + 1}"} for i in range(n - 1)}
    assert deps._find_cycles_iterative(adj, nodes) == []

    adj["m2"] = {"m0"}
    cycles = deps._find_cycles_iterative(adj, nodes)
    assert len(cycles) == 1 and "m0 → m1 → m2 → m0" == cycles[0]


def test_extract_import_block_edge_cases():
    edges = []
    deps._extract_raw_edges("import (\n)\n", "m.go", ".go", edges)
    assert edges == []
    edges = []
    deps._extract_raw_edges("from . import x\n", "a.py", ".py", edges)
    assert edges == []
