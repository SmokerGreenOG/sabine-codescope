import json

import pytest

from sabine_codescope import build_index, compare_snapshots, open_index
from sabine_codescope.cli import main


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "resource"
    root.mkdir()
    for path, code in {
        "store.py": "class Base: pass\ndef save(data):\n    password='sensitive-value-123'\n    return data",
        "api.py": "from store import save as persist, Base\nclass Service(Base):\n    def run(self): return persist(1)",
        "test_api.py": "import api\napi.Service().run()",
        "fxmanifest.lua": "client_script 'ui.lua'\nserver_scripts {'db.lua'}\ndependency 'missing'",
        "ui.lua": "TriggerServerEvent('res:save')\nRegisterNUICallback('go', cb)\nexports.resource:write()",
        "db.lua": "RegisterNetEvent('res:save')\nexports('write', cb)\nlocal sql='SELECT * FROM users'",
        "ui.js": "function hello(){ fetch('https://" + "$" + "{GetParentResourceName()}/go') }",
        "extra.ts": "import './ui.js'; class View {}",
    }.items():
        (root / path).write_text(code)
    cache = tmp_path / "cache"
    assert build_index(root, cache_dir=cache)["complete"]
    return open_index(root, cache_dir=cache), cache


def test_graph(project):
    p, cache = project
    assert p.query_symbols("Service.run")["items"][0]["args"] == ["self"]
    result = p.analyze_impact("save")
    assert result["direct"] == ["api.py"]
    assert result["indirect"] == ["test_api.py"]
    assert p.recommend_tests(diff="--- a/store.py\n+++ b/store.py") == ["test_api.py"]
    assert any(e["caller"] == "Service.run" and e["line"] == 3 for e in result["evidence"])
    assert p.get_reverse_dependencies("store.py", transitive=True)["depth"]["test_api.py"] == 2
    assert p.get_dependencies("ui.js", transitive=True)["depth"]["db.lua"] == 2
    assert p.files["db.lua"]["signals"][-1][1] == "users"
    arch = p.analyze_architecture(forbidden=[("api", "store")], coupling=1)
    assert arch["hotspots"] and arch["violations"]
    assert any(e["name"] == "missing" for e in arch["unresolved"])
    (p.root / "store.py").write_text("import api\ndef save(data, user):\n    if user: return data")
    assert build_index(p.root, cache_dir=cache)["reused"] == 7
    delta = compare_snapshots(p, open_index(p.root, cache_dir=cache))
    assert delta["new_cycles"] and delta["removed_or_changed"]
    assert delta["increased_branches"] == ["store.py"]
    with pytest.raises(ValueError):
        p.get_relevant_context("save", level="full")
    with pytest.raises(ValueError):
        p.get_dependencies("unknown")


def test_budget(project):
    p, _ = project
    for level in ("summary", "symbols", "excerpts", "dependencies", "full"):
        data = p.get_relevant_context("change save", budget=4000, level=level)
        raw = json.dumps(data["items"], separators=(",", ":"))
        assert len(raw) == data["estimated_tokens"] <= 4000
        assert data["items"][0]["file"] == "store.py"
        assert "sensitive-value" not in raw
    assert p.get_relevant_context("save", budget=2)["truncated"]
    with pytest.raises(ValueError):
        p.get_relevant_context("save", budget=1)


def test_cli(project, capsys):
    p, cache = project
    for command in [
        "index",
        "update",
        "symbols --symbol save",
        "impact --file api.py",
        "dependencies --file ui.lua",
        "architecture",
        "graph",
        "benchmark --file api.py --symbol save",
        "context --task save",
        "recommend-tests --symbol save",
        "regressions",
        "health",
        "security",
        "analyze --no-git",
    ]:
        cmd, *args = command.split()
        assert (
            main([cmd, str(p.root), "--cache-dir", str(cache), "--before-cache", str(cache), *args])
            == 0
        )
        assert json.loads(capsys.readouterr().out)
    assert main(["symbols", str(p.root), "--cache-dir", str(cache)]) == 2


def test_resource_review(project):
    p, cache = project
    report = p.analyze_fivem()
    assert any("authorization" in item["reason"] for item in report["findings"])
    assert any(item["kind"] == "use" for item in report["observations"])
    assert not any(item["kind"] == "use" for item in report["findings"])
    assert main(["fivem", str(p.root), "--cache-dir", str(cache)]) == 0


@pytest.mark.parametrize(
    "ext,source",
    [
        (".cs", "public void save() { }"),
        (".cpp", "int save() { }"),
        (".go", "func (s Server) save() {}"),
        (".rs", "pub fn save() {}"),
        (".php", "function save() {}"),
        (".kt", "fun save() {}"),
        (".java", "static void save() {}"),
        (".lua", "local function save() end"),
        (".ts", "function save() {}"),
    ],
)
def test_fallback(ext, source, monkeypatch):
    from sabine_codescope import facts

    monkeypatch.setattr(facts.parsers, "_parse_tree", lambda *args: None)
    row = facts.extract(source, ext)
    assert row["method"] == "regex"
    assert row["symbols"][0][0] == "save"


def test_signals(project):
    p, cache = project
    (p.root / "store.py").write_text(
        "DEFAULT=1\n@app.post('/save')\ndef save(data):\n"
        "    key=os.getenv('APP_KEY')\n    db.execute(data)\n    return DEFAULT"
    )
    assert build_index(p.root, cache_dir=cache, max_workers=1)["complete"]
    after = open_index(p.root, cache_dir=cache)
    assert {"config", "database", "endpoint"} <= set(after.analyze_impact("save")["risks"])
    assert any(ref[0] == "reference" for ref in after.files["store.py"]["refs"])


def test_coverage_and_delta(project):
    p, cache = project
    (p.root / "test_store.py").write_text("def test_store(): pass")
    assert build_index(p.root, cache_dir=cache)["complete"]
    q = open_index(p.root, cache_dir=cache)
    cov = {"files": {"store.py": {"contexts": {"2": ["test_api.py::test_run|run"]}}}}
    result = q.analyze_impact("save", coverage=cov)
    assert result["recommended_tests"] == ["test_api.py", "test_store.py"]
    assert result["test_evidence"]["test_store.py"] == "filename heuristic"
    assert result["tests_executed"] is False
    assert q.export_graph()["edges"]
    report = q.analyze_architecture(coverage={"files": {"api.py": {"missing_lines": [2]}}})
    assert report["uncovered_lines"] == {"api.py": [2]}
    previous = {"success": True, "security": {"secrets": [{"fingerprint": "abc"}]}}
    delta = compare_snapshots(p, q, previous_analysis=previous, current_analysis={"success": True})
    assert delta["findings_delta"]["resolved_count"] == 1
    with pytest.raises(ValueError):
        compare_snapshots(p, q, previous_analysis=previous, current_analysis={"success": False})


def test_multiline_excerpt(project):
    p, cache = project
    (p.root / "store.py").write_text(
        'def save():\n    """\n    opaque-value-inside-docstring\n    """\n    return True\n'
    )
    assert build_index(p.root, cache_dir=cache)["published"]
    q = open_index(p.root, cache_dir=cache)
    excerpt = q.get_relevant_context("save", level="full", budget=4000)["items"][0]["excerpt"]
    assert "opaque-value" not in excerpt and "return True" in excerpt
