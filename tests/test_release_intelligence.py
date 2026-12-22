import json
import subprocess

import pytest

from sabine_codescope import build_index, compare_revisions, open_index
from sabine_codescope.cli import main
from sabine_codescope.context import ScanTimeoutError
from sabine_codescope.insights import render


def fixture(tmp_path, files):
    root, cache = tmp_path / "source", tmp_path / "cache"
    root.mkdir()
    for path, text in files.items():
        dest = root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf8")
    assert build_index(root, cache_dir=cache)["complete"]
    return open_index(root, cache_dir=cache)


def test_scopes_and_callers(tmp_path):
    p = fixture(
        tmp_path,
        {
            "store.py": "def save(value): pass",
            "app.py": "from store import save\ndef run(): save(1)\ndef local(save): save(2)\ndef entry(): run()",
            "other.py": "def save(value): pass",
        },
    )
    calls = p.analyze_impact("save")["symbol_callers"]
    assert [(e["caller"], e["line"]) for e in calls] == [("run", 2), ("entry", 4)]
    assert calls[0]["definition"] == 1
    assert p.query_symbols("run")["items"][0]["exported"]
    assert p.query_symbols("run")["items"][0]["signature"]["default_count"] == 0


def test_manifest_globs_and_scoping(tmp_path):
    p = fixture(
        tmp_path,
        {
            "one/fxmanifest.lua": "dependencies {'two', 'absent'}\nserver_scripts {'db/**/*.lua'}\n-- client_script 'ghost.lua'",
            "one/db/a.lua": "RegisterNetEvent('save')\nRegisterNetEvent('save')",
            "one/db/sub/b.lua": "QBCore.Functions.CreateCallback('answer', cb)",
            "one/client.lua": "QBCore.Functions.TriggerCallback('answer', cb)",
            "one/page.js": "fetch('https://" + "$" + "{GetParentResourceName()}/go')",
            "two/fxmanifest.lua": "client_script 'main.lua'",
            "two/main.lua": "RegisterNUICallback('go',cb)",
        },
    )
    links = p.get_dependencies("one/fxmanifest.lua")
    assert set(links["depth"]) == {
        "one/fxmanifest.lua",
        "two/fxmanifest.lua",
        "one/db/a.lua",
        "one/db/sub/b.lua",
    }
    assert [r["name"] for r in links["unresolved"]] == ["absent"]
    assert p.get_dependencies("one/client.lua")["depth"]["one/db/sub/b.lua"] == 1
    findings = p.analyze_fivem()["findings"]
    assert any("duplicate" in f["reason"] for f in findings)
    assert any(f["kind"] == "fetch" for f in findings)
    assert any("authorization" in f["reason"] for f in findings)
    assert "Status: ok" in render(p.analyze_fivem(), "markdown")
    report = json.loads(render(p.analyze_fivem(), "sarif"))
    assert (
        report["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"]
        == 1
    )


def test_git_objects(tmp_path, capsys):
    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=CodeScope",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=tmp_path,
        )

    git("init", "-q")
    module = tmp_path / "module.py"
    module.write_text("def save(data: str): pass\n")
    git("add", "module.py")
    git("commit", "-qm", "initial")
    git("branch", "previous")
    module.write_text("async def save(data: int=1): pass\n")
    (tmp_path / "more.py").write_text("import module\n")
    git("add", "module.py", "more.py")
    git("commit", "-qm", "changed")
    module.write_text("uncommitted")
    assert main(["regressions", str(tmp_path), "--revisions", "previous", "HEAD"]) == 0
    delta = json.loads(capsys.readouterr().out)
    assert delta["changed_signatures"] == [["module.py", "save"]]
    assert delta["added_files"] == ["more.py"]
    assert delta["added_edges"] == [["more.py", "module.py", "import"]]
    assert module.read_text() == "uncommitted"
    for ref in ("--version", "unknown"):
        with pytest.raises(ValueError):
            compare_revisions(tmp_path, ref, "HEAD")
    with pytest.raises(ValueError):
        compare_revisions(tmp_path, "HEAD", "HEAD", max_bytes=1)
    with pytest.raises(ScanTimeoutError):
        compare_revisions(tmp_path, "HEAD", "HEAD", timeout=0)


def test_output_boundary(tmp_path):
    p = fixture(tmp_path, {"entry.py": "import absent"})
    assert (
        main(["graph", str(p.root), "--cache-dir", str(tmp_path / "cache"), "--format", "markdown"])
        == 0
    )
    assert main(["index", str(p.root), "--allowed-root", str(tmp_path / "cache")]) == 2
    with pytest.raises(ValueError):
        build_index(p.root, timeout=float("nan"))
    with pytest.raises(ValueError):
        open_index(p.root, allowed_root=tmp_path / "cache")
    with pytest.raises(ValueError):
        render({}, "invalid")


def test_secret_and_configuration_boundaries(tmp_path):
    key = "AKIA" + "A" * 16
    p = fixture(
        tmp_path,
        {
            "config.toml": 'startup="main.lua"',
            "fxmanifest.lua": "ui_page 'web/home.html'",
            "web/home.html": '<script src="bundle.js"></script>',
            "web/bundle.js": "function demo() {}",
            "main.lua": f"RegisterNetEvent('{key}')",
        },
    )
    assert p.get_dependencies("config.toml")["depth"]["main.lua"] == 1
    assert p.get_dependencies("fxmanifest.lua", transitive=True)["depth"]["web/bundle.js"] == 2
    assert key not in json.dumps(p.analyze_fivem())
    assert key.encode() not in next((tmp_path / "cache").glob("*.idx")).read_bytes()
    assert p.analyze_impact(diff="--- a/main.lua\n+++ b/renamed.lua")["status"] == "partial"
    (p.root / "secret.py").write_text(f"def {key}(): pass")
    assert not build_index(p.root, cache_dir=tmp_path / "cache")["published"]
    (p.root / (key + ".py")).write_text("pass")
    result = build_index(p.root, cache_dir=tmp_path / "cache")
    assert not result["published"] and key not in json.dumps(result)
    with pytest.raises(ValueError):
        p.get_relevant_context("x" * 8193)


def test_manifest_dynamic_guard(tmp_path):
    p = fixture(
        tmp_path,
        {
            "fxmanifest.lua": "--[[ client_script 'ghost.lua' ]]\nshared_scripts {'*.lua'}",
            "both.lua": "RegisterNetEvent('a')\nTriggerServerEvent('a')",
        },
    )
    assert not p.analyze_fivem()["findings"]
    assert p.get_relevant_context("both.lua", level="excerpts")["complete"]


def test_generated_graph_is_not_a_caller(tmp_path):
    p = fixture(
        tmp_path,
        {
            "api.py": "def save(): pass",
            "psi-out/graph.json": '{"file":"api.py"}',
            ".context-cache/agent.py": "from api import save",
            "real.json": '{"file":"api.py"}',
        },
    )
    assert p.analyze_impact("save")["direct"] == ["real.json"]
    from sabine_codescope.inventory import collect_project_files

    regular = collect_project_files(p.root, None)
    assert "psi-out/graph.json" in {f.relative for f in regular.included}


def test_unrelated_method_does_not_create_reverse_dependency(tmp_path):
    p = fixture(
        tmp_path,
        {
            "inventory.py": "def size(path): return path.parent.stat().st_size",
            "tests/test_file.py": "from inventory import size\nclass Stub:\n    def stat(self): pass",
        },
    )
    assert p.get_dependencies("inventory.py")["evidence"] == []
    assert p.analyze_architecture()["cycles"] == []
    assert p.recommend_tests("size") == ["tests/test_file.py"]
