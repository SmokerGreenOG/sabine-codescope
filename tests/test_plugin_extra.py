"""Plugin protocol tests — dispatch, validation, error mapping, cleanup."""
import pathlib
import tempfile
import time

from sabine_codescope.plugin import ToolRequest

from sabine_codescope import context as ctxmod
from sabine_codescope import plugin, wrapper


def _project(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_plugin_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def _req(op, **args):
    return ToolRequest(operation=op, arguments=args)


def test_metadata_probe_and_factory():
    md = plugin.METADATA
    assert md.tool_id == "codescope"
    assert md.operations == ("analyze", "quick_health", "scan_security",
                             "find_dead_code", "version", "review_edit")
    assert md.supported_platforms == ("windows", "linux", "macos")
    assert md.requires_network is False and md.executes_external_code is True
    assert md.plugin_version
    status = plugin.probe()
    assert status.dependency_id == "codescope"
    assert status.available is True and status.supported is True
    assert status.path is None and status.version is None

    inst = plugin.create_plugin()
    assert isinstance(inst, plugin.CodeScopePlugin)
    assert inst.metadata is plugin.METADATA
    assert inst.probe() == status
    r = inst.execute(_req("version"))
    assert r.success is True and r.data["version"] == wrapper.version()
    assert inst.cancel("does-not-exist") is False
    # cleanup with nothing registered returns promptly
    started = time.monotonic()
    plugin.cleanup()
    assert time.monotonic() - started < 1.0


def test_execute_unknown_operation_and_version():
    r = plugin.execute(_req("nope"))
    assert r.success is False
    assert r.error_code == "UNKNOWN_OPERATION"
    assert "nope" in r.error_message

    r = plugin.execute(_req("version"))
    assert r.success is True and r.tool_id == "codescope"
    assert r.operation == "version"
    assert r.data == {"version": wrapper.version()}


def test_validate_project_path_all_branches(monkeypatch):
    root = _project({"f.txt": "x"})
    assert plugin._validate_project_path(None) == \
        (False, "INVALID_INPUT", "No project_path provided")
    assert plugin._validate_project_path("")[1] == "INVALID_INPUT"
    assert plugin._validate_project_path(123)[1] == "INVALID_INPUT"
    ok, code, msg = plugin._validate_project_path(str(root / "missing"))
    assert (ok, code) == (False, "PATH_NOT_FOUND") and "Path not found" in msg
    ok, code, msg = plugin._validate_project_path(str(root / "f.txt"))
    assert (ok, code) == (False, "NOT_A_DIRECTORY") and "must be a directory" in msg
    ok, code, msg = plugin._validate_project_path(str(root))
    assert (ok, code, msg) == (True, "", "")

    class ExplodingPath:
        def __init__(self, raw):
            raise ValueError("bad path: " + raw)

    monkeypatch.setattr(plugin, "Path", ExplodingPath)
    ok, code, msg = plugin._validate_project_path("whatever")
    assert (ok, code) == (False, "INVALID_PATH")
    assert msg == "Invalid project path: bad path: whatever"


def test_execute_analyze_success_with_reports():
    root = _project({
        "a.py": "def used():\n    if True:\n        return 1\n    return 0\nused()\n",
        "README.md": "hello\n",
    })
    r = plugin.execute(_req("analyze", project_path=str(root), include_git=False,
                            include_reports=True,
                            policy={"max_files": 100}))
    assert r.success is True, (r.error_code, r.error_message)
    assert r.operation == "analyze"
    assert r.data["analysis_complete"] is True
    assert r.data["project"] == str(root.resolve())
    assert r.data["scan_metadata"]["files_total"] == 2
    assert r.data["health_score"]["score"] is not None
    assert r.data["languages"] and r.data["files"]["total"] == 2
    assert r.data["report_json"] and r.data["report_markdown"]
    assert r.data["report_terminal"] and r.data["report_sarif"]
    assert r.data["delta"]["has_baseline"] is False


def test_execute_analyze_complete_without_reports_has_none_fields():
    root = _project({"a.py": "x = 1\n"})
    r = plugin.execute(_req("analyze", project_path=str(root), include_git=False))
    assert r.success is True
    assert r.data["report_json"] is None and r.data["report_markdown"] is None
    assert r.data["report_terminal"] is None and r.data["report_sarif"] is None


def test_execute_analyze_partial_preserves_modules():
    root = _project({"a.py": "def f():\n    pass\n", "README.md": "x"})
    r = plugin.execute(_req("analyze", project_path=str(root), include_reports=False))
    assert r.success is False
    assert r.error_code == "ANALYSIS_PARTIAL"
    assert r.data["status"] == "partial"
    assert r.data["security"]["risk"] == "LOW"
    assert "functions" in r.data["dead_code"]
    assert r.data["scan_metadata"]["analysis_complete"] is False
    assert r.data["errors"]
    assert r.data["report_json"] is None


def test_execute_analyze_invalid_policy_and_missing_path():
    root = _project({"a.py": "x = 1\n"})
    r = plugin.execute(_req("analyze", project_path=str(root / "missing")))
    assert r.success is False and r.error_code == "PATH_NOT_FOUND"
    for bad in (["max_files"], "max_files", 5):
        r = plugin.execute(_req("analyze", project_path=str(root), policy=bad))
        assert r.success is False
        assert r.error_code == "INVALID_POLICY"
        assert "policy must be a mapping" in r.error_message
    r = plugin.execute(_req("analyze", project_path=str(root),
                            policy={"unknown_setting": 1}))
    assert r.error_code == "INVALID_POLICY"
    assert "Invalid scan policy" in r.error_message


def test_execute_analyze_status_error_mapping(monkeypatch):
    root = _project({"a.py": "x = 1\n"})
    captured = {}

    def fake(path, **kwargs):
        captured.update(kwargs)
        return {
            "success": False, "status": "timed_out", "project": str(root),
            "security": {"risk": "LOW"}, "report_json": "{}",
            "scan_metadata": {"analysis_complete": False,
                              "errors": ["deadline"], "warnings": ["w"]},
        }

    monkeypatch.setattr(wrapper, "analyze", fake)
    req = _req("analyze", project_path=str(root), include_reports=True,
               include_security=False, include_git=False)
    req.request_id = "abc-123"
    r = plugin.execute(req)
    assert r.success is False and r.error_code == "ANALYSIS_TIMED_OUT"
    assert r.error_message == "CodeScope scan exceeded its deadline"
    assert r.data["status"] == "timed_out"
    assert r.data["report_json"] == "{}"
    assert r.data["errors"] == ["deadline"] and r.data["warnings"] == ["w"]
    assert r.data["dead_code"] == {}
    assert captured["request_id"] == "abc-123"
    assert captured["include_security"] is False
    assert captured["include_git"] is False
    assert captured["include_reports"] is True
    assert isinstance(captured["policy"], wrapper.ScanPolicy)

    for status, code, message in [
        ("cancelled", "ANALYSIS_CANCELLED", "user asked"),
        ("partial", "ANALYSIS_PARTIAL", "CodeScope scan is incomplete"),
        ("failed", "CUSTOM", "custom failure"),
    ]:
        calls = {}

        def fake2(path, _status=status, **kwargs):
            calls.update(kwargs)
            out = {"success": False, "status": _status,
                   "scan_metadata": {"analysis_complete": False}}
            if _status == "cancelled":
                out["cancel_reason"] = "user asked"
            if _status == "failed":
                out["error_code"] = "CUSTOM"
                out["error"] = "custom failure"
            return out

        monkeypatch.setattr(wrapper, "analyze", fake2)
        r = plugin.execute(_req("analyze", project_path=str(root),
                                include_reports=False))
        assert r.error_code == code and r.error_message == message
        assert r.data["report_json"] is None
        assert calls["request_id"] is None


def test_execute_analyze_incomplete_success_flag(monkeypatch):
    root = _project({"a.py": "x = 1\n"})
    monkeypatch.setattr(wrapper, "analyze", lambda path, **kw: {
        "success": True, "project": str(root), "scan_metadata": {
            "analysis_complete": False},
        "security": {"risk": "LOW"},
    })
    r = plugin.execute(_req("analyze", project_path=str(root), include_reports=True))
    # success true branch still honours analysis_complete=False
    assert r.success is False
    assert r.data["analysis_complete"] is False
    assert r.data["report_json"] is None


def test_execute_quick_health_paths(monkeypatch):
    root = _project({"a.py": "x = 1\n"})
    r = plugin.execute(_req("quick_health", project_path=str(root)))
    assert r.success is True and "health" in r.data
    assert r.data["health"]["score"] is not None
    r = plugin.execute(_req("quick_health", project_path=str(root / "missing")))
    assert r.success is False and r.error_code == "PATH_NOT_FOUND"

    monkeypatch.setattr(wrapper, "quick_health",
                        lambda path: {"error": "boom"})
    r = plugin.execute(_req("quick_health", project_path=str(root)))
    assert r.success is False and r.error_code == "EXECUTION_ERROR"
    assert r.error_message == "boom"

    monkeypatch.setattr(wrapper, "quick_health",
                        lambda path: {"error_code": "E1", "error": "bad"})
    r = plugin.execute(_req("quick_health", project_path=str(root)))
    assert r.error_code == "E1" and r.error_message == "bad"


def test_execute_scan_security_and_dead_code_paths(monkeypatch):
    root = _project({"a.py": "def dead_fn():\n    pass\n"})
    r = plugin.execute(_req("scan_security", project_path=str(root)))
    assert r.success is True and "risk" in r.data
    r = plugin.execute(_req("scan_security", project_path=str(root / "missing")))
    assert r.success is False and r.error_code == "PATH_NOT_FOUND"
    r = plugin.execute(_req("find_dead_code", project_path=str(root)))
    assert r.success is True
    assert any(fn["name"] == "dead_fn" for fn in r.data["functions"])
    r = plugin.execute(_req("find_dead_code", project_path=str(root / "missing")))
    assert r.success is False and r.error_code == "PATH_NOT_FOUND"

    monkeypatch.setattr(wrapper, "scan_security", lambda path: {"error": "x"})
    r = plugin.execute(_req("scan_security", project_path=str(root)))
    assert r.success is False and r.error_code == "EXECUTION_ERROR"
    assert r.error_message == "x"

    monkeypatch.setattr(wrapper, "scan_security",
                        lambda path: {"error_code": "E2", "error": "y"})
    r = plugin.execute(_req("scan_security", project_path=str(root)))
    assert r.error_code == "E2" and r.error_message == "y"

    monkeypatch.setattr(wrapper, "find_dead_code", lambda path: {"error": "x"})
    r = plugin.execute(_req("find_dead_code", project_path=str(root)))
    assert r.success is False and r.error_code == "EXECUTION_ERROR"
    assert r.error_message == "x"

    monkeypatch.setattr(wrapper, "find_dead_code",
                        lambda path: {"error_code": "E3", "error": "z"})
    r = plugin.execute(_req("find_dead_code", project_path=str(root)))
    assert r.error_code == "E3" and r.error_message == "z"


def test_cancel_and_cleanup_behaviour(monkeypatch):
    ctx = ctxmod.ScanContext(request_id="plug-1")
    assert ctxmod.register_request("plug-1", ctx) is True
    try:
        assert plugin.cancel("plug-1") is True
        assert ctx.is_cancelled is True
        assert plugin.cancel("plug-1") is True  # idempotent still registered
    finally:
        ctxmod.unregister_request("plug-1")

    # cleanup cancels every registered scan and returns once the registry empties
    active = {"a": object(), "b": object()}
    monkeypatch.setattr(ctxmod, "_active_requests", active)
    seen = []

    def fake_cancel(rid):
        seen.append(rid)
        active.pop(rid, None)
        return True

    monkeypatch.setattr(plugin, "cancel", fake_cancel)
    started = time.monotonic()
    plugin.cleanup()
    assert sorted(seen) == ["a", "b"]
    assert active == {}
    assert time.monotonic() - started < 1.0

    # cleanup with a stuck request must still respect the deadline
    monkeypatch.setattr(ctxmod, "_active_requests", {"stuck": object()})
    monkeypatch.setattr(plugin, "cancel", lambda rid: True)
    ticks = iter([0.0, 0.0, 0.1, 0.2, 1.0, 2.0, 3.0, 4.0, 5.1])
    monkeypatch.setattr(plugin.time if hasattr(plugin, "time") else __import__("time"),
                        "monotonic", lambda: next(ticks))
    monkeypatch.setattr(time, "sleep", lambda s: None)
    plugin.cleanup()

    class Dummy:
        def __init__(self, rid):
            self.rid = rid
            self.cancelled = False

        def cancel(self):
            self.cancelled = True

    d = Dummy("x")
    monkeypatch.undo()
    monkeypatch.setattr(ctxmod, "_active_requests", {"x": d})
    assert plugin.CodeScopePlugin().cancel("x") is True
    assert d.cancelled is True
