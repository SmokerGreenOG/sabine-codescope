"""Default enforcement across the public agent surfaces."""

import hashlib
import io
import json
import sys
from dataclasses import FrozenInstanceError

import pytest

from sabine_codescope import (
    AgentTask,
    EditRejected,
    build_index,
    open_index,
    plugin,
    review_agent_edit,
)
from sabine_codescope.cli import main


@pytest.fixture
def task(tmp_path, monkeypatch):
    root, cache = tmp_path / "source", tmp_path / "cache"
    root.mkdir()
    monkeypatch.setenv("CODEScope_CACHE_DIR", str(cache))
    monkeypatch.setenv("CODESCOPE_EDIT_ROOT", str(root))
    monkeypatch.setenv("CODESCOPE_EDIT_SYMBOL", "fee")
    (root / "fees.py").write_bytes(b"def fee(x): return x + 3\n")
    (root / "stock.py").write_bytes(b"def stock(x): return x >= 5\n")
    assert build_index(root)["complete"]
    return open_index(root).agent_task("fee")


GOOD = b"def fee(x): return x - 3\n"
OTHER = b"def stock(x): return x > 5\n"


def test_submit_checks_every_proposal_before_callback(task):
    calls = []

    def stage(path, data, receipt):
        calls.append((path, data))
        return receipt["candidate_sha256"]

    with pytest.raises(FrozenInstanceError):
        task.original_symbol = "stock"
    task.project.get_relevant_context("stock")
    with pytest.raises(EditRejected, match="wrong_file"):
        task.submit("stock.py", OTHER, stage)
    with pytest.raises(EditRejected, match="outside_body"):
        task.submit("fees.py", GOOD + b"hidden = 1\n", stage)
    with pytest.raises(TypeError):
        task.submit("fees.py", bytearray(GOOD), stage)
    assert not calls
    assert task.submit("fees.py", GOOD, stage) == hashlib.sha256(GOOD).hexdigest()
    (task.project.root / "fees.py").write_bytes(GOOD)
    with pytest.raises(EditRejected, match="stale"):
        task.submit("fees.py", GOOD, stage)
    assert calls == [("fees.py", GOOD)]


def test_host_binding_and_staged_digest(task, tmp_path, monkeypatch):
    root = task.project.root
    digest = hashlib.sha256(GOOD).hexdigest()
    proposal = tmp_path / "cache" / "proposals" / (digest + ".candidate")
    proposal.parent.mkdir()
    proposal.write_bytes(GOOD)
    assert review_agent_edit(root, "fees.py", digest)["matches"]
    with pytest.raises(EditRejected):
        review_agent_edit(root, "stock.py", digest)
    with pytest.raises(ValueError):
        review_agent_edit(root, "fees.py", "../fees.py")
    proposal.write_bytes(OTHER)
    with pytest.raises(ValueError, match="digest"):
        review_agent_edit(root, "fees.py", digest)
    with pytest.raises(ValueError):
        AgentTask.from_host(tmp_path)
    monkeypatch.delenv("CODESCOPE_EDIT_SYMBOL")
    with pytest.raises(ValueError):
        AgentTask.from_host(root)


def test_plugin_refuses_overrides_and_missing_host(task, monkeypatch):
    def invoke(path, data, **extra):
        return plugin.execute(plugin.ToolRequest(
            operation="review_edit", project_path=task.project.root,
            arguments=dict(file=path, candidate=data, **extra),
        ))

    ok = invoke("fees.py", GOOD.decode())
    assert ok.success and ok.data["matches"]
    assert not invoke("stock.py", OTHER.decode()).success
    assert not invoke("stock.py", OTHER.decode(), symbol="stock").success
    bad = invoke("fees.py", "password='do-not-echo'")
    assert not bad.success and "do-not-echo" not in repr(bad)
    monkeypatch.delenv("CODESCOPE_EDIT_ROOT")
    assert not invoke("fees.py", GOOD.decode()).success


def test_cli_rejects_mismatch_and_conflicting_task(task, monkeypatch, capsys):
    def run(symbol, path, data):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
        return main(["review-edit", str(task.project.root), "--symbol", symbol, "--file", path])

    assert run("fee", "fees.py", GOOD) == 0
    assert json.loads(capsys.readouterr().out)["matches"]
    assert run("fee", "stock.py", OTHER) == 1
    refused = json.loads(capsys.readouterr().out)
    assert not refused["matches"] and not refused["success"] and refused["status"] == "rejected"
    assert run("stock", "stock.py", OTHER) == 2
    assert "conflicting" in capsys.readouterr().err
    monkeypatch.delenv("CODESCOPE_EDIT_ROOT")
    monkeypatch.delenv("CODESCOPE_EDIT_SYMBOL")
    assert run("fee", "fees.py", GOOD) == 0
    capsys.readouterr()
    assert run("fee", "fees.py", b"x" * 1_000_001) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "too_large"


def test_repair_only_stages_after_positive_validation(task):
    calls = []

    def propose(context, reason):
        assert context == "def fee(x): return x + 3"
        assert reason is None
        return "x - 3 if x else None  # optional explanation"

    def validate(path, data, receipt):
        calls.append(data)
        receipt.clear()
        return data == GOOD

    def stage(path, data, receipt):
        assert receipt["candidate_sha256"] == hashlib.sha256(GOOD).hexdigest()
        assert path == "fees.py"
        return data

    assert task.repair_return(propose, validate, stage) == GOOD
    assert len(calls) == 2


@pytest.mark.parametrize("answer", [
    "x; y = 5", "x\npass", "(x := 4)", "x # type: ignore", "", "x" * 1025,
    "x + 3", "x +", 5, ")", "(yield x)",
])
def test_bad_proposal_never_reaches_host(task, answer):
    with pytest.raises(EditRejected):
        task.repair_return(lambda *_: answer, pytest.fail, pytest.fail)


def test_validation_failure_limits_and_retries(task):
    for n in [0, 4, True]:
        with pytest.raises(ValueError):
            task.repair_return(None, None, None, attempts=n)
    reasons = []

    def propose(ctx, reason):
        reasons.append(reason)
        return "abs(x - 1)" if not reason else "'#'"

    with pytest.raises(EditRejected, match="failed_checks"):
        task.repair_return(propose, lambda *_: 1, pytest.fail, attempts=2)
    assert reasons == [None, "failed_checks"]


def test_repair_fails_on_source_change(task):
    def validate(path, data, receipt):
        (task.project.root / path).write_bytes(GOOD)
        return True

    with pytest.raises(EditRejected, match="stale"):
        task.repair_return(lambda *_: "x - 3", validate, pytest.fail)
    with pytest.raises(EditRejected, match="stale"):
        task.repair_return(pytest.fail, pytest.fail, pytest.fail)


def test_return_preserves_encoding_and_requires_single_return(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    original = b"\xef\xbb\xbfdef fee(x): return x\r\n"
    (root / "a.py").write_bytes(original)
    (root / "b.py").write_text("def b(x):\n    x += 1\n    return x\n")
    cache = tmp_path / "cache"
    build_index(root, cache_dir=cache)
    project = open_index(root, cache_dir=cache)
    for symbol in ["unknown", "b"]:
        with pytest.raises(EditRejected):
            project.agent_task(symbol).repair_return(pytest.fail, pytest.fail, pytest.fail)
    data = project.agent_task("fee").repair_return(
        lambda *_: "abs(x)", lambda *_: True, lambda path, data, receipt: data
    )
    assert data == original.replace(b"return x", b"return abs(x)")
