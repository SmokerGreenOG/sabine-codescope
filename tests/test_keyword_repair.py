import pytest

from sabine_codescope import EditRejected
from sabine_codescope.learning import LearningEngine


def task(tmp_path, body, signature="value, *, width=1", *, local=False, extra=""):
    root = tmp_path / "source"
    root.mkdir()
    target = f"def render({signature}): return value\n"
    (root / "helper.py").write_text("" if local else target, encoding="utf8")
    code = (target if local else "from helper import render as draw\n") + extra
    code += "def entry(x):\n    " + body + "\n"
    (root / "entry.py").write_bytes(code.encode())
    (root / "test_app.py").write_text("from entry import entry\ndef test_entry(): entry(1)\n")
    return LearningEngine.open(root, cache_dir=tmp_path / "cache").project.agent_task("entry")


def accept(*args):
    return True


def stage(path, raw, receipt):
    return raw


@pytest.mark.parametrize("typo", ["widht", "widt", "widdth", "wxdth"])
def test_direct_import(tmp_path, typo):
    t = task(tmp_path, f"return draw('é', {typo}=x)")
    def validate(path, raw, receipt):
        assert receipt["llm_api_calls"] == 0
        assert "test_app.py" in receipt["recommended_tests"]
        assert "helper.py" in receipt["dependencies"]
        return True
    assert b"width=x" in t.repair_keyword(validate, stage)
    assert typo in (t.project.root / "entry.py").read_text(encoding="utf8")


def test_peer_transfer(tmp_path):
    t = task(tmp_path, "render(1, width=x); render(2, width=x); return render(3, size=x)", local=True)
    assert t.repair_keyword(accept, stage).count(b"width=x") == 3


@pytest.mark.parametrize("body,sig,extra", [
    ("return draw(1, width=x)", "value, width", ""),
    ("return draw(1, widt=x)", "value, **kwargs", ""),
    ("return draw(1, widt=x)", "value, width=0, wide=1", ""),
    ("return draw(1, widt=x)", "value, width, /", ""),
    ("return draw(1, widt=x)", "value, width", "draw = other\n"),
    ("draw = x; return draw(1, widt=x)", "value, width", ""),
    ("return draw(1, widt=x, **x)", "value, width", ""),
    ("return draw(1, widt=x, width=1)", "value, width", ""),
    ("draw(1, widt=x); return draw(2, widt=x)", "value, width", ""),
    ("draw(1, size=x); draw(2, size=x); return draw(1, widt=x)", "value, width=1, size=1", ""),
])
def test_refuse(tmp_path, body, sig, extra):
    t = task(tmp_path, body, sig, extra=extra)
    with pytest.raises(EditRejected):
        t.repair_keyword(pytest.fail, pytest.fail)


def test_validate_then_recheck(tmp_path):
    t = task(tmp_path, "return draw(1, widt=x)")
    with pytest.raises(EditRejected, match="failed_checks"):
        t.repair_keyword(lambda *a: 1, pytest.fail)
    def change(*args):
        (t.project.root / "helper.py").write_text("def render(x): return x\n")
        return True
    with pytest.raises(EditRejected, match="stale_dependency"):
        t.repair_keyword(change, pytest.fail)


@pytest.mark.parametrize("body", [
    "def nested(): return draw(1, widh=x)\n    return nested()",
    "return list(draw(1, widh=x) for x in range(3))",
])
def test_nested_calls(tmp_path, body):
    assert b"width=x" in task(tmp_path, body).repair_keyword(accept, stage)


@pytest.mark.parametrize("body", [
    "def nested(draw): return draw(1, widh=x)\n    return nested(x)",
    "return [draw(1, widh=x) for draw in x]",
    "global draw\n    draw = x\n    return draw(1, widh=x)",
    "return (lambda draw: draw(1, widh=x))(x)",
])
def test_shadowed(tmp_path, body):
    with pytest.raises(EditRejected):
        task(tmp_path, body).repair_keyword(pytest.fail, pytest.fail)


def test_offline_inference(tmp_path):
    t = task(tmp_path, "return 0")
    plan = t.plan_return()
    assert plan.measure(len)["context_tokens"] == len(plan.context)
    with pytest.raises(ValueError):
        plan.measure(lambda text: -1)
    pairs = [({"x": x}, abs(x)) for x in (-5, -1, 0, 3)]
    def validate(path, raw, receipt):
        assert receipt["llm_api_calls"] == 0
        return b"abs(x)" in raw
    assert b"abs(x)" in t.infer_return(validate, stage, examples=pairs)
    with pytest.raises(EditRejected, match="insufficient_evidence"):
        t.infer_return(pytest.fail, pytest.fail, examples=[])
    with pytest.raises(ValueError, match="conflicting"):
        t.infer_return(pytest.fail, pytest.fail, examples=pairs + [({"x": 0}, 9)])


def test_receipts():
    from sabine_codescope import RepairResponse
    assert RepairResponse.usage({}) is None
    usage = {"prompt_tokens": 13, "completion_tokens": 7}
    assert RepairResponse.usage({"usage": usage})["reasoning"] is None
    usage["completion_tokens_details"] = {"reasoning_tokens": 5}
    assert RepairResponse.usage({"usage": usage}) == dict(prompt=13, completion=7, reasoning=5, total=20)
    usage["completion_tokens_details"]["reasoning_tokens"] = 10
    with pytest.raises(ValueError):
        RepairResponse.usage({"usage": usage})


@pytest.mark.parametrize("func,expected", [(abs, "abs(x)"), (lambda x: -abs(x), "-abs(x)"),
                                           (lambda x: -x, "-x"), (lambda x: ~x, "~x")])
def test_numeric_rules(func, expected):
    from sabine_codescope._operations import numeric_unary
    assert list(numeric_unary("x", [(x, func(x)) for x in (-7, 0, 9)])) == [expected]
    assert not list(numeric_unary("x", [(x, func(x)) for x in (0, 3, 5)]))
