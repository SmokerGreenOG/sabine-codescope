import pytest

from sabine_codescope import EditRejected, RepairPlan, RepairResponse, build_index, open_index


def task_for(tmp_path, source, helper=None):
    root, cache = tmp_path / "source", tmp_path / "index"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "ops.py").write_bytes(source.encode("utf8"))
    if helper:
        (root / "pkg" / "units.py").write_text(helper, encoding="utf8")
    build_index(root, cache_dir=cache)
    return open_index(root, cache_dir=cache).agent_task("scale")


SOURCE = '''from .units import convert as factor
LIMIT = 20
UNRELATED = "not for context"
def scale(x: int, n=LIMIT):
    """é"""
    return factor(x) * n
def apply(y):
    return scale(y)
'''


def test_plans_preserve_evidence_and_select_whole_nodes(tmp_path):
    task = task_for(tmp_path, SOURCE, "def convert(x): return x / 100\nunused = 987")
    plan = task.plan_return()
    assert isinstance(plan, RepairPlan)
    assert "def convert" in plan.context and "LIMIT = 20" in plan.context
    assert "return scale(y)" in plan.context and "import convert as factor" in plan.context
    assert "UNRELATED" not in plan.context and "987" not in plan.context
    assert task.plan_return(mode="full").context == SOURCE
    compact = task.plan_return(mode="compact").context
    assert plan.context.endswith(compact)
    small = task.plan_return(context_bytes=len(compact.encode()))
    assert small.context == compact and small.omitted
    with pytest.raises(EditRejected, match="context_budget"):
        task.plan_return(context_bytes=len(compact.encode()) - 1)
    (tmp_path / "source/pkg/units.py").write_text("PRIVATE = 240")
    stale = task.plan_return()
    assert "pkg/units.py" in stale.omitted and "PRIVATE" not in stale.context


def test_large_caller_retains_call_not_arbitrary_prefix(tmp_path):
    task = task_for(tmp_path, "def scale(x): return 1\ndef caller(x):\n    z = '" +
                    "a" * 800 + "'\n    return scale(x)\n")
    plan = task.plan_return(context_bytes=180, mask_constant=True)
    assert "return scale(x)" in plan.context and "aaa" not in plan.context
    assert plan.context.endswith("return None") and plan.omitted
    assert task.plan_return(mode="full", mask_constant=True).context.startswith("def scale(x): return None")


@pytest.mark.parametrize("reason", ["length", "max_tokens", "max_output_tokens", "content_filter", None])
def test_bad_finish_never_stages_even_valid_prefix(tmp_path, reason):
    task = task_for(tmp_path, "def scale(x): return 0")
    result = RepairResponse("x * 3", reason)
    expected = "truncated_response" if reason in ("length", "max_tokens", "max_output_tokens") else "incomplete_response"
    with pytest.raises(EditRejected, match=expected):
        task.repair_return(lambda *_: result, pytest.fail, pytest.fail, context_mode="adaptive",
                           mask_constant=True, attempts=2)


def test_opt_in_and_budget(tmp_path):
    task = task_for(tmp_path, "def scale(x): return 0")
    request = task.plan_return(mask_constant=True)
    assert request.max_tokens > 2048
    assert task.plan_return(previous_truncated=True).max_tokens > request.max_tokens
    assert task.plan_return(output_limit=3000).max_tokens == 3000

    def propose(plan, reason):
        assert plan == request
        return RepairResponse("x * 3", "stop")

    assert task.repair_return(propose, lambda *_: True, lambda *_: True, mask_constant=True,
                              context_mode="adaptive")
    with pytest.raises(TypeError):
        task.repair_return(lambda *_: "x", pytest.fail, pytest.fail, context_mode="adaptive")
    with pytest.raises(EditRejected, match="incomplete_response"):
        task.repair_return(lambda *_: RepairResponse("", "stop"), pytest.fail, pytest.fail)
    for kwargs in ({"mode": "bad"}, {"output_limit": False}, {"context_bytes": 0}):
        with pytest.raises(ValueError):
            task.plan_return(**kwargs)


def test_chat_completion_ignores_reasoning_and_rejects_missing_status():
    choice = {"message": {"content": "x", "reasoning_content": "private"}, "finish_reason": "stop"}
    response = RepairResponse.from_chat_completion({"choices": [choice]})
    assert response.complete_text() == "x"
    assert "private" not in repr(response)
    choice["finish_reason"] = "length"
    choice["message"]["content"] = None
    with pytest.raises(EditRejected, match="truncated_response"):
        RepairResponse.from_chat_completion({"choices": [choice]}).complete_text()
    for reply in ({}, {"choices": [choice, choice]}, {"choices": [{"message": {"content": "x"}}]}):
        with pytest.raises(EditRejected, match="incomplete_response"):
            RepairResponse.from_chat_completion(reply).complete_text()


def test_default_text_includes_dependencies_and_legacy_is_available(tmp_path):
    task = task_for(tmp_path, SOURCE, "def convert(x): return x / 100")
    seen = []

    def propose(text, reason):
        assert isinstance(text, str)
        seen.append(text)
        return RepairResponse("x * n", "stop")

    for options in ({}, {"context_mode": "legacy"}):
        assert task.repair_return(propose, lambda *_: True, lambda *_: True, **options)
    assert seen == [task.plan_return().context, task.plan_return(mode="compact").context]
    assert "def convert" in seen[0] and "def convert" not in seen[1]


def test_cross_file_callers_are_verified_and_tests_excluded(tmp_path):
    root, cache = tmp_path / "source", tmp_path / "index"
    root.mkdir()
    (root / "ops.py").write_text("def scale(n): return 42")
    caller = root / "caller.py"
    caller.write_text("from ops import scale as convert\ndef run(n): return convert(n) + 2")
    (root / "test_ops.py").write_text("from ops import scale\nvalue = scale(98765)")
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("scale")
    plan = task.plan_return(mask_constant=True)
    assert "return convert(n) + 2" in plan.context
    assert "98765" not in plan.context and "42" not in plan.context
    caller.write_text("from ops import scale as convert\ndef run(n): return convert(n) + 3")
    stale = task.plan_return()
    assert "convert(" not in stale.context and "caller.py" in stale.omitted


@pytest.mark.parametrize("bits", [1, 3, 5, 12])
def test_mask_rewrite_precedes_lossy_pruning(bits):
    from sabine_codescope.repair import _proposals

    mask = (1 << bits) - 1
    expr = f"~{mask} & (n + 7)".encode()
    proposals = _proposals(expr, integers={"n"})
    assert next(proposals) == expr
    assert next(proposals) == f"(n + 7) // {mask + 1} * {mask + 1}".encode()
    for n in range(-130, 131):
        assert ((n + 7) & ~mask) == (n + 7) // (mask + 1) * (mask + 1)


def test_mask_variant_requires_typed_integer_and_contiguous_mask():
    from sabine_codescope.repair import _integer_mask_variant

    for expr in (b"n & ~5", b"v & ~7", b"n & ~True", b"f(n) & ~7", b"(n + 1.0) & ~7"):
        assert not list(_integer_mask_variant(expr, {"n"}))


def test_pruning_cannot_turn_a_masked_computation_into_an_identity(tmp_path):
    task = task_for(tmp_path, "def scale(x: int): return 0")

    def only_identity(path, data, receipt):
        return data.endswith(b"return x")

    with pytest.raises(EditRejected):
        task.repair_return(lambda *_: "x * 9", only_identity, pytest.fail, mask_constant=True)
    assert task.repair_return(lambda *_: "x", only_identity, lambda *_: True, mask_constant=True)


def test_follow_aliases_and_report_missing_context(tmp_path):
    task = task_for(tmp_path, "from . import units as u\ndef scale(x): return u.convert(x)",
                    "BASE = 12\ndef convert(x): return x / BASE")
    plan = task.plan_return()
    assert "BASE = 12" in plan.context and "def convert" in plan.context
    assert not plan.missing
    assert plan.evidence[0][0] == "pkg/units.py"
    assert task.plan_return(context_bytes=52).missing


def test_changed_dependency_blocks_submission(tmp_path):
    task = task_for(tmp_path, SOURCE, "def convert(x): return x / 100")
    assert task.plan_return().impacted
    def validate(*_):
        (task.project.root / "pkg/units.py").write_text("def convert(x): return x / 200")
        return True
    with pytest.raises(EditRejected, match="stale_dependency"):
        task.repair_return(lambda *_: "factor(x) / n", validate, pytest.fail)


def test_missing_name_and_inconsistent_examples(tmp_path):
    task = task_for(tmp_path, "def scale(x): return 0")
    assert task.plan_return().missing
    with pytest.raises(EditRejected, match="unresolved_name"):
        task.repair_return(lambda *_: "x * UNKNOWN", pytest.fail, pytest.fail, mask_constant=True)
    with pytest.raises(ValueError, match="conflicting examples"):
        task.repair_return(pytest.fail, pytest.fail, pytest.fail, mask_constant=True,
                           examples=[({"x": 1}, 2), ({"x": 1}, 3)])


def test_return_prefix_and_named_context(tmp_path):
    task = task_for(tmp_path, "SCALE_LIMIT = 4\ndef scale(x): return 0")
    assert "SCALE_LIMIT = 4" in task.plan_return(mask_constant=True).context
    assert task.repair_return(lambda *_: "return x * SCALE_LIMIT", lambda *_: True,
                              lambda *_: True, mask_constant=True)


def test_report_coverage_gaps_and_expand_from_call_arguments(tmp_path):
    task = task_for(tmp_path, "UNIT = 5\ndef scale(x): return 0\ndef apply(): return scale(UNIT)")
    assert "UNIT = 5" in task.plan_return(mask_constant=True).context

    def validate(path, candidate, receipt):
        assert receipt["impacted"]
        assert "untested falsy input: x" in receipt["observation_gaps"]
        return True

    assert task.repair_return(lambda *_: "x + 1", validate, lambda *_: True, mask_constant=True,
                              examples=[({"x": 1}, 2), ({"x": 2}, 3)])


def test_weak_template_does_not_replace_valid_candidate(tmp_path, monkeypatch):
    from sabine_codescope import _intent

    task = task_for(tmp_path, "def scale(x): return 0")
    monkeypatch.setattr(_intent, "candidates", lambda *_: iter(["x + 2"]))
    seen = []

    def validate(_, data, receipt):
        seen.append(data)
        return True

    task.repair_return(lambda *_: "x * 3", validate, lambda *_: True, mask_constant=True)
    assert seen == [b"def scale(x): return x * 3"]


def test_sparse_peer_uses_verified_production_context(tmp_path):
    root, cache = tmp_path / "source", tmp_path / "index"
    root.mkdir()
    (root / "ops.py").write_text("# preserve units\ndef scale(x): return 0")
    other = root / "units.py"
    other.write_text("def scale_down(x): return x / 100")
    (root / "test_units.py").write_text("def scale_up(x): return x * 1234")
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("scale")
    plan = task.plan_return(mask_constant=True)
    assert "scale_down" in plan.context and "1234" not in plan.context
    assert "# preserve units" in plan.context and "ops.py:2" in plan.context
    other.write_text("def scale_down(x): return x / 200")
    assert "scale_down" not in task.plan_return(mask_constant=True).context


def test_long_caller_context_keeps_value_flow(tmp_path):
    source = ("def scale(x): return 0\ndef process(raw):\n" + "    unrelated = 678\n" * 24 +
              "    units = raw.strip()\n    result = scale(units)\n    if result < 0:\n        return None")
    plan = task_for(tmp_path, source).plan_return(mask_constant=True)
    assert "unrelated" not in plan.context
    assert all(s in plan.context for s in ("raw.strip()", "scale(units)", "result < 0"))


@pytest.mark.parametrize("answer", [
    "`x + 2`", "```python\nreturn x + 2\n```", "def scale(x): return x + 2",
])
def test_single_payload_keeps_original_contract(tmp_path, answer):
    task = task_for(tmp_path, "def scale(x): return 0")
    result = task.repair_return(lambda *_: RepairResponse(answer, "stop"),
                                lambda *_: True, lambda _, data, __: data, mask_constant=True)
    assert result == b"def scale(x): return x + 2"


@pytest.mark.parametrize("answer", [
    "def scale(x=1): return x + 2", "def other(x): return x + 2",
    "def scale(x): print(x); return x + 2", "def scale(x): return x + 2\npass",
    "```python\nx + 1\n```\n```python\nx + 2\n```",
    "`__import__('math').floor(x)`", "def scale(x): return (x := 2)",
])
def test_wrapped_changes_cannot_bypass_validation(tmp_path, answer):
    task = task_for(tmp_path, "def scale(x): return 0")
    with pytest.raises(EditRejected):
        task.repair_return(lambda *_: answer, pytest.fail, pytest.fail, mask_constant=True)


def test_class_caller_slice_and_shared_input(tmp_path):
    source = ("def scale(source_units): return 0\n"
              "def check(source_units): return source_units.isdigit()\n"
              "class Consumer:\n" + "    unrelated = 678\n" * 24 +
              "    def run(self, value):\n        return scale(value)")
    plan = task_for(tmp_path, source).plan_return(mask_constant=True)
    assert "unrelated" not in plan.context and "return scale(value)" in plan.context
    assert "source_units.isdigit()" in plan.context


def test_contract_uses_are_exact_and_do_not_leak_mask(tmp_path):
    task = task_for(tmp_path, '''def scale(value):
    """Translate a wire_token to the internal representation."""
    return 'dummy_secret'
def decode(data):
    return data.removeprefix('wire_token')
def unrelated(data):
    return data.removeprefix('dummy_secret')
''')
    plan = task.plan_return(mask_constant=True)
    assert "data.removeprefix('wire_token')" in plan.context
    assert "dummy_secret" not in plan.context
    assert "removeprefix" not in task.plan_return(mode="compact", mask_constant=True).context


def test_nested_caller_preserves_guards_and_assignment_chain(tmp_path):
    source = ("def scale(x): return 0\ndef process(raw, ready, blocked):\n" +
              "    noise = 5\n" * 22 +
              "    if ready:\n        if blocked:\n            return 0\n"
              "        else:\n            initial = raw.strip()\n            parsed = int(initial)\n"
              "            return scale(parsed)\n")
    plan = task_for(tmp_path, source).plan_return(mask_constant=True)
    for part in ("ready", "not blocked", "initial = raw.strip()", "parsed = int(initial)", "scale(parsed)"):
        assert part in plan.context
    assert "noise" not in plan.context


def test_validation_receipt_flags_inconsistent_input_types(tmp_path):
    task = task_for(tmp_path, "def scale(x: float, enabled: bool): return 0")

    def validate(_, data, receipt):
        assert "input outside declared bool: enabled" in receipt["observation_gaps"]
        assert "input outside declared float: x" not in receipt["observation_gaps"]
        return True

    assert task.repair_return(lambda *_: "x * 2 if enabled else x", validate, lambda *_: True,
                              mask_constant=True, examples=[
                                  ({"x": 1, "enabled": "true"}, 2),
                                  ({"x": 2, "enabled": False}, 2),
                              ])
