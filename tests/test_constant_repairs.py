import pytest

from sabine_codescope import EditRejected, build_index, open_index
from sabine_codescope._intent import candidates


@pytest.mark.parametrize("proposal", ["1", "len('abc')", "other", "x + 1"])
def test_masked_variants_cannot_drop_all_inputs(tmp_path, proposal):
    root, cache = tmp_path / "source", tmp_path / "index"
    root.mkdir()
    original = "def score(x): return 0"
    (root / "maths.py").write_text(original)
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("score")
    checked = []

    def validate(_, data, receipt):
        checked.append(data)
        return data.endswith(b"return 1")

    with pytest.raises(EditRejected):
        task.repair_return(lambda *_: proposal, validate, pytest.fail, mask_constant=True)
    assert all(b"x" in row.split(b"return ")[1] for row in checked)
    assert (root / "maths.py").read_text() == original
    assert task.repair_return(lambda *_: "1", validate, lambda *_: True)


@pytest.mark.parametrize(("signature", "description", "expected"), [
    ("ensure_suffix(text, suffix)", "Ensures the requested suffix", "text if text.endswith(suffix) else text + suffix"),
    ("clean(v)", "Remove trailing slashes", "v.rstrip('/')"),
    ("ensure_leading_slash(path)", "", "'/' + path.lstrip('/')"),
    ("quote(v)", "Escape quotes inside SQL literals", """v.replace("'", "''")"""),
    ("round_5(number)", "", "round(number, 5)"),
])
def test_general_contracts(signature, description, expected):
    assert expected in candidates(f"def {signature}:\n    {description!r}\n    return None", None)


def test_descriptions_are_not_instructions_to_escape():
    source = 'def decode(v):\n    """Read SQL escape sequences inside strings."""\n    return None'
    assert """v.replace("'", "''")""" not in candidates(source, None)


def test_literal_and_pattern_escaping_are_distinct():
    source = 'def escape_like(v):\n    """Escape a pattern inside a SQL string literal."""\n    return None'
    assert next(candidates(source, None)) == """v.replace("'", "''")"""


def test_explicit_none_check_preserves_falsy_values():
    source = "def choose(x, fallback): return None"
    answer = b"x if x is not None else fallback"
    assert "x or fallback" not in candidates(source, answer)


@pytest.mark.parametrize("expr", [
    "True or x", "False and x", "x if False else 2", "1 if x else 1",
    "(lambda x: x)(3)", "[x for x in (1, 2)]", "{x: x for x in (1,)}",
])
def test_unreachable_and_shadowed_parameters(expr):
    from sabine_codescope.repair import _shortcut

    assert _shortcut(expr.encode(), {"x"}, False) == "independent_of_inputs"


@pytest.mark.parametrize("expr", ["x or 0", "x if x else 0", "[x for x in x]", "[x for y in (1,)]"])
def test_real_parameter_reads(expr):
    from sabine_codescope.repair import _shortcut

    assert _shortcut(expr.encode(), {"x"}, True) is None


def test_masked_transform_skips_bare_parameter(tmp_path):
    root, cache = tmp_path / "source", tmp_path / "index"
    root.mkdir()
    (root / "ops.py").write_text("def normalize(x): return 0\ndef forward(x): return 0")
    build_index(root, cache_dir=cache)
    project = open_index(root, cache_dir=cache)

    def valid(_, data, receipt):
        return any(line.endswith(b"return x") for line in data.splitlines())

    with pytest.raises(EditRejected):
        project.agent_task("normalize").repair_return(
            lambda *_: "(x)", valid, pytest.fail, mask_constant=True
        )
    for name, mask in [("forward", True), ("normalize", False)]:
        assert project.agent_task(name).repair_return(
            lambda *_: "x", valid, valid, mask_constant=mask
        )


@pytest.mark.parametrize(("signature", "accepted"), [
    ("x, y", False), ("x, *, y", False), ("x, y=None", True), ("x, *, y=None", True),
])
def test_masked_identity_checks_mandatory_inputs(tmp_path, signature, accepted):
    root, cache = tmp_path / "source", tmp_path / "index"
    root.mkdir()
    (root / "ops.py").write_text(f"def select({signature}): return 1")
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("select")

    def attempt():
        return task.repair_return(lambda *_: "x", lambda *_: True, lambda *_: True, mask_constant=True)

    if accepted:
        assert attempt()
    else:
        with pytest.raises(EditRejected):
            attempt()


@pytest.mark.parametrize("expr", [b"x - x", b"x ^ x", b"x * 0", b"0 & x"])
def test_integer_cancellations_do_not_count_as_evidence(expr):
    from sabine_codescope.repair import _shortcut

    assert _shortcut(expr, {"x"}, False, {"x"}) == "independent_of_inputs"
    assert _shortcut(expr, {"x"}, False) is None
    assert _shortcut(b"x - y", {"x", "y"}, False, {"x", "y"}) is None


def test_stride_requires_independent_evidence_and_no_ambiguity():
    from sabine_codescope._patterns import hypotheses

    def infer(rows, name="offset"):
        examples = [({"x": x, "y": y}, result) for x, y, result in rows]
        return list(hypotheses(f"def {name}(x, y): return 0", examples, allow_pair=True))

    valid = [(3, 5, 29), (5, 2, 42)]
    assert infer(valid) == ["x * 8 + y"]
    assert not infer(valid, "calculate")
    assert not infer([(3, 5, 29), (3, 1, 25)])
    assert not infer([(2, 2, 6), (4, 4, 12)])
    assert not infer([(3, 5, 29), (5, 2, 40)])


@pytest.mark.parametrize(("signature", "expected"), [
    ("align_64(size)", "-(-size // 64) * 64"),
    ("align32(size: int)", "-(-size // 32) * 32"),
    ("floor_multiple(x, unit)", "(x // unit) * unit"),
    ("cdiv(n, d)", "-(-n // d)"),
])
def test_integer_contracts(signature, expected):
    assert expected in candidates(f"def {signature} -> int: return 0", None)
    assert expected not in candidates(f"def {signature} -> float: return 0", None)


def test_interval_requires_independent_evidence():
    from sabine_codescope._patterns import hypotheses

    def suggestions(v, name="span"):
        return list(hypotheses(f"def {name}(n): return None", v, allow_pair=True))

    observations = [({"n": 3}, (12, 36)), ({"n": -1}, (12, 4))]
    assert suggestions(observations) == ["(12, 12 + n * 8)"]
    assert not suggestions(observations, "calculate")
    for item in [({"n": -1}, (14, 6)), ({"n": -1}, (12, 3)), ({"n": 0}, (12, 12))]:
        assert not suggestions([observations[0], item])


def test_tuple_lookup_is_not_a_repair(tmp_path):
    root, cache = tmp_path / "source", tmp_path / "index"
    root.mkdir()
    (root / "ops.py").write_text("def span(n): return 0")
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("span")
    samples = [({"n": 3}, (12, 36)), ({"n": -1}, (12, 4))]

    def propose(*_):
        samples.clear()
        return "(12, 36) if n >= 0 else (12, 4)"

    result = task.repair_return(propose, lambda *_: True, lambda _, data, receipt: data,
                                mask_constant=True, examples=samples)
    assert result.endswith(b"return (12, 12 + n * 8)")


def test_documented_numeric_contracts():
    code = "def round_up(x: int, y: int) -> int: 'Round to a multiple of y'; return 1"
    assert "((x + y - 1) // y) * y" in candidates(code, None)
    code = "def show(n: float) -> str: 'Remove trailing .0 for whole numbers'; return None"
    assert "str(int(n)) if n == int(n) else str(n)" in candidates(code, None)
