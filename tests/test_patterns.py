"""Host assertions must never become model prompts or bypass staging checks."""

import pytest

from sabine_codescope import EditRejected, build_index, open_index
from sabine_codescope._patterns import hypotheses


@pytest.mark.parametrize(("inputs", "outputs", "expected"), [
    (["Jean", "ALICE", "Joe"], ["jean", "alice", "joe"], "x.lower()"),
    (["x", "y", "z"], ["x!", "y!", "z!"], "x + '!'"),
    (["x", "y", "z"], ["ax", "ay", "az"], "'a' + x"),
    (["US:A", "US:B", "C.D"], ["a", "b", "c-d"], "x.lower().removeprefix('us:').replace('.', '-')"),
    ([0, 3, 5], [0, -6, -10], "x * -2"),
    ([None, 0, 2], [None, "0", "2"], "None if x is None else str(x)"),
])
def test_candidates(inputs, outputs, expected):
    examples = [({"x": x}, y) for x, y in zip(inputs, outputs)]
    assert expected in hypotheses("def convert(x): return 1", examples)


def test_two_arguments():
    flags = [({"a": x, "b": mode}, not x if mode == "reverse" else x)
             for x in (False, True) for mode in ("reverse", "normal")]
    assert list(hypotheses("def apply(a,b): return False", flags)) == [
        "not a if b == 'reverse' else a"
    ]
    samples = [({"x": a, "y": b}, a if a in b else None)
               for a, b in [("a", "bc"), ("b", "bx"), ("q", "ba")]]
    assert list(hypotheses("def find(x,y): return None", samples)) == [
        "x if x in y else None"
    ]


def test_reject_unsafe_and_uninformative_examples():
    source = "def f(x): return 0"
    for pair in [({"other": 1}, 3), ({"x": []}, 5), ({"x": 1}, "x" * 257),
                 ({"x": float("nan")}, 2)]:
        with pytest.raises(ValueError):
            list(hypotheses(source, [pair] * 3))
    with pytest.raises(ValueError):
        list(hypotheses(source, [({}, 0)] * 257))
    assert not list(hypotheses(source, [({"x": 1}, 2)] * 3))


def test_one_call_and_mandatory_independent_validation(tmp_path):
    root, cache = tmp_path / "src", tmp_path / "cache"
    root.mkdir()
    original = b"def scale(amount): return 0\n"
    (root / "maths.py").write_bytes(original)
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("scale")
    examples = [({"amount": n}, n * 13) for n in (1, 2, 4)]
    prompts = []

    def propose(context, reason):
        prompts.append(context)
        return "not valid syntax!"

    def validate(path, data, receipt):
        return data == b"def scale(amount): return amount * 13\n"

    assert task.repair_return(propose, validate, validate, examples=examples)
    assert prompts == [original.decode().strip()]
    with pytest.raises(EditRejected):
        task.repair_return(propose, lambda *_: False, pytest.fail, examples=examples)
    assert (root / "maths.py").read_bytes() == original


@pytest.mark.parametrize(("inputs", "outputs", "expected"), [
    (["ap", "bp", "cp"], ["a", "b", "c"], "x.removesuffix('p')"),
    (["a-X  ", "b-X", "c  "], ["a", "b", "c"], "x.strip().removesuffix('-X')"),
    (["a", "b|", "c"], ["|a|", "|b|||", "|c|"], "'|' + x.replace('|', '||') + '|'"),
    ([0, 3, 5], ["0", "3", "5"], "str(x)"),
    (["14", "z", "2"], [14, -4, 2], "int(x) if x.isdigit() else -4"),
    ([1, 3, 9], [0.1, 0.3, 0.9], "x / 10"),
    ([0, 1, 4, 7, 9], [0, 1, 3, 5, 6], "round(x * 2 / 3)"),
])
def test_inferred_operations(inputs, outputs, expected):
    examples = [({"x": x}, y) for x, y in zip(inputs, outputs)]
    assert expected in hypotheses("def convert(x): return 1", examples)


@pytest.mark.parametrize(("inputs", "outputs", "expected"), [
    (["ab", "cde", "fgh"], ["b", "e", "h"], "x[-1:]"),
    (["ab", "cde", "fgh"], ["a", "c", "f"], "x[:1]"),
    ([None, "!ab", "cde"], [None, "ab", "cde"], "None if x is None else x.removeprefix('!')"),
    (["aa+", "+b", "a+b"], ["aa", "b", "a b"], "x.replace('+', ' ').strip()"),
    (["3", "7.5", 21], [0.3, 0.75, 2.1], "float(x) / 10"),
    ([0, 7, 42, 155], [0.0, 0.1, 0.4, 1.6], "round(x / 100, 1)"),
    (["p/h/v", "abc/v/", "x/", "zz"], ["p", "abc", "x", "zz"],
     "x.rstrip('/').removesuffix('/h/v').removesuffix('/v')"),
])
def test_composed_transforms(inputs, outputs, expected):
    examples = [({"x": x}, y) for x, y in zip(inputs, outputs)]
    assert expected in hypotheses("def convert(x): return 1", examples)


def test_escape_literal_and_conditional_linear_transform():
    rows = [({"x": x}, str(x).replace("!", "!!").replace("?", "!?"))
            for x in ["?", "!", "a?b!", "none", 12]]
    assert "str(x).replace('!', '!!').replace('?', '!?')" in hypotheses(
        "def escape(x): return ''", rows
    )
    pairs = [({"v": v, "f": f}, 30 - v * 3 if f else v * 3)
             for v in range(6) for f in (True, False)]
    assert "30 - v * 3 if f else v * 3" in hypotheses("def adjust(v,f): return 0", pairs)
    pairs[-1] = (pairs[-1][0], 91)
    assert not list(hypotheses("def adjust(v,f): return 0", pairs))


@pytest.mark.parametrize(("values", "expected"), [
    ([None, 0, 1, 5], "False if x is None else x"),
    (["A!Z", "C?X", "!?"], "x.replace('!', '-').replace('?', '-')"),
    (["abcdefghijklmn", "different long sequence", "abc"], "x[:11]"),
    ([0.0, 0.1, 1.2, 1.5, 1.8], "round(x * 4) / 4"),
])
def test_more_patterns(values, expected):
    def reference(x):
        if values[0] is None:
            return False if x is None else x
        if values[0] == "A!Z":
            return x.replace("!", "-").replace("?", "-")
        if type(x) is str:
            return x[:11]
        return round(x * 4) / 4

    examples = [({"x": x}, reference(x)) for x in values]
    assert expected in hypotheses("def f(x): return 1", examples)


def test_ambiguous_slice_is_not_inferred():
    from sabine_codescope._transforms import sequence_patterns

    assert not list(sequence_patterns("x", [("aaaa", "aa"), ("bb", "bb"), ("c", "c")]))


@pytest.mark.parametrize(("op", "expr"), [
    (lambda x: min(80, round(x * 7 / 13)), "min(80, round(x * 7 / 13))"),
    (lambda x: max(-8, round(x * 3 / 7)), "max(-8, round(x * 3 / 7))"),
    (lambda x: int((x + 1) * 5 / 12), "int((x + 1) * 5 / 12)"),
    (lambda x: min(60, max(-5, round(x * 3 / 4))), "min(60, max(-5, round(x * 3 / 4)))"),
])
def test_bounded_scales(op, expr):
    observations = [({"amount": x}, op(x)) for x in range(-80, 175)]
    assert expr.replace("x *", "amount *").replace("(x +", "(amount +") in hypotheses(
        "def transform(amount): return 0", observations
    )


def test_float_conversion_order_and_sign():
    observations = [({"v": x}, x / 7 * 3) for x in (-19, -0.0, 0, 1, 9.3, 17)]
    assert "v / 7 * 3" in hypotheses("def convert(v): return 1", observations)


@pytest.mark.parametrize(("values", "reference", "expected"), [
    (["", "x", "z"], lambda s: s or None, "x or None"),
    (["", "a", "b/", "c"], lambda s: s + "/" if s and not s.endswith("/") else s,
     "x + '/' if x and not x.endswith('/') else x"),
    (["abc", " aD ", "ef"], lambda s: s.strip().upper(), "x.strip().upper()"),
    (["az", "a!", "c!"], lambda s: s.replace("!", "&#33;"), "x.replace('!', '&#33;')"),
    (["x.y", "ab", "d.f"], lambda s: s.partition(".")[0], "x.partition('.')[0]"),
    ([" A_", "B-", "a_ b-"], lambda s: s.lower().replace("_", "").replace("-", "").strip(),
     "x.lower().replace('-', '').replace('_', '').strip()"),
    (["5", "59", "96", "1200"], lambda s: round(int(s) / 30), "round(int(x) / 30)"),
    ([-1, 0, 1, 2, 4, 6, 8], lambda x: x if x <= 1 else x / 10, "x if x <= 1 else x / 10"),
])
def test_composite_rules(values, reference, expected):
    examples = [({"x": x}, reference(x)) for x in values]
    assert expected in hypotheses("def transform(x): return 1", examples)


def test_ramp_requires_interior_values():
    from sabine_codescope._scales import ramp

    pairs = [(x, max(0.0, min(80.0, 80.0 * (x - 1.5) / 3.2))) for x in range(8)]
    assert list(ramp("v", pairs)) == ["max(0.0, min(80.0, 80.0 * (v - 1.5) / 3.2))"]
    assert not list(ramp("v", [pairs[0], pairs[2], pairs[-1]]))


def test_boolean_pair():
    examples = [({"x": a, "y": b}, bool(a and b and a != b))
                for a in range(4) for b in range(4)]
    assert "bool(x and y and x != y)" in hypotheses("def test(x,y): return None", examples)


@pytest.mark.parametrize(("op", "expected"), [
    (lambda x, y: y / x, "y / x"),
    (lambda x, y: x and x <= y, "x and x <= y"),
    (lambda x, y: (x > y) - (x < y), "(x > y) - (x < y)"),
    (lambda x, y: abs(x - y) <= 2, "abs(x - y) <= 2"),
])
def test_ordered_operations(op, expected):
    examples = [({"x": x, "y": y}, op(x, y)) for x in range(-3, 4)
                for y in range(-3, 4) if x or "/" not in expected]
    assert expected in hypotheses("def f(x, y): return 1", examples)


def test_escape_requires_interaction_evidence():
    examples = [({"x": s}, s.replace(" ", "\\040")) for s in ["a ", "b c", "d"]]
    assert not list(hypotheses("def f(x): return ''", examples))
    examples.append(({"x": "\\ "}, "\\\\040"))
    assert list(hypotheses("def f(x): return ''", examples))


def test_fixed_drop_and_character_set():
    cases = [({"x": s}, s[:-3]) for s in ["a", "abcde", "foobarbaz"]]
    assert "x[:-3]" in hypotheses("def f(x): return ''", cases)
    cases = [({"x": s}, s in "0123456789") for s in ["", "3", "45", "a", "99"]]
    assert "x in '0123456789'" in hypotheses("def f(x): return False", cases)
