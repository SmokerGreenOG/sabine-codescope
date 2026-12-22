"""Independent observations for bounded return-value synthesis."""

import pytest

from sabine_codescope._patterns import hypotheses


@pytest.mark.parametrize(("values", "fn", "expected"), [
    (["xy", "*", "x*y"], lambda s: "*" + s + "*", "'*' + x + '*'"),
    (["b", None, ""], lambda s: "/" if s is None else s, "'/' if x is None else x"),
    (["\nab", "cd\n", 33], lambda s: str(s).strip("\n"), "str(x).strip('\\n')"),
    (["abc ::x", "d ::q", "un:cut", "p q"], lambda s: s.partition(" ::")[0],
     "x.partition(' ::')[0]"),
    (["ab", "bb", "ca", "yx"], lambda s: s[0] <= s[1], "x[0] <= x[1]"),
    (["7a", "z3", "0!"], lambda s: s[0].isdigit(), "x[0].isdigit()"),
    ([2, "k", False], lambda s: (s,), "(x,)"),
])
def test_one_parameter(values, fn, expected):
    pairs = [({"x": x}, fn(x)) for x in values]
    assert expected in hypotheses("def f(x): return None", pairs)


@pytest.mark.parametrize(("fn", "expected"), [
    (lambda x, y: (x, y) if x != y else (x,), "(x, y) if x != y else (x,)"),
    (lambda x, y: (min(x, y), max(x, y)), "(x, y) if x < y else (y, x)"),
    (lambda x, y: (x, y), "(x, y)"),
    (lambda x, y: -(-x // y) * y, "-(-x // y) * y"),
    (lambda x, y: (x // y) * y, "(x // y) * y"),
    (min, "min(x, y)"),
])
def test_two_parameters(fn, expected):
    pairs = [({"x": x, "y": y}, fn(x, y)) for x in range(-4, 5) for y in range(1, 4)]
    assert expected in hypotheses("def f(x, y): return None", pairs)


def test_nullable_and_flag():
    rows = [({"x": x, "y": y}, y if x is None else max(x, y))
            for x in [None, 0, 3] for y in [1, 2]]
    assert "y if x is None else max(x, y)" in hypotheses("def f(x,y): return None", rows)
    flags = [({"x": x, "y": y}, y or x.startswith("!!") or not x.startswith("!"))
             for x in ["", "!one", "!!two", "three"] for y in [False, True]]
    assert "y or x.startswith('!!') or not x.startswith('!')" in hypotheses(
        "def f(x,y): return None", flags)


@pytest.mark.parametrize("value", [(1, 2, 3), (object(),), ([],), ("x" * 257,), ((1,),)])
def test_bad_tuple_observation(value):
    with pytest.raises(ValueError):
        list(hypotheses("def f(x): return None", [({"x": 1}, value)] * 3))


@pytest.mark.parametrize(("values", "fn", "expected"), [
    (["a !b", " c ", "abc!z", "z"], lambda s: s.partition("!")[0].strip(),
     "x.partition('!')[0].strip()"),
    (["aB", "abc", "ABC"], lambda s: s[0].upper() + s[1:] + "Tag",
     "x[0].upper() + x[1:] + 'Tag'"),
    (["3", "7.9", "2"], float, "float(x)"),
    (["+", "x+y", "t"], lambda s: "+" + s.replace("+", "!!!") + "+",
     "'+' + x.replace('+', '!!!') + '+'"),
    (range(10), lambda v: max(3 * v + 2, 10), "max(3 * x + 2, 10)"),
    (range(5), lambda v: 4 * v - 3, "4 * x - 3"),
])
def test_composed_edges(values, fn, expected):
    examples = [({"x": x}, fn(x)) for x in values]
    assert expected in hypotheses("def f(x): return None", examples)


def test_tuple_with_indexed_sum():
    examples = [({"x": s, "y": t}, (s[0], s[0] + t)) for s, t in
                [("xy", "1"), ("a", "b"), ("zq", "r")]]
    assert "(x[0], x[0] + y)" in hypotheses("def f(x,y): return None", examples)


@pytest.mark.parametrize(("values", "fn", "expected"), [
    (["abc", "Az", "."], lambda s: "/".join(s), "'/'.join(x)"),
    ([" x Z", "BANANA", "a  b"], lambda s: "-".join(s.split()).lower(),
     "'-'.join(x.split()).lower()"),
    (["a-X", "y-z", "-ab-"], lambda s: s.replace("-", "_").strip("_"),
     "x.replace('-', '_').strip('_')"),
    (["a\\!", "b\\\\b", "abc"], lambda s: s.replace("\\!", "!").replace("\\\\", "\\"),
     r"x.replace('\\!', '!').replace('\\\\', '\\')"),
    (["!\"#$%&'()*+,-./:;<=>?@|", "a  b", "a|b"],
     lambda s: " ".join(s.split()).replace("|", "\\|"),
     r"' '.join(x.split()).replace('|', '\\|')"),
    ([0, 1, 2, 4], lambda x: 1.0 / x if x else 0.0, "1.0 / x if x else 0.0"),
    (["1.2", 4, "0.1"], lambda x: int(float(x)), "int(float(x))"),
    ([-5, 0, 5, 9.0], lambda x: x // 3, "x // 3"),
])
def test_joined_and_numbers(values, fn, expected):
    examples = [({"x": x}, fn(x)) for x in values]
    assert expected in hypotheses("def f(x): return None", examples)


@pytest.mark.parametrize(("fn", "expected"), [
    (lambda x, y: 1.0 if x >= y else 0.0, "1.0 if x >= y else 0.0"),
    (lambda x, y: x / y * 1000, "x / y * 1000"),
    (lambda x, y: max(x // y, 2), "max(x // y, 2)"),
])
def test_ratios(fn, expected):
    examples = [({"x": x, "y": y}, fn(x, y)) for x in [-2, 1, 11] for y in [1, 4]]
    assert expected in hypotheses("def f(x,y): return None", examples)


def test_paired_template_and_null_guard():
    rows = [({"a": x, "b": y}, "[" + x + "]: " + y)
            for x, y in [("a", "b"), ("z", "Q"), ("", "word")]]
    assert "'[' + a + ']: ' + b" in hypotheses("def f(a,b): return None", rows)
    nullable = [({"a": x, "b": "!"}, None if x is None else x + "!") for x in [None, "A", "B"]]
    assert "None if a is None else a + b" in hypotheses("def f(a,b): return None", nullable)
