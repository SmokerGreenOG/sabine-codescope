"""Independent tests for patterns with scalar and bounded sequence results."""

import pytest

from sabine_codescope._patterns import hypotheses


def unary(xs, fn):
    return set(hypotheses("def f(v): return 0", [({"v": x}, fn(x)) for x in xs]))


def binary(xs, fn):
    return set(hypotheses("def f(x,y): return 0", [({"x": x, "y": y}, fn(x, y)) for x, y in xs]))


def test_prefix_and_spacing():
    assert "'key=' + str(v)" in unary(["Q", 2, None], lambda v: "key=" + str(v))
    assert "'P.' + v[1:]" in unary(["aa", "bb", "cc"], lambda v: "P." + v[1:])
    assert "'p_' + v.lower().replace('.', ':')" in unary(
        ["Aa.", "Bob", "Z.A"], lambda v: "p_" + v.lower().replace(".", ":"))
    assert "str(v) if v else ''" in unary(["hello", 3, 0, None], lambda v: str(v) if v else "")
    assert "len(v) - len(v.rstrip('0'))" in unary(
        ["12", "000", "10"], lambda v: len(v) - len(v.rstrip("0")))
    assert "0.0 - v" in unary([1, 0, -1.5], lambda v: 0.0 - v)


def test_lists_and_identity():
    xs = [(1, 1), (False, 0), (None, None), ("a", "b")]
    assert "[] if y is None else [x, y]" in binary(xs, lambda x, y: [] if y is None else [x, y])
    assert "[y, x]" in binary(xs, lambda x, y: [y, x])
    assert "x is y" in binary(xs, lambda x, y: x is y)
    assert "x is not y" in binary(xs, lambda x, y: x is not y)
    assert "x is y" not in binary(xs, lambda x, y: x == y)
    for result in ([1, 2, 3], [None, []], [object()], [float("inf")]):
        with pytest.raises(ValueError):
            unary([1, 2, 3], lambda _: result)


def test_products_and_ratios():
    xs = [(a, b) for a in range(-5, 6) for b in range(1, 8)]
    assert "(x - y) / y" in binary(xs, lambda x, y: (x - y) / y)
    assert "int(round(x * y / 10))" in binary(xs, lambda x, y: round(x * y / 10))
    assert "float(y and x * 1000.0 / y)" in binary(xs + [(4, 0)], lambda x, y: float(y and x * 1000.0 / y))
    assert "(x * (y // 2) * 3 + 3) // 4 * 4" in binary(
        xs, lambda x, y: (x * (y // 2) * 3 + 3) // 4 * 4)
    assert "x * y / (1 + (x - 1) * y)" in binary(
        [(x, y) for x in (2, 3, 4) for y in (0.25, 0.75)], lambda x, y: x * y / (1 + (x - 1) * y))


def test_observed_region_requires_nearby_counterexample():
    xs = [(-1, 2), (0, 3), (2, 2), (2, 7), (150, 2)]
    def inside(x, y):
        return min(x, y) >= 0 and max(x, y) <= 7

    assert not any("max(" in candidate for candidate in binary(xs, inside))
    assert "min(x, y) >= 0 and max(x, y) <= 7" in binary(xs + [(3, 8)], inside)
    assert "x < -(y // 2) or x > (y - 1) // 2" in binary(
        [(x, y) for x in range(-5, 6) for y in range(1, 7)],
        lambda x, y: x < -(y // 2) or x > (y - 1) // 2)


def test_namespace_separator_requires_evidence():
    xs = [("math", "math"), ("math.log", "math"), ("maths", "math"), ("a", "b")]
    assert "x == y or x.startswith(y + '.')" in binary(
        xs, lambda x, y: x == y or x.startswith(y + "."))


def test_segment_edges_and_vocabulary():
    xs = ["  |Hi|:tail", "Foo||", "/B", None, "  Hi  ", "x|:extra"]
    assert "(v or '').strip().strip('|').partition(':')[0].rstrip('|')" in unary(
        xs, lambda v: (v or "").strip().strip("|").partition(":")[0].rstrip("|"))
    assert "v.strip('!')" in unary(["!a!", "b!c", "!!!"], lambda s: s.strip("!"))
    assert "str(v).lower().removeprefix('abc')" in unary(
        ["aBc4", "X", "abc", 9], lambda s: str(s).lower().removeprefix("abc"))
    flags = [(0, "red"), (True, "red"), (True, "red!"), (True, "blue")]
    assert "x and 'red' in y" in binary(flags, lambda flag, s: flag and "red" in s)


def test_quadratic_rejects_an_inconsistent_observation():
    xs = [(x, y) for x in range(-4, 6) for y in range(2)]
    expr = "x * x + 3 * x - y + 5"
    assert expr in binary(xs, lambda x, y: x*x + 3*x - y + 5)
    assert expr not in binary(xs, lambda x, y: x*x + 3*x - y + 5 + (x == 3))


def test_rotation_and_edge_selection():
    xs = ["abc", "zxq", "four", "abcde"]
    assert "v[2:] + v[:2]" in unary(xs, lambda v: v[2:] + v[:2])
    assert "v[1]" in unary(xs, lambda v: v[1])
    assert "v[2:] or '?'" in unary(xs + ["", "a"], lambda v: v[2:] or "?")


def test_normalized_first_character():
    xs = [None, "ABC_x", "A", "HELLO", "", "!123", "zzz"]
    assert "(v or '').replace('_', ' ').capitalize()" in unary(
        xs, lambda v: (v or "").replace("_", " ").capitalize())
    assert "(v or '')[:1].lower() + (v or '')[1:]" in unary(
        xs, lambda v: v[:1].lower() + v[1:] if v else "")
    assert "bool(v and v[0].upper() == v[0] and not v.startswith('!'))" in unary(
        xs, lambda v: bool(v and v[0].upper() == v[0] and not v.startswith("!")))


def test_pair_projections():
    xs = [("a.b", ".b"), ("x", "j"), ("7", "7")]
    assert "x.removesuffix(y)" in binary(xs, lambda x, y: x.removesuffix(y))
    assert "(x + y - 1) // y" in binary(
        [(1, 2), (5, 3), (0, 7), (19, 6)], lambda x, y: (x + y - 1) // y)


def test_conditional_transform_and_ratio():
    rows = [(" ABC ", True), (" ABC ", False), (" b ", False)]
    assert "x if y else x.strip()" in binary(rows, lambda x, y: x if y else x.strip())
    assert "-(-x // y)" in binary([(1.1, 1), (12, 4), (-3, 2)], lambda x, y: -(-x // y))
    assert "v.isalnum() or v == '-'" in unary(
        ["Hi", "-", "?", "a#"], lambda s: s.isalnum() or s == "-")


def test_expression_alternatives_stay_bounded():
    from sabine_codescope.repair import _variants

    options = list(_variants(b"(tag + 'a', tag + 'b', tag + 'c')"))
    assert b"('a' + tag, tag + 'b', tag + 'c')" in options
    assert len(set(options)) == len(options) <= 12
    assert b"not key or key == 'a' or key == 'b'" in _variants(b"key == 'a' or key == 'b'")
    assert not any(v and b"not " in v for v in _variants(b"active or paused"))
    assert b"0 + value" not in _variants(b"value + 0")


def test_compound_text_rules():
    from sabine_codescope._operations import _composed_text

    words = [("  a!1 more", "a"), ("Bb cc", "Bb"), ("test!x", "test")]
    assert "x.split()[0].partition('!')[0]" in _composed_text("x", words)
    cleaned = [("  A/B ", "a_b"), ("Q.Z", "q_z"), (" A ", "a")]
    assert "x.strip().lower().replace('.', '_').replace('/', '_')" in _composed_text("x", cleaned)
    cases = [("%2", "%"), ("%3", ":"), ("plain", "plain")]
    assert not list(_composed_text("x", cases))
    cases.append(("%23", "%3"))
    assert list(_composed_text("x", cases)) == ["x.replace('%3', ':').replace('%2', '%')"]
    assert not list(_composed_text("x", cases + [("x%3", "x%3")]))
