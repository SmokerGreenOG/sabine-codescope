"""Behavioral checks must reject contradictory evidence without running inputs."""
import ast

import pytest

from sabine_codescope.repair_learning import RepairPolicy, _reviewed_bound, learned_kind


def prediction(src, veto=0, extra=(), literal="{item}.dat"):
    tree = ast.parse(src)
    parents = {v: k for k in ast.walk(tree) for v in ast.iter_child_nodes(k)}
    node = next(n for n in parents if isinstance(n, ast.Constant) and n.value == literal)
    policy = RepairPolicy((("relation/paired-field", 5, 3, 3, 3, veto), *extra))
    return learned_kind(node, parents, _reviewed_bound, policy)


MAPPING = '''def collect(item, left, right):
    result = {}
    if left:
        result["{item}.dat"] = left
    if right:
        result[f"{item}.idx"] = right
    return result
'''

PARALLEL = '''def collect(rows):
    a = {}
    b = {}
    for i, item in rows:
        a[i] = "{item}.dat"
        b[i] = f"{item}.idx"
    return a, b
'''

PAIR = '''def collect(item):
    if item.endswith(".dat"):
        return (item,)
    choices = (item, "{item}.dat")
    return choices
'''


@pytest.mark.parametrize("src", [MAPPING, PARALLEL, PAIR])
def test_behavior_needs_activation_without_veto(src):
    assert prediction(src) == "dotted_name"
    assert prediction(src, veto=1) is None


@pytest.mark.parametrize("src", [
    MAPPING.replace("{item}.idx", "{other}.idx"),
    MAPPING.replace("{item}.idx", "{item!r}.idx"),
    MAPPING.replace("{item}.idx", "{item:>3}.idx"),
    MAPPING.replace(".idx", ".dat"),
    MAPPING.replace(".idx", ".exe"),
    MAPPING.replace(".idx", ".secret"),
    MAPPING.replace("result = {}", "result = external"),
    MAPPING.replace("if right:", "if (item := right):"),
    MAPPING.replace("if right:", "if (item := danger()):"),
    MAPPING.replace("return result", "return result.format()"),
    MAPPING.replace("return result", "return eval(result)"),
    PARALLEL.replace("b[i]", "b[item]"),
    PARALLEL.replace("b[i]", "a[i]"),
    PARALLEL.replace("return a, b", "alias = b\n    return a, alias"),
    PARALLEL.replace("b = {}", "b = {}\n    b = external"),
    PAIR.replace('endswith(".dat")', 'endswith(".other")'),
    PAIR.replace('endswith', 'startswith'),
    PAIR.replace('return (item,)', 'return (other,)'),
    PAIR.replace('return choices', 'return choices.format()'),
])
def test_no_speculative_repair(src):
    assert prediction(src) is None


@pytest.mark.parametrize("peer", [
    'f"{tag}/{item}.dat"', 'f"{item}-{tag}.dat"', 'f"{item}{tag}.dat"',
])
def test_optional_branch_predicts_missing_projection(peer):
    src = 'def make(item, tag):\n    return ' + peer + ' if tag else "{item}.dat"'
    assert prediction(src) == "dotted_name"
    assert prediction(src, veto=1) is None
    assert prediction(src, extra=(("alternate", 7, 4, 3, 3, 1),)) is None
    assert prediction(src, extra=(("alternate", 1, 1, 0, 0, 0),)) is None
    for bad in (src.replace('if tag', 'if flag'), src.replace('if tag', 'if not tag'),
                src.replace('{tag}', '{other}'), src.replace('{item}', '{item!r}', 1),
                src.replace('.dat', '.other', 1), src.replace('tag', 'password')):
        assert prediction(bad) is None


def test_mapping_roundtrip_needs_independent_opposite_access():
    src = ('class Index:\n'
           '    def add(self, item, value):\n'
           '        self.rows[f"{item}.dat"] = value\n'
           '    def fetch(self, item):\n'
           '        return self.rows["{item}.dat"]\n')
    assert prediction(src) == "dotted_name"
    assert prediction(src, veto=1) is None
    assert prediction(src.replace('f"', '"').replace('return self.rows["', 'return self.rows[f"')) == "dotted_name"
    for bad in (src.replace('self.rows', 'self.others', 1),
                src.replace('self.rows[f"{item}.dat"] = value', 'return self.rows[f"{item}.dat"]'),
                src.replace('self, item, value', 'self, value'), src.replace('.dat', '.other', 1),
                src.replace('def add', '@staticmethod\n    def add'),
                src.replace('rows', 'passwords'), src.replace(' = value', ' += value'),
                src.replace('return self', 'self.rows["{item}.dat"] = 1\n        return self'),
                src.rstrip() + '()'):
        assert prediction(bad) is None


def test_guarded_padding_needs_identity_and_absence():
    src = ('def pad(item):\n'
           '    if item and "." not in item:\n'
           '        return "{item}.000"\n'
           '    return item')
    for bad in (src.replace('not in', 'in'), src.replace('return item', 'return other'),
                src.replace('"."', '"-"'), src.replace('and', 'or'),
                src.replace('and "." not in item', 'and "." not in other'),
                src.replace('return item', 'item = other\n    return item'),
                src.replace('.000', '.010')):
        assert prediction(bad, literal=bad.split('return "')[1].split('"')[0]) is None
    assert prediction(src, literal="{item}.000") == "dotted_name"
    assert prediction(src, veto=1, literal="{item}.000") is None


def test_optional_views_need_the_same_input_and_selector():
    src = ('def view(item, mode, other):\n'
           '    if mode == "full":\n'
           '        return "{item}.dat" if item else None\n'
           '    if mode == "base":\n'
           '        return item or None')
    assert prediction(src) == "dotted_name"
    assert prediction(src, veto=1) is None
    for bad in (src.replace('return item', 'return other'), src.replace('or None', 'or 1'),
                src.replace('if mode == "base"', 'if other == "base"'),
                src.replace('if item else', 'if other else'),
                src.replace('base', 'full'), src.replace('else None', 'else 1')):
        assert prediction(bad) is None
