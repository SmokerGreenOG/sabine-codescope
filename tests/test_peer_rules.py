import ast

from sabine_codescope import build_index, open_index
from sabine_codescope._intent import candidates, conventions
from sabine_codescope._peer_rules import related


def _index(root, peer):
    src = root / "src"
    src.mkdir()
    (src / "shared.py").write_text(peer)
    (src / "target.py").write_text("def key(name): return None")
    build_index(src, cache_dir=root / "cache")
    return open_index(src, cache_dir=root / "cache")


def test_suffix_shape_reuses_only_allowlisted_methods(tmp_path):
    p = _index(tmp_path, """def a(val): return f"{val.strip().upper()}.id"
def b(val): return f"{val.delete().lower()}.tag"
""")
    context = "def key(name): return None"
    assert related(p, "target.py", context, b"name + '.id'", ()) == "name.strip().upper() + '.id'"
    assert related(p, "target.py", context, b"name + '.tag'", ()) is None
    (p.root / "shared.py").write_text("def a(val): return f'{val.lower()}.id'")
    assert related(p, "target.py", context, b"name + '.id'", ()) is None


def test_conflicting_suffix_conventions(tmp_path):
    p = _index(tmp_path, """def a(x): return f"{x.strip()}.id"
def b(x): return f"{x.upper()}.id"
""")
    assert related(p, "target.py", "def key(name): return None", b"name + '.id'", ()) is None


def test_schema_requires_existing_key_and_matching_attribute(tmp_path):
    p = _index(tmp_path, """def replace_category(obj):
    if obj.label == 'BaseClass':
        obj.label = 'PublicName'
    if obj.label == 'BaseClass':
        obj.description = 'OtherValue'
""")
    context = "def normalize_category(category): return None"
    assert related(p, "target.py", context, b"category", ()) is None
    assert related(p, "target.py", context, b"category", {("schema", "BaseClass")}) == (
        "'BaseClass' if category == 'PublicName' else category"
    )


def test_known_interval_and_distinct_units():
    source = '''def advance_time(clock, unit="micro"):
    """Update at 20 Hz."""
    return None
'''
    module = ast.parse(source + 'advance_time(0, "milli")')
    flags = conventions(module, module.body[0])
    assert list(candidates(source, None, flags)) == [
        "int(clock + 50000) if unit == 'micro' else clock + 50"
    ]
    assert not list(candidates(source, None))


def test_cache_key_does_not_inherit_field_normalization():
    source = "def normalize_cache_key(host): return None"
    assert list(candidates(source, b"host")) == ["host.removesuffix('/')"]

def test_infer_rounded_unit_scale_only_from_consistent_values():
    from sabine_codescope._patterns import hypotheses

    source = "def units(size, digits): return None"
    samples = [({"size": 8, "digits": 3}, 10.0), ({"size": 12, "digits": 5}, 15.0)]
    assert list(hypotheses(source, samples, allow_pair=True)) == ["round(1.25 * size, digits)"]
    assert not list(hypotheses(source, samples))
    samples[1] = ({"size": 12, "digits": 5}, 15.01)
    assert not list(hypotheses(source, samples, allow_pair=True))


def test_tolerance_candidate_preserves_operands():
    assert "abs(d) <= tol" in candidates("def close(d, tol): return None", b"abs(d) < tol")
    assert not list(candidates("def close(d, tol): return None", b"abs(other) < tol"))
