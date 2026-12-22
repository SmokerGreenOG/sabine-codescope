import ast

import pytest

from sabine_codescope import EditRejected, build_index, open_index
from sabine_codescope.repair import _counterpart


@pytest.mark.parametrize("line", ["\n", "\r\n"])
def test_mask_is_opt_in_and_checked(tmp_path, line):
    root = tmp_path / "source"
    root.mkdir()
    source = line.join(["def vmin(é):", "    return min(é[0], é[2])",
                        "def vmax(é):", '    """é 42"""', "    return 42", ""])
    path = root / "maths.py"
    raw = source.encode("utf-8-sig")
    path.write_bytes(raw)
    cache = tmp_path / "index"
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("vmax")
    seen = []

    def propose(text, reason):
        seen.append(text)
        return "42"

    def check(p, data, receipt):
        return data == raw.replace(b"return 42", "return max(é[0], é[2])".encode())

    with pytest.raises(EditRejected):
        task.repair_return(propose, check, pytest.fail)
    assert seen[-1].endswith("return 42")
    assert task.repair_return(propose, check, check, mask_constant=True)
    assert seen[-1].endswith("return None") and '"""é 42"""' in seen[-1]
    with pytest.raises(EditRejected):
        task.repair_return(propose, lambda *_: False, pytest.fail, mask_constant=True)
    assert path.read_bytes() == raw


@pytest.mark.parametrize("expr", ["min(x.y)", "min(other)", "min(x[call()])",
                                  "min(x, key=other)", "min(*x)", "other(x)"])
def test_peer_ignores_unsupported_access(expr):
    module = ast.parse(f"def vmin(x): return {expr}\ndef vmax(x): return 1")
    assert _counterpart(module, module.body[-1]) is None


def test_observed_wrapper_preserves_whitespace():
    from sabine_codescope._patterns import hypotheses

    context = "def wrap(value): return ..."
    samples = [({"value": x}, "[ " + x + " ]") for x in (" a ", "B")]
    assert not list(hypotheses(context, samples))
    assert list(hypotheses(context, samples, allow_pair=True)) == ["'[ ' + value + ' ]'"]
    for bad in ["[B]", "B-B", "B", 3, "Z" * 25 + "B"]:
        assert not list(hypotheses(context, [samples[0], ({"value": "B"}, bad)], allow_pair=True))


def test_split_requires_distinct_evidence():
    from sabine_codescope._patterns import hypotheses

    def infer(x, y):
        return list(hypotheses("def tokenize(s): return None",
                               [({"s": x}, x.split()), ({"s": y}, y.split())], allow_pair=True))

    assert infer(" ", "word") == ["s.split()"]
    assert infer("A B", "Z") == ["s.split()"]
    assert not infer("aa", "bb")


def test_separator_alternatives_preserve_split_limit_and_index():
    from sabine_codescope.repair import _variants

    proposals = list(_variants(b"path.rsplit(',', 1)[-1]", separators=True))
    assert b"path.rsplit('/', 1)[-1]" in proposals
    assert b"path.rsplit('.', 1)[-1]" in proposals
    assert len(proposals) <= 12
    assert b"obj.split('/')" not in list(_variants(b"obj.split(key)", separators=True))
