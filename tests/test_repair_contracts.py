import ast

import pytest

from sabine_codescope import build_index, open_index
from sabine_codescope._intent import candidates, conventions


@pytest.mark.parametrize("accept_first", [True, False])
def test_membership_preserves_case_before_fallback(tmp_path, accept_first):
    source = tmp_path / "source"
    source.mkdir()
    original = "def contains(item, choices): return False"
    (source / "check.py").write_text(original)
    cache = tmp_path / "index"
    build_index(source, cache_dir=cache)
    task = open_index(source, cache_dir=cache).agent_task("contains")
    seen = []

    def validate(_, data, receipt):
        seen.append(data.decode().split("return ")[1])
        return accept_first or seen[-1] == "item.lower() in choices"

    result = task.repair_return(lambda *_: "item in choices", validate,
                                lambda _, data, receipt: data, mask_constant=True)
    expected = ["item in choices"]
    if not accept_first:
        expected.append("item.lower() in choices")
    assert seen == expected
    assert result.decode().endswith(expected[-1])
    assert (source / "check.py").read_text() == original


@pytest.mark.parametrize(("signature", "doc", "expected"), [
    ("strip(s: str) -> str", "", "s.strip()"),
    ("join_url_path(url: str, part: str) -> str", "", "url.rstrip('/') + '/' + part.lstrip('/')"),
    ("to_code(voltage: float) -> int", "1.25 V plus 5 mV per step.", "(round(voltage * 1000) - 1250) // 5"),
    ("unseen(key: str | None, seen: list) -> bool", "", "key is not None and key not in seen"),
    ("decode(ref: str) -> str", "$ref to $defs, ~0 and ~1", "ref.removeprefix('#/$defs/').replace('~1', '/').replace('~0', '~')"),
])
def test_contract_hypotheses(signature, doc, expected):
    options = list(candidates(f"def {signature}:\n    {doc!r}\n    return None", None))
    assert expected in options
    for option in options:
        ast.parse(option, mode="eval")


def test_namespace_prefix_needs_unique_local_evidence():
    source = "def credential_key(kind: str) -> str: return None"
    context = source + "\nif kind.startswith('alpha/'): pass"
    module = ast.parse(context)
    assert list(candidates(source, None, conventions(module, module.body[0]))) == [
        "'alpha' if kind.startswith('alpha/') else kind"
    ]
    module = ast.parse(context + "\nif kind.startswith('beta/'): pass")
    assert not list(candidates(source, None, conventions(module, module.body[0])))
