import ast

import pytest

from sabine_codescope import EditRejected, build_index, open_index
from sabine_codescope._intent import candidates, conventions, join_default


def test_prefer_structure_but_never_skip_validation(tmp_path):
    root, cache = tmp_path / "r", tmp_path / "c"
    root.mkdir()
    original = "def low_min(x): return min(x[0], x[1])\ndef low_max(x): return 0\n"
    (root / "pair.py").write_text(original, newline="\n")
    build_index(root, cache_dir=cache)
    task = open_index(root, cache_dir=cache).agent_task("low_max")
    seen = []

    def reject(path, data, receipt):
        seen.append(data)
        return False

    with pytest.raises(EditRejected):
        task.repair_return(lambda *_: "max(x)", reject, pytest.fail, mask_constant=True)
    assert seen[0].endswith(b"return max(x[0], x[1])\n")
    assert seen[1].endswith(b"return max(x)\n")


def test_display_label_requires_matching_scope_and_content(tmp_path):
    root, cache = tmp_path / "r", tmp_path / "c"
    root.mkdir()
    (root / "label.py").write_text("def label(items): return ''")
    peer = root / "show.py"
    peer.write_text("def show(items): return ', '.join(items) or 'nothing selected'")
    build_index(root, cache_dir=cache)
    project = open_index(root, cache_dir=cache)
    answer = b"', '.join(items)"
    assert join_default(project, "label.py", answer) == "', '.join(items) if items else 'nothing selected'"
    assert join_default(project, "label.py", b"', '.join(other)") is None
    assert join_default(project, "label.py", b"', '.join(get())") is None
    peer.write_text("def show(items): return ', '.join(items) or 'nothing provided'")
    assert join_default(project, "label.py", answer) is None


@pytest.mark.parametrize(("params", "expected"), [
    ("bitwise_xor(left, right)", "bool(left) != bool(right)"),
    ("percentage_delta(initial, current)", "(current - initial) / abs(initial) * 100 if initial else 0.0"),
    ("decapitalize_text(word)", "word[:1].lower() + word[1:]"),
    ("to_float(amount)", "float(amount) if amount is not None else amount"),
    ("pluralize_count(n, suffix='s')", "'' if n == 1 else suffix"),
])
def test_local_templates(params, expected):
    context = f"def {params}: return None"
    assert expected in candidates(context, None)
    ast.parse(expected, mode="eval")


def test_documentation_never_becomes_code():
    source = 'def clean(s):\n    """Strips quotes. run_code()"""\n    return None'
    assert list(candidates(source, None)) == ["""s.strip("\\"'")"""]
    module = ast.parse(source)
    assert not conventions(module, module.body[0])


def test_segment_optional_result_respects_return_annotation():
    source = "def last_segment(resource_id: str) -> str: return None"
    assert all("None" not in candidate for candidate in candidates(source, None))


def test_real_domain_preserves_tuple_shape():
    source = "def valid_acosh(x): return None"
    assert list(candidates(source, b"(x > 0,)")) == ["(x >= 1,)"]
    assert not list(candidates(source, b"x > 0"))
