import ast

import pytest

from sabine_codescope._intent import candidates, conventions


def suggestions(header, answer=None, doc="", extra=""):
    context = f"def {header}:\n    {doc!r}\n    return None"
    module = ast.parse(context + "\n" + extra)
    flags = conventions(module, module.body[0])
    result = list(candidates(context, answer, flags))
    for expression in result:
        ast.parse(expression, mode="eval")
    return result


def test_unique_projection_requires_exact_annotation():
    header = "lookup(item: tuple[A, B, C]) -> B"
    assert suggestions(header) == ["item[1]"]
    assert not suggestions(header.replace("A,", "B,"))
    assert not suggestions(header.replace("C]", "...]"))
    assert not suggestions(header.replace("tuple", "list"))


@pytest.mark.parametrize(("signature", "expression"), [
    ("normalize_email(address: str) -> str", "address.strip().lower()"),
    ("normalized_email(address: str | None) -> str | None", "address.strip().lower() if address else None"),
    ("elapsed_millis(start: int, end: int) -> int", "(end - start) * 1000"),
    ("milliseconds(seconds: float) -> int", "round(seconds * 1000)"),
    ("prefix_overlap(a: str, b: str) -> bool", "a.startswith(b) or b.startswith(a)"),
    ("empty_as_none(a: object) -> object", "a or None"),
    ("remaining_count(total: int, used: int) -> int", "max(total - used, 0)"),
    ("bare_media_type(content: str) -> str", "content.split(';', 1)[0].strip().lower()"),
])
def test_shapes(signature, expression):
    assert expression in suggestions(signature)


def test_version_prefix_must_be_unique():
    header = "model_id(value: str) -> str"
    assert not suggestions(header)
    assert suggestions(header, extra="prefix = 'v3/'") == ["value.removeprefix('v3/')"]
    assert not suggestions(header, extra="prefix = 'v3/'\nother = 'v4/'")


def test_unit_conversion_checks_dimension_and_bounds():
    header = "units(volts: float) -> int"
    assert suggestions(header, doc="Steps of 0.5 mV") == ["round(volts * 2000)"]
    for doc in ("Steps of 0.5 mA", "Steps of 0 mV", "Steps of 3 mV"):
        assert not suggestions(header, doc=doc)


def test_mount_requires_literal_path():
    header = "mount(path: str) -> str"
    assert suggestions(header, b"path + '/admin'") == ["path.rstrip('/') + '/admin'"]
    for answer in (b"path + f()", b"path + '/../x'", b"other + '/admin'"):
        assert not suggestions(header, answer)


@pytest.mark.parametrize(("annotation", "result", "empty"), [
    ("Optional[dict[str, int]]", "dict[str, int]", "{}"),
    ("Mapping[str, int] | None", "Mapping[str, int]", "{}"),
    ("None | List[str]", "List[str]", "[]"),
])
def test_container_fallback_requires_matching_non_optional_result(annotation, result, empty):
    code = f"def resolve(items: {annotation}) -> {result}: return None"
    candidate = f"items if items is not None else {empty}"
    assert candidate in candidates(code, b"items")
    assert candidate not in candidates(code, b"items.copy()")
    assert candidate not in candidates(code.replace("-> ", "-> None | "), b"items")
    assert candidate not in candidates(code.replace("int", "bool", 1).replace("str", "bytes", 1), b"items")


@pytest.mark.parametrize(("name", "expected"), [
    ("ceil_div", "-(-n // d)"),
    ("divide_round_up", "-(-n // d)"),
    ("absolute_distance", "float(abs(n - d))"),
])
def test_numeric_operation_requires_full_contract(name, expected):
    result = "float" if "distance" in name else "int"
    code = f"def {name}(n, d) -> {result}: return 0"
    assert expected in candidates(code, None)
    assert expected not in candidates(code.replace(result, "str"), None)


def test_optional_default_preserves_zero_unless_empty_is_explicit():
    code = "def choose(v: int | None, fallback: int) -> int: return 1"
    assert next(candidates(code, b"v or fallback")) == "v if v is not None else fallback"
    assert next(candidates(code.replace("return", "'Fallback on falsy values'; return"), None)) == "v or fallback"


def test_case_conversion_needs_documented_set_format():
    code = "def matches(label: Optional[str], allowed: set[str]) -> bool: 'Upper-case set'; return False"
    expected = "(label or '').upper() in allowed"
    assert expected in candidates(code, None)
    assert expected not in candidates(code.replace("Upper-case", "Mixed"), None)
