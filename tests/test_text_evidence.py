import ast

import pytest

from sabine_codescope._intent import candidates, conventions
from sabine_codescope._text_evidence import repeated_style


def options(context, extra="", answer=b"s"):
    module = ast.parse(context + "\n" + extra)
    return list(candidates(context, answer, conventions(module, module.body[0])))


def test_same_expression_on_distinct_lines_only():
    context = "def clean(s): return None"
    style = "result = s.strip().upper()"
    assert not options(context, style)
    assert not options(context, f"{style}; {style}")
    assert options(context, f"{style}\n{style}") == ["s.strip().upper()"]
    assert not options(context, f"{style}\n{style}\nother = s.lower()")
    assert not options(context, f"{style}\n{style}", b"s.title()")


@pytest.mark.parametrize("expr", [
    "s.removeprefix('secret')", "other.lower()", "s.delete()", "s.data.strip()",
    "s.strip().strip().strip().lower()", "s.upper(value=42)",
])
def test_untrusted_call_cannot_be_copied(expr):
    assert repeated_style(ast.parse(expr + "\n" + expr), "s") is None


@pytest.mark.parametrize(("description", "expect"), [
    ("Convert line endings to newlines", r"v.replace('\r\n', '\n').replace('\r', '\n')"),
    ("Extract the top-level package", "v.split('.', 1)[0]"),
    ("Sort a path by segments", "v.split('/')"),
])
def test_description_without_symbol_hint(description, expect):
    assert expect in options(f"def f(v):\n    {description!r}\n    return None")


def test_optional_numeric_default_handles_unrelated_names():
    assert options("def none_to_42(item): return None") == ["42 if item is None else item"]
    assert not options("def none_to_424242(item): return None")


def test_conversion_to_another_format_does_not_imply_normalization():
    assert not options('def convert_newlines(s):\n    """Convert to markup."""\n    return None')
    assert not options("def normalize_newlines(s):\n    'Preserve all separators.'\n    return None")


@pytest.mark.parametrize(("annotation", "answer", "expected"), [
    ("object", b"s.upper()", "str(s).strip().upper()"),
    ("str | None", b"s.lower()", "(s or '').strip().lower()"),
    ("str", b"s.casefold()", "s.strip().casefold()"),
])
def test_normalization_preserves_operation(annotation, answer, expected):
    signature = f"def normalize_label(s: {annotation}) -> str: return None"
    assert expected in options(signature, answer=answer)
    assert expected not in options(signature, answer=b"other.lower()")
    assert expected not in options(signature, answer=b"s.lower(42)")


@pytest.mark.parametrize("name", ["render_identifier", "quote_identifier"])
def test_delimited_identifiers_require_matching_quotes(name):
    context = f"def {name}(s: str) -> str: return None"
    escaped = """'"' + s.replace('"', '""') + '"'"""
    assert escaped in options(context, answer=b"""'"' + s + '"'""")
    assert escaped not in options(context, answer=b"'[' + s + ']'")
    assert escaped not in options(context, answer=b"""'"' + t + '"'""")


def test_first_letter_case_requires_a_case_operation():
    context = "def proper_case(s: str) -> str: return None"
    expected = "s[:1].upper() + s[1:].lower()"
    assert expected in options(context, answer=b"s.capitalize()")
    assert expected not in options(context, answer=b"s.strip()")
