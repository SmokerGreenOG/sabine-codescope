"""Suppression file parsing, escaping and atomic persistence tests."""
import pathlib
import tempfile

import pytest

from sabine_codescope import suppression


def _root() -> pathlib.Path:
    return pathlib.Path(tempfile.mkdtemp(prefix="cs_sup_"))


def test_load_missing_returns_empty():
    assert suppression.load_suppressions(_root()) == {}


def test_add_save_load_remove_roundtrip_with_escaping():
    root = _root()
    fp1 = "abc123"
    fp2 = "def456"
    suppression.add_suppression(
        root, fp1, "False positive — test \"fixture\"\nsecond line",
        author="SmokerGreenOG", category="dead_function",
        file_path="tests/test_core.py", symbol="test_helper",
    )
    suppression.add_suppression(root, fp2, "path C:\\temp\\x", author="a")
    loaded = suppression.load_suppressions(root)
    assert set(loaded) == {fp1, fp2}
    assert loaded[fp1]["reason"] == "False positive — test \"fixture\" second line"
    assert loaded[fp1]["author"] == "SmokerGreenOG"
    assert loaded[fp1]["category"] == "dead_function"
    assert loaded[fp1]["file"] == "tests/test_core.py"
    assert loaded[fp1]["symbol"] == "test_helper"
    assert loaded[fp1]["date"]
    assert loaded[fp2]["reason"] == "path C:\\temp\\x"
    text = (root / suppression.SUPPRESSIONS_FILE).read_text(encoding="utf-8")
    assert 'fingerprint: "abc123"' in text
    assert text.index('"abc123"') < text.index('"def456"')  # sorted

    assert suppression.remove_suppression(root, fp1) is True
    assert suppression.remove_suppression(root, fp1) is False
    assert set(suppression.load_suppressions(root)) == {fp2}


def test_yaml_unquote_variants():
    assert suppression._yaml_unquote('"plain"') == "plain"
    assert suppression._yaml_unquote("'single'") == "single"
    assert suppression._yaml_unquote("plain") == "plain"
    assert suppression._yaml_unquote('"a\\"b"') == 'a"b'
    assert suppression._yaml_unquote('"a\\\\b"') == "a\\b"
    assert suppression._yaml_unquote('"a\\nb"') == "a\nb"
    assert suppression._yaml_unquote("'it''s'") == "it's"
    assert suppression._yaml_unquote('"unbalanced') == '"unbalanced'
    assert suppression._yaml_unquote('  "  spaced  "  ') == "  spaced  "


def test_yaml_escape():
    assert suppression._yaml_escape('a"b\\c\r\nd') == 'a\\"b\\\\c  d'
    assert suppression._yaml_escape(5) == "5"


def test_parse_ignores_preamble_comments_and_empty_values():
    text = "\n".join([
        "# header comment",
        "other: value",
        "suppressions:",
        "# a comment",
        "  - note: not a new item",
        "    fingerprint:",
        "  - fingerprint: 'first'",
        "    reason: 'why: because'",
        "    author:",
        "  - fingerprint: second",
        "    reason: plain",
    ])
    parsed = suppression._parse_simple_yaml_suppressions(text)
    assert parsed == {
        "first": {"reason": "why: because"},
        "second": {"reason": "plain"},
    }


def test_load_suppression_error_handling(monkeypatch):
    root = _root()
    path = root / suppression.SUPPRESSIONS_FILE
    path.write_text("suppressions:\n  - fingerprint: x\n", encoding="utf-8")

    original = pathlib.Path.read_text

    def deny(self, *args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(pathlib.Path, "read_text", deny)
    with pytest.raises(PermissionError):
        suppression.load_suppressions(root)

    def other(self, *args, **kwargs):
        raise ValueError("odd failure")

    monkeypatch.setattr(pathlib.Path, "read_text", other)
    assert suppression.load_suppressions(root) == {}
    monkeypatch.setattr(pathlib.Path, "read_text", original)


def test_filter_suppressed():
    findings = [
        {"fingerprint": "a", "name": "one"},
        {"fingerprint": "b", "name": "two"},
        {"fingerprint": "", "name": "three"},
        {"name": "four"},
    ]
    sups = {"a": {"reason": "accepted risk"}, "b": {}}
    active, suppressed = suppression.filter_suppressed(findings, sups)
    assert [f["name"] for f in active] == ["three", "four"]
    by_name = {f["name"]: f for f in suppressed}
    assert by_name["one"]["suppressed"] is True
    assert by_name["one"]["suppression_reason"] == "accepted risk"
    assert by_name["two"]["suppression_reason"] == ""

    active2, suppressed2 = suppression.filter_suppressed(
        [{"id": "a"}], {"a": {"reason": "r"}}, fingerprint_key="id")
    assert active2 == [] and suppressed2[0]["suppression_reason"] == "r"


def test_suppression_atomic_write_failure_cleans_temp(monkeypatch):
    root = _root()
    import os

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        suppression.save_suppressions(root, {"x": {"reason": "r"}})
    assert list(root.glob("*.tmp")) == []
    assert not (root / suppression.SUPPRESSIONS_FILE).exists()
