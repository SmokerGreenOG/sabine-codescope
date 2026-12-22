"""Regression coverage for independent agent lookups and proposed edits."""

import hashlib
import json

import pytest

from sabine_codescope import build_index, open_index


def project_at(tmp_path, sources):
    root, cache = tmp_path / "src", tmp_path / "index"
    root.mkdir()
    for path, data in sources.items():
        (root / path).write_bytes(data)
    assert build_index(root, cache_dir=cache)["complete"]
    return open_index(root, cache_dir=cache)


@pytest.mark.parametrize(
    ("task", "lookup", "wrong", "operator"),
    [
        ("charge_fee", "double_units", "units.py", "-"),
        ("below_limit", "double_units", "units.py", "-"),
        ("double_units", "below_limit", "stock.py", "*"),
    ],
)
def test_secondary_lookup_cannot_change_target(tmp_path, task, lookup, wrong, operator):
    sources = {
        "fees.py": b"def charge_fee(x): return x + 3\n",
        "units.py": b"def double_units(x): return x + 2\n",
        "stock.py": b"def below_limit(x): return x <= 7\n",
    }
    project = project_at(tmp_path, sources)
    project.get_relevant_context(task)
    assert project.get_relevant_context(lookup)["items"][0]["file"] == wrong
    proposal = sources[wrong].replace(b"+", operator.encode()).replace(b"<=", operator.encode())
    decision = project.review_symbol_edit(task, wrong, proposal)
    assert decision["reason"] == "wrong_file" and not decision["matches"]
    assert decision["file"] != wrong and not decision["tests_executed"]
    assert all((project.root / f).read_bytes() == data for f, data in sources.items())


@pytest.mark.parametrize("linebreak", [b"\n", b"\r\n", b"\r"])
def test_scoped_edit_preserves_surroundings(tmp_path, linebreak):
    raw = b"\xef\xbb\xbf" + "def café(x): return x * 2\ndef next_one(): return 1\n".encode()
    raw = raw.replace(b"\n", linebreak)
    project = project_at(tmp_path, {"maths.py": raw})
    candidate = raw.replace(b"* 2", b"** 2")
    result = project.review_symbol_edit("café", "maths.py", candidate)
    assert result["matches"] and result["reason"] == "body_only"
    assert result["source_sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["candidate_sha256"] == hashlib.sha256(candidate).hexdigest()
    assert (project.root / "maths.py").read_bytes() == raw
    for bad in [raw.replace(b"x)", b"z)"), candidate.replace(b"return 1", b"return 2"),
                candidate + b"hidden = 7", candidate.replace(b"def ", b"class ")]:
        assert not project.review_symbol_edit("café", "maths.py", bad)["matches"]


def test_reject_stale_ambiguous_partial_and_untrusted_inputs(tmp_path):
    raw = b"class A:\n    async def run(self):\n        return 1\n"
    project = project_at(tmp_path, {"a.py": raw, "b.py": b"def run(): pass\n"})
    review = project.review_symbol_edit
    proposal = raw.replace(b"1", b"2")
    assert review("run", "a.py", proposal)["reason"] == "ambiguous"
    assert review("missing", "a.py", proposal)["reason"] == "unknown"
    assert review("A", "a.py", proposal)["reason"] == "unsupported"
    assert review("A.run", "../a.py", proposal)["reason"] == "wrong_file"
    assert review("A.run", "a.py", proposal)["matches"]
    assert review("A.run", "a.py", raw)["reason"] == "unchanged"
    assert review("A.run", "a.py", b"x" * 1_000_001)["reason"] == "too_large"
    for data in (b"", b"\xff", b"secret = 'do-not-echo", raw.replace(b"run", b"other")):
        result = review("A.run", "a.py", data)
        assert not result["matches"] and "do-not-echo" not in json.dumps(result)
    with pytest.raises(TypeError):
        review("A.run", "a.py", "not bytes")
    (project.root / "a.py").write_bytes(proposal)
    assert review("A.run", "a.py", proposal)["reason"] == "stale"
    (project.root / "a.py").unlink()
    assert review("A.run", "a.py", proposal)["reason"] == "stale"
    project._read_source = None
    assert review("A.run", "a.py", proposal)["reason"] == "no_worktree"
