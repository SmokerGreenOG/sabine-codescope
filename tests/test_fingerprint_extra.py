"""Fingerprint helper tests — stability, normalization and cycle handling."""
from sabine_codescope import fingerprint as fp


def test_fingerprint_is_deterministic_and_ignores_line():
    a = fp.fingerprint_finding("secret_aws_key", "src/a.py", line=10, evidence="  KEY  ")
    b = fp.fingerprint_finding("secret_aws_key", "src/a.py", line=999, evidence="KEY")
    assert a == b
    assert len(a) == 16 and int(a, 16) >= 0


def test_path_normalization_strips_single_or_repeated_leading_dot_slash():
    base = fp.fingerprint_finding("t", "src/a.py")
    assert fp.fingerprint_finding("t", ".\\src\\a.py") == base
    assert fp.fingerprint_finding("t", "././src/a.py") == base
    # Only leading "./" is stripped, not interior occurrences.
    assert fp.fingerprint_finding("t", "src/./a.py") != base


def test_evidence_truncation_and_symbol_extra():
    long = "x" * 200
    assert fp._normalize_evidence("  " + long + "  ") == "x" * 80
    with_extra = fp.fingerprint_finding(
        "t", "a.py", symbol="fn", evidence="e",
        meta={"b": 1, "a": 2}, items=[1, 2], flag=True,
    )
    reordered = fp.fingerprint_finding(
        "t", "a.py", symbol="fn", evidence="e",
        meta={"a": 2, "b": 1}, items=[1, 2], flag=True,
    )
    assert with_extra == reordered
    assert fp.fingerprint_finding("t", "a.py", symbol="other", evidence="e") != with_extra
    assert fp.fingerprint_finding("t", "a.py", evidence="e") != with_extra


def test_type_specific_helpers():
    assert len(fp.security_secret_fingerprint("aws_key", "a.py", 1, "AKIA...")) == 16
    assert len(fp.security_unsafe_fingerprint("eval_usage", "a.py", 2, "eval(x)")) == 16
    assert len(fp.dead_code_fingerprint("fn", "a.py", "function", 3)) == 16
    c1 = fp.complexity_fingerprint("fn", "a.py", 4, 12)
    c2 = fp.complexity_fingerprint("fn", "a.py", 90, 12)
    c3 = fp.complexity_fingerprint("fn", "a.py", 4, 13)
    assert c1 == c2 != c3


def test_circular_fingerprint_normalization():
    a = fp.circular_dep_fingerprint("a.py → b.py → a.py")
    b = fp.circular_dep_fingerprint("b.py → a.py → b.py")
    c = fp.circular_dep_fingerprint("a.py → b.py")
    d = fp.circular_dep_fingerprint("b.py → a.py")
    assert a == b == c == d
    three = fp.circular_dep_fingerprint("c.py → a.py → b.py → c.py")
    rot = fp.circular_dep_fingerprint("b.py → c.py → a.py")
    assert three == rot  # rotations of the same cycle match
    assert len(fp.circular_dep_fingerprint("c.py → b.py → a.py")) == 16
    assert len(a) == 16


def test_circular_fingerprint_degenerate_inputs():
    single = fp.circular_dep_fingerprint("a.py")
    repeated = fp.circular_dep_fingerprint("a.py → a.py")
    assert repeated != single
    assert repeated == fp.fingerprint_finding("circular_dependency", "", evidence="a.py → a.py")
    empty = fp.circular_dep_fingerprint("")
    assert len(empty) == 16
    assert single != fp.circular_dep_fingerprint("b.py")
