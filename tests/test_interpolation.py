import pytest

from sabine_codescope import EditRejected
from sabine_codescope.learning import LearningEngine


def task(tmp_path, source):
    src = tmp_path / "source"
    src.mkdir()
    (src / "main.py").write_bytes(source.encode())
    return LearningEngine.open(src, cache_dir=tmp_path / "cache").project.agent_task("convert")


BINARY = """def convert(data):
    if isinstance(data, bytes):
        return "hex={data.hex()}"
"""
PATH = """def convert(entries):
    for stem in entries:
        dest = "{stem}.pdf"
        other = path.join(root, f"{stem}.json")
        yield path.join(root, dest)
"""
TABLE = """def convert(groups, scores):
    for group in groups:
        rows = []
        for obj in items:
            row = [obj, f"{points[group, obj]:.2f}"]
            rows.append(row)
        rows.append(["total", "{scores[group]:.2f}"])
"""


@pytest.mark.parametrize("source,kind", [
    (BINARY, "bytes_hex"), (PATH, "filename"), (TABLE, "numeric_cell"),
    ('def convert(key): raise ValueError("invalid {key}")', "redaction"),
])
def test_review_and_validation_are_separate(tmp_path, source, kind):
    item = task(tmp_path, source)
    with pytest.raises(EditRejected):
        item.repair_diagnostic(pytest.fail, pytest.fail)
    with pytest.raises(TypeError):
        item.repair_interpolation(pytest.fail, pytest.fail, review=None)
    with pytest.raises(EditRejected, match="interpolation_review_required"):
        item.repair_interpolation(pytest.fail, pytest.fail, review=lambda *_: 1)
    with pytest.raises(EditRejected, match="failed_checks"):
        item.repair_interpolation(lambda *_: False, pytest.fail, review=lambda *_: True)

    def verify(path, data, receipt):
        assert receipt["interpolation_kind"] == kind
        assert path == "main.py"
        compile(data, path, "exec")
        return True

    output = item.repair_interpolation(verify, lambda _, data, receipt: data,
                                       review=lambda _, data, rule: rule == kind)
    if kind == "redaction":
        assert b"[redacted]" in output and b'f"' not in output
    else:
        assert any(output == (source[:i] + 'f' + source[i:]).encode()
                   for i, char in enumerate(source) if char == '"')


@pytest.mark.parametrize("source", [
    "bytes = other\n" + BINARY, "from other import *\n" + BINARY,
    BINARY.replace("data):", "data, isinstance):"),
    BINARY.replace("hex()", "hex(1)"), BINARY.replace("hex()", "read()"),
    BINARY.replace("data", "secret"), BINARY.replace("bytes", "object"),
    PATH.replace(".json", ".pdf"), PATH.replace('f"', '"'),
    PATH.replace("root, dest", "root, other"), PATH.replace("{stem}.pdf", "../{stem}.pdf"),
    PATH.replace("other =", "stem ="),
    TABLE.replace("scores[group]", "scores[other]"), TABLE.replace("points[group", "points[obj"),
    TABLE.replace("rows.append(row)", "results.append(row)"),
    TABLE.replace("group]:.2f", "group]:.8f"),
    TABLE.replace("scores[group]", "scores[read()]"),
])
def test_no_unsupported_values(tmp_path, source):
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail)


def test_failed_annotation_is_not_formatted(tmp_path):
    item = task(tmp_path, """def convert(value: int):
    if not isinstance(value, int):
        raise TypeError("invalid {value}" f" received {type(value)}")
    if value < 0:
        raise ValueError("negative {value}")
""")
    output = item.repair_diagnostic(lambda *_: True, lambda _, data, receipt: data)
    assert b'f"negative' in output and b'f"invalid' not in output


def test_source_changed_in_review(tmp_path):
    item = task(tmp_path, BINARY)

    def mutate(*args):
        (item.project.root / "main.py").write_text("def convert(): pass")
        return True

    with pytest.raises(EditRejected):
        item.repair_interpolation(pytest.fail, pytest.fail, review=mutate)


def test_plain_type_error_keeps_diagnostic_support(tmp_path):
    item = task(tmp_path, """def convert(data: tuple):
    if not isinstance(data, tuple):
        raise ValueError("unexpected {data}")
""")
    output = item.repair_diagnostic(lambda *_: True, lambda _, data, receipt: data)
    assert b'f"unexpected' in output


LABEL = """def convert(stamp):
    prefix = f"manual-{stamp}"
    output = "{prefix}.tar"
    entries.add(f"{prefix}/readme")
    return emit(output)
"""
QUALIFIED = """def convert(parent):
    label = parent.name
    Wrapper.__qualname__ = label
    Wrapper.Inner.__qualname__ = "{label}.Inner"
"""
COUNTER = """GROUP = "reports"
def update():
    meter.mark(f"{GROUP}.done")
def convert():
    meter.mark("{GROUP}.started")
"""
PAIR = """def convert(report):
    with open("{report}.partial", "wb") as stream:
        stream.write(blob)
    os.rename(f"{report}.partial", report)
"""
JOIN = """def convert(folder, title):
    output = os.path.join(folder, "{title}.csv")
    with open(output) as source:
        return source.read()
"""
LOCK = """def convert(path):
    if os.path.islink(path):
        raise RuntimeError("link")
    with lock("{path}.guard"):
        read(path)
"""
GENERATED = """def convert(folder, number):
    cache_key = f"job_{number}"
    result = os.path.join(folder, "{cache_key}.bin")
    if os.path.isfile(result):
        return result
"""
MISSING = """def convert(tokenizer_dir):
    if not os.path.isdir(tokenizer_dir):
        raise FileNotFoundError("missing {tokenizer_dir}")
"""


@pytest.mark.parametrize("source,kind,fields", [
    (LABEL, "filename", ()), (QUALIFIED, "qualified_name", ()),
    (COUNTER, "dotted_name", ()), (PAIR, "companion_path", ()),
    (JOIN, "filename", ()), (LOCK, "companion_path", ()),
    (GENERATED, "filename", ("cache_key",)), (MISSING, "path_error", ("tokenizer_dir",)),
])
def test_context_review_is_opt_in(tmp_path, source, kind, fields):
    item = task(tmp_path, source)
    with pytest.raises(EditRejected):
        item.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail)
    for reject in (False, 1, None):
        with pytest.raises(EditRejected, match="context_review_required"):
            item.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail,
                                      context_review=lambda *_: reject)

    def check(file, data, rule, restricted):
        assert file == "main.py" and rule == kind and restricted == fields
        assert any(data == (source[:i] + 'f' + source[i:]).encode()
                   for i, char in enumerate(source) if char == '"')
        return True

    def validate(file, data, decision):
        assert decision["context_reviewed"] and decision["interpolation_kind"] == kind
        assert decision.get("reviewed_fields", ()) == fields
        return True

    item.repair_interpolation(validate, lambda *args: None,
                              review=lambda *args: True, context_review=check)


@pytest.mark.parametrize("source", [
    QUALIFIED.replace(".Inner\"", ".Other\""),
    QUALIFIED.replace("Wrapper.__qualname__", "Other.__qualname__"),
    COUNTER.replace("meter.mark(f", "other.mark(f"),
    COUNTER.replace("convert()", "convert(GROUP)"),
    COUNTER.replace("GROUP =", "GROUP = 'reassigned'\nGROUP ="),
    COUNTER.replace("GROUP =", "from other import *\nGROUP ="),
    LABEL.replace("prefix}/", "other}/"),
    LABEL.replace("return emit(output)", "return output"),
    PAIR.replace(".partial\", report", ".bak\", report"),
    PAIR.replace("stream.write(blob)", "report = other"),
    JOIN.replace("open(output)", "open(other)"),
    JOIN.replace("{title}", "../{title}"),
    JOIN.replace("title", "api_key"),
    GENERATED.replace("cache_key", "private_key"),
    GENERATED.replace("number", "password"),
    GENERATED.replace('f"job_{number}"', "number"),
    LOCK.replace("islink", "exists"),
    LOCK.replace("read(path)", "read(data)"),
    MISSING.replace("tokenizer_dir", "authTokenPath").replace("{authTokenPath}", "{authTokenPath!r}"),
    MISSING.replace("isdir(tokenizer_dir)", "isdir(other)"),
])
def test_reject_insufficient_or_sensitive_context(tmp_path, source):
    item = task(tmp_path, source)
    with pytest.raises(EditRejected):
        item.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail,
                                  context_review=pytest.fail)


def test_context_review_cannot_mutate_source(tmp_path):
    item = task(tmp_path, COUNTER)

    def edit(*args):
        (item.project.root / "main.py").write_text("def convert(): pass")
        return True

    with pytest.raises(EditRejected):
        item.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail, context_review=edit)

@pytest.mark.parametrize("name", ["auth_token_path", "authTokenPath", "secret_path", "password_dir"])
def test_sensitive_path_error_is_only_redacted(tmp_path, name):
    item = task(tmp_path, MISSING.replace("tokenizer_dir", name))

    def redacted(path, data, kind, fields):
        assert kind == "redaction" and b'"missing [redacted]"' in data
        return True

    item.repair_interpolation(lambda *_: True, lambda *_: None,
                              review=lambda *_: True, context_review=redacted)
