import pytest

from sabine_codescope import EditRejected
from sabine_codescope.learning import LearningEngine


def setup_task(tmp_path, source, helper=""):
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.py").write_bytes(source.encode())
    (root / "other.py").write_bytes(helper.encode())
    return LearningEngine.open(root, cache_dir=tmp_path / "cache").project.agent_task("run")


def accept(*args):
    return True


def stage(path, data, receipt):
    assert receipt["matches"] and path == "main.py"
    return data


@pytest.mark.parametrize("body", [
    "def run(x):\n    @emit(vaue=x)\n    def inner(): pass\n",
    "def run(x): return emit(vaule=x)\n",
    "def run(x):\n    emit(**x)\n    return emit(valeu=x)\n",
])
def test_one_supported_call(tmp_path, body):
    task = setup_task(tmp_path, "from other import emit\n" + body,
                      "def emit(*, value): return value\n")
    assert b"value=x" in task.repair_keyword(accept, stage)


def test_same_call_unpack_is_ambiguous(tmp_path):
    task = setup_task(tmp_path, "def emit(value): pass\ndef run(x): emit(vaule=x, **x)")
    with pytest.raises(EditRejected):
        task.repair_keyword(pytest.fail, pytest.fail)


def test_ignore_variable_only_for_function_repair(tmp_path):
    t = setup_task(tmp_path, "def emit(value): pass\ndef run(x): emit(valeu=x)", "run = 3")
    result = t.repair_keyword(accept, stage)
    with pytest.raises(EditRejected, match="ambiguous"):
        t.review("main.py", result)


def test_duplicate_functions_remain_ambiguous(tmp_path):
    t = setup_task(tmp_path, "def emit(value): pass\ndef run(x): emit(valeu=x)", "def run(): pass")
    with pytest.raises(EditRejected, match="ambiguous"):
        t.repair_keyword(pytest.fail, pytest.fail)


@pytest.mark.parametrize("prefix", [
    "from typing import overload as stub",
    "from typing_extensions import overload as stub",
    "from foreign import overload as stub",
    "from typing import overload as stub\nstub = object()",
])
def test_overloads(tmp_path, prefix):
    t = setup_task(tmp_path, "from other import emit\ndef run(x): emit(valeu=x)",
                   prefix + "\n@stub\ndef emit(value: str): ...\n"
                   "@stub\ndef emit(value: int): ...\ndef emit(value): pass")
    if prefix.startswith("from typing") and "\n" not in prefix:
        assert b"value=x" in t.repair_keyword(accept, stage)
    else:
        with pytest.raises(EditRejected):
            t.repair_keyword(pytest.fail, pytest.fail)


def test_outer_decorator_remains_protected(tmp_path):
    t = setup_task(tmp_path, "@decorate(1)\ndef run(x):\n    @nested\n    def fn(): pass")
    with pytest.raises(EditRejected, match="outside_body"):
        t.submit("main.py", b"@decorate(2)\ndef run(x):\n    @nested\n    def fn(): pass", pytest.fail)


@pytest.mark.parametrize("body", [
    'raise ValueError("invalid {value}")',
    'raise ValueError("é " "expected {value!r}")',
    'assert value, "bad {value}"',
    'logger.warning("missing {value.name}")',
    'raise Error(detail="bad {value}")',
    'raise ValueError(f"{x} " "expected {value}")',
])
def test_diagnostic(tmp_path, body):
    t = setup_task(tmp_path, '\ufeffdef run(x):\r\n    value, _ = x\r\n    ' + body)
    original = (t.project.root / "main.py").read_bytes()
    candidate = t.repair_diagnostic(accept, stage)
    assert len(candidate) == len(original) + 1 and b'f"' in candidate
    assert (t.project.root / "main.py").read_bytes() == original
    with pytest.raises(EditRejected, match="failed_checks"):
        t.repair_diagnostic(lambda *args: False, pytest.fail)


@pytest.mark.parametrize("message", [
    "{unknown}", "{x()}", "{x[0]}", "{x.__class__}", "{x.secret}", "{{x}}",
    "{x:>{x}}", "{x!a}", "bad {", "{token}", "{x + x}",
])
def test_no_dynamic_diagnostics(tmp_path, message):
    t = setup_task(tmp_path, f'def run(x, token): raise ValueError("{message}")')
    with pytest.raises(EditRejected):
        t.repair_diagnostic(pytest.fail, pytest.fail)


def test_loop_fallthrough(tmp_path):
    t = setup_task(tmp_path, """def run(items):
    for item in items:
        if item:
            name = item
        elif item is None:
            continue
        else:
            name = 'empty'
        raise ValueError('bad {name}')
""")
    assert b"f'bad {name}'" in t.repair_diagnostic(accept, stage)


def test_conditional_and_deleted_names(tmp_path):
    t = setup_task(tmp_path, """def run(x):
    if x:
        y = x
    del x
    raise ValueError('bad {x} {y}')
""")
    with pytest.raises(EditRejected):
        t.repair_diagnostic(pytest.fail, pytest.fail)


def test_unique_diagnostic_among_namesakes(tmp_path):
    task = setup_task(tmp_path, 'def run(x): return x', 'def run(y): raise KeyError("missing {y}")')
    def validate(path, raw, receipt):
        assert path == "other.py" and set(receipt["dependencies"]) == {"main.py", "other.py"}
        return True
    assert task.repair_diagnostic(validate, lambda path, data, receipt: path) == "other.py"
    with pytest.raises(EditRejected, match="ambiguous"):
        task.review("other.py", b'def run(y): raise KeyError(f"missing {y}")')


def test_conflicting_diagnostics(tmp_path):
    task = setup_task(tmp_path, 'def run(x): assert x, "bad {x}"', 'def run(y): assert y, "bad {y}"')
    with pytest.raises(EditRejected, match="ambiguous"):
        task.repair_diagnostic(pytest.fail, pytest.fail)


def test_other_definition_changed(tmp_path):
    task = setup_task(tmp_path, 'def run(x): assert x, "bad {x}"', 'def run(y): return y')
    def validate(*args):
        (task.project.root / "other.py").write_text('def run(y): assert y, "bad {y}"')
        return True
    with pytest.raises(EditRejected, match="stale_dependency"):
        task.repair_diagnostic(validate, pytest.fail)


def test_module_metadata(tmp_path):
    task = setup_task(tmp_path, 'import library as lib\ndef run(): raise RuntimeError("installed {lib.__version__}")')
    assert b'f"installed' in task.repair_diagnostic(accept, stage)


@pytest.mark.parametrize("prefix, expression", [
    ("import library as lib\ndef run(lib):", "lib.__version__"),
    ("import library as lib\nlib = obj\ndef run():", "lib.__version__"),
    ("import library as lib\ndef run():", "lib.__dict__"),
    ("import library as lib\ndef run():", "lib.client.__version__"),
    ("def run():", "lib.__version__"),
    ("from library import lib\ndef run():", "lib.__version__"),
])
def test_untrusted_metadata(tmp_path, prefix, expression):
    task = setup_task(tmp_path, prefix + ' raise RuntimeError("installed {' + expression + '}")')
    with pytest.raises(EditRejected):
        task.repair_diagnostic(pytest.fail, pytest.fail)


def projection(expression, prior="data.values()", param="", extra=""):
    return (extra + "def run(data" + param + "):\n"
            "    checked = all(v for v in " + prior + ")\n"
            '    raise TypeError("expected values, got {' + expression + '}")')


def test_repeated_traversal(tmp_path):
    task = setup_task(tmp_path, projection("[type(item) for item in data.values()]"))
    assert b'f"expected' in task.repair_diagnostic(accept, stage)


@pytest.mark.parametrize("source", [
    projection("[type(v) for v in data.values()]", prior="data.keys()"),
    projection("[type(v) for v in data.values()]", param=", type"),
    projection("[type(v) for v in data.values()]", extra="type = other\n"),
    projection("[type(v) for v in data.values()]", extra="from somewhere import *\n"),
    projection("[type(v) for v in data.values() if v]"),
    projection("[type(v) for v in data.values(1)]"),
    projection("[repr(v) for v in data.values()]"),
    projection("[type(data) for v in data.values()]"),
    projection("[type(v) for v in data.clear()]", prior="data.clear()"),
])
def test_projection_refuses_dynamic_or_unsupported_calls(tmp_path, source):
    task = setup_task(tmp_path, source)
    with pytest.raises(EditRejected):
        task.repair_diagnostic(pytest.fail, pytest.fail)


@pytest.mark.parametrize("condition", ["len(items) == 0", "items is not None and len(items) < 3"])
def test_length_repeats_a_checked_operation(tmp_path, condition):
    task = setup_task(tmp_path, f'def run(items):\n    if {condition}:\n        raise ValueError("count {{len(items)}}")')
    assert b'f"count' in task.repair_diagnostic(accept, stage)


@pytest.mark.parametrize("source", [
    'def run(items): raise ValueError("count {len(items)}")',
    'def run(items, len):\n    if len(items) == 1: raise ValueError("count {len(items)}")',
    'len = other\ndef run(items):\n    if len(items) == 1: raise ValueError("count {len(items)}")',
    'def run(items, other):\n    if len(other) == 1: raise ValueError("count {len(items)}")',
    'def run(items):\n    if len(items) == 1: raise ValueError("count {len(items.pop())}")',
    'def run(items):\n    if len(items) == 1: raise ValueError("count {sum(items)}")',
    'def run(items):\n    if len(items) == 1:\n        items = other\n        raise ValueError("count {len(items)}")',
])
def test_unproven_call_not_activated(tmp_path, source):
    with pytest.raises(EditRejected):
        setup_task(tmp_path, source).repair_diagnostic(pytest.fail, pytest.fail)


def test_branch_messages(tmp_path):
    task = setup_task(tmp_path, """def run(request):
    if request.valid:
        reason = "unavailable"
    else:
        reason = "invalid {request.name}"
    raise RuntimeError(f"request: {reason}")
""")
    assert b'reason = f"invalid' in task.repair_diagnostic(accept, stage)


@pytest.mark.parametrize("block", [
    'if x:\n        reason = "invalid {x}"',
    'reason = "invalid {x}"\n    display(reason)',
    'reason = "invalid {x}"\n    reason = "new"',
    'if x:\n        reason = "invalid {x}"\n    else:\n        reason = "bad {x}"',
])
def test_message_provenance(tmp_path, block):
    task = setup_task(tmp_path, 'def run(x):\n    ' + block + '\n    raise RuntimeError(reason)')
    with pytest.raises(EditRejected):
        task.repair_diagnostic(pytest.fail, pytest.fail)


REGISTRY = """class Registry:
    def run(self, callback):
        if self._listener is not None:
            raise ValueError("already set {self._listener}")
        self._listener = callback
        return callback
"""


def test_private_field_requires_independent_review(tmp_path):
    task = setup_task(tmp_path, REGISTRY)
    for check in (None, lambda *args: 1, lambda *args: False):
        with pytest.raises(EditRejected, match="privacy_review_required"):
            task.repair_diagnostic(pytest.fail, pytest.fail, privacy_review=check)
    def approve(path, candidate, fields):
        return fields == ("_listener",) and path == "main.py" and b'f"already' in candidate
    assert b'f"already' in task.repair_diagnostic(accept, stage, privacy_review=approve)


@pytest.mark.parametrize("field", ["_password", "_api_key", "_token", "__dict__", "_cookie"])
def test_secret_fields_remain_blocked(tmp_path, field):
    task = setup_task(tmp_path, REGISTRY.replace("_listener", field))
    with pytest.raises(EditRejected):
        task.repair_diagnostic(pytest.fail, pytest.fail, privacy_review=pytest.fail)

def test_separate_terminal_diagnostics(tmp_path):
    task = setup_task(tmp_path, """def run(value):
    if value is None:
        text = "missing"
        raise ValueError(text)
    if value < 0:
        text = "negative {value}"
        raise ValueError(text)
""")
    assert b'text = f"negative' in task.repair_diagnostic(accept, stage)


@pytest.mark.parametrize("key, guard, allowed", [
    ("entry", "entry", True), ("other", "entry", False),
    ("credential", "credential", False), ("_internal", "_internal", False),
])
def test_lookup_requires_matching_public_guard(tmp_path, key, guard, allowed):
    task = setup_task(tmp_path, f"""def run(mapping):
    if mapping['{guard}'].kind != 3:
        raise ValueError("unexpected {{mapping['{key}'].kind}}")
""")
    if allowed:
        assert b'f"unexpected' in task.repair_diagnostic(accept, stage)
    else:
        with pytest.raises(EditRejected):
            task.repair_diagnostic(pytest.fail, pytest.fail)

REPORT = """def run(count, stream):
    if count > 0:
        column = "{count:6d} units"
    else:
        column = "empty"
    print(f"record {column}", file=stream)
"""


def test_fixed_width_report(tmp_path):
    task = setup_task(tmp_path, REPORT)
    assert b'f"{count:6d}' in task.repair_diagnostic(accept, stage)


@pytest.mark.parametrize("old,new", [
    ("6d", "99999999d"), ("6d", "{count}d"), ("count:", "password:"),
    ("count:", "missing:"), (", file=stream", ""), ("print(", "write("),
    ("count, stream", "count, stream, print"), ("6d", "s"),
])
def test_report_rejections(tmp_path, old, new):
    with pytest.raises(EditRejected):
        setup_task(tmp_path, REPORT.replace(old, new)).repair_diagnostic(pytest.fail, pytest.fail)


@pytest.mark.parametrize("expr", ["session_key", "request.cookieName()", "request.get_secret_name()"])
def test_redaction_does_not_activate_placeholder(tmp_path, expr):
    source = f'def run(request, session_key):\r\n    raise ValueError("\u00e9 {{{expr}}} failed")\r\n'
    task = setup_task(tmp_path, source)
    with pytest.raises(EditRejected):
        task.repair_diagnostic(pytest.fail, pytest.fail, privacy_review=pytest.fail)

    def verify(path, data, receipt):
        assert receipt["redacted"] and receipt["diagnostic_line"] == 2
        return data == source.replace("{" + expr + "}", "[redacted]").encode()

    data = task.repair_diagnostic(verify, stage, redact_sensitive=True, privacy_review=pytest.fail)
    assert b"[redacted]" in data
    with pytest.raises(EditRejected, match="failed_checks"):
        task.repair_diagnostic(lambda *args: False, pytest.fail, redact_sensitive=True)


@pytest.mark.parametrize("field", ["unknown_token", "x.key(1)", "x.__secret__()", "x.password",
                                    "x.reveal()", "key!r", "key:4", "key}{key", "monkey"])
def test_no_speculative_redaction(tmp_path, field):
    task = setup_task(tmp_path, f'def run(x, key, monkey): raise ValueError("{{{field}}}")')
    with pytest.raises(EditRejected):
        task.repair_diagnostic(pytest.fail, pytest.fail, redact_sensitive=True)


def test_literal_location_does_not_waive_ambiguity_or_checks(tmp_path):
    task = setup_task(tmp_path, """def run(value):
    if value:
        raise TypeError("wrong {value}")
    raise RuntimeError(
        "missing {value}")
""")
    for site in [None, ("other.py", 5), ("main.py", 4), ("../main.py", 5)]:
        with pytest.raises(EditRejected):
            task.repair_diagnostic(pytest.fail, pytest.fail, site=site)
    for site in [True, ("main.py", True), ("main.py", 0), ["main.py", 3]]:
        with pytest.raises(TypeError):
            task.repair_diagnostic(pytest.fail, pytest.fail, site=site)
    with pytest.raises(TypeError):
        task.repair_diagnostic(pytest.fail, pytest.fail, redact_sensitive=1)
    data = task.repair_diagnostic(accept, stage, site=("main.py", 5))
    assert b'f"missing' in data and b'f"wrong' not in data


def test_redaction_keeps_evidence_gate(tmp_path):
    task = setup_task(tmp_path, 'def run(key): raise ValueError("bad {key}")')

    def validate(*args):
        (task.project.root / "main.py").write_text("def run(key): return 1")
        return True

    with pytest.raises(EditRejected):
        task.repair_diagnostic(validate, pytest.fail, redact_sensitive=True)


@pytest.mark.parametrize("prefix,base,allowed", [
    ("", "RuntimeError", True), ("", "Custom", False),
    ("super = factory", "Exception", False), ("from custom import *", "Exception", False),
    ("class ValueError: pass", "ValueError", False),
])
def test_exception_constructor(tmp_path, prefix, base, allowed):
    original = setup_task(tmp_path, f"""{prefix}
class Failure({base}):
    def __init__(self, value):
        super().__init__("bad {{value}}")
""")
    task = original.project.agent_task("__init__")
    if allowed:
        assert b'f"bad' in task.repair_diagnostic(accept, stage)
    else:
        with pytest.raises(EditRejected):
            task.repair_diagnostic(pytest.fail, pytest.fail)


def test_site_never_selects_between_two_literals_on_the_same_line(tmp_path):
    task = setup_task(tmp_path, 'def run(x): assert x, "one {x}"; assert x, "two {x}"')
    with pytest.raises(EditRejected, match="ambiguous_diagnostic"):
        task.repair_diagnostic(pytest.fail, pytest.fail, site=("main.py", 1))


@pytest.mark.parametrize("kind", ["ValueError", "LookupError"])
def test_mixed_exception_paths_need_an_explicit_site(tmp_path, kind):
    source = ('def run(item, flag):\n'
              '    try:\n'
              '        if flag:\n'
              '            raise ' + kind + '("unavailable {item}")\n'
              '    except OSError:\n'
              '        if flag is None:\n            raise ' + kind + '(f"invalid {item}")\n')
    task = setup_task(tmp_path, source)
    with pytest.raises(EditRejected, match="ambiguous_diagnostic"):
        task.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail)
    assert task.repair_diagnostic(accept, stage, site=("main.py", 4)) == source.replace(
        '"unavailable', 'f"unavailable').encode()


def test_unrelated_exception_fields_are_independent(tmp_path):
    source = ('def run(item, reason):\n'
              '    try:\n'
              '        raise ValueError("unavailable {item}")\n'
              '    except OSError:\n'
              '        raise ValueError(f"invalid {reason}")\n')
    assert setup_task(tmp_path, source).repair_diagnostic(accept, stage) == source.replace(
        '"unavailable', 'f"unavailable').encode()


@pytest.mark.parametrize("body", [
    '    try:\n        read()\n'
    '    except OSError:\n        raise ValueError("invalid {item}")\n'
    '    except TypeError:\n        raise ValueError(f"unknown {item}")\n',
    '    try:\n        if item:\n            raise ValueError("invalid {item}")\n'
    '        raise ValueError(f"missing {item}")\n'
    '    except OSError:\n        raise ValueError(f"unreadable {item}")\n',
])
def test_local_peer_diagnostic_evidence(tmp_path, body):
    source = "def run(item):\n" + body
    task = setup_task(tmp_path, source)
    assert task.repair_diagnostic(accept, stage) == source.replace('"invalid', 'f"invalid').encode()


def test_guard_after_handler_requires_site_across_exception_types(tmp_path):
    source = ('def run(item):\n'
              '    try:\n        value = parse(item)\n'
              '    except OSError as err:\n        if err.errno:\n            raise ValueError(f"unreadable {item}")\n'
              '    if not value:\n        raise RuntimeError("empty {item}")\n')
    task = setup_task(tmp_path, source)
    with pytest.raises(EditRejected, match="ambiguous_diagnostic"):
        task.repair_diagnostic(pytest.fail, pytest.fail)
    assert task.repair_diagnostic(accept, stage, site=("main.py", 8)) == source.replace(
        '"empty', 'f"empty').encode()


def test_unconditional_handler_is_not_a_competing_guard(tmp_path):
    source = ('def run(item, flag):\n'
              '    try:\n        if flag:\n            raise ValueError("unavailable {item}")\n'
              '    except OSError:\n        raise ValueError(f"invalid {item}")\n')
    assert setup_task(tmp_path, source).repair_diagnostic(accept, stage) == source.replace(
        '"unavailable', 'f"unavailable').encode()


def test_early_guard_is_independent_of_later_try(tmp_path):
    source = ('def run(item, enabled):\n'
              '    if not enabled:\n        raise ValueError("disabled {item}")\n'
              '    try:\n        return read(item)\n'
              '    except OSError as err:\n'
              '        if err.errno:\n            raise ValueError(f"unreadable {item}")\n'
              '        raise\n')
    assert setup_task(tmp_path, source).repair_diagnostic(accept, stage) == source.replace(
        '"disabled', 'f"disabled').encode()


def test_automatic_log_fields_must_follow_loop_exit_condition(tmp_path):
    from sabine_codescope.repair_learning import RepairPolicy

    source = ('def run(rows):\n'
              '    for row, label in rows:\n'
              '        if not row:\n'
              '            logger.warning("skipping {label}")\n'
              '            continue\n')
    task = setup_task(tmp_path, source)
    with pytest.raises(EditRejected, match="no_supported_mismatch"):
        task.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail,
                                  context_review=pytest.fail, repair_policy=RepairPolicy(()))
    explicit = task.repair_diagnostic(accept, stage, site=("main.py", 4))
    assert explicit == source.replace('"skipping', 'f"skipping').encode()


@pytest.mark.parametrize("exit_stmt", ["break", "continue"])
def test_correlated_log_field_and_independent_exception(tmp_path, exit_stmt):
    from sabine_codescope.repair_learning import RepairPolicy

    source = ('def run(rows, limit):\n'
              '    if limit < 0:\n'
              '        raise ValueError("invalid {limit}")\n'
              '    for row, ref in rows:\n'
              '        if not row:\n'
              '            logger.info("skipped {ref}")\n'
              f'            {exit_stmt}\n')
    task = setup_task(tmp_path, source)
    updated = task.repair_interpolation(accept, stage, review=accept,
                                        context_review=accept, repair_policy=RepairPolicy(()))
    assert updated == source.replace('"invalid', 'f"invalid').encode()
    other = tmp_path / "correlated"
    other.mkdir()
    task = setup_task(other, source.replace("if not row:", "if not ref:"))
    with pytest.raises(EditRejected, match="ambiguous_diagnostic"):
        task.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail,
                                  context_review=pytest.fail, repair_policy=RepairPolicy(()))


@pytest.mark.parametrize("body", [
    'assert row, "missing {row.title}"',
    'if row:\n        raise ValueError("invalid {row.meta.level}")',
    'row["field"] = [0]\n    if row["field"][0]:\n        raise ValueError("invalid {row}")',
    ('try:\n        load(other)\n    except LookupError:\n        raise ValueError(f"bad {other}")\n'
     '    try:\n        load(row)\n    except LookupError:\n        raise ValueError("bad {row}")'),
])
def test_unverified_diagnostic_field_needs_a_targeted_review(tmp_path, body):
    from sabine_codescope.repair_learning import RepairPolicy

    source = "def run(row, other):\n    " + body + "\n"
    task = setup_task(tmp_path, source)
    with pytest.raises(EditRejected, match="no_supported_mismatch"):
        task.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail,
                                  context_review=pytest.fail, repair_policy=RepairPolicy(()))
    line = len(source.splitlines())
    edited = task.repair_diagnostic(accept, stage, site=("main.py", line))
    assert edited.count(b'f"') == source.count('f"') + 1


def test_independent_handler_messages_do_not_conflict(tmp_path):
    from sabine_codescope.repair_learning import RepairPolicy

    source = ('def run(row, other):\n'
              '    try:\n        load(other)\n    except LookupError:\n        raise ValueError(f"bad {other}")\n'
              '    try:\n        load(row)\n    except LookupError:\n        raise ValueError("lost {row}")\n')
    task = setup_task(tmp_path, source)
    fixed = task.repair_interpolation(accept, stage, review=accept,
                                      context_review=accept, repair_policy=RepairPolicy(()))
    assert fixed == source.replace('"lost', 'f"lost').encode()


def test_class_receiver_is_not_implicitly_rendered(tmp_path):
    from sabine_codescope.repair_learning import RepairPolicy

    source = ('class Reader:\n'
              '    @classmethod\n'
              '    def run(kind, path):\n'
              '        if not path:\n'
              '            raise ValueError("invalid {kind}")\n'
              '        raise LookupError("missing {path}")\n')
    task = setup_task(tmp_path, source)
    edited = task.repair_interpolation(accept, stage, review=accept,
                                       context_review=accept, repair_policy=RepairPolicy(()))
    assert edited == source.replace('"missing', 'f"missing').encode()
    assert task.repair_diagnostic(accept, stage, site=("main.py", 5)) == source.replace(
        '"invalid', 'f"invalid').encode()


def test_implicit_call_in_mixed_message_needs_explicit_review(tmp_path):
    from sabine_codescope.repair_learning import RepairPolicy

    source = ('def run(values, group):\n'
              '    if len(values) != 2:\n'
              '        raise ValueError(f"group {group} " "size {len(values)}")\n')
    task = setup_task(tmp_path, source)
    with pytest.raises(EditRejected, match="no_supported_mismatch"):
        task.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail,
                                  context_review=pytest.fail, repair_policy=RepairPolicy(()))
    assert task.repair_diagnostic(accept, stage, site=("main.py", 3)) == source.replace(
        '"size', 'f"size').encode()


def test_existing_call_in_adjacent_token_does_not_block_plain_field(tmp_path):
    from sabine_codescope.repair_learning import RepairPolicy

    source = ('def run(values, group):\n'
              '    raise ValueError(f"size {len(values)} " "group {group}")\n')
    task = setup_task(tmp_path, source)
    edited = task.repair_interpolation(accept, stage, review=accept,
                                       context_review=accept, repair_policy=RepairPolicy(()))
    assert edited == source.replace('"group', 'f"group').encode()


def test_unconditional_class_failure_preserves_review(tmp_path):
    from sabine_codescope.repair_learning import RepairPolicy

    source = ('class Stopped:\n'
              '    @classmethod\n'
              '    def run(receiver):\n'
              '        """Unavailable."""\n'
              '        raise ValueError("disabled {receiver}")\n')
    task = setup_task(tmp_path, source)
    edited = task.repair_interpolation(accept, stage, review=accept,
                                       context_review=accept, repair_policy=RepairPolicy(()))
    assert edited == source.replace('"disabled', 'f"disabled').encode()
