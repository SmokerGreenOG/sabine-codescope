import re

import pytest

from sabine_codescope import EditRejected
from sabine_codescope.learning import LearningEngine
from sabine_codescope.repair_learning import RepairLearner


def sample(i, kind="component"):
    name = f"object_name{i}" if kind == "path" else f"object{i}_name"
    value = 'f"{' + name + '}.csv"'
    if kind == "path":
        value = "folder / " + value
    if kind == "alternate":
        value += ' if flag else f"{' + name + '}_other.csv"'
    return f"def listing({name}, folder, flag):\n    return {value}\n".encode()


def trained(kind="component"):
    learner = RepairLearner(validation_projects=["val-a", "val-b"])
    for i, project in enumerate(("train-a", "train-b", "train-a", "val-a", "val-b")):
        assert learner.observe(project, sample(i, kind)) == 1
    return learner


def task(tmp_path, text):
    root = tmp_path / "source"
    root.mkdir()
    (root / "item.py").write_bytes(text.encode())
    return LearningEngine.open(root, cache_dir=tmp_path / "cache").project.agent_task("build")


def accept(*args):
    return True


def test_separate_validation_and_duplicate_control():
    learner = RepairLearner(validation_projects=["one", "two"])
    for i in range(5):
        assert learner.observe("only", sample(i)) == 1
        assert learner.observe("one", sample(i)) == 0
        assert learner.observe("two", b"# unrelated\n" + sample(i)) == 0
    assert not learner.freeze().active
    with pytest.raises(RuntimeError):
        learner.observe("new", sample(10))


def test_negative_and_held_out_veto():
    for project in ("train-a", "val-a"):
        learner = trained()
        assert learner.observe(project, sample(6).replace(b'f"', b'"')) == 1
        assert not learner.freeze().active


@pytest.mark.parametrize("kind", ["component", "path", "alternate"])
def test_mask_replay_without_source_retention(kind):
    policy = trained(kind).freeze()
    assert policy.active == {kind}
    assert "csv" not in repr(policy) and "object" not in repr(policy)
    with pytest.raises(AttributeError):
        policy.evidence = ()


@pytest.mark.parametrize("projects", [[], ["one"], ["one", "ONE "], ["a", ""]])
def test_split_validation(projects):
    with pytest.raises(ValueError):
        RepairLearner(validation_projects=projects)


def test_ingestion_boundaries():
    with pytest.raises(TypeError):
        RepairLearner(validation_projects="text")
    learner = RepairLearner(validation_projects=["a", "b"])
    with pytest.raises(TypeError):
        learner.observe("", b"")
    with pytest.raises(ValueError):
        learner.observe("a", b" " * 512001)
    with pytest.raises(SyntaxError):
        learner.observe("a", b"def invalid(")
    assert learner.observe("a", b'class Demo: name = f"{filename}.html"') == 0
    assert learner.observe("a", b'def x(secret_name): return f"{secret_name}.html"') == 0
    assert learner.observe("a", b'def x(folder, item): return folder / f"{item}.json"') == 1


def test_opt_in_and_review_order(tmp_path):
    source = 'def build(report_name):\n    return "{report_name}.txt"\n'
    t = task(tmp_path, source)
    policy = trained().freeze()
    with pytest.raises(EditRejected):
        t.repair_interpolation(accept, pytest.fail, review=accept, context_review=accept)
    with pytest.raises(TypeError):
        t.repair_interpolation(accept, pytest.fail, review=accept, repair_policy=policy)
    with pytest.raises(TypeError):
        t.repair_interpolation(accept, pytest.fail, review=accept, context_review=accept, repair_policy={})
    events = []

    def step(name):
        def callback(*args):
            events.append(name)
            return True
        return callback

    result = t.repair_interpolation(step("validate"), lambda _, data, receipt: data,
                                    review=step("review"), context_review=step("context"), repair_policy=policy)
    assert result == source.replace('"{', 'f"{').encode()
    assert events == ["context", "review", "validate"]
    assert (tmp_path / "source/item.py").read_text() == source


@pytest.mark.parametrize("gate", ["review", "context_review", "validate"])
def test_mandatory_host_veto(tmp_path, gate):
    t = task(tmp_path, 'def build(report_name): return "{report_name}.txt"')
    callbacks = dict(review=accept, context_review=accept, validate=accept)
    callbacks[gate] = lambda *_: 1
    with pytest.raises(EditRejected):
        t.repair_interpolation(**callbacks, stage=pytest.fail, repair_policy=trained().freeze())


@pytest.mark.parametrize("source", [
    'def build(name): return "{name}.lock"',
    'def build(token_name): return "{token_name}.txt"',
    'def build(name): return "{missing}.pdf"',
    'def build(name): return "{name}.exe"',
    'def build(name): return "{name.__class__}.csv"',
    'def build(name): return "some/{name}.csv"',
    'def build(name):\n    out = "{name}.csv"\n    os.unlink(out)',
    'def build(name):\n    out = "{name}.csv"\n    return out.format(name=name)',
    'def build(name):\n    out = "{name}.csv"\n    out = "b"\n    return out',
    'def build(name):\n    pattern = "{name}.csv"\n    return pattern',
    'def build(name):\n    out = "{name}.csv"\n    return 0',
    'def build(name):\n    if name: return "{name}.csv"\n    return "{name}.png"',
])
def test_learned_refusal(tmp_path, source):
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail, repair_policy=trained().freeze())


@pytest.mark.parametrize("source", [
    '''def build(tags, value):
    if value.endswith(".alt"):
        tags.add(value[:-4])
    else:
        tags.add("{value}.alt")''',
    '''def build(file_path, path):
    return file_path in (path, "{path}.dat")''',
    '''def build(prefix):
    for option in ("{prefix}.log", os.path.join(prefix, "first.log")):
        if os.path.isfile(option):
            return option''',
])
def test_paired_alternatives(tmp_path, source):
    t = task(tmp_path, source)
    result = t.repair_interpolation(accept, lambda _, data, receipt: data,
                                    review=accept, context_review=accept)
    assert result == source.replace('"{', 'f"{').encode()


@pytest.mark.parametrize("source", [
    '''def build(tags, value):
    if value.endswith(".alt"):
        tags.add(value[:-2])
    else:
        tags.add("{value}.alt")''',
    '''def build(file_path, path):
    return file_path in (other, "{path}.dat")''',
    '''def build(prefix):
    for option in ("{prefix}.log", os.path.join(other, "first.log")):
        if os.path.isfile(option):
            return option''',
])
def test_mismatched_alternatives(tmp_path, source):
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail)


def test_checked_alias_and_independent_arms():
    learner = RepairLearner(validation_projects=["first", "second"])
    assert learner.observe("a", b'import os.path as op\ndef f(page): return op.join(root, f"{page}.pdf")') == 1
    assert learner.observe("b", b'import unrelated as op\ndef f(page): return op.join(root, f"{page}.pdf")') == 0
    assert learner.observe("a", b'def f(name, flag): return f"{name}.pdf" if flag else None') == 0
    assert learner.observe("b", b'def f(page): return os.path.join(root, f"{page}.pdf")') == 1
    assert learner.observe("c", b'def f(page): return os.path.join(root, f"{page}.pdf", x=True)') == 0
    assert learner.observe("d", b'def f(name): return f"{name}.txt".format()') == 0


def test_training_only_cannot_activate():
    learner = RepairLearner(validation_projects=["first", "second"])
    for i in range(10):
        learner.observe(str(i), sample(i))
    assert not learner.freeze().active


@pytest.mark.parametrize("body", [
    'return os.path.join(folder, "{item}.Py")',
    'return folder / "{item}.dll"',
    'path = folder / "{item}.dat"\n    alias = path\n    return loader.exec_module(alias)',
    'path = folder / "{item}.bin"\n    return importlib.util.spec_from_file_location(item, path)',
    'path = folder / "{item}.dat"\n    return subprocess.run([path])',
    'path = folder / "{item}.csv"\n    alias = path\n    os.remove(alias)',
])
def test_dynamic_code_and_indirect_sinks_are_not_learned(tmp_path, body):
    source = "def build(folder, item):\n    " + body
    learner = RepairLearner(validation_projects=["first", "second"])
    assert learner.observe("other", source.replace('"{', 'f"{').encode()) == 0
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail, repair_policy=trained("path").freeze())


def test_legacy_peer_returns_require_independent_review(tmp_path):
    source = """def build(label, folder, flag):
    if flag:
        return folder / "{label}.dll"
    return folder / label
"""
    t = task(tmp_path, source)
    policy = trained("path").freeze()
    with pytest.raises(EditRejected):
        t.repair_interpolation(accept, pytest.fail, review=accept,
                               context_review=lambda *_: False, repair_policy=policy)
    result = t.repair_interpolation(accept, lambda _, data, receipt: data,
                                    review=accept, context_review=accept, repair_policy=policy)
    assert result == source.replace('"{', 'f"{').encode()
    assert RepairLearner(validation_projects=["a", "b"]).observe("c", result) == 0


@pytest.mark.parametrize("peer", ["folder / other", "folder / transform(label)", "run(label)"])
def test_untrusted_peer_does_not_authorize_an_executable(tmp_path, peer):
    source = """def build(label, folder, flag, other):
    if flag:
        return folder / "{label}.dll"
    return """ + peer
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail, repair_policy=trained("path").freeze())


def test_verified_alternatives_in_one_return(tmp_path):
    source = 'def build(label): return ("{label}.js", f"{label}.min.js", f"{label}.map.js")'
    result = task(tmp_path, source).repair_interpolation(
        accept, lambda _, data, receipt: data,
        review=accept, context_review=accept, repair_policy=trained("path").freeze())
    assert result == source.replace('"{', 'f"{', 1).encode()


SIBLING_TEXT = """def build(raw):
    label = raw or ""
    return (f"{label.replace('old', '')}.js", "{label}.js", f"{label}.bundle.js")
"""
REDUCTION = """def build(left, right):
    if left.endswith(".rev") or right.endswith(".rev"):
        a = int(left[:-4])
        b = int(right[:-4])
        chosen = min(a, b)
        return "{chosen}.rev"
"""
INVERSE = """def build(tags, value):
    if "." in value:
        if value.endswith(".alt"):
            tags.add(value[:-4])
    else:
        tags.add("{value}.alt")
"""
INDEXED = """def build(items, folder):
    return [(v, os.path.join(folder, "{ix}.log")) for ix, v in enumerate(items)]
"""
LOCAL_READ = """def build(group):
    config_file = Path(__file__).parent / "{group}.ini"
    with config_file.open(encoding="utf-8") as stream:
        return stream.read()
"""
BRANCH_FILE = """def build(part, folder, flag):
    return f"{folder}/{part}.txt" if flag else "{part}.txt"
"""


@pytest.mark.parametrize("source", [
    SIBLING_TEXT, REDUCTION, INVERSE, INDEXED, LOCAL_READ, BRANCH_FILE,
    'def build(root, unit): return (Path(root) / "catalog" / "{unit}.dat").read_bytes()',
    '''def build(owner, folder):
    config_path = folder / "{owner}.ini"
    if config_path.is_file():
        with open(config_path) as f:
            return f.read()''',
    '''def build(folder, region):
    filename = "{region}.txt"
    report_path = os.path.join(folder, filename)
    return report_path''',
    '''def build(directory, account):
    return store(file_name=os.path.join(directory, "{account}.data"))''',
])
def test_additional_witnesses(tmp_path, source):
    t = task(tmp_path, source)
    policy = trained("path").freeze()
    with pytest.raises(EditRejected):
        t.repair_interpolation(accept, pytest.fail, review=accept,
                               context_review=lambda *_: False, repair_policy=policy)
    result = t.repair_interpolation(accept, lambda _, data, receipt: data,
                                    review=accept, context_review=accept, repair_policy=policy)
    assert result == re.sub(r'(?<!f)"(?=\{)', 'f"', source, count=1).encode()


@pytest.mark.parametrize("source", [
    SIBLING_TEXT.replace("label.replace", "os.replace"),
    SIBLING_TEXT.replace("'old', ''", "'from', 'to'"),
    SIBLING_TEXT.replace("'old'", "source"),
    SIBLING_TEXT.replace("raw or", "raw and"),
    SIBLING_TEXT.replace("label.replace('old', '')", "exec(label)"),
    SIBLING_TEXT.replace("    return", "    os.replace('a', 'b')\n    return"),
    SIBLING_TEXT.replace('f"{label}.bundle.js"', '"unrelated"'),
    REDUCTION.replace('right[:-4]', 'right[:-3]'),
    REDUCTION.replace('min(a, b)', 'min(a, a)'),
    REDUCTION.replace('right.endswith(".rev")', 'right.endswith(".old")'),
    INVERSE.replace('if "."', 'if "x"'),
    INDEXED.replace("ix}.log", "ix}.bat"),
    INDEXED.replace("v, os", "other, os"),
    INDEXED.replace("folder):", "folder, enumerate):"),
    INDEXED.replace("enumerate(items)", "enumerate(items) if v"),
    LOCAL_READ.replace('encoding="utf-8"', 'mode="wb"'),
    LOCAL_READ.replace("config_file.open", "other.open"),
    BRANCH_FILE.replace("{folder}/{part}", "{folder}/{other}"),
    BRANCH_FILE.replace("{part}.txt", "{part}.other", 1),
])
def test_witnesses_fail_closed(tmp_path, source):
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail, repair_policy=trained("path").freeze())


def test_stream_waits_for_last_veto_and_limits_duplicate_input():
    projects = ["a", "b", "c", "v", "w"]
    rows = [(p, sample(i)) for i, p in enumerate(projects)]
    assert RepairLearner.fit(iter(rows), validation_projects=["v", "w"]).active == {"component"}
    rows.append(("w", sample(9).replace(b'f"', b'"')))
    assert not RepairLearner.fit(iter(rows), validation_projects=["v", "w"]).active
    with pytest.raises(ValueError, match="budget"):
        RepairLearner.fit([rows[0]] * 4097, validation_projects=["v", "w"])


@pytest.mark.parametrize("prefix, call", [
    ('GROUP = "public"', 'stats.count("{}")'),
    ('BASE = "item"\nGROUP = f"example.{BASE}"', 'record_count("{}", 2)'),
    ('GROUP = "public"', 'tracer.start_span(name="{}")'),
])
def test_static_label_peer(tmp_path, prefix, call):
    source = (prefix + "\ndef peer():\n    " + call.replace('"{}"', 'f"{GROUP}.old"')
              + "\ndef build():\n    " + call.format("{GROUP}.new"))
    t = task(tmp_path, source)
    with pytest.raises(EditRejected):
        t.repair_interpolation(accept, pytest.fail, review=accept)
    assert t.repair_interpolation(accept, lambda _, data, receipt: data,
                                  review=accept, context_review=accept) == source.replace(
                                      '"{GROUP}.new"', 'f"{GROUP}.new"').encode()


@pytest.mark.parametrize("target, peer, extra", [
    ("record_count", "record_count", 'GROUP = "override"'),
    ("run_count", "run_count", ""),
    ("record_count", "other", ""),
    ("record_count", "record_count", 'record_count("{GROUP}.literal")'),
    ("record_count", "record_count", "record_count = custom"),
    ("record_count", "record_count", "GROUP = read()"),
])
def test_label_conflicts(tmp_path, target, peer, extra):
    source = ('GROUP = "metric"\ndef build():\n    ' + extra + '\n    ' + peer
              + '(f"{GROUP}.old")\n    ' + target + '("{GROUP}.new")')
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail)


def discover_examples():
    for index, project in enumerate(("a", "a", "b", "check1", "check2")):
        yield project, (f'def make(base, item{index}):\n'
                        f'    location = base / f"{{item{index}}}.csv"\n'
                        '    return location').encode()


def test_induce_anonymous_path(tmp_path):
    modules = list(discover_examples())
    opts = dict(validation_projects=["check1", "check2"])
    assert not RepairLearner.fit(modules, **opts).active
    policy = RepairLearner.fit(modules, discover=True, **opts)
    assert policy.active == {"syntax/divide/Assign"}
    assert "item" not in repr(policy) and "csv" not in repr(policy)
    source = 'def build(base, title):\n    location = base / "{title}.dat"\n    return location'
    t = task(tmp_path, source)
    with pytest.raises(TypeError, match="independent context review"):
        t.repair_interpolation(accept, pytest.fail, review=accept, repair_policy=policy)
    assert t.repair_interpolation(accept, lambda _, data, receipt: data,
                                  review=accept, context_review=accept,
                                  repair_policy=policy) == source.replace('"{', 'f"{').encode()
    assert not RepairLearner.fit(modules + [("late", source.encode())], discover=True, **opts).active


@pytest.mark.parametrize("expr", [
    'base / "{title}.sh"', 'base / "{title}.lock"', 'base / "{token}.txt"',
    'base / "{other}.dat"', 'factory() / "{title}.dat"', 'base / ["{title}.dat"]',
])
def test_discovery_cannot_override_gates(tmp_path, expr):
    policy = RepairLearner.fit(discover_examples(), discover=True, validation_projects=["check1", "check2"])
    src = f"def build(base, title, token):\n    location = {expr}\n    return location"
    with pytest.raises(EditRejected):
        task(tmp_path, src).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail, repair_policy=policy)


@pytest.mark.parametrize("producer", ["build(child)", "unrelated(child)"])
def test_parallel_recursive_result(tmp_path, producer):
    src = ('def build(child, flag=False):\n'
           '    if flag:\n        part = build(child)\n        return f"{part}.detail"\n'
           '    if child:\n        part = ' + producer + '\n        return "{part}.summary"')
    t = task(tmp_path, src)
    kwargs = dict(review=accept, context_review=accept, repair_policy=trained().freeze())
    if producer == "build(child)":
        assert t.repair_interpolation(accept, lambda _, data, receipt: data, **kwargs) == src.replace(
            'return "{', 'return f"{').encode()
    else:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, **kwargs)


def role_policy(extra=()):
    rows = []
    for i, project in enumerate(("oak", "oak", "elm", "pine", "ash")):
        rows.append((project, (f'def read(item{i}):\n    filename = f"{{item{i}}}.dat"\n'
                               '    return filename').encode()))
        rows.append((project, (f'import os\ndef read(root, item{i}):\n'
                               f'    path = os.path.join(root, f"{{item{i}}}.dat")\n'
                               '    return path').encode()))
    return RepairLearner.fit(rows + list(extra), validation_projects=["pine", "ash"], discover=True)


@pytest.mark.parametrize("source", [
    'from os.path import join as assemble\ndef build(folder, item):\n'
    '    log_path = assemble(folder, "{item}.csv")\n    return log_path',
    'def build(item): return export(filename="{item}.log")',
    'def build(item): return dict(photo_path="{item}.png".zfill(8))',
    'def build(item, record):\n    record["id"] = item\n    record["file_name"] = "{item}.txt"',
])
def test_role_across_syntax(tmp_path, source):
    policy = role_policy()
    assert {"role/filename", "role/path"} <= policy.active
    assert "item" not in repr(policy)
    result = task(tmp_path, source).repair_interpolation(
        accept, lambda _, data, receipt: data, review=accept, context_review=accept, repair_policy=policy)
    assert result == source.replace('"{', 'f"{').encode()


def test_literal_veto_across_roles():
    policy = role_policy([("late", b'def listing(label): return publish(filename="{label}.txt")')])
    assert "role/filename" not in policy.active
    assert "role/path" in policy.active


@pytest.mark.parametrize("source", [
    'from custom import join\ndef build(base, item): return dict(file_path=join(base, "{item}.dat"))',
    'from os.path import join\ndef build(join, base, item): return dict(file_path=join(base, "{item}.dat"))',
    'def build(item): return dict(file_path="{item}.sh")',
    'def build(item): return dict(file_path="{item}.dat".rjust(9999))',
    'def build(item): return delete(file_path="{item}.dat")',
    'def build(item): return dict(token_path="{item}.dat")',
    'def build(item): return dict(file_path="{item}.dat".format(item=item))',
    'def build(item, rec):\n    rec["file_name"] = "{item}.txt"',
    'def build(item): return dict(file_path="{item}.dat", **options)',
])
def test_unsafe_roles(tmp_path, source):
    with pytest.raises(EditRejected):
        task(tmp_path, source).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail, repair_policy=role_policy())


def flow_policy(extra=()):
    rows = [(project, (f"from pathlib import Path\ndef read(part{i}):\n"
                       f'    data_path = Path("folder", f"{{part{i}}}.dat")\n'
                       "    return data_path").encode())
            for i, project in enumerate(("oak", "oak", "elm", "pine", "ash"))]
    return RepairLearner.fit(rows + list(extra), validation_projects=["pine", "ash"], discover=True)


def test_flow_activation_and_veto():
    assert "flow/constructed-file" in flow_policy().active
    literal = b'from pathlib import Path\ndef view(tag):\n    file = Path("{tag}.csv")\n    return file'
    assert "flow/constructed-file" not in flow_policy([("late", literal)]).active


@pytest.mark.parametrize("module, params, accepted", [
    ("pathlib", "title", True), ("other", "title", False), ("pathlib", "title, P", False),
])
def test_constructed_file_import(tmp_path, module, params, accepted):
    src = (f"from {module} import PurePath as P\ndef build({params}):\n"
           '    output_path = P("{title}.csv")\n    return output_path')
    verify_flow(tmp_path, src, accepted)


def verify_flow(tmp_path, source, accepted):
    t = task(tmp_path, source)
    opts = dict(review=accept, context_review=accept, repair_policy=flow_policy())
    if accepted:
        assert t.repair_interpolation(accept, lambda _, data, receipt: data, **opts) == source.replace(
            '"{', 'f"{', 1).encode()
    else:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, **opts)


@pytest.mark.parametrize("column", ["stem", "different"])
def test_mapping_result_projection(tmp_path, column):
    src = ('class Client:\n    def build(self):\n        stem = "event"\n'
           '        answer = self.query(column="{stem}.detail")\n'
           f'        return answer.fields[{column}]\n'
           '    def unrelated(self): return self.query(column="other.detail")')
    verify_flow(tmp_path, src, column == "stem")


@pytest.mark.parametrize("lookup", ["CATALOG", "UNRELATED"])
def test_parallel_lookup(tmp_path, lookup):
    src = ('from package import registry\ndef build(index):\n'
           '    selector = CATALOG.get(index)\n    return registry.get("{selector}.a")\n'
           f'def read(index):\n    selector = {lookup}.get(index)\n'
           '    return registry.get(f"{selector}.b")')
    verify_flow(tmp_path, src, lookup == "CATALOG")


def relation_policy(adjacent=False, extra=()):
    rows = []
    for i, project in enumerate(("oak", "oak", "elm", "pine", "ash")):
        stem = f"tag{i}"
        field = "{" + stem + "}"
        if adjacent:
            body = f'    title = f"prefix_{field}"\n    return f"{field}.txt"'
        else:
            body = f'    return (f"{field}.txt", f"prefix_{field}")'
        rows.append((project, f"def listing({stem}):\n{body}".encode()))
    return RepairLearner.fit(rows + list(extra), validation_projects=["pine", "ash"], discover=True)


def test_relation_proofs_and_veto(tmp_path):
    policy = relation_policy()
    assert "relation/paired-field" in policy.active
    assert "relation/adjacent-field" not in policy.active
    source = 'def build(part, entries):\n    return ("{part}.data", entries[f"id_{part}"])'
    t = task(tmp_path, source)
    result = t.repair_interpolation(accept, lambda _, data, receipt: data,
                                    review=accept, context_review=accept, repair_policy=policy)
    assert result == source.replace('"{part}', 'f"{part}').encode()
    assert "relation/paired-field" not in relation_policy(extra=[("late", source.encode())]).active


@pytest.mark.parametrize("middle", ["    part = other\n", "    if other: return other\n", ""])
def test_adjacent_requires_stable_local(tmp_path, middle):
    policy = relation_policy(adjacent=True)
    assert "relation/adjacent-field" in policy.active
    source = ('def build(part, other):\n    detail = f"part_{part}"\n'
              + middle + '    return "{part}.csv"')
    t = task(tmp_path, source)
    opts = dict(review=accept, context_review=accept, repair_policy=policy)
    if middle:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, **opts)
    else:
        assert t.repair_interpolation(accept, lambda _, data, receipt: data, **opts) == source.replace(
            '"{part}', 'f"{part}').encode()


@pytest.mark.parametrize("expr", [
    '("{part}.data", f"id_{other}")', '("{part}.exe", f"id_{part}")',
    '("{part}.txt".format(part=part), f"id_{part}")',
    '("{part}.data", f"id_{part!r}")', '("{part}.txt", [f"{part}" for part in other])',
    '("{part}.txt", (part := other), f"{part}")',
])
def test_unrelated_fields_rejected(tmp_path, expr):
    with pytest.raises(EditRejected):
        task(tmp_path, f"def build(part, other): return {expr}").repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail,
            repair_policy=relation_policy())


@pytest.mark.parametrize("fallback", ["None", "other"])
def test_guarded_binding_after_handler(tmp_path, fallback):
    src = ('from package import registry\ndef build(index, other):\n'
           '    selector = CATALOG.get(index)\n    try:\n        value = registry.get("{selector}.a")\n'
           f'    except LookupError:\n        value = {fallback}\n    return value\n'
           'def read(index):\n    selector = CATALOG.get(index)\n'
           '    return registry.get(f"{selector}.b")')
    verify_flow(tmp_path, src, fallback == "None")


@pytest.mark.parametrize("params, condition, ok", [
    ("part, override", "isinstance(override, str)", True),
    ("part, override", "isinstance(part, str)", False),
    ("part, override, str", "isinstance(override, str)", False),
    ("part, override", "isinstance(override, bytes)", False),
])
def test_file_fallback_requires_consistent_override(tmp_path, params, condition, ok):
    src = (f"def build({params}):\n"
           f'    output_path = override if {condition} else "{{part}}.csv"\n    return output_path')
    t = task(tmp_path, src)
    opts = dict(review=accept, context_review=accept, repair_policy=role_policy())
    if ok:
        assert t.repair_interpolation(accept, lambda _, data, receipt: data, **opts) == src.replace(
            '"{part}', 'f"{part}').encode()
    else:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, **opts)


def data_policy(extra=()):
    rows = [(project, f'import numpy as arr\ndef read(x{i}): return arr.loadtxt(f"{{x{i}}}.dat")'.encode())
            for i, project in enumerate(("oak", "oak", "elm", "pine", "ash"))]
    return RepairLearner.fit(rows + list(extra), validation_projects=["pine", "ash"], discover=True)


def test_file_argument_veto():
    assert "flow/data-file" in data_policy().active
    literal = b'def listing(item): return open("{item}.txt")'
    assert "flow/data-file" not in data_policy([("late", literal)]).active


@pytest.mark.parametrize("source, accepted", [
    ('from numpy import loadtxt as load_table\ndef build(part): return load_table("{part}.txt")', True),
    ('import pandas as pd\ndef build(part): return pd.read_csv("{part}.csv")', True),
    ('def build(part):\n    with open("{part}.txt") as stream:\n        return stream.read()', True),
    ('import pandas as pd\ndef build(part, pd): return pd.read_csv("{part}.csv")', False),
    ('from .numpy import loadtxt\ndef build(part): return loadtxt("{part}.txt")', False),
    ('import unknown as np\ndef build(part): return np.load("{part}.dat")', False),
    ('def build(part, open): return open("{part}.txt")', False),
    ('def build(part): return open("{part}.py")', False),
    ('def build(key): return open("{key}.txt")', False),
    ('def build(part): return open("{part}.txt", opener=proxy)', False),
])
def test_file_role_requires_verified_binding(tmp_path, source, accepted):
    t = task(tmp_path, source)
    opts = dict(review=accept, context_review=accept, repair_policy=data_policy())
    if accepted:
        assert t.repair_interpolation(accept, lambda _, data, receipt: data, **opts) == source.replace(
            '"{', 'f"{').encode()
    else:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, **opts)


@pytest.mark.parametrize("peer, accepted", [
    ('folder / f"{stem}.csv"', True),
    ('other / f"{stem}.csv"', False),
    ('folder / f"{value}.csv"', False),
    ('folder / f"{stem}.tsv"', False),
    ('folder / f"{stem!r}.csv"', False),
    ('[folder / f"{stem}.csv" for stem in rows]', False),
])
def test_path_comprehension_requires_same_binding(tmp_path, peer, accepted):
    src = ('def build(rows, folder, other):\n'
           '    return {stem: value for stem, value in rows if not (folder / "{stem}.csv").exists()'
           ' or check(' + peer + ')}')
    verify_flow(tmp_path, src, accepted)


def behavior_policy(extra=()):
    rows = [(project, (f'def read(tag{i}):\n    value = f"{{tag{i}}}.dat"\n'
                       '    alias = value\n    return open(alias)').encode())
            for i, project in enumerate(("oak", "oak", "elm", "pine", "ash"))]
    return RepairLearner.fit(rows + list(extra), validation_projects=["pine", "ash"], discover=True)


def test_behavior_veto_and_no_source_retention():
    policy = behavior_policy()
    assert policy.active == {"behavior/path-consumer"}
    assert "tag" not in repr(policy) and "dat" not in repr(policy)
    literal = b'def listing(item):\n    value = "{item}.txt"\n    return open(value)'
    assert not behavior_policy([("late", literal)]).active


@pytest.mark.parametrize("tail, accepted", [
    ("alias = value\n    copy = alias\n    return open(copy)", True),
    ("if flag:\n        alias = value\n    else:\n        alias = value\n    return open(alias)", True),
    ("if flag:\n        alias = value\n    else:\n        alias = other\n    return open(alias)", False),
    ("if flag:\n        alias = value\n    return open(alias)", False),
    ("alias = value\n    alias = other\n    return open(alias)", False),
    ("return flag and open(value)", False),
    ("return value.exists()", False),
    ("return open(value, opener=custom)", False),
    ("alias = value\n    return alias.format(item=item)", False),
    ("import os\n    return os.path.isfile(value)", True),
    ("import os\n    os = other\n    return os.path.exists(value)", False),
    ("return open(value)\n    open = other", False),
    ("alias = value\n    if flag:\n        alias = other\n    return open(value)", True),
    ("try:\n        with open(value) as f:\n            return f.read()\n    except OSError:\n        return None", True),
])
def test_local_behavior(tmp_path, tail, accepted):
    src = 'def build(item, flag, other):\n    value = "{item}.csv"\n    ' + tail
    t = task(tmp_path, src)
    opts = dict(review=accept, context_review=accept, repair_policy=behavior_policy())
    if accepted:
        result = t.repair_interpolation(accept, lambda _, data, receipt: data, **opts)
        assert result == src.replace('"{', 'f"{').encode()
    else:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, **opts)


def test_legacy_policy_cannot_send_alias_to_format(tmp_path):
    src = ('def build(file_name):\n    result = "{file_name}.txt"\n'
           '    first = result\n    second = first\n    return second.format(file_name=file_name)')
    with pytest.raises(EditRejected):
        task(tmp_path, src).repair_interpolation(
            pytest.fail, pytest.fail, review=pytest.fail, context_review=pytest.fail,
            repair_policy=trained().freeze())


@pytest.mark.parametrize("binding, options, accepted", [
    ("import os", "", True),
    ("import os", ", opener=custom", False),
    ("import os\nopen = wrapper", "", False),
    ("import os as other", "", False),
])
def test_staged_file_requires_standard_calls(tmp_path, binding, options, accepted):
    src = (binding + '\ndef build(target, data):\n    pending = "{target}.tmp"\n'
           '    with open(pending, "w"' + options + ') as stream:\n'
           '        stream.write(data)\n    os.replace(pending, target)')
    t = task(tmp_path, src)
    if accepted:
        assert t.repair_interpolation(accept, lambda _, data, receipt: data,
                                      review=accept, context_review=accept) == src.replace('"{', 'f"{').encode()
    else:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, review=accept, context_review=accept)


def intent_samples():
    for i, project in enumerate(("oak", "oak", "elm", "pine", "ash")):
        yield project, ('def load(item):\n    with open(f"{item}.data' + str(i)
                        + '") as stream:\n        return stream.read()').encode()


def test_intent_needs_independent_validation_and_respects_literal_veto():
    rows = list(intent_samples())
    opts = dict(validation_projects=["pine", "ash"], discover=True)
    assert "intent/file-slot" not in RepairLearner.fit(rows[:-1], **opts).active
    assert "intent/file-slot" in RepairLearner.fit(rows, **opts).active
    literal = rows[0][1].replace(b'f"', b'"')
    assert "intent/file-slot" not in RepairLearner.fit(rows + [("oak", literal)], **opts).active


@pytest.mark.parametrize("prefix, body, valid", [
    ("", 'with open("{item}.txt") as s:\n        return s.read()', True),
    ("open = custom\n", 'with open("{item}.txt") as s:\n        pass', False),
    ("", 'with open("{item}.txt", opener=other) as s:\n        pass', False),
    ("", 'with open("{item}.txt", **options) as s:\n        pass', False),
    ("", 'with open("{item}.exe") as s:\n        pass', False),
    ("from pathlib import Path as P\n", 'p = P(root, "{item}.txt")\n    return p.exists()', True),
    ("from utils import Path as P\n", 'p = P(root, "{item}.txt")\n    return p.exists()', False),
    ("from pathlib import Path as P\n", 'p = P(root, "{item}.txt")\n    p = root\n    return p.exists()', False),
    ("import os\n", 'return (os.path.join(root, "{item}.txt"), os.path.join(root, f"{item}.dat"))', True),
    ("import os\n", 'return (os.path.join(root, "{item}.txt"), os.path.join(root, f"{root}.dat"))', False),
    ("import os\n", 'return (os.path.join(root, "{item}.txt"), os.path.join(root, f"{item}.exe"))', False),
])
def test_file_intent_proof(prefix, body, valid):
    import ast
    from sabine_codescope.repair_learning import _reviewed_bound, _shape

    tree = ast.parse(prefix + "def build(item, root):\n    " + body)
    parents = {child: n for n in ast.walk(tree) for child in ast.iter_child_nodes(n)}
    leaf = next(n for n in parents if isinstance(n, ast.Constant) and str(n.value).startswith("{item}"))
    assert (_shape(leaf, leaf.value, parents, _reviewed_bound, intent=True) == "intent/file-slot") is valid


@pytest.mark.parametrize("body, valid", [
    ('return root / "{item}.txt"', True),
    ('return root / "{item}.sh"', False),
    ('return root / "{item}.txt".format(item=item)', False),
    ('return root / "{item}.txt" if flag else other', False),
    ('return pair(join(root, "{item}.txt"), join(root, f"{item}.idx"))', True),
    ('return pair(join(root, "{item}.txt"), join(other, f"{item}.idx"))', False),
    ('return pair(join(root, "{item}.txt"), join(root, f"{other}.idx"))', False),
    ('return pair(join(root, "{item}.txt"), join(root, f"{item}.idx"), **kw)', False),
    ('return execute(join(root, "{item}.txt"), join(root, f"{item}.idx"))', False),
    ('if (result := root / "{item}.txt").is_file():\n        return result', True),
    ('if (result := root / "{item}.txt").is_file():\n        return other', False),
])
def test_general_file_contracts(body, valid):
    import ast
    from sabine_codescope.repair_learning import _reviewed_bound, _shape

    source = ('from pathlib import Path as FilePath\nfrom os.path import join\n'
              'def build(root, item, other) -> FilePath:\n    ' + body)
    tree = ast.parse(source)
    parents = {child: n for n in ast.walk(tree) for child in ast.iter_child_nodes(n)}
    leaf = next(n for n in parents if isinstance(n, ast.Constant) and str(n.value).startswith("{item}"))
    assert bool(_shape(leaf, leaf.value, parents, _reviewed_bound, intent=True)) is valid


@pytest.mark.parametrize("check, valid", [
    ('not item.endswith(".rst")', True),
    ('not str(item).endswith(".rst")', True),
    ('not item.endswith(".csv")', False),
    ('not other.endswith(".rst")', False),
    ('item.endswith(".rst")', False),
    ('not item.startswith(".rst")', False),
])
def test_suffix_normalization_needs_matching_guard(check, valid):
    import ast
    from sabine_codescope.repair_learning import _reviewed_bound, _shape

    tree = ast.parse('def build(item, other):\n    item = "{item}.rst" if '
                     + check + ' else item\n    return item')
    parents = {child: n for n in ast.walk(tree) for child in ast.iter_child_nodes(n)}
    leaf = tree.body[0].body[0].value.body
    assert bool(_shape(leaf, leaf.value, parents, _reviewed_bound, intent=True)) is valid


@pytest.mark.parametrize("row, accepted", [
    ('(stamp, "{kind}.new")', True),
    ('(other, "{kind}.new")', False),
    ('(stamp, "{kind}.exe")', False),
    ('(stamp, "{kind}.old")', False),
    ('(stamp, "{stamp}.data")', False),
])
def test_matching_record_columns(tmp_path, row, accepted):
    src = ('def build(left, right):\n'
           '    rows = [(stamp, f"{kind}.old") for stamp, kind in left]\n'
           '    rows.extend(' + row + ' for stamp, kind in right)\n'
           '    return rows')
    t = task(tmp_path, src)
    if accepted:
        assert t.repair_interpolation(accept, lambda _, data, receipt: data,
                                      review=accept, context_review=accept) == src.replace(
            '"{kind}.new"', 'f"{kind}.new"').encode()
    else:
        with pytest.raises(EditRejected):
            t.repair_interpolation(accept, pytest.fail, review=accept, context_review=accept)


@pytest.mark.parametrize("expr", [
    'f"{folder}/{part}.txt" if not folder else "{part}.txt"',
    '"{part}.txt" if folder else f"{folder}/{part}.txt"',
])
def test_contradictory_branch_blocks_contextual_fallback(tmp_path, expr):
    session = task(tmp_path, "def build(part, folder):\n    return " + expr)
    with pytest.raises(EditRejected, match="no_supported_mismatch"):
        session.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail,
                                     context_review=pytest.fail, repair_policy=trained("path").freeze())
