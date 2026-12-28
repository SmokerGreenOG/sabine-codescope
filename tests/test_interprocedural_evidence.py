"""Contract transfer must preserve the evidence, review and privacy gates."""

import ast

import pytest

from sabine_codescope import EditRejected
from sabine_codescope.learning import LearningEngine
from sabine_codescope.repair_learning import RepairLearner, _reviewed_bound, _shape


def source(suffix, *, helper=None, call=None, prelude=""):
    helper = helper or ('def store(value, *, destination):\n'
                        '    with open(destination, "w") as stream:\n'
                        '        stream.write(value)')
    call = call or 'store(value, destination=FILE)'
    return (prelude + helper + '\n\ndef build(item, value):\n    '
            + call.replace("FILE", '"{item}.' + suffix + '"') + '\n')


def shape(text, *, relation=False):
    tree = ast.parse(text)
    parents = {v: n for n in ast.walk(tree) for v in ast.iter_child_nodes(n)}
    leaf = next(n for n in parents if isinstance(n, ast.Constant)
                and isinstance(n.value, str) and n.value.startswith("{item}."))
    return _shape(leaf, leaf.value, parents, _reviewed_bound, relation=relation, intent=not relation)


def test_forwarded_policy_needs_validation_and_rejects_counterexample(tmp_path):
    examples = [(project, source(f"out{i}").replace('"{item}', 'f"{item}').encode())
                for i, project in enumerate(("oak", "oak", "elm", "pine", "ash"))]
    opts = dict(validation_projects=["pine", "ash"], discover=True)
    policy = RepairLearner.fit(examples, **opts)
    key = "intent/file-slot"
    assert key in policy.active
    assert key not in RepairLearner.fit(examples[:-1], **opts).active
    literal = ("other", source("txt").encode())
    assert key not in RepairLearner.fit(examples + [literal], **opts).active
    root = tmp_path / "source"
    root.mkdir()
    original = source("csv").encode()
    file = root / "example.py"
    file.write_bytes(original)
    task = LearningEngine.open(root, cache_dir=tmp_path / "cache").project.agent_task("build")
    opts = dict(review=lambda *a: True, context_review=lambda *a: True, repair_policy=policy)
    with pytest.raises(EditRejected):
        task.repair_interpolation(lambda *a: False, pytest.fail, **opts)
    expected = original.replace(b'"{item}', b'f"{item}')
    assert task.repair_interpolation(lambda _, data, r: data == expected,
                                     lambda _, data, r: data, **opts) == expected
    assert file.read_bytes() == original


@pytest.mark.parametrize("body,valid", [
    ("return open(path)", True),
    ("return open(path, opener=custom)", False),
    ("return open(path, **options)", False),
    ("return open(path, *args)", False),
    ("return open(other)", False),
    ("return path.format(item=other)", False),
    ("with open(path) as f:\n        return f.read()\n    print(f'{path}')", True),
    ("with open(path) as f:\n        return f.read()\n    log(f'{path}')", False),
    ("with open(path) as f:\n        return path.format()", False),
    ("with open(path) as f:\n        yield f.read()", False),
    ("with open(path) as f:\n        exec(f.read())", False),
])
def test_one_hop_only(body, valid):
    assert bool(shape(source("txt", helper="def convert(path):\n    " + body,
                             call="return convert(FILE)"))) is valid


@pytest.mark.parametrize("options", [
    {"prelude": "open = wrapper\n"},
    {"prelude": "def store(value, destination): pass\n"},
    {"prelude": "@decorate\n"},
    {"call": "store(*value, destination=FILE)"},
    {"call": "store(destination=FILE)"},
    {"call": "store(value, FILE)"},
    {"call": "store(value, destination=FILE, **other)"},
    {"call": "store(value, destination=FILE, unused=True)"},
    {"call": "store = value\n    store(value, destination=FILE)"},
])
def test_unresolved_call_is_not_evidence(options):
    assert shape(source("dat", **options)) is None


@pytest.mark.parametrize("expression,valid", [
    ('os.path.basename("{item}.txt")', True),
    ('fake.path.basename("{item}.txt")', False),
    ('(base / "{item}.txt").read_text(encoding="utf-8")', True),
    ('(base / "{item}.txt").read_text(encoding=unknown)', False),
    ('(factory() / "{item}.txt").read_bytes()', False),
    ('(base / "{item}.exe").read_bytes()', False),
    ('(base / "{item}.txt").unlink()', False),
])
def test_terminal_path_operations(expression, valid):
    assert bool(shape("import os\ndef read(item, base):\n    return " + expression)) is valid


@pytest.mark.parametrize("peer,valid", [
    ('f"{item}.rst"', True),
    ('f"{other}.rst"', False),
    ('f"{item}.sh"', False),
    ('f"{item}.txt"', False),
    ('f"{item!r}.dat"', False),
    ('"{item}.dat"', False),
])
def test_branch_transform_requires_same_origin(peer, valid):
    text = ('def label(item, other):\n    if other:\n        item = "{item}.txt"\n'
            '    else:\n        item = ' + peer + '\n    return item')
    assert bool(shape(text, relation=True)) is valid


@pytest.mark.parametrize("body,valid", [
    ('result = item if item.endswith(".dat") else "{item}.dat"\n    return result', True),
    ('return "{item}.dat" if not item.endswith(".dat") else item', True),
    ('if not item.endswith(".dat"):\n        out = "{item}.dat"\n    else:\n        out = item\n    return out', True),
    ('if not item.endswith(".dat"):\n        out = "{item}.dat"\n    else:\n        other = item\n    return out', False),
    ('return "{item}.dat" if not item.endswith(".bin") else item', False),
    ('return "{item}.dat" if not item.endswith(".dat") else other', False),
    ('return "{item}.dat" if item.endswith(".dat") else item', False),
    ('return "{item}.dat" if not other.endswith(".dat") else item', False),
    ('return "{item}.exe" if not item.endswith(".exe") else item', False),
])
def test_suffix_paths_are_equivalent(body, valid):
    assert bool(shape("def label(item, other):\n    " + body)) is valid


@pytest.mark.parametrize("loop,valid", [
    ("for item in names", True),
    ("for other in names", False),
    ("for item in unknown", False),
    ("for item in names if item", False),
    ("for item in names for item in names", False),
])
def test_scoped_extension_requires_local_and_host_evidence(tmp_path, loop, valid):
    examples = [(project, source(f"out{i}").replace('"{item}', 'f"{item}').encode())
                for i, project in enumerate(("oak", "oak", "elm", "pine", "ash"))]
    policy = RepairLearner.fit(examples, validation_projects=["pine", "ash"], discover=True)
    root = tmp_path / "source"
    root.mkdir()
    original = ('def build(names):\n    return [item if item.endswith(".csv") else '
                '"{item}.csv" ' + loop + ']').encode()
    file = root / "example.py"
    file.write_bytes(original)
    task = LearningEngine.open(root, cache_dir=tmp_path / "cache").project.agent_task("build")
    opts = dict(review=lambda *a: True, context_review=lambda *a: True, repair_policy=policy)
    if valid:
        with pytest.raises(EditRejected):
            task.repair_interpolation(lambda *a: False, pytest.fail, **opts)
        expected = original.replace(b'"{item}', b'f"{item}')
        assert task.repair_interpolation(lambda _, data, r: data == expected,
                                         lambda _, data, r: data, **opts) == expected
    else:
        with pytest.raises(EditRejected):
            task.repair_interpolation(pytest.fail, pytest.fail, **opts)
    assert file.read_bytes() == original


def test_guarded_update_needs_unique_immutable_membership():
    text = ('EXTS = (".a", ".b")\ndef normalize(item):\n'
            '    if not item.endswith(EXTS):\n        item = "{item}.b"\n    return item')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('".b"', '".c"'), text.replace("not ", ""),
                text.replace("item =", "other ="), text.replace("(item)", "(item, EXTS)"),
                text + "\nEXTS = ()", text.replace('(".a", ".b")', '[".a", ".b"]')):
        assert shape(bad) is None


def test_optional_component_needs_corresponding_guard_and_suffix():
    text = ('def archive_path(item, tag):\n    if tag:\n'
            '        return f"{item}_{tag}.dat"\n    else:\n        return "{item}.dat"')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace("if tag", "if item"), text.replace("}.dat", "}.bin", 1),
                text.replace("{tag}", "{tag!r}"), text.replace("archive_path", "message")):
        assert shape(bad) is None


def test_checked_slice_must_be_the_inverse_of_append():
    text = ('def output_filename(item, mode):\n'
            '    if mode == "strip" and item[-4:].lower() == ".abc":\n'
            '        item = item[:-4]\n    elif mode == "add":\n'
            '        item = "{item}.abc"\n    return item')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace(":-4", ":-2"), text.replace("-4:", "-3:"),
                text.replace("elif mode", "elif other"), text.replace('"add"', '"strip"'),
                text.replace(".lower()", ".upper()"), text.replace('".abc"', '".xyz"')):
        assert shape(bad) is None


def test_file_handler_requires_standard_binding():
    from sabine_codescope._repair_flow import _effect

    def accepts(text):
        tree = ast.parse(text)
        parents = {v: n for n in ast.walk(tree) for v in ast.iter_child_nodes(n)}
        call = next(n for n in parents if isinstance(n, ast.Call))
        return _effect(call, {"path"}, tree.body[-1], parents, tree, False)

    text = 'import logging\ndef make(path):\n    return logging.FileHandler(path)'
    assert accepts(text)
    assert not accepts(text.replace("make(path)", "make(path, logging)"))
    assert not accepts(text.replace("logging\n", "other as logging\n"))
    assert not accepts(text.replace("def make", "logging.FileHandler = other\ndef make"))


def test_only_exiting_handlers_allow_continuation_evidence():
    from sabine_codescope.repair_learning import _safe_use

    def safe(text):
        tree = ast.parse(text)
        parents = {v: n for n in ast.walk(tree) for v in ast.iter_child_nodes(n)}
        return _safe_use(tree.body[0].body[0].body[-1].value.right, parents)

    text = ('def get(item, root):\n    try:\n        payload = root / "{item}.txt"\n'
            '    except OSError:\n        return {}\n    return payload')
    assert safe(text)
    assert not safe(text.replace("return {}", "pass"))
    assert not safe(text.replace("return {}", "return payload"))
    assert not safe(text.replace("return payload", "return payload.format()"))


def test_path_search_requires_the_same_unmodified_collection_and_probe():
    text = ('import os\ndef find(item, root, prefer):\n'
            '    paths = [os.path.join(root, "{item}.dat")]\n'
            '    if prefer:\n        paths.append(os.path.join(root, "default.dat"))\n'
            '    for entry in paths:\n        if entry and os.path.isfile(entry):\n'
            '            return entry')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('in paths:', 'in other:'), text.replace('return entry', 'return root'),
                text.replace('append', 'remove'), text.replace('isfile(entry)', 'isfile(root)'),
                text.replace('if prefer', 'if mutate(paths)'), text.replace('root, prefer', 'root, prefer, os'),
                text + '\n    consume(paths)'):
        assert shape(bad) is None


def test_indexed_path_requires_distinct_and_bound_components():
    text = ('def render_paths(root, sizes, item):\n'
            '    return {size: root / f"{size}" / "{item}.dat" for size in sizes}')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('for size', 'for item'), text.replace('in sizes', 'in missing'),
                text.replace('size:', 'item:'), text.replace('render_paths', 'render_template'),
                text.replace('f"{size}"', 'f"{item}"'), text.replace('root /', 'unknown /'),
                text.replace('in sizes', 'in sizes if size')):
        assert shape(bad) is None


def test_loop_path_must_be_consumed_before_iteration_boundary():
    text = ('def locate(roots, item):\n    for root in roots:\n'
            '        location = (root / "{item}.txt").expanduser()\n'
            '        if location.exists():\n            return True')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('expanduser()', 'format()'), text.replace('expanduser()', 'expanduser(item)'),
                text.replace('location.exists()', 'root.exists()'),
                text + '\n    consume(location)', text.replace('if location', 'other = location\n        if location'),
                text.replace('return True', 'return location.format()')):
        assert shape(bad) is None


def test_quantified_join_requires_unshadowed_builtin_and_bound_inputs():
    text = ('def check(root, names):\n'
            '    if not all([root.joinpath("{item}.txt").is_file() for item in names]):\n'
            '        return False')
    assert shape(text) == "intent/file-slot"
    assert shape(text.replace("all([", "any(").replace("]):", "):")) == "intent/file-slot"
    for bad in (text.replace('root, names', 'root, names, all'), text.replace('in names', 'in unknown'),
                text.replace('for item', 'for other'), text.replace('is_file', 'open'),
                text.replace('in names', 'in names if item'), text.replace('.txt', '.py'),
                text.replace('root.joinpath', 'item.joinpath')):
        assert shape(bad) is None


def test_decimal_alternative_requires_the_exact_guard_and_width():
    text = ('def render(item, fraction):\n    if fraction:\n'
            '        result = f"{item}.{fraction:04d}"\n    else:\n'
            '        result = "{item}.0000"\n    return result')
    assert shape(text, relation=True) == "relation/paired-field"
    for bad in (text.replace('04d', '03d'), text.replace('0000', '0001'),
                text.replace('if fraction', 'if other'), text.replace('fraction:04d', 'fraction!r:04d'),
                text.replace('result = f', 'other = f')):
        assert shape(bad, relation=True) is None


def test_writer_needs_imported_constructor_and_matching_format():
    text = ('import pandas as pd\ndef export(root, item):\n'
            '    frame = pd.DataFrame()\n    frame.to_csv(root.joinpath("{item}.csv"), index=False)')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('pandas', 'other'), text.replace('root, item', 'root, item, pd'),
                text.replace('to_csv', 'to_json'), text.replace('index=False', 'mode="w"'),
                text.replace('frame.to_csv', 'frame = other\n    frame.to_csv'),
                text.replace('frame.to_csv', 'frame.to_csv = other\n    frame.to_csv')):
        assert shape(bad) is None


def test_joined_reader_requires_one_direct_use_and_import():
    def flow(text):
        tree = ast.parse(text)
        parents = {v: n for n in ast.walk(tree) for v in ast.iter_child_nodes(n)}
        leaf = next(n for n in parents if isinstance(n, ast.Constant) and n.value == "{item}.dat")
        return _shape(leaf, leaf.value, parents, _reviewed_bound, flow=True)

    text = ('import numpy as np\ndef load(file_prefix, item):\n'
            '    source = file_prefix + "{item}.dat"\n    return np.loadtxt(source)')
    assert flow(text) == "flow/data-file"
    for bad in (text.replace('numpy', 'unknown'), text.replace('loadtxt', 'eval'),
                text.replace('file_prefix, item', 'file_prefix, item, np'),
                text.replace('return np', 'use(source)\n    return np'),
                text.replace('loadtxt(source)', 'loadtxt(other)')):
        assert flow(bad) is None


def test_indexed_path_requires_every_index_to_feed_the_result():
    text = ('import os\n'
            'def locate(root, group, serial):\n'
            '    slug = f"{group}-{serial}"\n'
            '    return os.path.join(root, slug)\n'
            'def build(root, groups, ids):\n'
            '    result = {}\n'
            '    for group in groups:\n'
            '        for serial in ids:\n'
            '            item = locate(root, group, serial)\n'
            '            result[group, serial] = "{item}.meta"\n'
            '    return result')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('-{serial}', ''), text.replace('group, serial]', 'serial, group]'),
                text.replace('item = locate(root, group, serial)', 'item = locate(root, group, group)'),
                text.replace('return os.path', 'slug = "fixed"\n    return os.path'),
                text.replace('import os', 'import other as os'), text.replace('.meta', '.bat')):
        assert shape(bad) is None


def test_archive_header_needs_safe_component_and_same_writer_argument():
    text = ('import tarfile\nimport urllib.parse\n'
            'def encode(label):\n    return urllib.parse.quote(label, safe="")\n'
            'def build(archive, label, content):\n'
            '    item = encode(label)\n'
            '    entry = tarfile.TarInfo(name="{item}.txt")\n'
            '    entry.size = len(content)\n'
            '    archive.addfile(entry, content)')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('safe=""', 'safe="/"'), text.replace('quote(', 'unquote('),
                text.replace('entry, content', 'other, content'), text.replace('entry.size', 'other.size'),
                text.replace('import tarfile', 'import other as tarfile'),
                text.replace('encode(label)\n    entry', 'label\n    entry')):
        assert shape(bad) is None


def test_all_indexed_writes_must_be_distinct():
    text = ('def pack(prefix, left, right):\n'
            '    result = {}\n'
            '    for n, item in enumerate(("top", "bottom")):\n'
            '        result[prefix + "{item}.dat"] = left[n]\n'
            '        result[prefix + f"{item}.idx"] = right[n]\n'
            '    return result')
    assert shape(text, relation=True) == "relation/paired-field"
    for bad in (text.replace('bottom', 'top'), text.replace('.idx', '.dat'),
                text.replace('right[n]', 'right[0]'), text.replace('prefix + f', 'other + f'),
                text.replace('left, right', 'left, right, enumerate'),
                text.replace('result = {}', 'result = external'), text.replace('bottom', '../other')):
        assert shape(bad, relation=True) is None


def test_paired_writer_requires_key_and_corresponding_payload():
    text = ('from pathlib import Path\n'
            'def save(folder: Path, parts):\n'
            '    for item, payload in parts.items():\n'
            '        (folder / "{item}.dat").write_bytes(payload)')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('pathlib', 'other'), text.replace('write_bytes(payload)', 'write_bytes(item)'),
                text.replace('parts.items', 'parts.keys'), text.replace('folder: Path', 'folder'),
                text.replace('write_bytes', 'delete'), text.replace('.dat', '.cmd')):
        assert shape(bad) is None


def test_resolved_path_must_have_a_proven_use():
    text = ('def locate(root, item):\n'
            '    result = (root / "{item}.dat").resolve()\n'
            '    try:\n        result.relative_to(root.resolve())\n'
            '    except ValueError:\n        raise\n'
            '    return result')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('root.resolve', 'other.resolve'),
                text.replace('raise', 'pass'), text.replace('return result', 'return root'),
                text.replace('result.relative_to', 'other.relative_to'),
                text.replace('.resolve()', '.resolve(strict=True)')):
        assert shape(bad) is None


def test_zip_iteration_needs_stable_distinct_flat_names():
    text = ('import zipfile as z\n'
            'LABELS = ("alpha", "beta")\n'
            'def store(buffer):\n'
            '    with z.ZipFile(buffer, "w") as archive:\n'
            '        for item in LABELS:\n'
            '            with archive.open("{item}.dat", "w") as stream:\n'
            '                stream.write(b"x")')
    assert shape(text) == "intent/file-slot"
    paired = text.replace('item in LABELS', 'item, value in (("x", a), ("y", b))')
    assert shape(paired) == "intent/file-slot"
    for bad in (text.replace('zipfile', 'other'), text.replace('beta', 'ALPHA'),
                text.replace('beta', '../escape'), text.replace('archive.open', 'other.open'),
                text.replace('store(buffer)', 'store(buffer, z)'), text.replace('.dat', '.cmd'),
                text.replace('in LABELS', 'in dynamic'), text + '\nLABELS = ("x", "y")',
                paired.replace('item, value', 'item, archive')):
        assert shape(bad) is None


@pytest.mark.parametrize("check", ["not result.is_relative_to(ROOT)", "result.parent != ROOT"])
@pytest.mark.parametrize("root", ["directory", "self.directory"])
def test_resolved_return_requires_rejection_on_escape(check, root):
    text = ('def locate(self, directory, item):\n'
            '    result = (ROOT / "{item}.dat").resolve()\n'
            '    if CHECK:\n        raise ValueError("outside")\n'
            '    return result').replace("CHECK", check).replace("ROOT", root)
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('raise ValueError("outside")', 'pass'),
                text.replace('return result', 'return directory'),
                text.replace('result.', 'other.'),
                text.replace(root + ' /', 'other /'),
                text.replace('self, directory', 'other, renamed'),
                text.replace('not result.', 'result.').replace('!=', '=='),
                text.replace('if ', 'if allow or '),
                text.replace('resolve()', 'resolve(strict=False)')):
        assert shape(bad) is None


@pytest.mark.parametrize("read", ['read_text(encoding="utf-8")', 'read_bytes()'])
def test_local_read_requires_definite_path_and_plain_arguments(read):
    text = ('def load(folder, item):\n'
            '    src = folder / "{item}.dat"\n'
            '    copy = src\n'
            '    return copy.' + read)
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('copy = src', 'if flag:\n        copy = src'),
                text.replace('copy = src', 'copy = src\n    copy = other'),
                text.replace(read, 'read_text(**opts)'),
                text.replace(read, 'read_text(encoding=codec)'),
                text.replace(read, 'read_bytes(callback)'),
                text.replace('return copy', 'return flag and copy'),
                text.replace('return copy', 'copy.format(item)\n    return copy')):
        assert shape(bad) is None


def test_file_field_needs_single_writer_and_direct_file_use():
    text = ('class Reader:\n'
            '    def __init__(this, root, item):\n'
            '        this.source = root / "{item}.dat"\n'
            '    def fetch(this):\n'
            '        with this.source.open("rb") as stream:\n'
            '            return stream.read()')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('this.source.open', 'this.other.open'),
                text.replace('this.source.open', 'other.source.open'),
                text.replace('"rb"', 'dynamic'),
                text.replace('"rb"', 'opener=hook'),
                text.replace('with this.source.open("rb") as stream:', 'if this.source.open("rb"):'),
                text.replace('def fetch', '@staticmethod\n    def fetch'),
                text.replace('source', 'password'),
                text + '\n    def reset(this):\n        this.source = None',
                text + '\n    def defer(this):\n        return this.source.format()',
                text + '\n    def reset(this):\n        setattr(this, "source", None)'):
        assert shape(bad) is None
    wrapped = 'from pathlib import Path\n' + text.replace('root / "{item}.dat"', 'Path("{item}.dat")')
    wrapped = wrapped.replace('this.source.open("rb")', 'open(this.source, "rb")')
    assert shape(wrapped) == "intent/file-slot"
    assert shape(wrapped.replace('pathlib', 'other')) is None
    assert shape(wrapped.replace('fetch(this)', 'fetch(this, open)')) is None


def test_alternative_files_must_compete_for_the_same_stem():
    text = ('def locate(root, item):\n'
            '    a = (root / "{item}.dat").resolve()\n'
            '    b = (root / f"{item}.idx").resolve()\n'
            '    return b if not a.is_file() and b.is_file() else a')
    assert shape(text, relation=True) == "relation/paired-field"
    for bad in (text.replace('not ', ''), text.replace('and', 'or'),
                text.replace('b.is_file()', 'a.is_file()'),
                text.replace('else a', 'else b'), text.replace('.idx', '.dat'),
                text.replace('.idx', '.exe'), text.replace('f"{item}', 'f"{other}'),
                text.replace('b = (root', 'b = (other'), text.replace('.resolve()', '', 1)):
        assert shape(bad, relation=True) is None
    guarded = ('def locate(root, item, supplied):\n'
               '    if supplied:\n        result = supplied\n    else:\n        '
               + text.split('\n', 1)[1].strip().replace('\n    ', '\n        ').replace('return b', 'result = b')
               + '\n    if not result.is_relative_to(root):\n        raise ValueError\n    return result')
    assert shape(guarded, relation=True) == "relation/paired-field"
    assert shape(guarded.replace('relative_to(root)', 'relative_to(other)'), relation=True) is None
    assert shape(guarded.replace('return result', 'return result.format()'), relation=True) is None
    assert shape(guarded.replace('return result', 'else:\n        return (True, [result])'),
                 relation=True) == "relation/paired-field"


@pytest.mark.parametrize("target", ["rows", "obj.rows"])
def test_branch_addresses_require_stable_independent_peer(target):
    text = ('def store(item, obj, rows, flag, value):\n'
            '    if flag:\n'
            '        TARGET["{item}.dat"] = value\n'
            '    else:\n'
            '        TARGET[f"{item}.dat"] = None').replace('TARGET', target)
    assert shape(text, relation=True) == "relation/paired-field"
    for bad in (text.replace('f"{item}', 'f"{other}'),
                text.replace('f"{item}.dat', 'f"{item}.idx'),
                text.replace('f"{item}', 'f"{item!r}'),
                text.replace('else:', 'else:\n        item = "new"'),
                text.replace('else:', 'else:\n        obj.rows = {}' if '.' in target else 'else:\n        rows = {}'),
                text.replace(target+'[f', 'other[f'),
                text.replace(target, 'passwords'),
                text + '\n        ' + target + '[f"{item}.dat"] = 1'):
        assert shape(bad, relation=True) is None


def test_branch_file_addresses_require_same_operation():
    text = ('def store(item, folder, flag):\n'
            '    if flag:\n        with open(folder / "{item}.dat", "w") as stream:\n            pass\n'
            '    else:\n        with open(folder / f"{item}.dat", "w") as stream:\n            pass')
    assert shape(text, relation=True) == "relation/paired-field"
    for bad in (text.replace('"w"', '"a"', 1), text.replace('folder / f', 'other / f'),
                text.replace('flag):', 'flag, open):'), text.replace('"w"', 'mode')):
        assert shape(bad, relation=True) is None


def test_parallel_path_maps_preserve_the_key_and_iteration_domain():
    text = ('import os\n'
            'def catalog(base, labels):\n'
            '    a = {item: os.path.join(base, "left", "{item}.dat") for item in labels}\n'
            '    b = {item: os.path.join(base, "right", f"{item}.dat") for item in labels}\n'
            '    return a, b')
    assert shape(text) == "intent/file-slot"
    for bad in (text.replace('in labels}', 'in other}', 1),
                text.replace('in labels}', 'in labels if item}', 1),
                text.replace('f"{item}', 'f"{other}'), text.replace('"left"', '"right"'),
                text.replace('{item:', '{base:', 1), text.replace('import os', 'import other as os'),
                text.replace('base, "right"', 'other, "right"'),
                text.replace('"right"', '"../right"')):
        assert shape(bad) is None
