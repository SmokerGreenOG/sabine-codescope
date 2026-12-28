import re

import pytest

from sabine_codescope import EditRejected
from sabine_codescope.learning import LearningEngine


def propose(tmp_path, source, check):
    src = tmp_path / "source"
    src.mkdir()
    (src / "main.py").write_bytes(source.encode())
    task = LearningEngine.open(src, cache_dir=tmp_path / "cache").project.agent_task("build")
    with pytest.raises(EditRejected):
        task.repair_interpolation(pytest.fail, pytest.fail, review=pytest.fail)
    return task.repair_interpolation(lambda *_: True, lambda path, data, receipt: data,
                                     review=lambda *_: True, context_review=check)


LATER = '''def build(base, page):
    path = os.path.join(base, "{page}.html")
    record(path)
    if os.path.isfile(path):
        return path
'''

COUNTER = '''def build(base, parts):
    return {(n, part): (part, os.path.join(base, "{n}.txt"))
            for n, part in enumerate(parts)}
'''

PEER = '''def build(base, page):
    path = os.path.join(base, "{page}.html")
    index = os.path.join(base, f"{page}.idx")
'''

READ = '''def build(base, page):
    path = base / "docs" / "{page}.txt"
    return path.read_text()
'''

SCOPED = '''class Model:
    def build(self, label):
        return emit(0, "{label}.step")

    def initialize(self, label):
        return bind(f"{label}.step")
'''


@pytest.mark.parametrize("source", [
    LATER, COUNTER, PEER, READ, SCOPED,
    'EXT = "preview"\ndef build(base): return os.path.join(base, "{EXT}.svg")',
    'def build(base, page): return os.path.exists(os.path.join(base, "{page}.html"))',
    'def build(out_dir, name): return out_dir / "{name}.cfg"',
    'def build(name):\n    row = factory()(1, "{name}.row")\n    data = create(name, row)',
])
def test_witnessed_suffix(tmp_path, source):
    def approve(path, data, kind, fields):
        return path == "main.py" and kind in ("filename", "dotted_name") and not fields
    assert propose(tmp_path, source, approve) == source.replace('"{', 'f"{', 1).encode()


@pytest.mark.parametrize("source", [
    LATER.replace("record(path)", "path = other"),
    LATER.replace("record(path)", "del path"),
    LATER.replace("record(path)", "if condition: path = other"),
    LATER.replace("page", "api_key"),
    LATER.replace("os.path.isfile(path)", "os.path.isfile(other)"),
    LATER.replace("record(path)", "def nested(): open(path)").replace("os.path.isfile(path)", "ok"),
    COUNTER.replace("(n, part)", "(other, part)"),
    COUNTER.replace("enumerate(parts)", "pairs(parts)"),
    COUNTER.replace("base, parts", "base, parts, enumerate"),
    COUNTER.replace("{n}", "{part}"),
    PEER.replace('f"{page}.idx"', 'f"{other}.idx"'),
    PEER.replace('f"{page}.idx"', 'f"{page}.html"'),
    READ.replace("path.read_text()", "other.read_text()"),
    SCOPED.replace("label}.step", "label}.other", 1),
    'def build(base, page): return os.path.join(base, "../{page}.txt")',
    'def build(base, page): return os.path.join(base, "{missing}.txt")',
])
def test_no_unsafe_inference(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)


CHOICES = """
def build(mode):
    if mode not in (4, 8):
        raise ValueError("Expected {{4, 8}}, received {mode}")
"""
LOOKUP = """
def build(entries):
    check = lambda stem, n: n > 0 and "{stem}.status" in entries
"""
COLLECT = """
def build(items, requested):
    labels = ["{item}.size" for item, amount in items if amount]
    result = [item for item in requested if item in labels]
"""
ALIAS = """
import os.path as platform_path
def build(root, item):
    data_path = platform_path.join(root, "{item}.json")
    parsed = parser.parse(data_path)
"""
DIVIDE = """
def build(page):
    dest = Path(folder)
    return str(dest / "{page}.txt")
"""
CALLS = """
def build(name):
    item = options.get("{name}.primary")
    other = options.get(f"{name}.secondary")
"""
JOIN = """
def build(root, item):
    return fetch(os.path.join(root, "{item}.csv"), catalog[item])
"""
BRANCH = """
def build(item):
    if enabled:
        out = f"{item}.raw.txt"
    else:
        out = "{item}.txt"
"""
PAIR = """
def build(name):
    yield "{name}.left", 1
    yield f"{name}.right", 2
"""
OUTPUT = """
def build(base, part):
    path = os.path.join(base, "{part}.csv")
    archive.add_file(path)
"""


@pytest.mark.parametrize("source", [
    CHOICES, LOOKUP, COLLECT, ALIAS, DIVIDE, CALLS, JOIN, BRANCH, PAIR, OUTPUT,
    'def build(obj): return ["{obj}.width", f"{obj}.height"]',
    'def build(name):\n    with store.open_file("{name}.log", "a") as out: pass',
    'def build(page):\n    print(f"Creating {page}.txt")\n    emit("{page}.txt")',
    'def build(base, item):\n    self._files.append(os.path.join(base, "{item}.png"))',
    'def build(name):\n    data = io.load("{name}.json")\n    return data.keys()',
    'def build(path, name):\n    path.mkdir()\n    out = path / "{name}.csv"\n    write(out)',
    'def build(root, name):\n    self.a = os.path.join(root, "{name}.x")\n    self.b = os.path.join(root, f"{name}.y")',
    'def build(root, name):\n    key = f"{name}.csv"\n    read(os.path.join(root, "{name}.csv"))',
    'def build(label):\n    if isinstance(label, str):\n        return "{label}.id", 1\n    else: return None, label',
])
def test_reviewed_usage(tmp_path, source):
    def approve(path, data, kind, restricted):
        return not restricted and kind in ("diagnostic", "filename", "dotted_name")
    result = propose(tmp_path, source, approve)
    assert result == re.sub(r'(?<!f)"(?=[^"\n]*\{)', 'f"', source, count=1).encode()


@pytest.mark.parametrize("source", [
    CHOICES.replace("{{4, 8}}", "{{4, 9}}"),
    CHOICES.replace("not in", "in"),
    CHOICES.replace("{{4, 8}}", "{{missing}}"),
    LOOKUP.replace("lambda stem", "lambda other"),
    LOOKUP.replace("stem", "secret"),
    LOOKUP.replace("in entries", "in unknown"),
    COLLECT.replace("in labels", "in other"),
    COLLECT.replace("item}.size", "item}.token"),
    COLLECT.replace("if amount", "if (other := amount)"),
    ALIAS.replace("import os.path", "import unsafe"),
    ALIAS.replace("def build", "import other as platform_path\ndef build"),
    ALIAS.replace("root, item", "root, item, platform_path"),
    DIVIDE.replace("return str", "dest = unknown\n    return str"),
    CALLS.replace("options.get(f", "other.get(f"),
    CALLS.replace("secondary", "primary"),
    JOIN.replace("catalog[item]", "catalog[other]"),
    BRANCH.replace("out = f", "different = f"),
    PAIR.replace("name}.right", "someone}.right"),
    OUTPUT.replace("add_file(path)", "add_file(other)"),
])
def test_usage_needs_independent_evidence(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)


NAMESPACE = """
def build(namespace: str):
    return builder(namespace="{namespace}.task")
"""
KEYS = """
def build(code):
    fields["{code}.id"] = 1
    fields[f"{code}.type"] = 2
"""
FILTER = """
def build(group, files):
    return [file for file in files if file.endswith("{group}.xml")]
"""
COLUMN = """
def build(cols, values, n):
    for j in range(n):
        cells = [f"{col[j]:.3f}" for col in cols]
        row = [*cells]
        if values is not None:
            row.append("{values[j]:.3f}")
"""
GENERATED_DIGEST = """
import hashlib
def build(page, folder):
    cache_key = hashlib.sha256(f"{page.size}:{page.time}".encode()).hexdigest()
    result = os.path.join(folder, "{cache_key}.txt")
    if os.path.isfile(result):
        return result
"""


@pytest.mark.parametrize("source", [
    NAMESPACE, NAMESPACE.replace(": str", "=''"), KEYS, FILTER, COLUMN,
    'def build(name): return "{name}.id" if name else "id"',
    'def build(name): return import_module("{name}.models")',
    'def build(user):\n    path = Path(root) / "{user}.txt"\n    return path.exists()',
    'def build(obj, namespace): obj.label = "{namespace}.draft"',
    'def build(label):\n    output_file = "{label}.csv"\n    save(output_file)',
    'def build(part): return import_module("{part}.ext")',
    'def build(item):\n    out = root.joinpath("{item}.csv")\n    return out.is_file()',
    'def build(path): return os.open("{path}.lock", 0)',
    'def build(label):\n    done.add(label)\n    yield "{label}.tag", 1',
    'def build(label, part): data[part.id] = ("{label}.tag", part)',
    'def build(label):\n    name = "{label}.id"\n    return options.get(name)',
    'def build(part):\n    file = os.path.join(root, "{part}.dat")\n    write_buffer(1, file)',
    'STEM = "parser"\ndef build(): return compile_unit("{STEM}.cpp", (STEM,))',
])
def test_reviewed_components(tmp_path, source):
    def approve(path, data, kind, restricted):
        return not restricted and kind in ("dotted_name", "filename", "qualified_name", "numeric_cell")
    result = propose(tmp_path, source, approve)
    assert result == re.sub(r'(?<!f)"(?=\{)', 'f"', source, count=1).encode()


@pytest.mark.parametrize("source", [
    NAMESPACE.replace(": str", ""),
    NAMESPACE.replace(": str", ": int"),
    NAMESPACE.replace("return builder", "namespace = other\n    return builder"),
    NAMESPACE.replace("builder(", "format_template("),
    NAMESPACE.replace("builder(", "builder(template=True, "),
    NAMESPACE.replace("namespace=", "other="),
    NAMESPACE.replace("namespace", "access_token"),
    NAMESPACE.replace("{namespace}", "{namespace.value}"),
    NAMESPACE.replace("{namespace}", "{namespace!r}"),
    KEYS.replace("fields[f", "other[f"),
    KEYS.replace(".type", ".id"),
    FILTER.replace("group, files", "files"),
    FILTER.replace("group", "password"),
    FILTER.replace("{group}", "{file}"),
    COLUMN.replace("col[j]", "col[k]"),
    COLUMN.replace("col[j]:.3f", "col[j]:.1f"),
    COLUMN.replace("values", "secret"),
    COLUMN.replace("if values is not None", "if values is None"),
    GENERATED_DIGEST.replace("page.size", "page.secret"),
    GENERATED_DIGEST.replace("page.size", "api_key"),
    GENERATED_DIGEST.replace("import hashlib", "import other as hashlib"),
    GENERATED_DIGEST.replace("page, folder", "page, folder, cache_key"),
    GENERATED_DIGEST.replace("page, folder", "page, folder, hashlib"),
    GENERATED_DIGEST.replace("result =", "cache_key = other\n    result ="),
    GENERATED_DIGEST.replace("hexdigest()", "decode()"),
    'def build(name):\n    output_file = "{name}.csv"\n    output_file = other\n    save(output_file)',
    'def build(name): return "{name}.x" if other else "x"',
    'def build(name): return name.format("{name}.x")',
])
def test_component_refusals(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)


def test_generated_digest_requires_restricted_review(tmp_path):
    def approve(path, data, kind, restricted):
        return restricted == ("cache_key",) and kind == "filename"
    assert b'f"{cache_key}.txt"' in propose(tmp_path, GENERATED_DIGEST, approve)


def test_raised_label_stays_a_diagnostic(tmp_path):
    source = """def build(label):
    if not ok:
        raise ValueError("{label}.left", detail)
    return f"{label}.right"
"""
    src = tmp_path / "source"
    src.mkdir()
    (src / "main.py").write_bytes(source.encode())
    task = LearningEngine.open(src, cache_dir=tmp_path / "cache").project.agent_task("build")
    output = task.repair_interpolation(
        lambda *_: True, lambda path, data, receipt: data,
        review=lambda path, data, kind: kind == "diagnostic",
        context_review=lambda path, data, kind, fields: kind == "diagnostic" and not fields,
    )
    assert output == source.replace('"{label}.left"', 'f"{label}.left"').encode()


RECOVERED = """
def build(folder):
    try:
        part, seq = unpack()
    except ValueError:
        return None
    target = folder / "{seq}.log"
    return target.is_file()
"""
NUMERIC = """
def build(labels, readings):
    for k, label in enumerate(labels):
        values.append(label + " = {readings[k]:.1f}")
"""
REVERSE = """
def build(mapping):
    return {"{short}.state": f"{long}.state" for short, long in mapping.items()}
"""
STRIPPED = """
def build():
    return lambda label: transform("{label}.kind").removesuffix(".kind")
"""
COMPONENT = """
def build(package, tasks):
    return {task_name: "{task_name}.step" if task_name else "step" for task_name in tasks}
"""
MODULES = """
def build(root):
    return [("{item}.version", obj) for item, obj in root.named_children()]
"""
CACHE = """
import hashlib
def build(page, folder):
    cache_key = hashlib.sha256(f"{page.size}|{page.mtime}".encode()).hexdigest()[:12]
    return os.path.join(folder, "{cache_key}.data")
"""


@pytest.mark.parametrize("source", [
    RECOVERED, NUMERIC, REVERSE, STRIPPED, COMPONENT, MODULES,
    'def build(part_path): return os.path.exists("{part_path}.xml")',
    'def build(pkg, item): return {"{pkg}.id": 0, f"{pkg}.name": item}',
    'def build(base):\n    if system: return "{base}.a"\n    return f"lib{base}.b"',
    'def build(segment):\n    full_path = join_path(root, "{segment}.txt")',
    'def build(record):\n    storage["{record}.id"] = row.id',
    'def build(section):\n    return save(buffer, os.path.join(folder, "{section}.out"))',
    'def build(folder, title):\n    dest = folder / "{title}.md"\n    if dest.exists(): return dest',
    'def build(tag):\n    part = tag.removesuffix(".a")\n    return items.get("{part}.b")',
    'def build(root):\n    for i in range(10):\n        root.add(prefix="{i}.stage")',
    'def build(lines):\n    return [render(prefix=add_prefix("{idx}.part", base)) for idx in range(4)]',
    'def build(path):\n    temp_path = "{path}.copy"\n    return temp_path',
    'def build(root):\n    return ["{path}.stage" for path in root.paths]',
    'def build(name):\n    return "{name}.id" in keys and f"{name}.label" in keys',
    'def build(base):\n    labels = {"{base}.x", f"{base}.y"}',
])
def test_reviewed_projection(tmp_path, source):
    def approve(path, data, kind, restricted):
        return not restricted and kind in ("dotted_name", "filename", "qualified_name", "numeric_cell")
    assert propose(tmp_path, source, approve) == re.sub(
        r'(?<!f)"(?=[^"\n]*\{)', 'f"', source, count=1).encode()


@pytest.mark.parametrize("source", [
    RECOVERED.replace("return None", "pass"),
    RECOVERED.replace("return None", "pass").replace("target =", "other ="),
    RECOVERED.replace("target =", "del seq\n    target ="),
    NUMERIC.replace("readings[k]", "readings[j]"),
    NUMERIC.replace("readings", "secret"),
    NUMERIC.replace("labels, readings", "labels, readings, enumerate"),
    NUMERIC.replace("values.append", "k = 2\n        values.append"),
    REVERSE.replace("long}.state", "long}.other"),
    REVERSE.replace("short}.state", "outer}.state"),
    STRIPPED.replace('".kind"', '".other"'),
    STRIPPED.replace("lambda label", "lambda data"),
    COMPONENT.replace('else "step"', 'else "other"'),
    MODULES.replace("root.named_children()", "raw"),
    MODULES.replace("item}.version", "secret}.version").replace("for item,", "for secret,"),
    MODULES.replace("in root.named_children()", "in root.named_children() for k in root"),
    CACHE.replace("[:12]", "[start:]"),
    CACHE.replace("[:12]", "[::2]"),
    CACHE.replace("page.size", "page.password"),
    CACHE.replace("cache_key", "private_key"),
    'def build(part): return os.remove("{part}.csv")',
    'def build(name): return format_template("{name}.x", f"{name}.y")',
])
def test_reject_unproven_projection(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)


def test_partial_digest_review(tmp_path):
    def approve(path, data, kind, fields):
        return kind == "filename" and fields == ("cache_key",)
    assert b'f"{cache_key}.data"' in propose(tmp_path, CACHE, approve)


PROJECT_ITEMS = """
def build(items):
    return {"{k}.size": v for k, v in items.items()}
"""
SCOPED_LOOKUP = """
def build(columns, column_names):
    return [columns["{item}.visible"] for item in column_names]
"""
PAIR_CONSTANTS = """
from settings import ALPHA, BETA
def build(options):
    first = options.get("first") or "{ALPHA}.csv"
    second = options.get("second") or f"{BETA}.csv"
"""
REUSED_CONSTANT = """
from settings import LABEL
def build(mapping):
    if "{LABEL}.type" in mapping:
        return mapping[f"{LABEL}.type"]
"""
WITH_DEFAULT = """
def build(index, folder, fallback):
    if (stem := index.get("stem")) is None:
        stem = fallback
    index["output_path"] = os.path.join(folder, "{stem}.txt")
    return index["output_path"]
"""
GUARDED_SUFFIX = """
def build(base_path):
    if not str(base_path).endswith(".zip"):
        base_path = Path("{base_path}.zip")
    return base_path
"""
OUTER_FILTER = """
def build(items, label):
    return next((file for file in items if os.path.basename(file) == "{label}.csv"), None)
"""


@pytest.mark.parametrize("source", [
    PROJECT_ITEMS, SCOPED_LOOKUP, PAIR_CONSTANTS, REUSED_CONSTANT, WITH_DEFAULT, GUARDED_SUFFIX, OUTER_FILTER,
    'def build(port): return {"{sensor}.reading": int for sensor in port.sensors}',
    'def build(bus): return ["{channel}.active" for channel in bus.channel_names]',
    'def build(base_dir, id): return driver(config_path=base_dir / "{id}.cfg")',
    'def build(prefix): return reader.load_index(index_key="{prefix}.index")',
    'def build(section_name): return reader.fetch(field_name="{section_name}.id", default=f"{section_name}.value")',
    'def build(name): output["{name}.meta"] = broker.get_meta()',
    'def build(file_path, root): return save_document(os.path.join(root, "{file_path}.txt"))',
    'def build(name, root):\n    dest = Path(root) / "{name}.cfg"\n    return register(name, str(dest))',
    'def build(root_dir, name): return root_dir / "{name}.log"',
    'def build(name, base_dir): return save(str(base_dir / "{name}.bin"), buffer)',
    'def build(namespace, names): return ["{namespace}.base"] + [f"{namespace}.part.{n}" for n in names]',
    'def build(name, i):\n    label = Item(i).name\n    info["{label}.age"] = int(values[i])',
    'def build(name):\n    if name != "unknown": data["{name}.size"] = int(row[i])\n    else: data["unknown.size"] = 0',
])
def test_local_binding_evidence(tmp_path, source):
    def approve(path, data, kind, restricted):
        return not restricted and kind in ("dotted_name", "filename")
    assert propose(tmp_path, source, approve) == re.sub(
        r'(?<!f)"(?=\{)', 'f"', source, count=1).encode()


@pytest.mark.parametrize("source", [
    PROJECT_ITEMS.replace(": v for", ": other for"),
    PROJECT_ITEMS.replace("{k}", "{v}"),
    PROJECT_ITEMS.replace("items.items()", "get_pairs()"),
    SCOPED_LOOKUP.replace("in column_names", "in rows"),
    SCOPED_LOOKUP.replace("item", "api_key"),
    SCOPED_LOOKUP.replace("in column_names", "in column_names for other in values"),
    PAIR_CONSTANTS.replace("BETA}.csv", "BETA}.tsv"),
    PAIR_CONSTANTS.replace("ALPHA, BETA", "ALPHA\nfrom another import BETA"),
    PAIR_CONSTANTS.replace("options):", "options, ALPHA):"),
    REUSED_CONSTANT.replace("if ", "LABEL = other\n    if "),
    REUSED_CONSTANT.replace("from settings import LABEL", "from settings import *"),
    REUSED_CONSTANT.replace("LABEL", "AUTH_TOKEN"),
    WITH_DEFAULT.replace("stem = fallback", "other = fallback"),
    WITH_DEFAULT.replace("index[\"output_path\"] =", "del stem\n    index[\"output_path\"] ="),
    GUARDED_SUFFIX.replace('endswith(".zip")', 'endswith(".txt")'),
    OUTER_FILTER.replace("basename(file)", "basename(other)"),
    OUTER_FILTER.replace("{label}", "{file}"),
    'def build(prefix): return reader.load_index(template_name="{prefix}.index")',
    'def build(prefix, name="{prefix}.x"): return name',
    'def build(namespace, names): return ["{namespace}.base"] + [f"{namespace}.part" for namespace in names]',
])
def test_local_binding_refusal(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)


SUFFIX = """
def build(stem):
    if not stem.endswith(".ini"):
        stem = "{stem}.ini"
    return stem
"""
BINARY_MATCH = """
def build(blob):
    match blob:
        case bytes() | bytearray():
            return "encoded {blob.hex()}"
        case _:
            return None
"""
CONDITIONAL = """
def build(values, pos):
    if values[pos] > 4:
        label = " {values[pos]:.3f}" if values is not None else ""
"""
ALIAS_LOOKUP = """
from shared import SECTION as GROUP
def build(mapping):
    a = mapping.get("{GROUP}.id")
    return mapping[f"{GROUP}.id"]
"""
CLASS_LOOKUP = """
from shared import SECTION as GROUP
class View:
    def build(self):
        return self.tag == "{GROUP}.status"
    def other(self):
        return self.tag == f"{GROUP}.status"
"""
TREE = """
def build(item, path):
    return build(item["config"], "{path}.config")
"""
CHOICES_GENERATOR = """
def build(target, nodes):
    return any(target in {label, "{label}.1"} for label in nodes)
"""


@pytest.mark.parametrize("source", [
    SUFFIX, BINARY_MATCH, CONDITIONAL, ALIAS_LOOKUP, CLASS_LOOKUP, TREE, CHOICES_GENERATOR,
    'def build(name, label): return label == name or label.startswith("{name}.field")',
    'def build(base):\n    yield "{base}.csv"\n    yield f"{base}.csv.meta"',
    'def build(path):\n    stem = path.rsplit(".", 1)[0]\n    return ("{stem}.csv", f"{stem}_stats.txt")',
    'def build(data_dir, id): return save(str(Path(data_dir) / "{id}.md"))',
    'def build(base_dir, id): return save_text(base_dir / "nested" / "{id}.txt")',
    'def build(root, filename): return Path(root, "docs", "{filename}.pdf")',
    'def build(work_dir, name):\n    dest = work_dir / "{name}.wav"\n    f = wave.open(str(dest), "wb")',
    'def build(name, raw): consume(stream=raw, filename="{name}.data")',
    'def build(name, root):\n    out_path = os.path.join(root, "{name}.csv")\n    download_data(url, out_path)',
    'def build(folder, label):\n    dest = folder / "{label}.txt" if ok else None\n    if dest: save(dest)',
])
def test_reviewed_guard_and_sink(tmp_path, source):
    def approve(path, data, kind, restricted):
        return not restricted and kind in ("dotted_name", "filename", "bytes_hex", "numeric_cell")
    assert propose(tmp_path, source, approve) == re.sub(
        r'(?<!f)"(?=[^"\n]*\{)', 'f"', source, count=1).encode()


@pytest.mark.parametrize("source", [
    SUFFIX.replace(".ini\")", ".log\")"),
    SUFFIX.replace("if not", "if"),
    SUFFIX.replace("stem", "api_key"),
    BINARY_MATCH.replace("bytearray()", "str()"),
    BINARY_MATCH.replace("bytes()", "bytes(other)"),
    BINARY_MATCH.replace("match blob", "match unknown"),
    BINARY_MATCH.replace("build(blob)", "build(blob, bytearray)"),
    CONDITIONAL.replace("values[pos] >", "values[other] >"),
    CONDITIONAL.replace("is not None", "is None"),
    CONDITIONAL.replace("values", "secret"),
    ALIAS_LOOKUP.replace("SECTION", "API_TOKEN"),
    ALIAS_LOOKUP.replace("build(mapping)", "build(mapping, GROUP)"),
    ALIAS_LOOKUP.replace('f"{GROUP}.id"', 'f"{GROUP}.other"'),
    CLASS_LOOKUP.replace('f"{GROUP}.status"', 'f"{GROUP}.other"'),
    CLASS_LOOKUP.replace("other(self)", "other(self, GROUP)"),
    TREE.replace('item["config"]', 'item["other"]'),
    TREE.replace("return build", "return unknown"),
    CHOICES_GENERATOR.replace('"{label}.1"', '"{other}.1"'),
    CHOICES_GENERATOR.replace("label", "password"),
    'def build(name, label): return label == other or label.startswith("{name}.field")',
    'def build(base):\n    yield "{base}.csv"\n    yield f"{other}.csv.meta"',
    'def build(name, raw): consume(stream=raw, template_filename="{name}.data")',
])
def test_guard_and_sink_refusal(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)


BRANCH_PAIR = '''def build(registry, name, item, flag):
    if flag:
        registry[name] = (item, ("{name}.short",))
    else:
        registry[name] = (item, (f"{name}.short",))
'''
PEER_ITERATION = '''def build(items, other):
    a = collect(*("{unit}.cost" for unit in items))
    b = collect(*(f"{unit}.size" for unit in items))
'''
SIBLING_OPTIONS = '''def build(items):
    return (Spec(parts=tuple("{part}.x" for part in items)),
            Spec(parts=tuple(f"{part}.y" for part in items)))
'''
CHOICE_CHAIN = '''def build(mode):
    if mode == "slow":
        return 1
    elif mode == "fast":
        return 2
    else:
        raise ValueError("Expected {{'slow', 'fast'}}, got {mode}")
'''
LOOKUP_PAIR = '''def build(record, base, part):
    a = record[base + "{part}.width"]
    b = record[base + f"{part}.height"]
'''
NUMBER_PAIR = '''def build(values, n):
    if n == int(n):
        n = int(n)
        values.append("{n}.00")
        values.append(str(n))
'''
PATH_OPTIONS = '''def build(folder_path, files):
    options = (f"{folder_path}/main.lua", "{folder_path}.lua")
    for item in files:
        if item.endswith(options):
            return item
'''
CONSTANT_PREFIX = '''ROOT = "public"
def build():
    return "{ROOT}.index"
EXAMPLE = f"{ROOT}.index.version"
'''
PATH_PAIR = '''def build(directory, slug):
    file_path = directory / "{slug}.txt"
    info = file_path.with_suffix(".info")
'''
YIELD_PAIR = '''def build(title, first, last):
    if first:
        yield ("{title}.first", first)
    if last:
        yield (f"{title}.last", last)
'''


@pytest.mark.parametrize("source", [
    BRANCH_PAIR, PEER_ITERATION, SIBLING_OPTIONS, CHOICE_CHAIN, LOOKUP_PAIR,
    NUMBER_PAIR, PATH_OPTIONS, CONSTANT_PREFIX, PATH_PAIR, YIELD_PAIR,
    'def build(name): return render(name="{name}.sub" if name else None)',
    'def build(groups, base): return base in groups or "{base}.data" in groups',
    '''def build(prefix, choice):
    if choice:
        full_label = prefix
    else:
        full_label = "{prefix}.node"
    return full_label''',
    '''def build(info, label):
    stem = label.removesuffix(".old")
    new = "{stem}.new"
    if new in info:
        return info[new]''',
    '''def build(data, label):
    stem = ".".join(label.split(".")[:-1])
    other = data["{stem}.info"]
    value = data[label]''',
    '''def build(items, base, data):
    return {item: report(data[base + f"{item}.id"], base + "{item}.id") for item in items}''',
])
def test_correlated_projection(tmp_path, source):
    changed = propose(tmp_path, source, lambda *_: True)
    expected = re.sub(r'(?<!f)"(?=\{|Expected)', 'f"', source, count=1)
    assert changed == expected.encode()


@pytest.mark.parametrize("source", [
    BRANCH_PAIR.replace("short", "wrong", 1),
    BRANCH_PAIR.replace("registry[name]", "registry[item]", 1),
    PEER_ITERATION.replace("in items", "in other", 1),
    PEER_ITERATION.replace("unit", "password"),
    PEER_ITERATION.replace("collect", "unrelated", 1),
    SIBLING_OPTIONS.replace("parts=", "template="),
    SIBLING_OPTIONS.replace("Spec", "Other", 1),
    CHOICE_CHAIN.replace("'slow'", "'invalid'"),
    CHOICE_CHAIN.replace("mode", "secret"),
    LOOKUP_PAIR.replace("base + f", "part + f"),
    LOOKUP_PAIR.replace("    b =", "    part = next_part()\n    b ="),
    NUMBER_PAIR.replace("==", "!="),
    NUMBER_PAIR.replace(".00", ".01"),
    PATH_OPTIONS.replace("main.lua", "main.py"),
    CONSTANT_PREFIX.replace("ROOT", "API_TOKEN"),
    CONSTANT_PREFIX.replace("build()", "build(ROOT)"),
    PATH_PAIR.replace('".info"', '".txt"'),
    YIELD_PAIR.replace("title", "cookie"),
])
def test_uncorroborated_projection(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)


FILTERED_NAME = '''def build(tags, available, selected):
    for tag in tags:
        if "{tag}.label" in available:
            selected.add(tag)
'''
GUARDED_NAME = '''def build(entry, catalog, other):
    lookup = "{entry}.size"
    if lookup not in catalog:
        raise LookupError()
    return catalog[lookup]
'''
GUARDED_BRANCH = '''def build(choice, entry, catalog):
    if choice:
        lookup = "default"
    else:
        lookup = "{entry}.size"
    if lookup in catalog:
        return catalog[lookup]
'''
LOOKUP_DIAGNOSTIC = '''def build(entry, catalog):
    try:
        item = catalog["{entry}.row"]
    except KeyError:
        raise ValueError(f"No data for {entry}")
    return item
'''
DESCRIBED_ARGUMENT = '''def build(source):
    role = source.record_role()
    return make_record(record="{role}.item")
'''
WRAPPED_PATH = '''def build(root_dir, code):
    return normalize_path(os.path.join(root_dir, "items", "{code}.csv"))
'''
PROJECTED_READ = '''def build(data_dir, slug):
    file_path = data_dir / "{slug}.txt"
    try:
        with open(str(file_path), "rb") as stream:
            return stream.read()
    except OSError:
        return None
'''
LOOP_PATH = '''def build(left, right, base_dir):
    for label in left:
        filename = str(base_dir / "{label}.dat")
        with open(filename, "rb") as file:
            consume(file)
    for label in right:
        filename = str(base_dir / f"{label}.dat")
        with open(filename, "rb") as file:
            consume(file)
'''
TRY_RESULT = '''def build(factory):
    try:
        leaf = factory()
    except ValueError:
        return
    return (output_dir(leaf, f"{leaf}.pdf") / "{leaf}.pdf").is_file()
'''
CONTAINMENT = '''def build(folder, item):
    output_path = folder / "{item}.rst"
    if output_path.resolve().parent != folder.resolve():
        raise ValueError()
    return output_path
'''


@pytest.mark.parametrize("source", [
    FILTERED_NAME, GUARDED_NAME, GUARDED_BRANCH, LOOKUP_DIAGNOSTIC, DESCRIBED_ARGUMENT,
    WRAPPED_PATH, PROJECTED_READ, LOOP_PATH, TRY_RESULT, CONTAINMENT,
    '''def build(host, label):
    field = "{label}.size"
    if field in host.info:
        try:
            return host.info[field]
        except LookupError:
            return None''',
    '''def build(source, root):
    segment = os.path.basename(source)
    filename = os.path.join(root, "{segment}.data")
    return filename''',
    '''def build(target, label):
    export_item(os.path.join(target, "{label}.dat"), display_name=label)''',
])
def test_local_flow_evidence(tmp_path, source):
    changed = propose(tmp_path, source, lambda *_: True)
    assert changed == re.sub(r'(?<!f)"(?=\{)', 'f"', source, count=1).encode()


@pytest.mark.parametrize("source", [
    FILTERED_NAME.replace("selected.add(tag)", "selected.add(available)"),
    FILTERED_NAME.replace("tag", "secret"),
    GUARDED_NAME.replace("catalog[lookup]", "other[lookup]"),
    GUARDED_NAME.replace("raise LookupError()", "report()"),
    GUARDED_NAME.replace("catalog[lookup]", "catalog[entry]"),
    GUARDED_NAME.replace("return catalog", "lookup = str(entry)\n    return catalog"),
    GUARDED_BRANCH.replace("return catalog", "return other"),
    LOOKUP_DIAGNOSTIC.replace("KeyError", "Exception"),
    LOOKUP_DIAGNOSTIC.replace("for {entry}", "for {catalog}"),
    DESCRIBED_ARGUMENT.replace("record_role", "role"),
    DESCRIBED_ARGUMENT.replace("make_record", "make_text"),
    WRAPPED_PATH.replace("normalize_path", "remove"),
    PROJECTED_READ.replace('"rb"', '"wb"'),
    PROJECTED_READ.replace("str(file_path)", "str(other_path)"),
    LOOP_PATH.replace('f"{label}.dat"', 'f"{label}.log"'),
    TRY_RESULT.replace("        return\n", "        pass\n"),
    TRY_RESULT.replace("    return (", "    del leaf\n    return ("),
    CONTAINMENT.replace("!= folder", "!= another_dir"),
    CONTAINMENT.replace("raise ValueError()", "pass"),
])
def test_local_flow_refusals(tmp_path, source):
    with pytest.raises(EditRejected):
        propose(tmp_path, source, pytest.fail)
