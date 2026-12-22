"""Bounded local return candidates derived from signatures and documentation."""

import ast
import hashlib
import re
from pathlib import PurePosixPath


def _words(text):
    return set(re.findall(r"[a-z]+", text.lower()))


def _unary(x, terms, doc):
    words = _words(doc)
    mapping = re.search(r"\bmap\s+(\w+)\s*=\s*(-?\d{1,6})\s+to\s+none\b", doc)
    if mapping and mapping[1] == x.lower():
        yield f"None if {x} == {int(mapping[2])} else {x}"
    if {"zero", "if", "none"} <= terms:
        yield f"0 if {x} is None else {x}"
    if "coalesce" in terms and terms & {"list", "lst"}:
        yield f"{x} or []"
    if "enum" in terms and terms & {"str", "string"} and "to" in terms:
        yield f"{x}.replace(' ', '_').replace('-', '_').upper()"
    if {"len", "penalty"} <= terms and x != "len":
        yield f"-len({x})"
    if {"resource", "name"} <= terms:
        yield f"{x}.rstrip('/').rsplit('/', 1)[-1] if {x} else ''"
    if {"dir", "name"} <= terms and "path" in words:
        yield f"{x}.replace('/', '_')"
    if "sql" in terms and terms & {"format", "flatten"}:
        yield f"{x}.replace('\\n', ' ').replace('\\t', ' ')"
    if {"strip", "strips", "remove"} & words and {"quotes", "quotation"} & words:
        yield f"""{x}.strip("\\"'")"""
    if "double" in words and "quotes" in words and "literal" in words:
        yield f"""{x}.replace("'", "''")"""
    if {"leading", "space", "tab"} <= words:
        yield f"len({x}) - len({x}.lstrip(' \\t'))"
    ratio = re.search(r"\b([1-9]\d?)\s+char(?:acter)?s? per token\b", doc)
    if ratio:
        yield f"max(1, len({x}) // {ratio[1]})"
    if {"major", "minor"} <= terms and "version" in terms:
        yield f"'.'.join({x}.split('.')[:2])"
    if "pair" in terms and terms & {"canonical", "canonicalize", "canonize", "ordered"} and x not in {"min", "max"}:
        yield f"(min({x}), max({x}))"
    if "decapitalize" in terms:
        yield f"{x}[:1].lower() + {x}[1:]"
    if terms & {"hyphen", "hyphenate", "dasherize"}:
        yield f"{x}.replace('_', '-')"
    if {"last", "segment"} <= terms or {"last", "component"} <= words:
        sep = "." if "component" in words and not words.intersection({"path", "url"}) else "/"
        yield f"{x}.rsplit({sep!r}, 1)[-1]"
    if "strip" in terms and "comment" in terms and "inline" in terms:
        yield f"{x}.partition(' #')[0].rstrip() if ' #' in {x} else {x}"
    if {"normalize", "normalise"} & terms and _words(x) & {"host", "url", "uri"}:
        yield f"{x}.removesuffix('/')"
    if terms & {"make", "as", "to", "cast", "convert"}:
        for cast in ("int", "float", "str"):
            if cast in terms and cast != x:
                yield f"{cast}({x}) if {x} is not None else {x}"


def _escape(name, characters):
    result = name
    for char in dict.fromkeys("\\" + characters):
        replacement = "\\" + char
        result += f".replace({char!r}, {replacement!r})"
    return result


def _conventions(x, terms, context, answer):
    if {"model", "id"} <= terms:
        prefixes = [v[1] for v in context if isinstance(v, tuple) and v[0] == "version_path"]
        if len(prefixes) == 1:
            yield f"{x}.removeprefix({prefixes[0]!r})"
    if "key" in terms and "credential" in terms:
        prefixes = [v[2] for v in context if isinstance(v, tuple) and v[:2] == ("namespace", x)]
        if len(prefixes) == 1:
            prefix = prefixes[0]
            yield f"{prefix[:-1]!r} if {x}.startswith({prefix!r}) else {x}"
    if {"resource", "base"} <= terms and {"/openai", "/openai/v1"} <= set(context):
        yield f"{x}.rstrip('/').removesuffix('/openai/v1').removesuffix('/openai')"
    if {"model", "owner"} <= terms and "deployments/" in context:
        yield f"{x}.removeprefix('deployments/').split(':', 1)[0].split('/', 1)[0]"
    if "mount" in terms and "path" in x.split("_") and answer and len(answer) < 160:
        expr = ast.parse(answer.decode(), mode="eval").body
        if (isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add)
                and isinstance(expr.left, ast.Name) and expr.left.id == x
                and isinstance(expr.right, ast.Constant) and type(expr.right.value) is str
                and re.fullmatch(r"/[a-z0-9/_-]{1,60}", expr.right.value)):
            yield f"{x}.rstrip('/') + {expr.right.value!r}"
    if "escape" in terms and "warning" in terms:
        yield f"{x}.replace('[', '\\\\[').replace(']', '\\\\]')"
    if "escape" in terms and "cmake" in terms:
        yield _escape(x, '$"')
    if "escape" in terms and "identifier" in terms and "hive" in terms:
        mark = chr(96)
        yield f"{mark!r} + {_escape(x, mark)} + {mark!r}"
    if "escape" in terms and "id" in terms and "graphviz" in context:
        yield f"{x}.replace(':', '_')"
    if "replace" in terms and terms & {"nul", "null"} and "optional_text" in context:
        yield f"{x}.replace('\\x00', '\\ufffd') if {x} else {x}"
    if "clean" in terms and "name" in terms and "colon_keys" in context:
        yield f"{x}.strip().strip(':').lower()"
    if "redact" in terms and "query" in terms and "query_groups" in context and answer:
        # Keep a marker supplied by the proposer, never a captured URL.
        expr = ast.parse(answer.decode(), mode="eval").body
        if isinstance(expr, ast.Constant) and type(expr.value) is str:
            suffix = re.search(r"\?\*{2,8}$", expr.value)
            if suffix:
                yield f"{x}[1] + {suffix[0]!r} if {x}[2] is not None else {x}[0]"


def _source_hints(node, fn, flags):
    """Recognize bounded local conventions without copying arbitrary source strings."""
    if (isinstance(node, ast.Compare) and len(node.ops) == 1
            and isinstance(node.ops[0], ast.In) and isinstance(node.left, ast.Constant)
            and type(node.left.value) is str and node.left.value in {"done", "end", "stop"}
            and isinstance(node.comparators[0], ast.Call)
            and isinstance(node.comparators[0].func, ast.Attribute)
            and node.comparators[0].func.attr == "lower"):
        flags.add(("marker", node.left.value))
    if (isinstance(node, ast.Tuple) and len(node.elts) == 2
            and all(isinstance(item, ast.Constant) and type(item.value) is str for item in node.elts)
            and node.elts[0].value in {"?", "N/A", "-", ""} and node.elts[1].value in {"Unknown", "Missing"}):
        flags.add(("missing", node.elts[0].value, node.elts[1].value))
    if not isinstance(node, ast.Call) or not node.args:
        return
    arg = node.args[0]
    if (isinstance(node.func, ast.Attribute) and node.func.attr == "rstrip"
            and isinstance(arg, ast.Constant) and arg.value == "/"):
        flags.add("slash_suffix")
    if isinstance(node.func, ast.Name) and node.func.id == fn.name:
        if isinstance(arg, ast.Attribute) and arg.attr.isupper():
            flags.add("enum_member")
        if (len(node.args) == 2 and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in {"nano", "micro", "milli"}):
            flags.add(("unit", node.args[1].value))


def _from_hints(fn, names, terms, doc, flags, answer):
    x = names[0]
    if len(names) == 2:
        y = names[1]
        if "slash_suffix" in flags and terms & {"same", "equal", "eq"} and "id" in terms:
            yield f"({x} or '').rstrip('/').lower() == ({y} or '').rstrip('/').lower()"
        freq = re.search(r"\b([1-9]\d{0,3})\s*hz\b", doc)
        if freq and "time" in terms and terms & {"inc", "increment", "advance"}:
            scale = {"nano": 10**9, "micro": 10**6, "milli": 1000}
            units = {item[1] for item in flags if isinstance(item, tuple) and item[0] == "unit"}
            if fn.args.defaults and isinstance(fn.args.defaults[-1], ast.Constant):
                default = fn.args.defaults[-1].value
                hz = int(freq[1])
                units.discard(default)
                if default in scale and len(units) == 1 and x != "int" and y != "int":
                    other = units.pop()
                    if scale[default] % hz == scale[other] % hz == 0:
                        yield (f"int({x} + {scale[default] // hz}) if {y} == {default!r}"
                               f" else {x} + {scale[other] // hz}")
        return
    for hint in sorted(item for item in flags if isinstance(item, tuple)):
        if hint[0] == "marker" and hint[1] in terms and "format" in terms:
            yield f"{x}.replace({hint[1]!r}, '').strip()"
        if hint[0] == "missing" and {"convert", "string"} <= terms:
            yield f"{hint[2]!r} if {x} == {hint[1]!r} else {x}"
    if "enum_member" in flags and terms & {"str", "string", "label"} and x != "str":
        yield f"str({x}).split('.')[-1]"
    if {"enum", "value"} <= terms and "strip" in _words(doc) and "lower" in flags:
        yield f"""{x}.strip(" '").lower()"""
    if "clean" in terms and terms & {"string", "text"}:
        yield f"{x}.replace('\\n', ' ').replace('\\r', ' ')"
    if "key" in terms and "normalize" in terms and "field_map" in flags:
        yield f"{x}.replace('_', '').lower()"
    if "split" in terms and answer and answer.strip() == f"[{x}]".encode():
        yield f"{x}.split(',')"


def conventions(module, fn):
    """Report a few syntax features, never pass module text to the model."""
    from ._peer_rules import _label

    flags = set()
    args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    if len(args) == 1 and _words(fn.name) & {"normalize", "norm", "clean"}:
        from ._text_evidence import repeated_style

        style = repeated_style(module, args[0].arg)
        if style:
            flags.add(("text_style", style))
    if "normalize" in fn.name.lower():
        for node in ast.walk(module):
            if isinstance(node, ast.Dict):
                for key in node.keys:
                    label = _label(key)
                    if label:
                        flags.add(("schema", label))
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setdefault" and node.args and isinstance(node.args[0], ast.Call)
                    and isinstance(node.args[0].func, ast.Name) and node.args[0].func.id == fn.name):
                flags.add("field_map")
    for node in ast.walk(module):
        _source_hints(node, fn, flags)
        if isinstance(node, ast.Constant) and type(node.value) is str:
            if node.value in ("master", "main", "/openai", "/openai/v1", "deployments/"):
                flags.add(node.value)
            if node.value.startswith("/openai/v1/"):
                flags.add("/openai/v1")
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "startswith" and len(node.args) == 1
                and isinstance(node.func.value, ast.Name) and isinstance(node.args[0], ast.Constant)
                and type(node.args[0].value) is str and re.fullmatch(r"[a-z]{2,18}/", node.args[0].value)):
            flags.add(("namespace", node.func.value.id, node.args[0].value))
        if (isinstance(node, ast.Constant) and type(node.value) is str
                and re.fullmatch(r"v[0-9]{1,3}/", node.value)):
            flags.add(("version_path", node.value))
        if isinstance(node, ast.ImportFrom) and node.module == "graphviz":
            flags.add("graphviz")
        if isinstance(node, ast.Import) and any(alias.name == "graphviz" for alias in node.names):
            flags.add("graphviz")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (node.func.attr == "strip" and len(node.args) == 1
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value == ":"):
                flags.add("strip_colon")
            if node.func.attr == "lower":
                flags.add("lower")
            if (node.func.attr == "sub" and node.args and isinstance(node.args[0], ast.Name)
                    and node.args[0].id == fn.name):
                flags.add("callback")
        if isinstance(node, ast.Constant) and type(node.value) is str and "(\\?" in node.value and node.value.endswith(")?"):
            flags.add("optional_query")
    if {"strip_colon", "lower"} <= flags:
        flags.add("colon_keys")
    if {"optional_query", "callback"} <= flags:
        flags.add("query_groups")
    if fn.returns and sum(1 for _ in ast.walk(fn.returns)) < 16 and ast.unparse(fn.returns) in ("str | None", "Optional[str]"):
        flags.add("optional_text")
    return flags


def candidates(context, answer, flags=()):
    """Only trusted expression templates and parsed parameter identifiers."""
    fn = ast.parse(context).body[0]
    args = fn.args
    names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    if args.vararg or args.kwarg or not 1 <= len(names) <= 2:
        return
    terms = _words(fn.name)
    doc = (ast.get_docstring(fn) or "").lower()
    from ._return_shapes import from_signature, optional_container

    from ._text_evidence import documented, refinements

    yield from documented(fn, terms, doc, flags, answer)
    yield from optional_container(fn, answer)
    yield from from_signature(fn, terms, doc)
    if len(names) == 1 and "revision" in terms and "hf" in doc and "modelscope" in doc and "master" in flags:
        yield f"'master' if {names[0]} in (None, 'main') else {names[0]}"
    yield from _from_hints(fn, names, terms, doc, flags, answer)
    if len(names) == 1:
        x = names[0]
        if ({"last", "segment"} <= terms and "resource" in _words(x)
                and fn.returns is None and "id" in _words(x)):
            yield f"{x}.split('/')[-1] if {x} else None"
        if "acosh" in terms and answer:
            # The real inverse hyperbolic cosine includes the endpoint 1.
            expr = ast.parse(answer.decode(), mode="eval").body
            if (isinstance(expr, ast.Tuple) and len(expr.elts) == 1
                    and isinstance(expr.elts[0], ast.Compare)
                    and isinstance(expr.elts[0].left, ast.Name) and expr.elts[0].left.id == x):
                yield f"({x} >= 1,)"
        yield from _conventions(names[0], terms, flags, answer)
        yield from refinements(fn, (args.posonlyargs + args.args + args.kwonlyargs)[0], terms, answer)
        yield from _unary(names[0], terms, doc)
        return
    x, y = names
    # A named fallback alone cannot justify treating zero or False as missing.
    if y in {"default", "fallback"} and not (answer and re.search(rb"\bis\s+(?:not\s+)?None\b", answer)):
        arg = (args.posonlyargs + args.args + args.kwonlyargs)[0]
        from ._text_evidence import _optional
        if ("only" in _words(doc) and "none" in _words(doc)) or (
                _optional(arg) and not _words(doc) & {"empty", "falsy", "falsey", "blank"}):
            yield f"{x} if {x} is not None else {y}"
        else:
            yield f"{x} or {y}"
    if y in {"delimiter", "sep", "separator"} and terms & {"split", "decombine", "parse"}:
        yield f"{x}.split({y})"
    if "shape" in terms and "channels" in _words(x):
        yield f"({y},) if {x} == 1 else ({y}, {x})"
    if ("pluralize" in terms and len(args.defaults) == 1
            and isinstance(args.defaults[0], ast.Constant) and args.defaults[0].value == "s"):
        yield f"'' if {x} == 1 else {y}"
    if "xor" in terms and "bool" not in names:
        yield f"bool({x}) != bool({y})"
    if "prefix" in _words(y) and "starts with" in doc:
        yield f"{x}.startswith({y})"
    if "mirror" in terms:
        yield f"2 * {y} - {x}"
    if terms & {"percent", "percentage", "pct"} and terms & {"change", "delta"} and "abs" not in names:
        if _words(x) & {"old", "previous", "initial"}:
            x, y = y, x
        yield f"({x} - {y}) / abs({y}) * 100 if {y} else 0.0"
    if answer and "bool" not in names:
        # Prefer a truth test to a length comparison for optional collections.
        expr = ast.parse(answer.decode(), mode="eval").body
        if sum(1 for _ in ast.walk(expr)) > 32:
            return
        if isinstance(expr, ast.Compare):
            comparison = ast.unparse(expr)
            if comparison == f"abs({x}) < {y}" and _words(y) & {"atol", "tolerance", "tol"}:
                yield f"abs({x}) <= {y}"
        if "range" in terms and "str" not in names and isinstance(expr, ast.BinOp):
            if ast.unparse(expr) == f"'[' + {x} + ',' + {y} + ')'":
                yield f"'[' + str({x}) + ',' + str({y}) + ')'"
        if isinstance(expr, ast.Compare) and ast.unparse(expr) == f"{x}.lower() == {y}.lower()":
            if terms.intersection({"equal", "eq"}):
                yield f"{x}.lower() == {y}.lower() if {x} and {y} else False"
        if (isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And)
                and len(expr.values) == 2 and isinstance(expr.values[0], ast.Compare)
                and ast.unparse(expr.values[0]) == f"len({x}) > 0"
                and ast.unparse(expr.values[1]) == f"not {y}"):
            yield f"bool({x}) and not {y}"


def join_default(project, path, answer):
    """Reuse an unambiguous empty-list label from a nearby matching join."""
    if not answer or len(answer) > 160 or project._read_source is None:
        return
    call = ast.parse(answer.decode(), mode="eval").body
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
            and call.func.attr == "join" and not call.keywords and len(call.args) == 1
            and isinstance(call.args[0], ast.Name) and isinstance(call.func.value, ast.Constant)
            and call.func.value.value in (", ", ",", " ", "; ", "\\n")):
        return
    prefix = PurePosixPath(path).parent
    labels = set()
    budget = 1_000_000
    count = 0
    signature = ast.dump(call)

    def rank(item):
        name, row = item
        related = any(call.args[0].id in ref[1].split(".")[-1].split("_") for ref in row["refs"])
        return not related, name

    scope = ((name, row) for name, row in project.files.items()
             if row["method"] == "ast" and PurePosixPath(name).is_relative_to(prefix)
             and row["size"] <= 128000
             and any(ref[0] == "call" and ref[1] == "join" for ref in row["refs"]))
    for name, row in sorted(scope, key=rank):
        if count >= 12:
            break
        if row["size"] > budget:
            continue
        budget -= row["size"]
        count += 1
        try:
            raw = project._read_source(project.root, project.root / name, row["size"])
            if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                continue
            if call.args[0].id.encode() not in raw:
                continue
            module = ast.parse(raw.decode("utf-8-sig"))
        except (OSError, ValueError, SyntaxError, RecursionError):
            continue
        for node in ast.walk(module):
            if (not isinstance(node, ast.BoolOp) or not isinstance(node.op, ast.Or)
                    or len(node.values) != 2 or not isinstance(node.values[1], ast.Constant)
                    or type(node.values[1].value) is not str
                    or not re.fullmatch(r"(none|nothing|empty|no items)( [a-z]{2,12})?", node.values[1].value, re.I)):
                continue
            if sum(1 for _ in ast.walk(node.values[0])) < 16 and ast.dump(node.values[0]) == signature:
                labels.add(node.values[1].value)
    if len(labels) == 1:
        return f"{ast.unparse(call)} if {call.args[0].id} else {labels.pop()!r}"
