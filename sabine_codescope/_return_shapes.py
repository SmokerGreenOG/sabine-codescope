"""Small repair hypotheses for typed records, text and scalar conversions."""

import ast
import re


def _type(node):
    if node is None or sum(1 for _ in ast.walk(node)) > 32:
        return ""
    return ast.unparse(node)


def _record_field(name, annotation, result):
    if (not result or not isinstance(annotation, ast.Subscript)
            or not isinstance(annotation.value, ast.Name)
            or annotation.value.id not in {"tuple", "Tuple"}
            or not isinstance(annotation.slice, ast.Tuple)
            or len(annotation.slice.elts) > 8):
        return
    types = [_type(node) for node in annotation.slice.elts]
    if "..." not in types and types.count(result) == 1:
        yield f"{name}[{types.index(result)}]"


def _replace(expr, pairs):
    return expr + "".join(f".replace({a!r}, {b!r})" for a, b in pairs)


def _text(x, terms, annotation, optional, doc):
    if terms == {"strip"}:
        yield f"{x}.strip()"
    if {"powershell", "literal"} <= terms:
        yield f""""'" + {x}.replace("'", "''") + "'\""""
    if all(key in doc for key in ("$defs", "$ref", "~1", "~0")):
        yield f"{x}.removeprefix('#/$defs/').replace('~1', '/').replace('~0', '~')"
    if "idf" in terms and "target" in terms and "esp-idf" in doc:
        yield f"{x}.lower().replace('-', '')"
    normalize = bool(terms & {"normalize", "normalized", "normalise", "normalised"})
    if normalize and "email" in terms:
        yield f"{x}.strip().lower()" + (f" if {x} else None" if optional else "")
    if normalize and "hostname" in terms:
        yield f"{x}.rstrip('.').lower()"
    if normalize and "host" in terms and "str" == annotation:
        yield f"{x}.removeprefix('[').removesuffix(']').rstrip('.').lower()"
    if normalize and "base" in terms and "base" in x.split("_"):
        yield f"{x}.strip().rstrip('/')"
    if {"snake", "case"} <= terms:
        yield f"{x}.replace(' ', '_').lower()"
    if {"media", "type"} <= terms and terms & {"bare", "base", "parse"}:
        yield f"{x}.split(';', 1)[0].strip().lower()"
    if "line" in terms and terms & {"log", "one", "single"}:
        replacement = "" if terms & {"one", "single"} else " "
        value = x if annotation == "str" or x == "str" else f"str({x})"
        yield _replace(value, [("\r", replacement), ("\n", replacement)])
    if {"without", "line", "break"} <= terms:
        yield f"{x}.removesuffix('\\n').removesuffix('\\r')"
    if {"without", "whitespace"} <= terms:
        yield f"{x}.strip(' \\t')"
    if "slack" in terms and terms & {"escape", "safe"}:
        yield _replace(x, [("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")])
    if terms & {"escape", "sanitize"}:
        if "like" in terms:
            yield _replace(x, [(ch, "\\" + ch) for ch in "\\%_"])
        if {"double", "quotes"} <= terms:
            yield _replace(x, [(ch, "\\" + ch) for ch in '\\"'])
        if "comment" in terms and "//" in doc:
            yield _replace(x, [("\\", "/"), ("\n", " "), ("\r", "")])
    if "cell" in terms and "str" == annotation:
        yield _replace(x, [("|", "\\|"), ("\r", " "), ("\n", " ")])


def _unary(x, terms, annotation, result, doc):
    if result == "bool" and annotation == "str" and "aiohttp" in doc and "heuristic" in doc and "ip literal" in doc:
        # Match the documented routing heuristic only. This is not address validation.
        yield f"':' in {x} or {x}.replace('.', '').isdigit()"
    optional = result in {"Optional[str]", "str | None", "None | str"}
    if result == "str" or optional:
        yield from _text(x, terms, annotation, optional, doc)
    if optional and "single" in terms and annotation.startswith(("Sequence[", "list[")):
        yield f"{x}[0] if {x} is not None and len({x}) == 1 else None"
    if optional and {"string", "none"} <= terms and x != "str":
        yield f"None if {x} is None else str({x})"
    if {"empty", "none"} <= terms and ("None" in result or result == "object"):
        yield f"{x} or None"
    if {"true", "false", "bool"} <= terms:
        yield f"{x} == 'true' if {x} in ('true', 'false') else {x}"
    if {"json", "fallback"} <= terms and result == "str" and x != "str":
        yield f"str({x})"
    if {"endpoint", "action"} <= terms and result == "str":
        yield f"{x}.partition('?')[0].rstrip('/').rsplit('/', 1)[-1]"
    if "geography" in terms and "region" in x.split("_"):
        yield f"{x}.rsplit('-', 2)[0]"
    if result != "int" or x in {"round", "float", "min", "max"}:
        return
    scale = re.search(r"\b([0-9]{1,3}(?:\.[0-9]{1,3})?) v plus ([1-9]\d{0,3}) mv per step\b", doc)
    if scale and x in {"volts", "voltage"}:
        offset = round(float(scale[1]) * 1000)
        yield f"(round({x} * 1000) - {offset}) // {int(scale[2])}"
    if "words" in terms and "bytes" in x.split("_") and "word" in doc:
        word = re.search(r"\b([248])[- ]byte words?\b", doc)
        if word:
            size = int(word[1])
            yield f"({x} + {size - 1}) // {size}"
    if "millis" in terms or "milliseconds" in terms:
        yield f"round({x} * 1000)"
    if "percent" in terms and terms & {"progress", "percentage", "clamp"}:
        yield f"min(100, max(0, round(float({x}) * 100)))"
    if "half" in doc and "rounded down" in doc:
        minimum = re.search(r"\bat least (\d{1,4})\b", doc)
        if minimum:
            yield f"max({x} // 2, {int(minimum[1])})"
    step = re.search(r"\bsteps of (\d{1,3}(?:\.\d{1,4})?) m([av])\b", doc)
    if step and x in ({"amps", "amperes"} if step[2] == "a" else {"volts"}):
        size = float(step[1])
        if size and (1000 / size).is_integer():
            yield f"round({x} * {int(1000 / size)})"


def optional_container(fn, answer):
    """Refine a bare read when only the input accepts None."""
    args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    if len(args) != 1 or answer != args[0].arg.encode():
        return
    target = _type(fn.returns)
    source = _type(args[0].annotation)
    if source not in {f"Optional[{target}]", f"None | {target}", f"{target} | None"}:
        return
    kind = target.partition("[")[0]
    empty = {"Mapping": "{}", "dict": "{}", "Dict": "{}", "list": "[]", "List": "[]"}
    if kind in empty:
        x = args[0].arg
        yield f"{x} if {x} is not None else {empty[kind]}"


def _integer_rounding(fn, args, terms, result, doc):
    """Use explicit direction and divisibility contracts, never sample-derived offsets."""
    if result not in {"", "int"} or any(_type(arg.annotation) not in {"", "int"} for arg in args):
        return
    x = args[0].arg
    if len(args) == 1:
        match = re.search(r"(?:^|_)align(?:_up)?_?([1-9][0-9]{0,6})$", fn.name.lower())
        if match and not terms & {"down", "floor"}:
            size = int(match[1])
            if size > 1:
                yield f"-(-{x} // {size}) * {size}"
        return
    y = args[1].arg
    if {"round", "up"} <= terms and "multiple" in doc:
        yield f"(({x} + {y} - 1) // {y}) * {y}"
    if "cdiv" in terms or (terms & {"div", "divide", "division", "divided"} and (
        terms & {"ceil", "ceiling"} or {"round", "up"} <= terms
    )):
        yield f"-(-{x} // {y})"
    elif (terms & {"multiple", "align"} or "multiple of" in doc) and not terms & {"up", "ceil"}:
        if terms & {"lowest", "floor", "down"}:
            yield f"({x} // {y}) * {y}"


def from_signature(fn, terms, doc):
    args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    result = _type(fn.returns)
    x = args[0].arg
    yield from _integer_rounding(fn, args, terms, result, doc)
    if len(args) == 1:
        if ("whole numbers" in doc and "trailing" in doc and ".0" in doc
                and _type(args[0].annotation) == "float" and result == "str" and x not in {"int", "str"}):
            yield f"str(int({x})) if {x} == int({x}) else str({x})"
        yield from _record_field(x, args[0].annotation, result)
        yield from _unary(x, terms, _type(args[0].annotation), result, doc)
        return
    y = args[1].arg
    if ("distance" in terms and terms & {"absolute", "ordinal"}
            and result == "float" and not {x, y} & {"abs", "float"}):
        yield f"float(abs({x} - {y}))"
    if (result == "bool" and terms & {"matches", "match", "contains", "in"}
            and _type(args[1].annotation) in {"Set[str]", "set[str]", "frozenset[str]"}
            and _type(args[0].annotation) in {"str", "Optional[str]", "None | str", "str | None"}):
        value = x if _type(args[0].annotation) == "str" else f"({x} or '')"
        if re.search(r"\bupper[ -]?case(?:d)?\b", doc):
            yield f"{value}.upper() in {y}"
        elif re.search(r"\blower[ -]?case(?:d)?\b", doc):
            yield f"{value}.lower() in {y}"
    if result == "str" and {"url", "path"} <= terms and terms & {"merge", "join"}:
        yield f"{x}.rstrip('/') + '/' + {y}.lstrip('/')"
    if result == "bool":
        if "unseen" in terms and "None" in _type(args[0].annotation):
            yield f"{x} is not None and {x} not in {y}"
        if "boundary" in doc and "len" not in (x, y):
            marks = "".join(dict.fromkeys(re.findall(r"[`']([./:_-])[`']", doc)))
            if marks and "followed by" in doc:
                yield f"{x} == {y} or ({x}.startswith({y}) and {x}[len({y})] in {marks!r})"
        if {"starts", "with"} <= terms and "len" not in (x, y):
            yield f"{x}[:len({y})] == {y}"
        if "overlap" in terms and terms & {"prefix", "prefixes"}:
            yield f"{x}.startswith({y}) or {y}.startswith({x})"
        if {"header", "line"} <= terms:
            yield f"{x}.partition(':')[0].strip().lower() == {y}"
        if "route" in terms and "suffix" in y.split("_"):
            yield f"{x}.split('?')[0].rstrip('/').endswith({y})"
    if result == "bool" and terms & {"changed", "rewrote", "modified"}:
        if all("None" in _type(a.annotation) for a in args):
            yield f"{x} is not None and {y} is not None and {x} != {y}"
    if {"bytes", "left"} <= terms and result == "int" and x in {"left", "remaining"}:
        yield f"{x} - {y} if {y} <= {x} else {x}"
    if "new" in terms and "suffix" in terms and "len" not in (x, y):
        yield f"{y}[len({x}):] if {y}.startswith({x}) else ''"
    if "elapsed" in terms and terms & {"ms", "millis", "milliseconds"}:
        expr = f"({y} - {x}) * 1000"
        yield expr + (f" if {y} is not None else None" if "None" in result else "")
    if "positive" in terms and y in {"default", "fallback"}:
        yield f"{x} if {x} is not None and {x} > 0 else {y}"
    if "remaining" in terms and result == "int" and "max" not in (x, y):
        yield f"max({x} - {y}, 0)"
    if result == "str | None":
        if "bare" in terms and y == "prefix":
            yield f"None if {x} is None else {x}.removeprefix({y})"
        if "newer" in terms and y == "newer":
            yield f"{y} or {x}"
    if "priced" in terms and "price" in y.split("_") and "None" in result:
        yield f"None if {y} is None else {x} * {y}"
