"""Limited text operations supported by documentation or repeated local usage."""

import ast
import re


def _pipeline(node):
    """Describe only zero-argument normalization methods, never arbitrary code."""
    steps = []
    while isinstance(node, ast.Call) and not node.args and not node.keywords:
        if len(steps) == 3 or not isinstance(node.func, ast.Attribute):
            return None
        op = node.func.attr
        if op not in {"lower", "upper", "strip", "casefold", "lstrip", "rstrip"}:
            return None
        steps.append(op)
        node = node.func.value
    if steps and isinstance(node, ast.Name):
        return node.id, tuple(reversed(steps))


def repeated_style(module, parameter):
    """Require independent lines and reject conflicting uses of the same name."""
    # Never extract a partial chain from a longer or unsupported operation.
    nested = {node.value for node in ast.walk(module)
              if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.value, ast.Call)}
    lines = set()
    styles = set()
    for node in ast.walk(module):
        if not isinstance(node, ast.Call) or node in nested:
            continue
        description = _pipeline(node)
        if not description or description[0] != parameter:
            continue
        lines.add(node.lineno)
        styles.add(description[1])
        if len(styles) != 1:
            return None
    if len(lines) >= 2:
        return next(iter(styles))


def _optional(arg):
    return arg.annotation is not None and any(
        (isinstance(node, ast.Constant) and node.value is None)
        or (isinstance(node, (ast.Name, ast.Attribute))
            and getattr(node, "id", getattr(node, "attr", None)) == "Optional")
        for node in ast.walk(arg.annotation)
    )


def refinements(fn, arg, terms, answer):
    """Keep the proposed operation, accounting for input types and boundary cases."""
    if not answer or not isinstance(fn.returns, ast.Name) or fn.returns.id != "str":
        return
    try:
        expr = ast.parse(answer.decode(), mode="eval").body
    except (SyntaxError, UnicodeError, RecursionError):
        return
    x = arg.arg
    annotation = ast.unparse(arg.annotation) if arg.annotation else ""
    style = _pipeline(expr)
    if style and style[0] == x:
        steps = style[1]
        normalizing = bool(terms & {"normalize", "normalise", "normalized", "normalised", "fold"})
        if annotation in {"Optional[str]", "None | str", "str | None"}:
            base = f"({x} or '')"
        elif annotation == "object" and x != "str":
            base = f"str({x})"
        elif annotation == "str":
            base = x
        else:
            return
        if normalizing and len(steps) == 1 and steps[0] in {"upper", "lower", "casefold"}:
            base += ".strip()"
        if "fold" in terms and steps == ("lower",):
            steps = ("casefold",)
        if base != x or steps != style[1]:
            yield base + "".join(f".{op}()" for op in steps)
    if annotation != "str":
        return
    if terms & {"identifier", "quote"} and isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        pair = expr.left
        if not isinstance(pair, ast.BinOp) or not isinstance(pair.op, ast.Add):
            return
        inner = pair.right
        if isinstance(inner, ast.Call) and _pipeline(inner) == (x, ("strip",)):
            inner = inner.func.value
        if (isinstance(inner, ast.Name) and inner.id == x
                and isinstance(pair.left, ast.Constant) and isinstance(expr.right, ast.Constant)
                and pair.left.value == expr.right.value and expr.right.value in ('"', "`")):
            quote = expr.right.value
            yield f"{quote!r} + {x}.replace({quote!r}, {quote * 2!r}) + {quote!r}"


def documented(fn, terms, doc, flags, answer):
    """Interpret a small vocabulary without interpolating docstring literals."""
    args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    x = args[0].arg
    words = set(re.findall("[a-z]+", doc))
    insensitive = "case-insensitive" in doc or "ignore case" in doc
    if len(args) == 2:
        y = args[1].arg
        if "ensure" in terms or "ensures" in words:
            if y == "prefix" and "prefix" in words | terms:
                yield f"{x} if {x}.startswith({y}) else {y} + {x}"
            elif y == "suffix" and "suffix" in words | terms:
                yield f"{x} if {x}.endswith({y}) else {x} + {y}"
        if {"same", "words", "spacing"} <= words and "empty" in words:
            yield f"({x} or '').split() == ({y} or '').split()"
        if insensitive and terms & {"eq", "equal", "matches", "same"}:
            test = f"{x}.lower() == {y}.lower()"
            if "filter" in words and _optional(args[1]):
                yield f"{y} is None or {test}"
            else:
                yield test
        return

    # Slicing also handles empty strings and preserves multi-character uppercase mappings.
    if (answer and "case" in terms and terms & {"title", "proper"}
            and isinstance(args[0].annotation, ast.Name) and args[0].annotation.id == "str"
            and any(isinstance(n, ast.Attribute) and n.attr in {"upper", "capitalize"}
                    for n in ast.walk(ast.parse(answer.decode(), mode="eval")))):
        yield f"{x}[:1].upper() + {x}[1:].lower()"
    if ("quote" in terms and isinstance(args[0].annotation, ast.Name)
            and args[0].annotation.id == "str" and not (answer and b"+" in answer)):
        yield f"""'"' + {x}.replace('"', '""') + '"'"""
    if "trailing" in words and words & {"slash", "slashes"} and words & {"drop", "remove", "strip"}:
        trim = ".strip()" if {"surrounding", "whitespace"} <= words else ""
        yield f"{x}{trim}.rstrip('/')"
    if "ensure" in terms:
        for label, separator in (("slash", "/"), ("newline", "\n")):
            if label in terms:
                if terms & {"trailing", "ending"}:
                    yield f"{x}.rstrip({separator!r}) + {separator!r}"
                if terms & {"leading", "starting"}:
                    yield f"{separator!r} + {x}.lstrip({separator!r})"
    precision = re.search(r"(?:^|_)round_(\d{1,2})$", fn.name.lower())
    if precision and x != "round" and int(precision[1]) <= 15:
        yield f"round({x}, {int(precision[1])})"
    if "count" in words and "tokens" in words and x != "len":
        yield f"len({x}.split())"
    if "tokenizer" in terms and not doc:
        yield f"{x}.split()"
    if ({"normalize", "newlines"} <= terms and not doc) or {"line", "endings", "newlines"} <= words:
        yield f"{x}.replace('\\r\\n', '\\n').replace('\\r', '\\n')"
    if insensitive:
        yield f"{x}.strip().lower()"
        yield f"{x}.lower()"
    if {"leading", "without"} <= terms:
        for word, char in (("dot", "."), ("slash", "/"), ("underscore", "_")):
            if word in terms:
                yield f"{x}.removeprefix({char!r})"
    if {"top", "level", "package"} <= words:
        yield f"{x}.split('.', 1)[0]"
    if {"pep", "local", "version"} <= words and "440" in doc:
        yield f"{x}.split('+', 1)[0]"
    if "segments" in words and "path" in words and "sort" in words:
        yield f"{x}.split('/')"
    if "escape" in terms and "identifier" in terms and "backticks" in words:
        yield f"{x}.replace('`', '``')"
    if "leaf" in words and {"file", "name", "path"} <= words:
        yield f"{x}.rsplit('/', 1)[-1]"
    # A description of escape sequences may actually request decoding.
    escape = "escape" in terms or doc.lstrip().startswith("escape ")
    if escape and "unescape" not in terms and "sql" in (terms | words) and (
        "inside" in words or "string" in terms or "literal" in terms
        or "sql string literal" in doc
    ):
        if re.search(r"\bdoubl(?:e|ing) (?:the |any )?backslashes?\b", doc):
            slash = "\\"
            yield f"{x}.replace({slash!r}, {slash * 2!r})" + """.replace("'", "''")"""
        yield f"""{x}.replace("'", "''")"""
    if "sql" in terms and terms & {"literal", "str", "quote"}:
        yield repr("'") + " + " + x + ".replace(\"'\", \"''\") + " + repr("'")
    if {"title", "case"} <= terms:
        yield f"{x}.title()"
    if "lowercase" in words and "hyphens" in words:
        yield f"{x}.strip().lower().replace(' ', '-')"
    if "posix" in terms:
        yield f"{x}.replace('\\\\', '/')"
    default = re.search(r"(?:^|_)none_to_(\d{1,4})(?:_|$)", fn.name.lower())
    if default:
        yield f"{int(default[1])} if {x} is None else {x}"
    if answer and answer.strip() == x.encode() and terms & {"normalize", "norm", "clean"}:
        for hint in flags:
            if isinstance(hint, tuple) and hint[0] == "text_style":
                yield x + "".join(f".{op}()" for op in hint[1])
