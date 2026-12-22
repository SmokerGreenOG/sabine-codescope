"""Conservative recovery of formatting conventions from local indexed code."""

import ast
import hashlib
import re
from pathlib import PurePosixPath


def _modules(project, path, select):
    # Limit work and only read Python files covered by the same trusted index.
    budget = 1_000_000
    count = 0
    scope = PurePosixPath(path).parent.parent
    for name, row in sorted(project.files.items()):
        if count == 12:
            break
        if (row["method"] != "ast" or name == path or row["size"] > min(128000, budget)
                or not PurePosixPath(name).is_relative_to(scope) or not select(row)):
            continue
        count += 1
        budget -= row["size"]
        try:
            raw = project._read_source(project.root, project.root / name, row["size"])
            if hashlib.sha256(raw).hexdigest() == row["sha256"]:
                yield ast.parse(raw.decode("utf-8-sig"))
        except (OSError, ValueError, SyntaxError, RecursionError):
            continue


def _suffix_style(project, path, x, suffix):
    """Reuse a common casing pipeline only for an identical literal suffix."""
    def relevant(row):
        return any(ref[0] == "call" and ref[1] in {"upper", "lower", "strip"} for ref in row["refs"])

    styles = set()
    for module in _modules(project, path, relevant):
        for node in ast.walk(module):
            if not isinstance(node, ast.JoinedStr) or len(node.values) != 2:
                continue
            field, tail = node.values
            if (not isinstance(tail, ast.Constant) or tail.value != suffix
                    or not isinstance(field, ast.FormattedValue) or field.conversion != -1
                    or field.format_spec is not None):
                continue
            value = field.value
            methods = []
            while (isinstance(value, ast.Call) and not value.args and not value.keywords
                   and isinstance(value.func, ast.Attribute)
                   and value.func.attr in {"upper", "lower", "strip", "casefold"} and len(methods) < 3):
                methods.append(value.func.attr)
                value = value.func.value
            if isinstance(value, (ast.Name, ast.Attribute)):
                styles.add(tuple(reversed(methods)))
    if len(styles) == 1:
        style = styles.pop()
        if style:
            return x + "".join(f".{method}()" for method in style) + f" + {suffix!r}"


def _label(node):
    if (isinstance(node, ast.Constant) and type(node.value) is str
            and re.fullmatch(r"[A-Z][a-z]+(?:[A-Z][a-z]+){1,3}", node.value)
            and len(node.value) <= 48):
        return node.value


def _alias(project, path, x, labels):
    """Invert a sibling display conversion only for a locally defined schema key."""
    def relevant(row):
        return any({x, "replace"} <= set(symbol[0].lower().split("_")) for symbol in row["symbols"])

    pairs = set()
    for module in _modules(project, path, relevant):
        for func in module.body:
            if not isinstance(func, ast.FunctionDef) or not {x, "replace"} <= set(func.name.lower().split("_")):
                continue
            for node in ast.walk(func):
                if not isinstance(node, ast.If) or len(node.body) != 1 or node.orelse:
                    continue
                test, write = node.test, node.body[0]
                if (not isinstance(test, ast.Compare) or len(test.ops) != 1
                        or not isinstance(test.ops[0], ast.Eq) or not isinstance(test.left, ast.Attribute)
                        or not isinstance(write, ast.Assign) or len(write.targets) != 1
                        or not isinstance(write.targets[0], ast.Attribute)
                        or test.left.attr != write.targets[0].attr):
                    continue
                original, display = _label(test.comparators[0]), _label(write.value)
                if original in labels and display and display not in labels:
                    pairs.add((original, display))
    if len(pairs) == 1:
        original, display = pairs.pop()
        return f"{original!r} if {x} == {display!r} else {x}"


def related(project, path, context, answer, flags):
    if not answer or len(answer) > 160 or project._read_source is None:
        return
    fn = ast.parse(context).body[0]
    if len(fn.args.args) != 1:
        return
    x = fn.args.args[0].arg
    terms = set(fn.name.lower().split("_"))
    expr = ast.parse(answer.decode(), mode="eval").body
    if ("key" in terms and isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add)
            and isinstance(expr.left, ast.Name) and expr.left.id == x
            and isinstance(expr.right, ast.Constant) and type(expr.right.value) is str
            and re.fullmatch(r"[.:_-][a-z_]{2,32}", expr.right.value)):
        return _suffix_style(project, path, x, expr.right.value)
    if "normalize" in terms and x in terms and isinstance(expr, ast.Name) and expr.id == x:
        labels = {v[1] for v in flags if isinstance(v, tuple) and v[0] == "schema"}
        if labels:
            return _alias(project, path, x, labels)
