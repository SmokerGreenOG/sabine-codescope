"""Conservative proposals for uninterpolated Python diagnostics."""

import ast
import io
import re
import tokenize

from ._keyword_repair import _binding, _module
from .repair import _check_evidence, _reject


def _exception_messages(fn, parents, table):
    """Recognize direct initialization of standard, unshadowed exception bases."""
    owner = parents.get(fn)
    if (fn.name != "__init__" or not isinstance(owner, ast.ClassDef)
            or not isinstance(parents.get(owner), ast.Module) or len(owner.bases) != 1
            or owner.keywords or owner.decorator_list or fn.decorator_list):
        return
    base = owner.bases[0]
    if not isinstance(base, ast.Name) or base.id not in {
            "Exception", "ValueError", "TypeError", "LookupError", "KeyError",
            "AttributeError", "RuntimeError", "IndexError", "AssertionError"}:
        return
    if any(isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
           for n in parents[owner].body):
        return
    for name in (base.id, "super"):
        if not _global(name, fn, parents):
            return
        if name in table.get_identifiers():
            symbol = table.lookup(name)
            if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace():
                return
    for stmt in fn.body:
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            continue
        call = stmt.value
        if (len(call.args) != 1 or call.keywords or not isinstance(call.func, ast.Attribute)
                or call.func.attr != "__init__"):
            continue
        receiver = call.func.value
        if (isinstance(receiver, ast.Call) and not receiver.args and not receiver.keywords
                and isinstance(receiver.func, ast.Name) and receiver.func.id == "super"
                and isinstance(call.args[0], ast.Constant)):
            yield call.args[0]


def _messages(fn):
    pending = list(fn.body)
    while pending:
        n = pending.pop()
        if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda,
                          ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            continue
        if isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call):
            yield from n.exc.args[:1]
            yield from (k.value for k in n.exc.keywords if k.arg in ("message", "detail", "msg"))
        elif isinstance(n, ast.Assert):
            yield n.msg
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            if n.func.attr in ("warning", "error", "exception", "critical", "info", "debug", "warn"):
                if len(n.args) == 1 or n.func.attr == "warn":
                    yield from n.args[:1]
        pending.extend(ast.iter_child_nodes(n))


def _global(name, fn, parents):
    # F-string references inside a literal do not appear in the symbol table.
    # Reject even conditional local bindings and module-level rebinding.
    node = fn
    while not isinstance(node, ast.Module):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.walk(node):
                if (isinstance(child, ast.Name) and child.id == name and not isinstance(child.ctx, ast.Load)
                        or isinstance(child, ast.arg) and child.arg == name
                        or isinstance(child, ast.alias) and (child.asname or child.name.split(".")[0]) == name
                        or isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                             ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and child.name == name):
                    return False
        node = parents[node]
    return True


def _projection(expr, bound, fn, parents, module, message):
    """Recognize type-only summaries over an already observed mapping traversal."""
    if len(expr.generators) != 1:
        return False
    gen = expr.generators[0]
    call = expr.elt
    source = gen.iter
    if not (isinstance(gen.target, ast.Name) and not gen.ifs and not gen.is_async
            and isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id == "type" and gen.target.id != "type" and not call.keywords
            and len(call.args) == 1 and isinstance(call.args[0], ast.Name)
            and call.args[0].id == gen.target.id and isinstance(source, ast.Call)
            and not source.args and not source.keywords and isinstance(source.func, ast.Attribute)
            and source.func.attr in {"values", "items", "keys"}
            and isinstance(source.func.value, ast.Name) and source.func.value.id in bound
            and not _private(source.func.value.id) and _global("type", fn, parents)):
        return False
    symbols = module.get_identifiers()
    if "type" in symbols:
        symbol = module.lookup("type")
        if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace():
            return False
    if any(isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
           for n in _parents_root(fn, parents).body):
        return False
    # Look only at earlier statements on the lexical path to this diagnostic.
    cursor = message
    while cursor is not fn:
        parent = parents[cursor]
        block = getattr(parent, "body", None)
        if isinstance(block, list) and cursor in block:
            for stmt in block[:block.index(cursor)]:
                if isinstance(stmt, ast.Assign) and any(
                        isinstance(n, ast.comprehension) and ast.dump(n.iter) == ast.dump(source)
                        for n in ast.walk(stmt.value)):
                    return True
        cursor = parent
    return False


def _parents_root(node, parents):
    while node in parents:
        node = parents[node]
    return node


def _guarded_length(call, bound, fn, parents, table, message):
    """Only repeat the same unshadowed length check on a path to this error."""
    if not (isinstance(call.func, ast.Name) and call.func.id == "len" and not call.keywords
            and len(call.args) == 1 and isinstance(call.args[0], ast.Name)
            and call.args[0].id in bound and not _private(call.args[0].id)
            and _global("len", fn, parents)):
        return False
    if "len" in table.get_identifiers():
        symbol = table.lookup("len")
        if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace():
            return False
    if any(isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
           for n in _parents_root(fn, parents).body):
        return False
    stmt = parents.get(message)
    if isinstance(stmt, ast.Call):
        stmt = parents.get(stmt)
    guard = parents.get(stmt)
    if not isinstance(guard, ast.If) or guard.body[0] is not stmt:
        return False
    test = guard.test
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        test = test.values[-1]
    return (isinstance(test, ast.Compare) and len(test.ops) == 1
            and any(ast.dump(side) == ast.dump(call) for side in (test.left, *test.comparators)))


def _registration(field, fn, parents, message):
    """A guarded, single-assignment registration still requires a host privacy decision."""
    args = fn.args.posonlyargs + fn.args.args
    if (len(args) != 2 or not isinstance(parents.get(fn), ast.ClassDef)
            or not isinstance(field.value, ast.Name) or field.value.id != args[0].arg
            or field.attr.startswith("__") or not field.attr.startswith("_")
            or re.search("password|passwd|secret|credential|token|key|cookie", field.attr, re.I)):
        return False
    error = parents.get(parents.get(message))
    guard = parents.get(error)
    if not isinstance(error, ast.Raise) or not isinstance(guard, ast.If) or guard not in fn.body:
        return False
    test = guard.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot)
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None
            and ast.dump(test.left) == ast.dump(field) and guard.body == [error] and not guard.orelse):
        return False
    tail = fn.body[fn.body.index(guard) + 1:]
    if len(tail) != 2:
        return False
    store, result = tail
    return (isinstance(store, ast.Assign) and len(store.targets) == 1
            and isinstance(store.targets[0], ast.Attribute) and store.targets[0].attr == field.attr
            and ast.dump(store.targets[0].value) == ast.dump(field.value)
            and isinstance(store.value, ast.Name) and store.value.id == args[1].arg
            and isinstance(result, ast.Return) and isinstance(result.value, ast.Name)
            and result.value.id == args[1].arg)


def _prior_values(block, name):
    """Resolve the immediate producer only. Every branch must define the value."""
    if not block:
        return ()
    last = block[-1]
    if (isinstance(last, ast.Assign) and len(last.targets) == 1
            and isinstance(last.targets[0], ast.Name) and last.targets[0].id == name):
        return (last.value,)
    if isinstance(last, ast.If):
        left = _prior_values(last.body, name)
        right = _prior_values(last.orelse, name)
        return left + right if left and right else ()
    return ()


def _producers(message, fn, parents):
    # Only track locals consumed once, directly by the diagnostic.
    inputs = [message]
    if isinstance(message, ast.JoinedStr):
        inputs = [part.value for part in message.values if isinstance(part, ast.FormattedValue)]
    for ref in inputs:
        if not isinstance(ref, ast.Name) or _private(ref.id):
            continue
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) and ref.id in n.names for n in ast.walk(fn)):
            continue
        loads = [n for n in ast.walk(fn) if isinstance(n, ast.Name)
                 and n.id == ref.id and isinstance(n.ctx, ast.Load)]
        if len(loads) > 1:
            # Reuse across terminating blocks is safe only when every read
            # is a direct exception message with its own local producer.
            local = {}
            for read in loads:
                call = parents[read]
                stmt = parents.get(call)
                block = getattr(parents.get(stmt), "body", ())
                if not (isinstance(stmt, ast.Raise) and stmt.exc is call
                        and isinstance(call, ast.Call) and call.args[:1] == [read]
                        and isinstance(block, list) and stmt in block
                        and _prior_values(block[:block.index(stmt)], ref.id)):
                    break
                local[read] = _prior_values(block[:block.index(stmt)], ref.id)
            else:
                yield from local[ref]
            continue
        node = message
        while node is not fn:
            parent = parents[node]
            block = getattr(parent, "body", None)
            if isinstance(block, list) and node in block:
                yield from _prior_values(block[:block.index(node)], ref.id)
                break
            node = parent


def _report_values(fn, parents, table):
    """Trace fixed-width integer columns in explicit stream reports only."""
    if "print" in table.get_identifiers():
        symbol = table.lookup("print")
        if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace():
            return
    if not _global("print", fn, parents):
        return
    for stmt in ast.walk(fn):
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            continue
        call = stmt.value
        if not (isinstance(call.func, ast.Name) and call.func.id == "print"
                and len(call.args) == 1 and isinstance(call.args[0], ast.JoinedStr)
                and len(call.keywords) == 1 and call.keywords[0].arg == "file"
                and isinstance(call.keywords[0].value, ast.Name)):
            continue
        block = getattr(parents[stmt], "body", None)
        if not isinstance(block, list) or stmt not in block or not block.index(stmt):
            continue
        branch = block[block.index(stmt) - 1]
        if not isinstance(branch, ast.If) or not branch.orelse:
            continue
        scope = parents[stmt]
        while scope is not fn and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope = parents[scope]
        if scope is not fn:
            continue
        for part in call.args[0].values:
            if not isinstance(part, ast.FormattedValue) or not isinstance(part.value, ast.Name):
                continue
            name = part.value.id
            if _private(name) or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names
                                     for n in ast.walk(fn)):
                continue
            for body, other in ((branch.body, branch.orelse), (branch.orelse, branch.body)):
                if (len(other) != 1 or not _prior_values(other, name)
                        or not 1 <= len(body) <= 2):
                    continue
                if len(body) == 2:
                    stop = body[-1]
                    if not (isinstance(stop, ast.If) and not stop.orelse and stop.body
                            and isinstance(stop.body[-1], (ast.Break, ast.Continue, ast.Return))
                            and isinstance(stop.test, ast.Compare)
                            and not any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(stop))):
                        continue
                for value in _prior_values(body[:1], name):
                    if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                        continue
                    match = re.fullmatch(r"[^{}]*\{([A-Za-z]\w*):[1-9][0-9]?d\}[^{}]*", value.value)
                    if match and (len(body) == 1 or isinstance(stop.test.left, ast.Name)
                                  and stop.test.left.id == match[1]):
                        yield value


def _guarded_lookup(node, bound, parents, message):
    """Only repeat a public attribute lookup already tested by the raising guard."""
    if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Subscript):
        return False
    root, key = node.value.value, node.value.slice
    if not (isinstance(root, ast.Name) and root.id in bound and isinstance(key, ast.Constant)
            and isinstance(key.value, str) and key.value.isidentifier()
            and all(not name.startswith("_") and not _private(name)
                    for name in (root.id, key.value, node.attr))):
        return False
    stmt = parents.get(parents.get(message))
    guard = parents.get(stmt)
    if not (isinstance(stmt, ast.Raise) and isinstance(guard, ast.If)
            and guard.body == [stmt]):
        return False
    test = guard.test
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test = test.operand
    return (isinstance(test, ast.Compare) and len(test.ops) == 1
            and ast.dump(test.left) == ast.dump(node)
            and not any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Await)) for n in ast.walk(test)))


def _violates_annotation(name, message, fn, parents):
    """Preserve type-only reports instead of also exposing the rejected object."""
    if not isinstance(message, ast.JoinedStr):
        return False
    reports_type = any(
        isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Call)
        and isinstance(part.value.func, ast.Name) and part.value.func.id == "type"
        and not part.value.keywords and len(part.value.args) == 1
        and isinstance(part.value.args[0], ast.Name) and part.value.args[0].id == name
        for part in message.values
    )
    if not reports_type:
        return False
    args = fn.args
    annotations = {a.arg: a.annotation for a in args.args + args.posonlyargs + args.kwonlyargs}
    annotation = annotations.get(name)
    if not isinstance(annotation, ast.Name):
        return False
    node = message
    while node is not fn:
        parent = parents[node]
        if isinstance(parent, ast.If) and node in parent.body:
            test = parent.test
            if (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
                    and isinstance(test.operand, ast.Call)):
                call = test.operand
                if (isinstance(call.func, ast.Name) and call.func.id == "isinstance"
                        and not call.keywords and len(call.args) == 2
                        and isinstance(call.args[0], ast.Name) and call.args[0].id == name
                        and isinstance(call.args[1], ast.Name) and call.args[1].id == annotation.id):
                    return True
        node = parent
    return False


def _enumerated_choices(text, message, parents):
    """Match escaped literal alternatives against the complete rejecting else chain."""
    if len(text) > 4096:
        return False
    match = re.fullmatch(
        r"[^{}]*\{\{('[\w-]+'(?:, *'[\w-]+')+)\}\}[^{}]*\{([A-Za-z]\w*)\}[^{}]*", text)
    if not match:
        return False
    stmt = parents.get(parents.get(message))
    if not isinstance(stmt, ast.Raise):
        return False
    choices = []
    guard = parents.get(stmt)
    while isinstance(guard, ast.If) and guard.orelse == [stmt]:
        test = guard.test
        if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                and test.left.id == match[2] and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
                and isinstance(test.comparators[0], ast.Constant)
                and type(test.comparators[0].value) is str and len(guard.body) == 1
                and isinstance(guard.body[0], (ast.Return, ast.Raise))):
            return False
        choices.append(test.comparators[0].value)
        stmt, guard = guard, parents.get(guard)
    return choices[::-1] == re.findall(r"'([\w-]+)'", match[1])


def _guarded_choices(text, message, parents):
    """Allow literal numeric choices only when they mirror the rejecting guard."""
    match = re.fullmatch(r"[^{}]*\{\{(\d+(?:, *\d+)+)\}\}[^{}]*\{([A-Za-z]\w*)\}[^{}]*", text)
    if not match:
        return False
    call = parents.get(message)
    stmt = parents.get(call)
    guard = parents.get(stmt)
    if not (isinstance(stmt, ast.Raise) and isinstance(guard, ast.If) and guard.body == [stmt]):
        return False
    test = guard.test
    if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
            and test.left.id == match[2] and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn)
            and isinstance(test.comparators[0], (ast.Tuple, ast.List, ast.Set))):
        return False
    items = test.comparators[0].elts
    return (all(isinstance(n, ast.Constant) and type(n.value) is int for n in items)
            and [str(n.value) for n in items] == match[1].replace(" ", "").split(","))


def _fields(text, bound, fn, parents, table, message, restricted, report, *, automatic=False):
    # Never evaluate an interpolation here.
    if not text or len(text) > 4096 or "{{" in text or "}}" in text:
        return False
    try:
        expr = ast.parse("f" + text, mode="eval").body
    except (SyntaxError, ValueError, RecursionError):
        return False
    if not isinstance(expr, ast.JoinedStr):
        return False
    if automatic:
        # Inspect the exact token about to be activated, not the combined
        # JoinedStr. Existing neighbouring fields are not new evaluations.
        if any(isinstance(v, ast.Call) for v in ast.walk(expr)):
            return False
        positional = fn.args.posonlyargs + fn.args.args
        # A method that only raises has no competing diagnostic path.
        # Its proposed edit still requires the ordinary independent reviews.
        body = fn.body[1:] if ast.get_docstring(fn, clean=False) is not None else fn.body
        sole_raise = len(body) == 1 and isinstance(body[0], ast.Raise)
        if (positional and not sole_raise and isinstance(parents.get(fn), ast.ClassDef)
                and any(isinstance(d, ast.Name) and d.id == "classmethod" for d in fn.decorator_list)
                and any(isinstance(v, ast.Name) and v.id == positional[0].arg for v in ast.walk(expr))):
            # A class may have custom metaclass formatting or representation.
            return False
    found = False
    for part in expr.values:
        if not isinstance(part, ast.FormattedValue):
            continue
        node = part.value
        if part.format_spec:
            if not (report and isinstance(node, ast.Name) and part.conversion == -1
                    and re.fullmatch(r"[^{}]*\{[A-Za-z]\w*:[1-9][0-9]?d\}[^{}]*", text)):
                return False
        if part.conversion not in (-1, 114, 115):
            return False
        if _guarded_lookup(node, bound, parents, message):
            found = True
            continue
        if isinstance(node, ast.Call) and _guarded_length(node, bound, fn, parents, table, message):
            found = True
            continue
        if isinstance(node, ast.Attribute) and _registration(node, fn, parents, message):
            restricted.add(node.attr)
            found = True
            continue
        if isinstance(node, ast.ListComp):
            if not _projection(node, bound, fn, parents, table, message):
                return False
            found = True
            continue
        if isinstance(node, ast.Attribute) and node.attr == "__version__" and isinstance(node.value, ast.Name):
            name = node.value.id
            imported = _binding(_parents_root(fn, parents), name)
            if (_private(name) or not _global(name, fn, parents) or not isinstance(imported, ast.Import)
                    or imported.lineno >= fn.lineno):
                return False
            found = True
            continue
        while isinstance(node, ast.Attribute):
            if node.attr.startswith("_") or _private(node.attr):
                return False
            node = node.value
        if (not isinstance(node, ast.Name) or node.id not in bound or _private(node.id)
                or _violates_annotation(node.id, message, fn, parents)):
            return False
        found = True
    return found


_SENSITIVE = r"password|passwd|secret|credential|token|key|auth|cookie"


def _private(name):
    return re.search(_SENSITIVE, name, re.I)


def _targets(node):
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, (ast.Tuple, ast.List)):
        return {name for item in node.elts for name in _targets(item)}
    return set()


def _assigned(statements):
    names = set()
    for stmt in statements:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                names.update(_targets(target))
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            names.update(_targets(stmt.target))
        elif isinstance(stmt, ast.If):
            # A terminating branch cannot reach the diagnostic.
            branches = [block for block in (stmt.body, stmt.orelse)
                        if not block or not isinstance(block[-1], (ast.Return, ast.Raise, ast.Break, ast.Continue))]
            if branches:
                names.update(set.intersection(*(_assigned(block) for block in branches)))
    return names


def _reviewed_bound(message, parents):
    """Include mandatory condition bindings and completed, non-fallthrough try assignments."""
    names = _bound(message, parents)
    node = message
    while node in parents:
        parent = parents[node]
        block = getattr(parent, "body", None)
        if isinstance(block, list) and node in block:
            for index, stmt in enumerate(block[:block.index(node)]):
                if (isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Compare)
                        and isinstance(stmt.test.left, ast.NamedExpr) and len(stmt.test.ops) == 1
                        and isinstance(stmt.test.ops[0], ast.Is)
                        and isinstance(stmt.test.comparators[0], ast.Constant)
                        and stmt.test.comparators[0].value is None and len(stmt.body) == 1
                        and isinstance(stmt.body[0], ast.Assign) and not stmt.orelse):
                    target = stmt.test.left.target
                    if (isinstance(target, ast.Name) and len(stmt.body[0].targets) == 1
                            and isinstance(stmt.body[0].targets[0], ast.Name)
                            and stmt.body[0].targets[0].id == target.id
                            and not any(isinstance(v, ast.Delete) for later in block[index:] for v in ast.walk(later))):
                        names.add(target.id)
                if (not isinstance(stmt, ast.Try) or stmt.finalbody or stmt.orelse
                        or not stmt.handlers or not all(h.body and isinstance(h.body[-1], (ast.Return, ast.Raise))
                                                       for h in stmt.handlers)):
                    continue
                for part in stmt.body:
                    if not (isinstance(part, ast.Assign) and len(part.targets) == 1
                            and isinstance(part.targets[0], (ast.Name, ast.Tuple))):
                        continue
                    for name in _targets(part.targets[0]):
                        if not any(isinstance(v, ast.Name) and v.id == name and isinstance(v.ctx, ast.Del)
                                   for later in block[index:] for v in ast.walk(later)):
                            names.add(name)
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            break
        node = parent
    return names


def _bound(message, parents):
    names = set()
    node = message
    while node in parents:
        parent = parents[node]
        if isinstance(parent, (ast.Module, ast.ClassDef)):
            break
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = parent.args
            names.update(a.arg for a in args.args + args.posonlyargs + args.kwonlyargs)
        if isinstance(parent, (ast.For, ast.AsyncFor)) and node in parent.body:
            names.update(_targets(parent.target))
        for field in ("body", "orelse", "finalbody"):
            block = getattr(parent, field, None)
            if isinstance(block, list) and node in block:
                names.update(_assigned(block[:block.index(node)]))
        node = parent
    if any(isinstance(n, ast.Delete) for n in ast.walk(node)):
        names.difference_update(n.id for n in ast.walk(node) if isinstance(n, ast.Name)
                                and isinstance(n.ctx, ast.Del))
    return names


def _redacted_literal(text, bound):
    """Replace a single sensitive placeholder without activating any expression."""
    match = re.fullmatch(
        r"[^{}\\]*\{([A-Za-z]\w*)(?:\.([A-Za-z]\w*)\(\))?\}[^{}\\]*", text
    )
    if not match or match[1] not in bound:
        return None
    words = re.sub(r"([a-z])([A-Z])", r"\1_\2", match[2] or match[1]).lower().split("_")
    if not any(re.fullmatch(_SENSITIVE, word, re.I) for word in words):
        return None
    return text[:text.index("{")] + "[redacted]" + text[text.index("}") + 1:]


def _literal_edit(lines, node, bound, fn, parents, table, report, redact, contextual=False, *, automatic=False):
    if not (isinstance(node, ast.JoinedStr) or
            isinstance(node, ast.Constant) and type(node.value) is str and "{" in node.value):
        return None
    start = sum(map(len, lines[:node.lineno - 1])) + node.col_offset
    end = sum(map(len, lines[:node.end_lineno - 1])) + node.end_col_offset
    source = b"".join(lines[node.lineno - 1:node.end_lineno])
    source = source[node.col_offset:node.col_offset + end - start].decode()
    try:
        strings = [t for t in tokenize.generate_tokens(io.StringIO("(" + source + ")").readline)
                   if t.type == tokenize.STRING and "{" in t.string
                   and t.string.startswith(("'", '"'))]
    except (SyntaxError, tokenize.TokenError):
        return None
    if len(strings) != 1:
        return None
    token = strings[0]
    row, col = token.start
    prefix = ("(" + source).split("\n")
    pos = start + len("\n".join(prefix[:row - 1] + [prefix[row - 1][:col]]).encode()) - 1
    line = node.lineno + row - 1
    restricted = set()
    text = token.string
    if contextual and (_guarded_choices(text, node, parents) or _enumerated_choices(text, node, parents)):
        text = text.replace("{{", "").replace("}}", "")
    if _fields(text, bound, fn, parents, table, node, restricted, report, automatic=automatic):
        return line, pos, 0, b"f", tuple(sorted(restricted))
    if (redact and isinstance(node, ast.Constant) and token.string == source
            and len(source) <= 4096 and token.start[0] == token.end[0]):
        replacement = _redacted_literal(source, bound)
        if replacement is not None:
            return line, pos, len(source.encode()), replacement.encode(), ()
    return None


def _needs_diagnostic_site(message, fn, parents):
    """Defer unsafe value selection to an explicitly targeted diagnostic review."""
    if not isinstance(message, ast.Constant) or not isinstance(message.value, str):
        return False
    # Adding a property read can execute a descriptor on an error path.
    # A prior read does not prove that evaluating it again is safe.
    if re.search(r"\{[A-Za-z_]\w*\.[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:![rs])?\}", message.value):
        return True
    call = parents.get(message)
    if not isinstance(call, ast.Call) or not isinstance(parents.get(call), ast.Raise):
        return False
    field = re.fullmatch(r"([^{}]*)\{([A-Za-z_]\w*)\}([^{}]*)", message.value)
    if not field:
        return False
    prefix, name, suffix = field.groups()
    scope = parents[parents[call]]
    if isinstance(scope, ast.If):
        # A guard on a nested record cannot justify dumping the entire
        # shared record, especially when it is also modified in place.
        if any(isinstance(v, ast.Subscript) and isinstance(v.value, ast.Subscript)
               and isinstance(v.value.value, ast.Name) and v.value.value.id == name
               for v in ast.walk(scope.test)):
            return any(isinstance(v, ast.Subscript) and isinstance(v.ctx, ast.Store)
                       and isinstance(v.value, ast.Name) and v.value.id == name for v in ast.walk(fn))
    if not isinstance(scope, ast.ExceptHandler):
        return False
    # Distinct handlers may intentionally report different representations
    # of one value. A matching message alone cannot select the right field.
    for peer in _messages(fn):
        other = parents.get(peer)
        if (not isinstance(peer, ast.JoinedStr) or not isinstance(other, ast.Call)
                or not isinstance(parents.get(other), ast.Raise)
                or ast.dump(other.func) != ast.dump(call.func)):
            continue
        handler = parents[parents[other]]
        if not isinstance(handler, ast.ExceptHandler) or handler is scope:
            continue
        values = [v for v in peer.values if isinstance(v, ast.FormattedValue)]
        if (len(values) != 1 or not isinstance(values[0].value, ast.Name)
                or values[0].value.id == name or values[0].conversion != -1 or values[0].format_spec):
            continue
        parts = [v.value if isinstance(v, ast.Constant) else None for v in peer.values]
        if parts == ([prefix] if prefix else []) + [None] + ([suffix] if suffix else []):
            return True
    return False


def _unverified_skip_log(message, parents):
    """Do not infer which unrelated record identifier to expose on a loop exit."""
    call = parents.get(message)
    if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
            or call.func.attr not in {"debug", "info", "warning", "warn", "error", "exception", "critical"}
            or not isinstance(message, ast.Constant) or not isinstance(message.value, str)):
        return False
    line = parents[call]
    branch = parents.get(line)
    if not isinstance(line, ast.Expr) or not isinstance(branch, ast.If):
        return False
    block = branch.body if line in branch.body else branch.orelse
    if not block or not isinstance(block[-1], (ast.Break, ast.Continue)):
        return False
    fields = set(re.findall(r"\{([A-Za-z_]\w*)\}", message.value))
    if not fields:
        return False
    checked = {v.id for v in ast.walk(branch.test) if isinstance(v, ast.Name) and isinstance(v.ctx, ast.Load)}
    return not fields <= checked


def _conflicting_error_paths(message, fn, parents):
    """Do not infer a normal-path message solely from exception handling.

    Two independently guarded cases can represent different policies, even
    when both refer to the same input. A catch-all translation of an error
    is not a second decision. Keep multi-field reports distinct.
    """
    if not isinstance(message, ast.Constant) or not isinstance(message.value, str):
        return False

    def context(node):
        call = parents.get(node)
        if not isinstance(call, ast.Call) or not isinstance(parents.get(call), ast.Raise):
            return None
        current = call
        guarded = False
        while current is not fn:
            scope = parents[current]
            if isinstance(scope, ast.ExceptHandler):
                # A guard that exits before the protected operation cannot
                # compete with that operation's error path.
                protected = parents[scope]
                return "handler" if guarded and protected.lineno < message.lineno else None
            if isinstance(scope, ast.If):
                guarded = True
            current = scope
        return "guard" if guarded else "normal"

    if context(message) != "guard":
        return False
    fields = set(re.findall(r"\{([A-Za-z_]\w*)\}", message.value))
    if not fields:
        return False
    conflict = False
    for other in _messages(fn):
        if not isinstance(other, ast.JoinedStr):
            continue
        values = [part for part in other.values if isinstance(part, ast.FormattedValue)]
        if (any(not isinstance(v.value, ast.Name) or v.format_spec or v.conversion != -1
                for v in values) or {v.value.id for v in values} != fields):
            continue
        side = context(other)
        if side in ("normal", "guard"):
            return False
        if side == "handler":
            conflict = True
    return conflict


def _candidate(task, hit, evidence, redact_sensitive, site, include_values, contextual, repair_policy=None):
    path = hit["file"]
    raw, module, table = _module(task.project, path, evidence)
    functions = [n for n in ast.walk(module) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and n.lineno == hit["line"] and n.name == hit["name"].split(".")[-1]]
    if len(functions) != 1:
        _reject("unsupported")
    fn = functions[0]
    lines = re.split(rb"(?<=\n)|(?<=\r)(?!\n)", raw.removeprefix(b"\xef\xbb\xbf"))
    parents = {child: parent for parent in ast.walk(module) for child in ast.iter_child_nodes(parent)}
    edits = []
    reports = tuple(_report_values(fn, parents, table))
    for msg in (*_messages(fn), *_exception_messages(fn, parents, table), *reports):
        if msg is None:
            continue
        if repair_policy is not None and site is None and _unverified_skip_log(msg, parents):
            continue
        call = parents.get(msg)
        direct = isinstance(call, ast.Call) and isinstance(parents.get(call), ast.Raise)
        for node in (msg, *_producers(msg, fn, parents)):
            edit = _literal_edit(lines, node, _bound(node, parents), fn, parents, table,
                                 node in reports, redact_sensitive and direct and node is msg, contextual,
                                 automatic=repair_policy is not None and site is None)
            if edit is not None and (site is None or site == (path, edit[0])):
                if (repair_policy is not None and site is None and not edit[2] and not edit[4]
                        and _needs_diagnostic_site(node, fn, parents)):
                    continue
                if site is None and not edit[2] and _conflicting_error_paths(node, fn, parents):
                    _reject("ambiguous_diagnostic")
                edits.append((*edit, "redaction" if edit[2] else "diagnostic"))
    if include_values:
        from ._interpolation import value_edits
        bindings = _reviewed_bound if contextual else _bound
        edits.extend(value_edits(fn, module, parents, table, lines, bindings, _private, _global,
                                 contextual, _SENSITIVE, repair_policy))
    if len(edits) > 1:
        _reject("ambiguous_diagnostic")
    if not edits:
        return None
    (line, offset, length, replacement, restricted, kind), = edits
    pos = offset + (3 if raw.startswith(b"\xef\xbb\xbf") else 0)
    candidate = raw[:pos] + replacement + raw[pos + length:]
    return (path, hit["line"]), candidate, restricted, line, kind


def repair_diagnostic(task, validate, stage, *, privacy_review=None, redact_sensitive=False, site=None):
    return _repair(task, validate, stage, privacy_review, redact_sensitive, site, None)


def repair_interpolation(task, validate, stage, review, context_review=None, repair_policy=None):
    if repair_policy is not None:
        from .repair_learning import RepairPolicy
        if type(repair_policy) is not RepairPolicy or not callable(context_review):
            raise TypeError("a frozen repair policy and independent context review are required")
    if not callable(review):
        raise TypeError("independent interpolation review is required")
    if context_review is not None and not callable(context_review):
        raise TypeError("context_review must be callable")
    return _repair(task, validate, stage, None, True, None, review, context_review, repair_policy)


def _repair(task, validate, stage, privacy_review, redact_sensitive, site, value_review, context_review=None, repair_policy=None):
    if type(redact_sensitive) is not bool:
        raise TypeError("redact_sensitive must be a boolean")
    if site is not None and not (type(site) is tuple and len(site) == 2
                                 and type(site[0]) is str and type(site[1]) is int and site[1] > 0):
        raise TypeError("site must be an indexed path and a positive literal line")
    project = task.project
    hits = project.query_symbols(task.original_symbol)["items"]
    if not hits:
        _reject("unknown")
    if len(hits) > 8 or any(h["kind"] != "function" or h["method"] != "ast" for h in hits):
        _reject("ambiguous")
    evidence = {}
    choices = []
    for hit in hits:
        item = _candidate(task, hit, evidence, redact_sensitive, site, value_review is not None,
                          context_review is not None, repair_policy)
        if item is not None:
            choices.append(item)
    if len(choices) != 1:
        _reject("ambiguous" if choices else "no_supported_mismatch")
    (anchor, candidate, restricted, line, kind), = choices
    path, _ = anchor

    def review():
        _check_evidence(project, evidence.items())
        receipt = project._review_diagnostic(task.original_symbol, path, candidate, anchor)
        if not receipt["complete"] or not receipt["matches"]:
            _reject(receipt["reason"])
        receipt.update(diagnostic_line=line, redacted=kind == "redaction")
        if value_review is not None:
            receipt["interpolation_kind"] = kind
        return receipt

    decision = review()
    decision.update(llm_api_calls=0, dependencies=tuple(evidence),
                    recommended_tests=project.recommend_tests(task.original_symbol))
    if restricted:
        if kind in ("filename", "path_error"):
            if context_review is None:
                _reject("privacy_review_required")
        else:
            if privacy_review is None or privacy_review(path, candidate, restricted) is not True:
                _reject("privacy_review_required")
            _check_evidence(project, evidence.items())
        decision["reviewed_fields"] = restricted
    if context_review is not None:
        if context_review(path, candidate, kind, restricted) is not True:
            _reject("context_review_required")
        _check_evidence(project, evidence.items())
        decision["context_reviewed"] = True
    if value_review is not None:
        if value_review(path, candidate, kind) is not True:
            _reject("interpolation_review_required")
        _check_evidence(project, evidence.items())
    if validate(path, candidate, decision) is not True:
        _reject("failed_checks")
    return stage(path, candidate, review())
