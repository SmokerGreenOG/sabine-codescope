"""Local corroboration for reviewed filenames and qualified names."""

import ast
import re

from ._path_evidence import _callee, _simple, _walk


def _peer(expr, name, suffix, *, exact=False):
    if not isinstance(expr, ast.JoinedStr) or len(expr.values) != 2:
        return False
    field, ending = expr.values
    return (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
            and field.conversion == -1 and field.format_spec is None
            and isinstance(ending, ast.Constant)
            and re.fullmatch(r"(?:\.[A-Za-z0-9_]+)+", ending.value)
            and (ending.value == "." + suffix) == exact)


def _statement(node, parents):
    while node in parents and not isinstance(node, ast.stmt):
        node = parents[node]
    return node


def _unchanged(stmt, names):
    return not any(isinstance(n, (ast.Import, ast.ImportFrom, ast.Try, ast.Match,
                                  ast.Global, ast.Nonlocal, ast.ExceptHandler))
                   or isinstance(n, ast.Name) and n.id in names and not isinstance(n.ctx, ast.Load)
                   for n in _walk(stmt))


def _parallel_call(call, node, name, suffix, adjacent):
    index = call.args.index(node)
    for stmt in adjacent:
        if not _unchanged(stmt, {name}) or not isinstance(stmt, (ast.Assign, ast.Expr, ast.If)):
            continue
        for other in _walk(stmt):
            if (isinstance(other, ast.Call) and len(other.args) == len(call.args)
                    and ast.dump(other.func) == ast.dump(call.func)
                    and _peer(other.args[index], name, suffix)):
                return True
    return False


def _path_base(base, before):
    if not isinstance(base, ast.Name):
        return False
    for stmt in reversed(before[-8:]):
        if not _unchanged(stmt, {base.id}):
            return (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and _simple(stmt.targets[0]) == base.id and _callee(stmt.value) == "Path")
        if (isinstance(stmt, ast.Expr) and _callee(stmt.value) == "mkdir"
                and isinstance(stmt.value.func, ast.Attribute)
                and _simple(stmt.value.func.value) == base.id):
            return True
    return False


def _joined_use(call, name, suffix, parents, before, after):
    outer = parents[call]
    if isinstance(outer, ast.Call) and call in outer.args:
        if any(isinstance(arg, ast.Subscript) and _simple(arg.slice) == name for arg in outer.args):
            return True
        if (isinstance(outer.func, ast.Attribute) and outer.func.attr == "append"
                and isinstance(outer.func.value, ast.Attribute)
                and outer.func.value.attr.endswith(("_files", "_paths"))):
            return True
        if before and _unchanged(before[-1], {name}) and any(
                _peer(n, name, suffix, exact=True) for n in _walk(before[-1])):
            return True
    if (isinstance(outer, ast.Assign) and len(outer.targets) == 1 and after
            and _unchanged(after[0], {name})):
        dest = outer.targets[0]
        if isinstance(dest, ast.Attribute) and isinstance(after[0], ast.Assign):
            other = after[0].value
            if (isinstance(other, ast.Call) and not other.keywords and len(other.args) == len(call.args)
                    and ast.dump(other.func) == ast.dump(call.func)
                    and all(ast.dump(a) == ast.dump(b) for a, b in zip(call.args[:-1], other.args[:-1]))
                    and _peer(other.args[-1], name, suffix)):
                return True
        if (_simple(dest) and _simple(dest).endswith(("_file", "_path"))
                and isinstance(after[0], ast.Assign) and _callee(after[0].value) == "parse"
                and after[0].value.args and _simple(after[0].value.args[0]) == dest.id):
            return True
    return False


def usage_kind(node, name, suffix, parents, neighbors, joined):
    parent = parents[node]
    stmt = _statement(node, parents)
    before, after = neighbors(stmt, parents)
    if joined:
        return "filename" if _joined_use(parent, name, suffix, parents, before, after) else None
    if isinstance(parent, ast.Call) and node in parent.args:
        if _parallel_call(parent, node, name, suffix, before[-1:] + after[:1]):
            return "dotted_name"
        if parent.args[0] is node:
            if (isinstance(parents[parent], ast.withitem) and len(parent.args) == 2
                    and isinstance(parent.args[1], ast.Constant)
                    and parent.args[1].value in ("rb", "wb", "ab", "r", "w", "a")
                    and _callee(parent).endswith(("_file", "_open"))):
                return "filename"
            if before and isinstance(before[-1], ast.Expr) and _callee(before[-1].value) == "print":
                for arg in before[-1].value.args:
                    if (isinstance(arg, ast.JoinedStr) and len(arg.values) == 3
                            and isinstance(arg.values[0], ast.Constant)
                            and _peer(ast.JoinedStr(values=arg.values[1:]), name, suffix, exact=True)):
                        return "filename"
            if (_callee(parent) == "load" and isinstance(parent.func, ast.Attribute)
                    and isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and after):
                dest = _simple(stmt.targets[0])
                if dest and any(isinstance(n, ast.Attribute) and _simple(n.value) == dest
                                and n.attr in ("items", "keys", "values") for n in _walk(after[0])):
                    return "filename"
    if (isinstance(parent, ast.List) and all(_unchanged(e, {name}) for e in parent.elts)
            and any(_peer(e, name, suffix) for e in parent.elts)):
        return "dotted_name"
    if isinstance(parent, ast.Tuple) and parent.elts[0] is node:
        if isinstance(parents[parent], ast.Yield) and after:
            other = after[0]
            if (isinstance(other, ast.Expr) and isinstance(other.value, ast.Yield)
                    and isinstance(other.value.value, ast.Tuple)
                    and len(other.value.value.elts) == len(parent.elts)
                    and _peer(other.value.value.elts[0], name, suffix)):
                return "dotted_name"
        guard = parents.get(stmt)
        if (isinstance(stmt, ast.Return) and isinstance(guard, ast.If) and guard.body == [stmt]
                and _callee(guard.test) == "isinstance" and len(guard.test.args) == 2
                and _simple(guard.test.args[0]) == name and _simple(guard.test.args[1]) == "str"
                and len(guard.orelse) == 1 and isinstance(guard.orelse[0], ast.Return)
                and isinstance(guard.orelse[0].value, ast.Tuple)
                and any(_simple(e) == name for e in guard.orelse[0].value.elts)):
            return "dotted_name"
    if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
        guard = parents[parent]
        if (isinstance(guard, ast.If) and guard.orelse == [parent] and len(guard.body) == 1
                and isinstance(guard.body[0], ast.Assign) and len(guard.body[0].targets) == 1
                and _simple(parent.targets[0]) and _simple(parent.targets[0]) == _simple(guard.body[0].targets[0])
                and _peer(guard.body[0].value, name, suffix)):
            return "filename"
    if (isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node
            and _path_base(parent.left, before)):
        outer = parents[parent]
        if _callee(outer) == "str" and outer.args == [parent] and isinstance(stmt, (ast.Return, ast.Assign)):
            return "filename"
        if (isinstance(outer, ast.Assign) and len(outer.targets) == 1 and after
            and _unchanged(after[0], {name})):
            dest = _simple(outer.targets[0])
            if dest and _unchanged(after[0], {dest}) and any(
                    isinstance(c, ast.Call) and any(_simple(a) == dest for a in c.args)
                    for c in _walk(after[0])):
                return "filename"
    return None


def scoped_labels(scope, parents, bound, private):
    """Do not descend into nested scopes. Only use their own bound key."""
    stmt = parents[scope]
    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1 or not _simple(stmt.targets[0]):
        return
    if any(isinstance(n, ast.NamedExpr) for n in ast.walk(scope)):
        return
    if isinstance(scope, ast.Lambda):
        args = scope.args.posonlyargs + scope.args.args
        if not (isinstance(scope.body, ast.BoolOp) and isinstance(scope.body.op, ast.And)):
            return
        names = {a.arg for a in args}
        test = scope.body.values[-1]
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.In, ast.NotIn))
                and _simple(test.comparators[0]) in bound(stmt, parents) - names
                and not private(test.comparators[0].id)
                and any(_simple(n) in names for cond in scope.body.values[:-1] for n in _walk(cond))):
            return
        leaf = test.left
    else:
        if len(scope.generators) != 1:
            return
        gen = scope.generators[0]
        if (gen.is_async or not isinstance(gen.target, ast.Tuple)
                or not all(isinstance(n, ast.Name) for n in gen.target.elts)):
            return
        names = {n.id for n in gen.target.elts}
        leaf = scope.elt
        block = getattr(parents[stmt], "body", [])
        if stmt not in block or stmt is block[-1]:
            return
        following = block[block.index(stmt) + 1]
        if not (isinstance(following, ast.Assign) and isinstance(following.value, ast.ListComp)
                and any(isinstance(c, ast.Compare) and len(c.ops) == 1
                        and isinstance(c.ops[0], (ast.In, ast.NotIn))
                        and _simple(c.comparators[0]) == stmt.targets[0].id
                        and _simple(c.left) in names
                        for g in following.value.generators for c in g.ifs)):
            return
    if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str):
        match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.([A-Za-z0-9_]{1,64})", leaf.value)
        if match and match[1] in names and not private(match[1]) and not private(match[2]):
            yield leaf


def path_alias(call, module, fn, parents, global_check):
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
            and call.func.attr == "join" and isinstance(call.func.value, ast.Name)):
        return False
    name = call.func.value.id
    if not global_check(name, fn, parents):
        return False
    matches = 0
    for node in ast.walk(module):
        if isinstance(node, ast.alias):
            if node.name == "*":
                return False
            if (node.asname or node.name.split(".")[0]) == name:
                stmt = parents[node]
                direct = isinstance(stmt, ast.Import) and node.name == "os.path" and node.asname
                exported = (isinstance(stmt, ast.ImportFrom) and not stmt.level
                            and stmt.module == "os" and node.name == "path")
                if not ((direct or exported) and parents[stmt] is module and node.lineno < call.lineno):
                    return False
                matches += 1
        if (isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load)
                or isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name == name):
            return False
    return matches == 1
