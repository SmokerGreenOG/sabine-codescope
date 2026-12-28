"""Bounded local data-flow analysis. Never import or execute the inspected program."""
import ast
from dataclasses import dataclass

from ._component_evidence import _target, _words
from ._diagnostic import _global, _private
from ._keyword_repair import _binding
from ._path_evidence import _callee, _simple


@dataclass(frozen=True)
class Facts:
    # Must aliases justify a use. May aliases can only veto an edit.
    must: frozenset
    may: frozenset
    consumed: bool = False

    def merge(self, other):
        return Facts(self.must & other.must, self.may | other.may,
                     self.consumed and other.consumed)


class _Unsafe(Exception):
    pass


class _Unknown(Exception):
    pass


def plain_builtin(name, owner, parents, module):
    return _global(name, owner, parents) and not any(
        isinstance(v, ast.Name) and v.id == name and not isinstance(v.ctx, ast.Load)
        or isinstance(v, ast.alias) and (v.name == "*" or (v.asname or v.name.split(".")[0]) == name)
        or isinstance(v, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef,
                          ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and v.name == name
        for v in ast.walk(module))


def _standard_os(owner, call, parents, module):
    binding = _binding(module, "os")
    if _global("os", owner, parents):
        return (isinstance(binding, ast.Import) and binding.lineno < owner.lineno
                and any(a.name == "os" and not a.asname for a in binding.names))
    # A local import can establish a binding if it dominates the call and
    # there is no competing assignment, even in a conditional branch.
    aliases = [a for a in ast.walk(owner) if isinstance(a, ast.alias)
               and (a.asname or a.name.split(".")[0]) == "os"]
    if len(aliases) != 1 or aliases[0].name != "os":
        return False
    source = parents[aliases[0]]
    return (isinstance(source, ast.Import) and source in owner.body and source.lineno < call.lineno
            and not any(isinstance(v, ast.Name) and v.id == "os" and not isinstance(v.ctx, ast.Load)
                        or isinstance(v, ast.arg) and v.arg == "os"
                        or isinstance(v, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.ExceptHandler,
                                          ast.MatchAs, ast.MatchStar)) and v.name == "os"
                        or isinstance(v, (ast.Global, ast.Nonlocal)) and "os" in v.names
                        for v in ast.walk(owner)))


def _rejects_escape(stmt, branch, owner, name, blocked):
    """Recognize a checked path return. This is evidence of use, not a sandbox."""
    expr = stmt.value
    if (stmt not in owner.body or not isinstance(expr, ast.Call) or expr.args or expr.keywords
            or not isinstance(expr.func, ast.Attribute) or expr.func.attr != "resolve"):
        return False
    path = expr.func.value
    if not isinstance(path, ast.BinOp) or not isinstance(path.op, ast.Div):
        return False
    root = path.left
    base = _simple(root)
    if isinstance(root, ast.Attribute) and _simple(root.value):
        base = _simple(root.value)
        if _private(root.attr) or _words(root.attr) & blocked:
            return False
    args = owner.args.posonlyargs + owner.args.args + owner.args.kwonlyargs
    if (not base or base == name or _private(base) or _words(base) & blocked
            or not any(arg.arg == base for arg in args)
            or any(isinstance(v, ast.Name) and v.id == base and not isinstance(v.ctx, ast.Load)
                   for v in ast.walk(owner))):
        return False
    tail = owner.body[owner.body.index(stmt) + 1:]
    if (len(tail) != 2 or tail[0] is not branch or not isinstance(tail[1], ast.Return)
            or _simple(tail[1].value) != name or branch.orelse or len(branch.body) != 1
            or not isinstance(branch.body[0], ast.Raise)):
        return False
    test = branch.test
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        call = test.operand
        return (isinstance(call, ast.Call) and not call.keywords and len(call.args) == 1
                and isinstance(call.func, ast.Attribute) and call.func.attr == "is_relative_to"
                and _simple(call.func.value) == name and ast.dump(call.args[0]) == ast.dump(root))
    return (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotEq)
            and isinstance(test.left, ast.Attribute) and test.left.attr == "parent"
            and _simple(test.left.value) == name and ast.dump(test.comparators[0]) == ast.dump(root))


def direct_path_read(call, parents):
    """Only plain text or binary reads supplying the whole assigned or returned value."""
    site = parents[call]
    return (not call.args and isinstance(call.func, ast.Attribute)
            and call.func.attr in {"read_text", "read_bytes"}
            and all(call.func.attr == "read_text" and k.arg == "encoding"
                    and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str)
                    for k in call.keywords)
            and isinstance(site, (ast.Assign, ast.Return)) and site.value is call)


def _effect(call, aliases, owner, parents, module, path_object):
    """Recognize path probes and file opens, requiring unshadowed standard names."""
    if not isinstance(call, ast.Call) or not aliases:
        return False
    fn = call.func
    if path_object and isinstance(fn, ast.Attribute) and fn.attr in {"exists", "is_file", "is_dir"}:
        if _simple(fn.value) in aliases and not call.args and not call.keywords:
            return True
    if (path_object and isinstance(fn, ast.Attribute) and _simple(fn.value) in aliases
            and direct_path_read(call, parents)):
        return True
    if not call.args or _simple(call.args[0]) not in aliases:
        return False
    if (isinstance(fn, ast.Attribute) and fn.attr == "FileHandler"
            and _simple(fn.value) == "logging" and len(call.args) == 1 and not call.keywords
            and _global("logging", owner, parents)):
        binding = _binding(module, "logging")
        return (isinstance(binding, ast.Import) and binding.lineno < owner.lineno
                and any(a.name == "logging" and not a.asname for a in binding.names)
                and not any(isinstance(v, ast.Attribute) and v.attr == fn.attr
                            and not isinstance(v.ctx, ast.Load) for v in ast.walk(module)))
    if _simple(fn) == "open":
        return (not any(isinstance(v, ast.Starred) for v in call.args)
                and not any(not k.arg or k.arg == "opener" for k in call.keywords)
                and plain_builtin("open", owner, parents, module))
    if (isinstance(fn, ast.Attribute) and fn.attr in {"exists", "isfile", "isdir", "getsize"}
            and isinstance(fn.value, ast.Attribute) and fn.value.attr == "path"
            and _simple(fn.value.value) == "os" and len(call.args) == 1 and not call.keywords):
        return _standard_os(owner, call, parents, module)
    return False


def staged_write(after, dest, target, owner, parents):
    """Prove a direct write followed by replacement of the original target."""
    if len(after) < 2 or not isinstance(after[0], ast.With) or len(after[0].items) != 1:
        return False
    item = after[0].items[0]
    call = item.context_expr
    module = owner
    while module in parents:
        module = parents[module]
    if (not _effect(call, {dest}, owner, parents, module, False) or _simple(call.func) != "open"
            or len(call.args) != 2 or not isinstance(call.args[1], ast.Constant)
            or call.args[1].value not in ("w", "wb", "wt")
            or any(k.arg != "encoding" or not isinstance(k.value, ast.Constant) for k in call.keywords)
            or _simple(item.optional_vars) in (None, dest, target, "os")):
        return False
    if any(isinstance(n, ast.Name) and n.id in (dest, target, "os")
           or isinstance(n, (ast.Import, ast.ImportFrom, ast.Return, ast.Raise, ast.Break, ast.Continue))
           for line in after[0].body for n in ast.walk(line)):
        return False
    next_line = after[1].body[0] if isinstance(after[1], ast.Try) else after[1]
    replace = next_line.value if isinstance(next_line, ast.Expr) else None
    return (isinstance(replace, ast.Call) and isinstance(replace.func, ast.Attribute)
            and _simple(replace.func.value) == "os" and replace.func.attr == "replace"
            and not replace.keywords and list(map(_simple, replace.args)) == [dest, target]
            and _standard_os(owner, replace, parents, module))


def trace_file(stmt, owner, parents, blocked, *, path_object=False):
    """Require a definite file consumer. Unsupported transfers cannot prove a use."""
    name = _simple(_target(stmt))
    if not name or not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    module = owner
    while module in parents:
        module = parents[module]
    path_object = path_object or (isinstance(stmt.value, ast.BinOp) and isinstance(stmt.value.op, ast.Div)
                   or isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute)
                   and stmt.value.func.attr == "with_name")
    remaining = 512

    def scan(tree, state):
        nonlocal remaining
        consumed = state.consumed
        if tree is None:
            return state
        for node in ast.walk(tree):
            remaining -= 1
            if remaining < 0:
                raise _Unknown
            if isinstance(node, (ast.Lambda, ast.comprehension, ast.NamedExpr, ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef)):
                raise _Unknown
            if isinstance(node, ast.Name) and node.id in state.may:
                if not isinstance(node.ctx, ast.Load):
                    raise _Unknown
                parent = parents[node]
                if isinstance(parent, ast.Attribute) and parent.attr in {"format", "format_map"}:
                    raise _Unsafe
                while not isinstance(parent, ast.stmt):
                    if (isinstance(parent, ast.Call)
                            and (parent.func is node or _words(_callee(parent)) & blocked)
                            or isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Mod)):
                        raise _Unsafe
                    parent = parents[parent]
            if isinstance(node, ast.Call) and _effect(node, state.must, owner, parents, module, path_object):
                # A short-circuited expression does not prove a use.
                cursor = parents[node]
                while not isinstance(cursor, ast.stmt):
                    if isinstance(cursor, (ast.BoolOp, ast.IfExp)):
                        break
                    cursor = parents[cursor]
                else:
                    consumed = True
        return Facts(state.must, state.may, consumed)

    def visit(block, state, depth=0):
        if depth > 6:
            raise _Unknown
        for line in block:
            if isinstance(line, (ast.For, ast.While, ast.Assign, ast.AnnAssign)) and not any(
                    isinstance(v, (ast.Return, ast.Raise, ast.Yield, ast.Await, ast.Import, ast.ImportFrom))
                    or isinstance(v, ast.Name) and v.id in state.may for v in ast.walk(line)):
                continue
            if isinstance(line, ast.If):
                checked = scan(line.test, state)
                if (path_object and name in state.must and not depth
                        and _rejects_escape(stmt, line, owner, name, blocked)):
                    checked = Facts(checked.must, checked.may, True)
                state = visit(line.body, checked, depth + 1).merge(visit(line.orelse, checked, depth + 1))
            elif isinstance(line, (ast.Assign, ast.AnnAssign)) and _simple(_target(line)):
                state = scan(line.value, state)
                dest = _simple(_target(line))
                src = _simple(line.value)
                must, may = state.must - {dest}, state.may - {dest}
                if src in state.may:
                    if _private(dest) or _words(dest) & blocked:
                        raise _Unsafe
                    may = may | {dest}
                    if src in state.must:
                        must = must | {dest}
                state = Facts(must, may, state.consumed)
            elif isinstance(line, (ast.Assign, ast.AnnAssign)):
                if _simple(line.value) in state.may:
                    raise _Unknown
                scan(line, Facts(frozenset(), state.may))
            elif isinstance(line, ast.Try) and line.body and isinstance(line.body[0], ast.With):
                # Only the first context expression is reached unconditionally.
                checked = scan(line.body[0].items[0].context_expr, state)
                scan(line, Facts(frozenset(), state.may))
                if not checked.consumed:
                    raise _Unknown
                state = Facts(frozenset(), state.may, True)
            elif isinstance(line, (ast.With, ast.Return, ast.Raise)):
                if isinstance(line, ast.With):
                    checked = scan(line.items[0].context_expr, state)
                    scan(line, Facts(frozenset(), state.may))
                    if not checked.consumed:
                        raise _Unknown
                    state = Facts(frozenset(), state.may, True)
                    continue
                if not state.consumed and (depth or parents[line] is not owner):
                    raise _Unknown
                return scan(line, state)
            elif isinstance(line, (ast.Import, ast.ImportFrom)):
                if any(a.name == "*" or (a.asname or a.name.split(".")[0]) in state.may for a in line.names):
                    raise _Unknown
            elif isinstance(line, (ast.Expr, ast.Pass)):
                state = scan(line, state)
            else:
                raise _Unknown
        return state

    initial = frozenset({name})
    state = Facts(initial, initial)
    current = stmt
    try:
        while current is not owner:
            parent = parents[current]
            block = next((v for v in (getattr(parent, "body", None), getattr(parent, "orelse", None))
                          if isinstance(v, list) and current in v), None)
            if isinstance(parent, ast.For) and current is stmt and current in parent.body:
                # A loop may run zero times. Evidence must dominate within this
                # iteration, with no copies or references outside the region.
                region = parent.body[parent.body.index(stmt) + 1:]
                local = {v for line in region for v in ast.walk(line)}
                for ref in ast.walk(owner):
                    if isinstance(ref, (ast.Global, ast.Nonlocal)) and name in ref.names:
                        return None
                    if _simple(ref) != name or ref is _target(stmt):
                        continue
                    if (ref not in local or not isinstance(ref.ctx, ast.Load)
                            or not isinstance(parents[ref], (ast.Call, ast.Attribute))):
                        return None
                return visit(region, state).consumed
            if isinstance(parent, ast.Try) and current in parent.body:
                # The assignment may be bypassed on an exceptional edge. Never
                # borrow evidence after that join or from an exception handler.
                state = visit(parent.body[parent.body.index(current) + 1:], state)
                for branch in [*parent.handlers, *parent.orelse, *parent.finalbody]:
                    scan(branch, Facts(frozenset(), state.may))
                return state.consumed
            if block is None or not isinstance(parent, (ast.If, ast.FunctionDef, ast.AsyncFunctionDef)):
                return None
            state = visit(block[block.index(current) + 1:], state)
            current = parent
        return state.consumed
    except _Unknown:
        return None
    except _Unsafe:
        return False
