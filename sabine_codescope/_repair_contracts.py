"""Bounded evidence for interpolation contracts. No execution of inspected code."""

import ast

from ._component_evidence import _target, _words
from ._diagnostic import _global, _private
from ._keyword_repair import _binding
from ._path_evidence import _callee, _simple
from ._repair_flow import direct_path_read, _effect, _standard_os, plain_builtin


def _formal(call, argument, fn):
    """Map an explicit argument to one required or optional named formal."""
    args = fn.args
    positional = args.posonlyargs + args.args
    if (args.vararg or args.kwarg or len(call.args) > len(positional)
            or any(isinstance(v, ast.Starred) for v in call.args)):
        return None
    supplied = {p.arg: v for p, v in zip(positional, call.args)}
    named = {p.arg for p in args.args + args.kwonlyargs}
    for kw in call.keywords:
        if kw.arg not in named or kw.arg in supplied:
            return None
        supplied[kw.arg] = kw.value
    required = positional[:len(positional) - len(args.defaults)]
    required += [p for p, default in zip(args.kwonlyargs, args.kw_defaults) if default is None]
    if any(p.arg not in supplied for p in required):
        return None
    return next((name for name, value in supplied.items() if value is argument), None)


def archive_member(node, name, stmt, owner, parents, module):
    """Require a percent-escaped component and a complete header-to-writer handoff."""
    kw = parents[node]
    if not isinstance(kw, ast.keyword) or kw.arg != "name" or not isinstance(stmt, ast.Assign):
        return False
    call = parents[kw]
    header = _simple(_target(stmt))
    if (not header or _private(header) or not isinstance(call, ast.Call) or stmt.value is not call
            or call.args or call.keywords != [kw] or not isinstance(call.func, ast.Attribute)
            or call.func.attr != "TarInfo" or _simple(call.func.value) != "tarfile"
            or not _global("tarfile", owner, parents)):
        return False
    binding = _binding(module, "tarfile")
    if (not isinstance(binding, ast.Import) or binding.lineno >= owner.lineno
            or not any(a.name == "tarfile" and not a.asname for a in binding.names)):
        return False
    block = getattr(parents[stmt], "body", ())
    if not isinstance(block, list) or stmt not in block:
        return False
    pos = block.index(stmt)
    if pos + 2 >= len(block):
        return False
    size, emit = block[pos + 1:pos + 3]
    attr = _target(size)
    if (not isinstance(attr, ast.Attribute) or attr.attr != "size" or _simple(attr.value) != header
            or not isinstance(emit, ast.Expr) or not isinstance(emit.value, ast.Call)
            or not isinstance(emit.value.func, ast.Attribute) or emit.value.func.attr != "addfile"
            or not emit.value.args or _simple(emit.value.args[0]) != header):
        return False
    definitions = [n for n in ast.walk(owner) if _simple(n) == name and not isinstance(n.ctx, ast.Load)]
    if (len(definitions) != 1 or any(isinstance(v, (ast.Global, ast.Nonlocal)) and name in v.names
                                    for v in ast.walk(owner))):
        return False
    assignment = parents[definitions[0]]
    if (not isinstance(assignment, ast.Assign) or _target(assignment) is not definitions[0]
            or assignment not in block[:pos] or not isinstance(assignment.value, ast.Call)):
        return False
    source = assignment.value
    helper = _simple(source.func)
    if (not helper or not _global(helper, owner, parents) or len(source.args) != 1
            or not _simple(source.args[0]) or source.keywords):
        return False
    fn = _binding(module, helper, allow_stubs=False)
    if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
        return False
    body = fn.body[1:] if ast.get_docstring(fn, clean=False) is not None else fn.body
    if len(body) != 1 or not isinstance(body[0], ast.Return):
        return False
    quote = body[0].value
    lib = _binding(module, "urllib")
    return (isinstance(lib, ast.Import) and lib.lineno < fn.lineno
            and any(a.name == "urllib.parse" and not a.asname for a in lib.names)
            and _global("urllib", fn, parents)
            and isinstance(quote, ast.Call) and isinstance(quote.func, ast.Attribute)
            and quote.func.attr == "quote" and isinstance(quote.func.value, ast.Attribute)
            and quote.func.value.attr == "parse" and _simple(quote.func.value.value) == "urllib"
            and len(quote.args) == 1 and _simple(quote.args[0]) is not None
            and _simple(quote.args[0]) == _formal(source, source.args[0], fn)
            and len(quote.keywords) == 1 and quote.keywords[0].arg == "safe"
            and isinstance(quote.keywords[0].value, ast.Constant) and quote.keywords[0].value.value == "")


def keyed_path(node, name, stmt, owner, parents, module, blocked, join):
    """Infer a keyed output when every loop index feeds the same local path builder."""
    target = _target(stmt)
    if (not isinstance(stmt, ast.Assign) or stmt.value is not node or not isinstance(target, ast.Subscript)
            or not isinstance(target.slice, ast.Tuple) or not 1 <= len(target.slice.elts) <= 4):
        return False
    dest = _simple(target.value)
    keys = [_simple(v) for v in target.slice.elts]
    if (not dest or not all(keys) or len(set(keys + [dest, name])) != len(keys) + 2
            or any(_private(v) or _words(v) & blocked for v in keys + [dest])):
        return False
    scope = parents[stmt]
    if not isinstance(scope, ast.For) or len(scope.body) != 2 or scope.body[-1] is not stmt:
        return False
    definition = scope.body[0]
    if not isinstance(definition, ast.Assign) or _simple(_target(definition)) != name:
        return False
    for index, key in enumerate(reversed(keys)):
        if (not isinstance(scope, ast.For) or scope.orelse or _simple(scope.target) != key
                or not _simple(scope.iter) or index and len(scope.body) != 1):
            return False
        top = scope
        scope = parents[scope]
    if scope is not owner or top not in owner.body or owner.body[-2:-1] != [top]:
        return False
    earlier = owner.body[:-2]
    if (not earlier or not isinstance(earlier[-1], ast.Assign) or _simple(_target(earlier[-1])) != dest
            or not isinstance(earlier[-1].value, ast.Dict) or earlier[-1].value.keys
            or not isinstance(owner.body[-1], ast.Return) or _simple(owner.body[-1].value) != dest
            or any(isinstance(v, (ast.Global, ast.Nonlocal)) for v in ast.walk(owner))):
        return False
    call = definition.value
    if not isinstance(call, ast.Call) or not _simple(call.func):
        return False
    builder = call.func.id
    if _private(builder) or _words(builder) & blocked or not _global(builder, owner, parents):
        return False
    fn = _binding(module, builder, allow_stubs=False)
    if (not isinstance(fn, ast.FunctionDef) or fn is owner or fn.decorator_list
            or fn.end_lineno - fn.lineno > 80 or not isinstance(fn.body[-1], ast.Return)):
        return False
    output = fn.body[-1].value
    if (not isinstance(output, ast.Call) or not join(output, fn, parents) or output.keywords
            or not output.args or not all(isinstance(arg, ast.Name) for arg in output.args)):
        return False
    inputs = [*call.args, *(k.value for k in call.keywords)]
    if (not all(isinstance(arg, ast.Name) for arg in inputs)
            or not set(keys) <= {arg.id for arg in inputs}):
        return False
    formals = {_formal(call, arg, fn) for arg in inputs if arg.id in keys}
    if None in formals or len(formals) != len(keys):
        return False
    # Backward dependency closure from the returned path. An unused
    # argument is not evidence that the file varies with that index.
    deps = {arg.id for arg in output.args}
    for part in reversed(fn.body[:-1]):
        if isinstance(part, ast.Expr) and isinstance(part.value, ast.Constant):
            continue
        if not isinstance(part, (ast.Assign, ast.If)):
            return False
        for line in ast.walk(part):
            if (isinstance(line, (ast.Return, ast.NamedExpr, ast.Global, ast.Nonlocal, ast.Lambda,
                                  ast.For, ast.While, ast.Try, ast.FunctionDef, ast.ClassDef))
                    or isinstance(line, ast.Call) and _words(_callee(line)) & blocked):
                return False
            if isinstance(line, ast.Assign) and _simple(_target(line)) in deps:
                if line is part:
                    deps.discard(_simple(_target(line)))
                deps.update(v.id for v in ast.walk(line.value) if isinstance(v, ast.Name))
    return formals <= deps


def forwarded_file(node, owner, parents, module, blocked):
    """Prove one direct module-local handoff to a standard file operation."""
    call = parents[node]
    if isinstance(call, ast.keyword):
        call = parents[call]
    if not isinstance(call, ast.Call) or not isinstance(parents[call], (ast.Expr, ast.Return)):
        return False
    name = _simple(call.func)
    if not name or _private(name) or _words(name) & blocked or not _global(name, owner, parents):
        return False
    fn = _binding(module, name, allow_stubs=False)
    if (not isinstance(fn, ast.FunctionDef) or fn is owner or fn.decorator_list
            or fn.end_lineno - fn.lineno > 200):
        return False
    formal = _formal(call, node, fn)
    if not formal or _private(formal) or _words(formal) & blocked:
        return False
    body = fn.body[1:] if ast.get_docstring(fn, clean=False) is not None else fn.body
    if not body:
        return False
    first = body[0]
    if isinstance(first, ast.With):
        use = first.items[0].context_expr
    elif isinstance(first, ast.Return):
        use = first.value
    else:
        return False
    if (not _effect(use, {formal}, fn, parents, module, False) or len(use.args) > 7
            or any(kw.arg == "file" for kw in use.keywords)):
        return False
    # Permit terminal display only through the unshadowed builtin. A
    # formatted message assigned elsewhere could escape to another consumer.
    def display(ref):
        field = parents[ref]
        message = parents.get(field)
        sink = parents.get(message)
        return (isinstance(field, ast.FormattedValue) and field.format_spec is None
                and field.conversion == -1 and isinstance(message, ast.JoinedStr)
                and isinstance(sink, ast.Call) and sink.args == [message] and not sink.keywords
                and _simple(sink.func) == "print" and isinstance(parents[sink], ast.Expr)
                and parents[sink] in body and plain_builtin("print", fn, parents, module))

    # Do not follow recursion, aliases,
    # generators, dynamic rebinding, or a later deferred formatter.
    for index, n in enumerate(ast.walk(fn)):
        if (index >= 1024 or isinstance(n, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal))
                or isinstance(n, ast.Name) and n.id == formal and n is not use.args[0] and not display(n)
                or isinstance(n, ast.Call) and (_words(_callee(n)) & blocked
                                                or _simple(n.func) == name)):
            return False
    return True


def instance_file(node, name, stmt, owner, parents, module, blocked, constructor):
    """Trace one constructor path into explicit file operations on the same instance."""
    cls = parents.get(owner)
    if (not isinstance(cls, ast.ClassDef) or owner.name != "__init__" or owner.decorator_list
            or stmt not in owner.body or not isinstance(stmt, (ast.Assign, ast.AnnAssign))):
        return False
    target = _target(stmt)
    args = owner.args.posonlyargs + owner.args.args
    if (not args or not isinstance(target, ast.Attribute) or _simple(target.value) != args[0].arg
            or _private(target.attr) or _words(target.attr) & blocked or name == args[0].arg):
        return False
    receiver = args[0].arg
    value = stmt.value
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div) and value.right is node:
        root = value.left
        if isinstance(root, ast.Attribute) and _simple(root.value) == receiver and root.attr != target.attr:
            base = root.attr
        else:
            base = _simple(root)
        if not base or base in (name, receiver) or _private(base) or _words(base) & blocked:
            return False
    elif not (constructor(value) and value.args == [node]):
        return False

    reached = False
    for count, ref in enumerate(ast.walk(cls)):
        if count >= 4096:
            return False
        if (isinstance(ref, ast.Name) and ref.id == receiver and not isinstance(ref.ctx, ast.Load)
                or isinstance(ref, ast.Call) and _callee(ref) in {"setattr", "delattr", "getattr"}
                or isinstance(ref, (ast.FunctionDef, ast.AsyncFunctionDef)) and ref.name == target.attr):
            return False
        if not isinstance(ref, ast.Attribute) or ref.attr != target.attr or ref is target:
            continue
        if _simple(ref.value) != receiver or not isinstance(ref.ctx, ast.Load):
            return False
        fn = parents[ref]
        while fn in parents and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            fn = parents[fn]
        if (parents.get(fn) is not cls or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                or fn.decorator_list or _private(fn.name) or _words(fn.name) & blocked):
            return False
        params = fn.args.posonlyargs + fn.args.args
        if not params or params[0].arg != receiver or fn is owner and ref.lineno <= stmt.lineno:
            return False
        use = parents[ref]
        if isinstance(use, ast.Attribute) and use.attr == "open":
            call = parents[use]
            if not isinstance(call, ast.Call) or call.func is not use:
                return False
            args = call.args
        elif (isinstance(use, ast.Call) and _simple(use.func) == "open" and use.args[:1] == [ref]
              and plain_builtin("open", fn, parents, module)):
            call, args = use, use.args[1:]
        else:
            return False
        site = parents[call]
        if (not isinstance(site, ast.withitem) or site.context_expr is not call
                or len(args) > 1 or args and (not isinstance(args[0], ast.Constant)
                                              or args[0].value not in ("r", "rb", "rt", "a", "ab", "w", "wb"))
                or any(k.arg != "encoding" or not isinstance(k.value, ast.Constant)
                       or not isinstance(k.value.value, str) for k in call.keywords)):
            return False
        reached = True
    return reached


def path_operation(node, owner, parents, module, blocked):
    """Recognize operations on the final component of a path expression."""
    parent = parents[node]
    if isinstance(parent, ast.Call) and parent.args == [node] and not parent.keywords:
        fn = parent.func
        if (isinstance(fn, ast.Attribute) and fn.attr in {"basename", "splitext", "abspath"}
                and isinstance(fn.value, ast.Attribute) and fn.value.attr == "path"
                and _simple(fn.value.value) == "os" and _standard_os(owner, parent, parents, module)):
            outer = parents[parent]
            return isinstance(outer, (ast.Assign, ast.Return)) and outer.value is parent
    if not isinstance(parent, ast.BinOp) or not isinstance(parent.op, ast.Div) or parent.right is not node:
        return False
    base = parent.left
    while isinstance(base, ast.BinOp) and isinstance(base.op, ast.Div):
        base = base.left
    if (not isinstance(base, (ast.Name, ast.Attribute))
            or any(isinstance(v, (ast.Call, ast.NamedExpr)) for v in ast.walk(parent.left))):
        return False
    value = parents[parent]
    capture = None
    if isinstance(value, ast.NamedExpr):
        capture = _simple(value.target)
        if not capture or _private(capture) or _words(capture) & blocked:
            return False
        value = parents[value]
    if not isinstance(value, ast.Attribute):
        return False
    op = parents[value]
    if not isinstance(op, ast.Call) or op.func is not value or op.args:
        return False
    if not capture and direct_path_read(op, parents):
        return True
    if value.attr not in {"exists", "is_file", "is_dir"} or op.keywords:
        return False
    test = parents[op]
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test = parents[test]
    if isinstance(test, ast.BoolOp) and op in ast.walk(test.values[0]):
        test = parents[test]
    if not isinstance(test, ast.If):
        return False
    if not capture:
        return True
    # Require another operation on the same captured path within the condition.
    if any(isinstance(v, ast.Name) and v.id == capture and not isinstance(v.ctx, ast.Load)
           and v is not parents[parent].target for v in ast.walk(test.test)):
        return False
    for n in ast.walk(test.test):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and _simple(n.func.value) == capture and n.func.attr in {"stat", "is_file", "is_dir"}
                and not n.args and not n.keywords):
            return True
    return False


def collection_probe(call, stmt, owner, parents, module, blocked):
    """Prove a joined path is tested in an ordered search for existing files."""
    sequence = parents[call]
    dest = _simple(_target(stmt))
    if (not dest or _private(dest) or _words(dest) & blocked
            or not isinstance(sequence, ast.List) or sequence.elts != [call]
            or stmt.value is not sequence or stmt not in owner.body):
        return False

    def append(line):
        op = line.value if isinstance(line, ast.Expr) else None
        if (not isinstance(op, ast.Call) or not isinstance(op.func, ast.Attribute)
                or _simple(op.func.value) != dest or op.func.attr != "append"
                or op.keywords or len(op.args) != 1):
            return False
        path = op.args[0]
        return (isinstance(path, ast.Call) and ast.dump(path.func) == ast.dump(call.func)
                and len(path.args) == 2 and not path.keywords
                and all(isinstance(v, (ast.Name, ast.Load, ast.Attribute, ast.Constant,
                                       ast.JoinedStr, ast.FormattedValue)) for v in ast.walk(path) if v is not path)
                and not any(_simple(v) == dest for v in ast.walk(path)))

    for line in owner.body[owner.body.index(stmt) + 1:][:8]:
        if isinstance(line, ast.For):
            break
        if isinstance(line, ast.If):
            if (not all(append(v) for v in line.body + line.orelse)
                    or any(_simple(v) == dest or isinstance(v, (ast.NamedExpr, ast.Call))
                           for v in ast.walk(line.test))):
                return False
        elif not append(line):
            return False
    else:
        return False
    item = _simple(line.target)
    if (not item or item == dest or _private(item) or _words(item) & blocked
            or _simple(line.iter) != dest or line.orelse or len(line.body) != 1
            or not isinstance(line.body[0], ast.If)):
        return False
    guard = line.body[0]
    probe = guard.test
    if (isinstance(probe, ast.BoolOp) and isinstance(probe.op, ast.And)
            and len(probe.values) == 2 and _simple(probe.values[0]) == item):
        probe = probe.values[1]
    return (not guard.orelse and len(guard.body) == 1 and isinstance(guard.body[0], ast.Return)
            and _simple(guard.body[0].value) == item and isinstance(probe, ast.Call)
            and isinstance(probe.func, ast.Attribute) and probe.func.attr in {"exists", "isfile", "isdir"}
            and _effect(probe, {item}, owner, parents, module, False)
            and not any(_simple(v) in {dest, item}
                        for later in owner.body[owner.body.index(line) + 1:] for v in ast.walk(later)))


def indexed_path(node, name, stmt, owner, parents, bound, blocked):
    """A path map may use the key as a directory and an outer field as its leaf."""
    path = parents[node]
    if not isinstance(path, ast.BinOp) or path.right is not node or not isinstance(path.op, ast.Div):
        return False
    comp = parents[path]
    if (not isinstance(comp, ast.DictComp) or comp.value is not path or len(comp.generators) != 1
            or not isinstance(stmt, ast.Return) or stmt.value is not comp
            or not _words(owner.name) & {"path", "paths", "file", "files", "filenames"}):
        return False
    gen = comp.generators[0]
    key, source = _simple(gen.target), _simple(gen.iter)
    if (not key or not source or key == name or _simple(comp.key) != key or gen.ifs or gen.is_async
            or source not in bound(comp, parents) or _private(source) or _private(key)
            or (_words(key) | _words(source)) & blocked):
        return False
    cursor = path.left
    indexed = False
    while isinstance(cursor, ast.BinOp) and isinstance(cursor.op, ast.Div):
        segment = cursor.right
        if isinstance(segment, ast.JoinedStr):
            refs = [part for part in segment.values if isinstance(part, ast.FormattedValue)]
            if not refs or any(_simple(r.value) != key or r.format_spec or r.conversion != -1 for r in refs):
                return False
            indexed = True
        elif not (isinstance(segment, ast.Constant) and isinstance(segment.value, str)
                  and segment.value.isidentifier()):
            return False
        cursor = cursor.left
    root = _simple(cursor)
    return bool(indexed and root and root not in {key, name} and root in bound(comp, parents)
                and not _private(root) and not _words(root) & blocked
                and _words(root) & {"dir", "directory", "root", "path"})


def _literal_source(expr, site, parents):
    """Resolve a direct expression or a uniquely bound module constant."""
    if isinstance(expr, ast.Name):
        module = site
        while module in parents:
            module = parents[module]
        key = expr.id
        if not key.isupper() or not isinstance(module, ast.Module):
            return None
        # Reject shadowing, rebinding, deletion and competing imports even in
        # nested scopes. A false negative is safer than a guessed constant.
        stores = []
        for v in ast.walk(module):
            if isinstance(v, ast.Name) and v.id == key and not isinstance(v.ctx, ast.Load):
                stores.append(v)
            if (isinstance(v, ast.arg) and v.arg == key
                    or isinstance(v, ast.alias) and (v.name == "*" or (v.asname or v.name.split(".")[0]) == key)
                    or isinstance(v, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef,
                                      ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and v.name == key
                    or isinstance(v, ast.MatchMapping) and v.rest == key
                    or isinstance(v, (ast.Global, ast.Nonlocal)) and key in v.names):
                return None
        if len(stores) != 1:
            return None
        assignment = parents[stores[0]]
        if (not isinstance(assignment, ast.Assign) or assignment.targets != stores
                or assignment not in module.body or assignment.lineno >= site.lineno):
            return None
        expr = assignment.value
    return expr


def archive_loop(node, name, suffix, stmt, owner, parents, module):
    """Prove that a finite loop would otherwise reuse a ZIP member name."""
    call = parents[node]
    if (not isinstance(stmt, ast.With) or len(stmt.items) != 1
            or stmt.items[0].context_expr is not call or not isinstance(call, ast.Call)
            or not isinstance(call.func, ast.Attribute) or call.func.attr != "open"
            or len(call.args) != 2 or call.args[0] is not node
            or not isinstance(call.args[1], ast.Constant) or call.args[1].value != "w"
            or any(k.arg != "force_zip64" or not isinstance(k.value, ast.Constant)
                   or type(k.value.value) is not bool for k in call.keywords)):
        return False
    loop = parents[stmt]
    if not isinstance(loop, ast.For) or loop.body[-1] is not stmt or loop.orelse:
        return False
    scope = parents[loop]
    archive = _simple(call.func.value)
    if (not archive or archive == name or _private(archive)
            or not isinstance(scope, ast.With) or len(scope.items) != 1 or scope.body != [loop]
            or _simple(scope.items[0].optional_vars) != archive):
        return False
    make = scope.items[0].context_expr
    if (not isinstance(make, ast.Call) or not isinstance(make.func, ast.Attribute)
            or make.func.attr != "ZipFile" or len(make.args) < 2
            or not isinstance(make.args[1], ast.Constant) or make.args[1].value != "w"):
        return False
    root = _simple(make.func.value)
    if not root or not _global(root, owner, parents):
        return False
    binding = _binding(module, root)
    if (not isinstance(binding, ast.Import) or binding.lineno >= owner.lineno
            or not any(a.name == "zipfile" and (a.asname or a.name) == root for a in binding.names)):
        return False
    values = _literal_source(loop.iter, loop, parents)
    if not isinstance(values, ast.Tuple) or not 2 <= len(values.elts) <= 64:
        return False
    labels = values.elts
    if isinstance(loop.target, ast.Tuple):
        slots = [_simple(v) for v in loop.target.elts]
        if (not all(slots) or archive in slots or len(set(slots)) != len(slots) or name not in slots
                or not all(isinstance(row, ast.Tuple) and len(row.elts) == len(slots)
                           and all(isinstance(v, (ast.Name, ast.Constant)) for v in row.elts)
                           for row in labels)):
            return False
        labels = [row.elts[slots.index(name)] for row in labels]
    elif _simple(loop.target) != name:
        return False
    for guard in loop.body[:-1]:
        if (not isinstance(guard, ast.If) or guard.orelse or len(guard.body) != 1
                or not isinstance(guard.body[0], ast.Continue)
                or any(isinstance(v, (ast.NamedExpr, ast.Call)) for v in ast.walk(guard.test))):
            return False
    if not all(isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value.isascii()
               and v.value.isidentifier() and len(v.value) <= 64 for v in labels):
        return False
    # Substitution must produce one distinct flat name per possible iteration.
    return len({(v.value + "." + suffix).casefold() for v in labels}) == len(labels)


def contained_path(expr, stmt, owner):
    """A resolved path must pass a same-root containment check before return."""
    if (not isinstance(stmt, ast.Assign) or stmt.value is not expr or not isinstance(expr, ast.Call)
            or not isinstance(expr.func, ast.Attribute) or expr.func.attr != "resolve"
            or expr.args or expr.keywords or stmt not in owner.body):
        return False
    root = _simple(expr.func.value.left) if isinstance(expr.func.value, ast.BinOp) else None
    dest = _simple(_target(stmt))
    if not root or root == dest or _private(root) or not dest:
        return False
    tail = owner.body[owner.body.index(stmt) + 1:]
    if (len(tail) != 2 or not isinstance(tail[0], ast.Try) or not isinstance(tail[1], ast.Return)
            or _simple(tail[1].value) != dest):
        return False
    guard = tail[0]
    if (guard.orelse or guard.finalbody or len(guard.handlers) != 1 or len(guard.body) != 1
            or not isinstance(guard.body[0], ast.Expr)):
        return False
    handler = guard.handlers[0]
    if (_simple(handler.type) != "ValueError" or len(handler.body) != 1
            or not isinstance(handler.body[0], ast.Raise)):
        return False
    check = guard.body[0].value
    if (not isinstance(check, ast.Call) or not isinstance(check.func, ast.Attribute)
            or check.func.attr != "relative_to" or _simple(check.func.value) != dest
            or len(check.args) != 1 or check.keywords):
        return False
    base = check.args[0]
    return (isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute)
            and base.func.attr == "resolve" and _simple(base.func.value) == root
            and not base.args and not base.keywords)


def _suffix_member(expr, suffix, site, parents):
    expr = _literal_source(expr, site, parents)
    items = expr.elts if isinstance(expr, ast.Tuple) else [expr]
    return (0 < len(items) <= 64
            and all(isinstance(x, ast.Constant) and isinstance(x.value, str)
                    and x.value.startswith(".") and x.value[1:].isalnum() for x in items)
            and any(x.value == "." + suffix for x in items))


def inverse_suffix(node, name, suffix, stmt, owner, parents):
    """Match an append against the inverse, checked slice in a sibling branch."""
    if (not isinstance(stmt, ast.Assign) or stmt.value is not node
            or _simple(_target(stmt)) != name or not _words(owner.name) & {"file", "filename", "path"}):
        return False
    branch = parents[stmt]
    outer = parents.get(branch)
    if (not isinstance(branch, ast.If) or branch.body != [stmt] or branch.orelse
            or not isinstance(outer, ast.If) or outer.orelse != [branch] or len(outer.body) != 1
            or not isinstance(outer.test, ast.BoolOp) or not isinstance(outer.test.op, ast.And)
            or len(outer.test.values) != 2):
        return False
    mode, probe = outer.test.values
    cut = outer.body[0]
    if (not all(isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], ast.Eq) and isinstance(test.comparators[0], ast.Constant)
                and isinstance(test.comparators[0].value, str) for test in (mode, branch.test, probe))
            or ast.dump(mode.left) != ast.dump(branch.test.left)
            or any(not isinstance(v, (ast.Name, ast.Attribute, ast.Load)) for v in ast.walk(mode.left))
            or mode.comparators[0].value == branch.test.comparators[0].value
            or probe.comparators[0].value != "." + suffix
            or not isinstance(cut, ast.Assign) or _simple(_target(cut)) != name):
        return False
    tail = probe.left
    if (isinstance(tail, ast.Call) and isinstance(tail.func, ast.Attribute)
            and tail.func.attr == "lower" and not tail.args and not tail.keywords
            and suffix.islower()):
        tail = tail.func.value
    width = ast.UnaryOp(op=ast.USub(), operand=ast.Constant(value=len(suffix) + 1))
    return (all(isinstance(v, ast.Subscript) and _simple(v.value) == name for v in (tail, cut.value))
            and ast.dump(tail.slice) == ast.dump(ast.Slice(lower=width, upper=None, step=None))
            and ast.dump(cut.value.slice) == ast.dump(ast.Slice(lower=None, upper=width, step=None)))


def padded_alternative(node, name, suffix, stmt, parents, blocked):
    """Match the zero branch of a fixed-width decimal rendering."""
    if (not suffix.isdigit() or suffix.strip("0") or len(suffix) > 12
            or not isinstance(stmt, ast.Assign) or stmt.value is not node):
        return False
    dest = _simple(_target(stmt))
    branch = parents[stmt]
    if (not dest or _private(dest) or _words(dest) & blocked
            or not isinstance(branch, ast.If) or branch.orelse != [stmt]
            or len(branch.body) != 1 or not isinstance(branch.body[0], ast.Assign)
            or _simple(_target(branch.body[0])) != dest):
        return False
    guard = _simple(branch.test)
    peer = branch.body[0].value
    if (not guard or guard == name or _private(guard) or _words(guard) & blocked
            or not isinstance(peer, ast.JoinedStr) or len(peer.values) != 3):
        return False
    base, dot, fraction = peer.values
    if not (isinstance(base, ast.FormattedValue) and _simple(base.value) == name
            and base.conversion == -1 and base.format_spec is None
            and isinstance(dot, ast.Constant) and dot.value == "."
            and isinstance(fraction, ast.FormattedValue) and fraction.conversion == -1
            and _simple(fraction.value) == guard and isinstance(fraction.format_spec, ast.JoinedStr)):
        return False
    spec = fraction.format_spec.values
    return (len(spec) == 1 and isinstance(spec[0], ast.Constant)
            and spec[0].value == f"0{len(suffix)}d")


def quantified_path(node, name, stmt, parents, bound, blocked):
    """Prove a local field inside a direct all/any path predicate only."""
    join = parents[node]
    if (not isinstance(join, ast.Call) or join.args != [node] or join.keywords
            or not isinstance(join.func, ast.Attribute) or join.func.attr != "joinpath"):
        return False
    root = _simple(join.func.value)
    attr = parents[join]
    probe = parents.get(attr)
    comp = parents.get(probe)
    if (not root or root == name or not isinstance(attr, ast.Attribute)
            or attr.attr not in {"is_file", "is_dir", "exists"}
            or not isinstance(probe, ast.Call) or probe.func is not attr or probe.args or probe.keywords
            or not isinstance(comp, (ast.ListComp, ast.GeneratorExp))
            or comp.elt is not probe or len(comp.generators) != 1):
        return False
    gen = comp.generators[0]
    source = _simple(gen.iter)
    quantifier = parents[comp]
    if (not source or gen.is_async or gen.ifs or _simple(gen.target) != name
            or source in {name, root} or _private(source) or _private(root)
            or (_words(source) | _words(root)) & blocked
            or not {root, source} <= bound(comp, parents)
            or not isinstance(quantifier, ast.Call) or quantifier.args != [comp] or quantifier.keywords
            or _simple(quantifier.func) not in {"all", "any"}):
        return False
    guard = parents[quantifier]
    if isinstance(guard, ast.UnaryOp) and isinstance(guard.op, ast.Not):
        guard = parents[guard]
    if not isinstance(guard, ast.If) or guard is not stmt:
        return False
    owner = guard
    while owner in parents and not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        owner = parents[owner]
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    module = owner
    while module in parents:
        module = parents[module]
    return plain_builtin(quantifier.func.id, owner, parents, module)


def optional_component(node, name, suffix, owner, parents, blocked):
    """A guarded filename component may disappear, leaving its base and extension."""
    ret = parents[node]
    branch = parents[ret]
    if (not isinstance(ret, ast.Return) or not isinstance(branch, ast.If)
            or branch.orelse != [ret] or len(branch.body) != 1
            or not isinstance(branch.body[0], ast.Return)
            or not _words(owner.name) & {"file", "filename", "basename", "path"}):
        return False
    extra = _simple(branch.test)
    peer = branch.body[0].value
    if (not extra or extra == name or _private(extra) or _words(extra) & blocked
            or not isinstance(peer, ast.JoinedStr) or len(peer.values) != 4):
        return False
    base, separator, field, ending = peer.values
    return (all(isinstance(part, ast.FormattedValue) and part.conversion == -1
                and part.format_spec is None for part in (base, field))
            and _simple(base.value) == name and _simple(field.value) == extra
            and isinstance(separator, ast.Constant) and separator.value in {"-", "_", "."}
            and isinstance(ending, ast.Constant) and ending.value == "." + suffix)


def suffix_decision(node, name, suffix, stmt, parents, bound, blocked):
    """Prove that exactly the missing-suffix branch changes the same input."""
    parent = parents[node]
    local = False
    if isinstance(parent, ast.IfExp):
        check = parent.test
        choices = parent.body, parent.orelse
        container = parents[parent]
        if isinstance(container, ast.ListComp) and container.elt is parent:
            if len(container.generators) != 1 or container is not getattr(stmt, "value", None):
                return False
            gen = container.generators[0]
            source = _simple(gen.iter)
            if (gen.is_async or gen.ifs or _simple(gen.target) != name or not source
                    or source not in bound(container, parents) or _private(source)
                    or _words(source) & blocked):
                return False
            local = True
        elif getattr(stmt, "value", None) is not parent:
            return False
    elif isinstance(parent, ast.Assign) and parent.value is node:
        branch = parents[parent]
        if not isinstance(branch, ast.If) or len(branch.body) != 1 or len(branch.orelse) > 1:
            return False
        if not branch.orelse:
            # Falling through preserves the incoming value only on self-update.
            if len(parent.targets) != 1 or _simple(parent.targets[0]) != name:
                return False
            choices = node, parent.targets[0]
        else:
            arms = branch.body[0], branch.orelse[0]
            if any(not isinstance(arm, ast.Assign) or len(arm.targets) != 1 for arm in arms):
                return False
            if ast.dump(arms[0].targets[0]) != ast.dump(arms[1].targets[0]):
                return False
            choices = arms[0].value, arms[1].value
        check = branch.test
    else:
        return False
    if not local and name not in bound(node, parents):
        return False
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target = stmt.targets[0]
        dest = _simple(target)
        if isinstance(target, ast.Attribute) and _simple(target.value) == "self":
            dest = target.attr
        if not dest or _private(dest) or _words(dest) & blocked:
            return False
    elif not isinstance(stmt, ast.Return):
        return False
    negative = isinstance(check, ast.UnaryOp) and isinstance(check.op, ast.Not)
    if negative:
        check = check.operand
    missing, present = choices if negative else reversed(choices)
    return (missing is node and _simple(present) == name and isinstance(check, ast.Call)
            and isinstance(check.func, ast.Attribute) and check.func.attr == "endswith"
            and _simple(check.func.value) == name and not check.keywords and len(check.args) == 1
            and _suffix_member(check.args[0], suffix, stmt, parents))


def sibling_transform(node, name, suffix, stmt, parents, blocked, special):
    """Match alternative refinements of the same input at a control-flow join."""
    dest = _simple(_target(stmt))
    if (not isinstance(stmt, ast.Assign) or stmt.value is not node or not dest
            or _private(dest) or _words(dest) & blocked):
        return False
    branch = parents[stmt]
    if not isinstance(branch, ast.If):
        return False
    if branch.body == [stmt]:
        other = branch.orelse
    elif branch.orelse == [stmt]:
        other = branch.body
    else:
        return False
    if len(other) == 1 and isinstance(other[0], ast.If) and not other[0].orelse:
        other = other[0].body
    if len(other) != 1 or not isinstance(other[0], ast.Assign) or _simple(_target(other[0])) != dest:
        return False
    if any(isinstance(v, ast.NamedExpr) or isinstance(v, ast.Call) and _words(_callee(v)) & blocked
           for v in ast.walk(branch)):
        return False
    value = other[0].value
    if not isinstance(value, ast.JoinedStr) or len(value.values) != 2:
        return False
    field, ending = value.values
    if (not isinstance(field, ast.FormattedValue) or field.conversion != -1 or field.format_spec
            or _simple(field.value) != name or not isinstance(ending, ast.Constant)
            or not ending.value.startswith(".")):
        return False
    peer = ending.value[1:]
    return (peer.isascii() and peer.isalnum() and len(peer) <= 32 and peer != suffix
            and not _private(peer) and peer.lower() not in special and not _words(peer) & blocked)


def paired_output(node, name, stmt, owner, parents, module, blocked):
    """Check that the map key selects the destination and its value is the payload."""
    path = parents[node]
    if (not isinstance(path, ast.BinOp) or not isinstance(path.op, ast.Div)
            or path.right is not node or not _simple(path.left) or not isinstance(stmt, ast.Expr)):
        return False
    loop = parents[stmt]
    if (not isinstance(loop, ast.For) or loop.body != [stmt] or loop.orelse
            or not isinstance(loop.target, ast.Tuple) or len(loop.target.elts) != 2
            or _simple(loop.target.elts[0]) != name):
        return False
    iterator = loop.iter
    if (not isinstance(iterator, ast.Call) or iterator.args or iterator.keywords
            or not isinstance(iterator.func, ast.Attribute) or iterator.func.attr != "items"):
        return False
    payload, source, root = _simple(loop.target.elts[1]), _simple(iterator.func.value), path.left.id
    if (not payload or not source or len({payload, source, name, root}) != 4
            or any(_private(v) or _words(v) & blocked for v in (payload, source, root))):
        return False
    call = stmt.value
    if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
            or call.func.value is not path or call.func.attr not in {"write_bytes", "write_text"}
            or len(call.args) != 1 or _simple(call.args[0]) != payload
            or any(call.func.attr != "write_text" or k.arg != "encoding"
                   or not isinstance(k.value, ast.Constant) or not isinstance(k.value.value, str)
                   for k in call.keywords)):
        return False
    from ._diagnostic import _reviewed_bound
    if source not in _reviewed_bound(loop, parents):
        return False
    args = owner.args.posonlyargs + owner.args.args + owner.args.kwonlyargs
    annotated = next((p.annotation for p in args if p.arg == root), None)
    if _simple(annotated) != "Path" or not _global("Path", owner, parents):
        return False
    binding = _binding(module, "Path")
    return (isinstance(binding, ast.ImportFrom) and binding.module == "pathlib" and not binding.level
            and binding.lineno < owner.lineno and any(a.name == "Path" and not a.asname for a in binding.names)
            and not any(_simple(v) == root and not isinstance(v.ctx, ast.Load) for v in ast.walk(owner)))
