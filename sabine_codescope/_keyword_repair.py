"""Static keyword binding repair for direct Python calls. No project execution."""

import ast
import hashlib
import inspect
import io
import symtable
import tokenize
from collections import Counter

from .repair import _check_evidence, _reject


def _module(project, path, evidence):
    row = project.files.get(path)
    if not row or row["size"] > 1_000_000 or project._read_source is None:
        _reject("missing_context")
    try:
        raw = project._read_source(project.root, project.root / path, row["size"])
        if hashlib.sha256(raw).hexdigest() != row["sha256"]:
            _reject("stale_dependency")
        encoding = tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
        if encoding not in ("utf-8", "utf-8-sig"):
            _reject("unsupported")
        text = raw.decode(encoding)
        module = ast.parse(text)
        table = symtable.symtable(text, path, "exec")
    except (OSError, SyntaxError, UnicodeError, RecursionError, OverflowError):
        _reject("missing_context")
    evidence[path] = row["sha256"]
    return raw, module, table


def _binding(module, name, *, allow_stubs=True):
    """Require one unconditional definition or explicit import, with no rebinding."""
    if any(isinstance(n, ast.Global) and name in n.names for n in ast.walk(module)):
        return None
    bindings = []
    pending = list(module.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                bindings.append(node)
            continue
        if isinstance(node, (ast.ImportFrom, ast.Import)):
            for alias in node.names:
                if alias.name == "*":
                    return None
                if (alias.asname or alias.name.split(".")[0]) == name:
                    bindings.append(node)
        if isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load):
            return None
        if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name == name:
            return None
        pending.extend(ast.iter_child_nodes(node))
    if allow_stubs and len(bindings) > 1 and all(isinstance(n, ast.FunctionDef) and n in module.body
                                 for n in bindings):
        # Only trust stub declarations from an unshadowed typing import.
        implementation, *stubs = bindings
        if not implementation.decorator_list and all(_overload(module, n) for n in stubs):
            return implementation
    if len(bindings) == 1 and bindings[0] in module.body:
        return bindings[0]


def _overload(module, stub):
    if len(stub.decorator_list) != 1 or len(stub.body) != 1:
        return False
    body = stub.body[0]
    if not (isinstance(body, ast.Pass) or
            isinstance(body, ast.Expr) and isinstance(body.value, ast.Constant)
            and body.value.value is Ellipsis):
        return False
    decorator = stub.decorator_list[0]
    if not isinstance(decorator, ast.Name) or decorator.id == stub.name:
        return False
    source = _binding(module, decorator.id, allow_stubs=False)
    return (isinstance(source, ast.ImportFrom) and not source.level
            and source.module in ("typing", "typing_extensions") and source.lineno < stub.lineno
            and any(a.name == "overload" and (a.asname or a.name) == decorator.id for a in source.names))


def _signature(fn):
    if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
        return None
    args = fn.args
    if args.kwarg:
        return None
    param = inspect.Parameter
    params = []
    positional = args.posonlyargs + args.args
    for i, arg in enumerate(positional):
        kind = param.POSITIONAL_ONLY if i < len(args.posonlyargs) else param.POSITIONAL_OR_KEYWORD
        default = param.empty if i < len(positional) - len(args.defaults) else None
        params.append(param(arg.arg, kind, default=default))
    if args.vararg:
        params.append(param(args.vararg.arg, param.VAR_POSITIONAL))
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        params.append(param(arg.arg, param.KEYWORD_ONLY,
                            default=param.empty if default is None else None))
    return inspect.Signature(params)


def _near(a, b):
    """One insertion, deletion, substitution or adjacent transposition."""
    if len(a) > len(b):
        a, b = b, a
    if a == b or len(b) - len(a) > 1:
        return False
    i = next((i for i, pair in enumerate(zip(a, b)) if pair[0] != pair[1]), len(a))
    if len(a) != len(b):
        return a[i:] == b[i + 1:]
    return a[i + 1:] == b[i + 1:] or (
        a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def _binds(sig, call, names):
    if None in names or len(set(names)) != len(names) or any(isinstance(a, ast.Starred) for a in call.args):
        return False
    try:
        sig.bind(*call.args, **dict.fromkeys(names))
    except TypeError:
        return False
    return True


def _scope(table, fn):
    return next((child for child in table.get_children()
                 if child.get_lineno() == fn.lineno and child.get_name() == fn.name), None)


def _calls(fn, scope):
    if scope is None:
        return
    pending = list(fn.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Nested decorators run in the enclosing lexical scope.
            pending.extend(node.decorator_list)
            yield from _calls(node, _scope(scope, node))
            continue
        if isinstance(node, (ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Comprehensions may be inlined by Python. Never trust a call
            # through a variable bound inside one, even across nested scopes.
            shadowed = {n.id for n in ast.walk(node)
                        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
            for inner in ast.walk(node):
                if isinstance(inner, ast.Lambda):
                    break
            else:
                for inner in ast.walk(node):
                    if (isinstance(inner, ast.Call) and inner.keywords
                            and isinstance(inner.func, ast.Name) and inner.func.id not in shadowed):
                        yield inner, scope
            continue
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.keywords:
            yield node, scope
        pending.extend(ast.iter_child_nodes(node))


def _global_calls(fn, scope):
    writes = {name for n in ast.walk(fn) if isinstance(n, ast.Global) for name in n.names}
    for call, owner in _calls(fn, scope):
        name = call.func.id
        # A generator can refer to an enclosing local that has no use in the
        # surrounding body. Consult all enclosing lexical scopes conservatively.
        if name in writes:
            continue
        try:
            binding = owner.lookup(name)
        except KeyError:
            if owner is not scope:
                continue
        else:
            if not binding.is_global() or binding.is_assigned() or binding.is_imported():
                continue
        yield call, owner


def _choose(sig, call, kw, peers):
    names = [k.arg for k in call.keywords]
    options = [name for name in sig.parameters if name not in names and
               _binds(sig, call, [name if k is kw else k.arg for k in call.keywords])]
    near = {n for n in options if _near(kw.arg, n)}
    # Learn repeated argument forwarding conventions only from other valid calls.
    counts = Counter()
    if isinstance(kw.value, ast.Name):
        for other in peers:
            if other is call or other.func.id != call.func.id:
                continue
            if _binds(sig, other, [k.arg for k in other.keywords]):
                counts.update(k.arg for k in other.keywords
                              if isinstance(k.value, ast.Name) and k.value.id == kw.value.id)
    learned = {n for n, count in counts.items() if count >= 2 and n in options}
    if learned and near and learned.isdisjoint(near):
        _reject("conflicting_evidence")
    choices = (near & learned) or near or learned
    if len(choices) != 1:
        _reject("ambiguous_keyword")
    name = next(iter(choices))
    return name, counts[name]


def repair_keyword(task, validate, stage):
    project = task.project
    hits = [h for h in project.query_symbols(task.original_symbol)["items"] if h["kind"] != "variable"]
    if len(hits) != 1:
        _reject("ambiguous" if hits else "unknown")
    hit = hits[0]
    path = hit["file"]
    evidence = {}
    raw, module, table = _module(project, path, evidence)
    fn = _binding(module, task.original_symbol)
    if not isinstance(fn, ast.FunctionDef) or fn.lineno != hit["line"]:
        _reject("unsupported")
    scope = _scope(table, fn)
    peers = list(_global_calls(fn, scope))
    if len(peers) > 128:
        _reject("too_large")
    fix = None
    modules = {}
    for call, lexical in peers:
        name = call.func.id
        target = _binding(module, name)
        if isinstance(target, ast.ImportFrom):
            alias = next(a for a in target.names if (a.asname or a.name) == name)
            ref = "." * target.level + (target.module + "." if target.module else "") + alias.name
            owner = project._binding_index[0].get((path, ref, target.lineno))
            if not owner or owner not in project.files:
                continue
            if owner not in modules:
                if len(modules) >= 8:
                    _reject("too_large")
                modules[owner] = _module(project, owner, evidence)[1]
            target = _binding(modules[owner], alias.name)
        sig = _signature(target)
        if sig is None or len(sig.parameters) > 128:
            continue
        unknown = [kw for kw in call.keywords if kw.arg is not None and kw.arg not in sig.parameters]
        if not unknown:
            continue
        if fix or len(unknown) != 1 or any(k.arg is None for k in call.keywords):
            _reject("conflicting_calls")
        kw = unknown[0]
        replacement, support = _choose(sig, call, kw, [c for c, owner in peers if owner is lexical])
        fix = kw, replacement, support
    if not fix:
        _reject("no_supported_mismatch")
    kw, replacement, support = fix
    lines = raw.splitlines(keepends=True)
    pos = sum(map(len, lines[:kw.lineno - 1])) + kw.col_offset
    if kw.lineno == 1 and raw.startswith(b"\xef\xbb\xbf"):
        pos += 3
    end = pos + len(kw.arg.encode())
    if raw[pos:end] != kw.arg.encode():
        _reject("unsupported")
    candidate = raw[:pos] + replacement.encode() + raw[end:]
    kw.arg = replacement
    if ast.dump(module) != ast.dump(ast.parse(candidate)):
        _reject("conflicting_edit")
    def review():
        decision = project._review_function_edit(task.original_symbol, path, candidate)
        if not decision["complete"] or not decision["matches"]:
            _reject(decision["reason"])
        return decision

    decision = review()
    impact = project.analyze_impact(task.original_symbol)
    decision.update(keyword_line=kw.lineno, peer_support=support, dependencies=tuple(evidence),
                    recommended_tests=impact["recommended_tests"],
                    impacted=tuple(impact["direct"] + impact["indirect"]),
                    llm_api_calls=0)
    _check_evidence(project, evidence.items())
    if validate(path, candidate, decision) is not True:
        _reject("failed_checks")
    _check_evidence(project, evidence.items())
    return stage(path, candidate, review())
