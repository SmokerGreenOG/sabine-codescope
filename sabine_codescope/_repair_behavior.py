"""Bounded differential checks on local mapping projections. Never run source code."""

import ast

from ._component_evidence import _target, _words
from ._diagnostic import _private
from ._path_evidence import _callee, _simple


def _projection(expr):
    """Decode only a bare field followed by a fixed, nonempty tag."""
    if not isinstance(expr, ast.JoinedStr) or len(expr.values) != 2:
        return None
    field, tail = expr.values
    if (not isinstance(field, ast.FormattedValue) or not _simple(field.value)
            or field.conversion != -1 or field.format_spec is not None
            or not isinstance(tail, ast.Constant) or not isinstance(tail.value, str)
            or not 2 <= len(tail.value) <= 33 or tail.value[0] not in "._-"
            or not tail.value[1:].isascii() or not tail.value[1:].isalnum()):
        return None
    return field.value.id, tail.value


def _render(expr, values):
    """Interpret the supported string subset over synthetic inputs only."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return values.get(expr.id)
    if isinstance(expr, ast.FormattedValue) and expr.conversion == -1 and expr.format_spec is None:
        return _render(expr.value, values)
    if isinstance(expr, ast.JoinedStr):
        parts = [_render(v, values) for v in expr.values]
        if all(isinstance(s, str) for s in parts):
            return "".join(parts)
    return None


def _trials(name, suffix, witness, samples=("a", "b.c", "x y")):
    # Reconstruct only the single-field grammar already checked by the learner.
    literal = ast.Constant("{" + name + "}." + suffix)
    patched = ast.JoinedStr(values=[
        ast.FormattedValue(value=ast.Name(id=name, ctx=ast.Load()), conversion=-1),
        ast.Constant("." + suffix),
    ])
    for sample in samples:
        env = {name: sample}
        yield _render(witness, env), _render(literal, env), _render(patched, env)


def _preserves_stem(peer, name, suffix, blocked, special):
    """Infer a shared varying stem from an independent labelled output."""
    projection = _projection(peer)
    if not projection:
        return False
    _, tag = projection
    other = tag[1:]
    if (tag[0] != "." or other.casefold() == suffix.casefold()
            or other.lower() in special or _private(other) or _words(other) & blocked):
        return False
    original, repaired, expected = set(), set(), set()
    for ref, before, after in _trials(name, suffix, peer):
        if ref is None or ref.rpartition(".")[0] != after.rpartition(".")[0]:
            return False
        expected.add(ref)
        original.add(before)
        repaired.add(after)
    return len(original) == 1 < len(expected) == len(repaired)


def optional_projection(node, name, suffix, stmt, parents, bound, blocked):
    """Check that omitting a guarded component preserves the other field and tag."""
    choice = parents[node]
    if (not isinstance(choice, ast.IfExp) or choice.orelse is not node
            or not isinstance(stmt, (ast.Assign, ast.Return)) or stmt.value is not choice
            or not isinstance(choice.body, ast.JoinedStr)):
        return False
    if isinstance(stmt, ast.Assign):
        dest = _simple(_target(stmt))
        if not dest or dest in {name, _simple(choice.test)} or _private(dest) or _words(dest) & blocked:
            return False
    extra = _simple(choice.test)
    if (not extra or extra == name or _private(extra) or _words(extra) & blocked
            or extra not in bound(node, parents)):
        return False
    parts = choice.body.values
    if len(parts) not in (3, 4):
        return False
    if len(parts) == 4 and (not isinstance(parts[1], ast.Constant)
                            or parts[1].value not in (".", "-", "_", "/")):
        return False
    a, b, tail = parts[0], parts[-2], parts[-1]
    if (not isinstance(tail, ast.Constant) or tail.value != "." + suffix
            or not all(isinstance(v, ast.FormattedValue) and v.conversion == -1
                       and v.format_spec is None for v in (a, b))
            or {_simple(a.value), _simple(b.value)} != {name, extra}):
        return False
    # Delete the optional segment with its delimiter. The independent branch
    # must predict every repaired output and distinguish the original literal.
    field = a if _simple(a.value) == name else b
    witness = ast.JoinedStr(values=[field, tail])
    return all(expected == after and before != after
               for expected, before, after in _trials(name, suffix, witness))


def mapping_roundtrip(node, name, suffix, owner, parents, bound, blocked):
    """Infer a key protocol only from opposite accesses on the same instance map."""
    access = parents[node]
    cls = parents.get(owner)
    if (not isinstance(access, ast.Subscript) or access.slice is not node
            or not isinstance(access.ctx, (ast.Store, ast.Load))
            or not isinstance(cls, ast.ClassDef) or owner.decorator_list
            or not isinstance(access.value, ast.Attribute)):
        return False
    attr = access.value.attr
    receiver = _simple(access.value.value)
    if (not receiver or receiver == name or _private(attr) or _words(attr) & blocked
            or _private(receiver) or _words(receiver) & blocked):
        return False

    def method(fn):
        args = fn.args.posonlyargs + fn.args.args
        return (args and args[0].arg == receiver and not fn.decorator_list
                and not _private(fn.name) and not _words(fn.name) & blocked
                and not any(isinstance(v, ast.Name) and v.id == receiver
                            and not isinstance(v.ctx, ast.Load) for v in ast.walk(fn)))

    def plain_use(ref):
        context = parents[ref]
        if isinstance(ref.ctx, ast.Store):
            return isinstance(context, ast.Assign) and context.targets == [ref]
        if isinstance(context, ast.Attribute) and context.value is ref:
            if _private(context.attr) or _words(context.attr) & blocked:
                return False
            ref, context = context, parents[context]
        return isinstance(context, (ast.Assign, ast.Return)) and context.value is ref

    if not method(owner) or not plain_use(access):
        return False
    witness = None
    target = "{" + name + "}." + suffix
    for count, other in enumerate(ast.walk(cls)):
        if count >= 4096:
            return False
        if not (isinstance(other, ast.Subscript) and isinstance(other.value, ast.Attribute)
                and other.value.attr == attr and _simple(other.value.value) == receiver):
            continue
        if isinstance(other.ctx, ast.Del) or isinstance(parents[other], ast.AugAssign):
            return False
        if other is access:
            continue
        if isinstance(other.slice, ast.Constant) and other.slice.value == target:
            return False
        if _projection(other.slice) != (name, "." + suffix):
            continue
        fn = parents[other]
        while fn in parents and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            fn = parents[fn]
        if (parents.get(fn) is not cls or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                or not method(fn) or name not in bound(other, parents)):
            return False
        if fn is not owner and plain_use(other) and type(access.ctx) is not type(other.ctx):
            witness = other.slice
    return witness is not None and all(expected == after and before != after
                                       for expected, before, after in _trials(name, suffix, witness))


def alternative_paths(node, name, suffix, stmt, parents, blocked, special):
    """Infer a shared stem from competing file probes and their selection rule."""
    if not isinstance(stmt, ast.Assign):
        return False
    scope = parents[stmt]
    block = next((b for b in (getattr(scope, "body", None), getattr(scope, "orelse", None))
                  if isinstance(b, list) and stmt in b), ())
    if not block:
        return False

    def component(line):
        if not isinstance(line, ast.Assign) or not _simple(_target(line)):
            return None
        expr = line.value
        resolved = isinstance(expr, ast.Call)
        if resolved:
            if (not isinstance(expr.func, ast.Attribute) or expr.func.attr != "resolve"
                    or expr.args or expr.keywords):
                return None
            expr = expr.func.value
        if not isinstance(expr, ast.BinOp) or not isinstance(expr.op, ast.Div) or not _simple(expr.left):
            return None
        return _simple(_target(line)), expr.left.id, resolved, expr.right

    def probe(expr, path):
        return (isinstance(expr, ast.Call) and not expr.args and not expr.keywords
                and isinstance(expr.func, ast.Attribute) and expr.func.attr == "is_file"
                and _simple(expr.func.value) == path)

    def checked_result(use, root, names):
        if isinstance(use, ast.Return):
            return True
        dest = _simple(_target(use))
        if (not isinstance(use, ast.Assign) or not dest or dest in names
                or _private(dest) or _words(dest) & blocked
                or not isinstance(scope, ast.If) or scope.orelse is not block):
            return False
        outer = parents[scope]
        lines = getattr(outer, "body", ())
        if scope not in lines or lines[-1] is scope:
            return False
        tail = lines[lines.index(scope) + 1:]
        guard = tail[0]
        if (not isinstance(guard, ast.If) or len(guard.body) != 1
                or not isinstance(guard.body[0], (ast.Return, ast.Raise))
                or not isinstance(guard.test, ast.UnaryOp) or not isinstance(guard.test.op, ast.Not)):
            return False
        # Both outcomes must terminate here. Only transparent containers may
        # carry the chosen path out of the successful branch.
        success = guard.orelse + tail[1:]
        if len(success) != 1 or not isinstance(success[0], ast.Return) or not success[0].value:
            return False
        if any(isinstance(v, ast.Name) and v.id in names | {dest} for v in ast.walk(guard.body[0])):
            return False
        parts = list(ast.walk(success[0].value))
        if (any(not isinstance(v, (ast.Name, ast.Load, ast.Constant, ast.Tuple, ast.List)) for v in parts)
                or [v.id for v in parts if isinstance(v, ast.Name)] != [dest]):
            return False
        check = guard.test.operand
        return (isinstance(check, ast.Call) and len(check.args) == 1 and not check.keywords
                and _simple(check.args[0]) == root and isinstance(check.func, ast.Attribute)
                and _simple(check.func.value) == dest and check.func.attr == "is_relative_to")

    index = block.index(stmt)
    for start in (index - 1, index):
        if start < 0 or start + 3 != len(block):
            continue
        left, right, use = block[start:]
        a, b = component(left), component(right)
        if not a or not b or a[1:3] != b[1:3]:
            continue
        peer = b[3] if a[3] is node else a[3]
        if (node not in (a[3], b[3]) or not _preserves_stem(peer, name, suffix, blocked, special)):
            continue
        names = {a[0], b[0], a[1], name}
        if len(names) != 4 or any(_private(n) or _words(n) & blocked for n in names):
            continue
        if not checked_result(use, a[1], names):
            continue
        choice = use.value
        if not isinstance(choice, ast.IfExp):
            continue
        primary, fallback = _simple(choice.orelse), _simple(choice.body)
        test = choice.test
        if ({primary, fallback} != {a[0], b[0]} or not isinstance(test, ast.BoolOp)
                or not isinstance(test.op, ast.And) or len(test.values) != 2):
            continue
        absent, present = test.values
        if (isinstance(absent, ast.UnaryOp) and isinstance(absent.op, ast.Not)
                and probe(absent.operand, primary) and probe(present, fallback)):
            return True
    return False


def branch_address(node, name, suffix, stmt, owner, parents, bound, blocked):
    """Compare the same write address on mutually exclusive control-flow paths."""
    from ._repair_flow import plain_builtin

    def address(line):
        target = _target(line)
        if isinstance(line, ast.Assign) and isinstance(target, ast.Subscript):
            base = target.value
            if isinstance(base, ast.Attribute):
                if _private(base.attr) or _words(base.attr) & blocked:
                    return None
                base = base.value
            return _simple(base), ast.dump(target.value), target.slice
        if not isinstance(line, ast.With) or len(line.items) != 1:
            return None
        call = line.items[0].context_expr
        if (not isinstance(call, ast.Call) or _simple(call.func) != "open" or len(call.args) != 2
                or call.keywords or not isinstance(call.args[1], ast.Constant)
                or call.args[1].value not in ("w", "wb", "a", "ab")):
            return None
        path = call.args[0]
        if not isinstance(path, ast.BinOp) or not isinstance(path.op, ast.Div):
            return None
        return _simple(path.left), call.args[1].value, path.right

    current = address(stmt)
    if not current or current[2] is not node:
        return False
    root = current[0]
    if not root or root == name or _private(root) or _words(root) & blocked:
        return False
    if isinstance(stmt, ast.With):
        module = owner
        while module in parents:
            module = parents[module]
        if not plain_builtin("open", owner, parents, module):
            return False
    branch = parents[stmt]
    if not isinstance(branch, ast.If):
        return False
    # Compare only the two arms. An elif has its own condition but is still
    # mutually exclusive with the preceding arm.
    if stmt in branch.orelse:
        peers = branch.body
    elif stmt in branch.body:
        peers = branch.orelse
        if len(peers) == 1 and isinstance(peers[0], ast.If) and not peers[0].orelse:
            peers = peers[0].body
    else:
        return False
    if not peers or len(peers) > 24 or not {root, name} <= bound(branch, parents):
        return False
    for count, part in enumerate(ast.walk(branch)):
        if (count >= 512 or isinstance(part, (ast.Lambda, ast.comprehension, ast.ClassDef,
                                              ast.FunctionDef, ast.AsyncFunctionDef, ast.NamedExpr))
                or isinstance(part, ast.Name) and part.id in {name, root} and not isinstance(part.ctx, ast.Load)
                or isinstance(part, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and part.name in {name, root}
                or isinstance(part, ast.Attribute) and _simple(part.value) == root and not isinstance(part.ctx, ast.Load)
                or isinstance(part, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal))):
            return False
    writes = [ref for part in ast.walk(branch) if type(part) is type(stmt)
              and (ref := address(part)) and ref[:2] == current[:2]]
    if len(writes) != 2:
        return False
    candidates = [ref[2] for line in peers if type(line) is type(stmt)
                  and (ref := address(line)) and ref[:2] == current[:2]]
    if len(candidates) != 1 or _projection(candidates[0]) != (name, "." + suffix):
        return False
    return all(expected == after and before != after
               for expected, before, after in _trials(name, suffix, candidates[0]))


def parallel_path_maps(node, name, suffix, stmt, owner, parents, bound, blocked, path_join):
    """Check sibling comprehensions with the same keys in distinct directories."""
    join = parents[node]
    if (not isinstance(join, ast.Call) or not isinstance(parents[join], ast.DictComp)
            or not isinstance(stmt, ast.Assign) or stmt not in owner.body):
        return False

    def parts(line):
        if not isinstance(line, ast.Assign) or not isinstance(line.value, ast.DictComp):
            return None
        comp = line.value
        if len(comp.generators) != 1 or _simple(comp.key) != name:
            return None
        gen = comp.generators[0]
        call = comp.value
        if (gen.ifs or gen.is_async or _simple(gen.target) != name or not _simple(gen.iter)
                or not isinstance(call, ast.Call) or call.keywords or len(call.args) != 3
                or not _simple(call.args[0]) or not path_join(call, owner, parents)):
            return None
        root, folder, leaf = call.args
        if (not isinstance(folder, ast.Constant) or not isinstance(folder.value, str)
                or not 1 <= len(folder.value) <= 64
                or not folder.value.replace("-", "_").isidentifier()):
            return None
        target = _target(line)
        base = _simple(target.value) if isinstance(target, ast.Attribute) else None
        dest = target.attr if base else _simple(target)
        if not dest or isinstance(target, ast.Attribute) and not base:
            return None
        return root.id, gen.iter.id, base, dest, folder.value, leaf

    current = parts(stmt)
    if not current or current[-1] is not node:
        return False
    index = owner.body.index(stmt)
    peers = [p for line in owner.body[max(0, index - 1):index + 2] if line is not stmt
             and (p := parts(line)) and p[:3] == current[:3]]
    if len(peers) != 1:
        return False
    peer = peers[0]
    root, source, base, dest, folder, _ = current
    identifiers = [name, root, source, dest, peer[3]] + ([base] if base else [])
    if (len(set(identifiers)) != len(identifiers) or folder.casefold() == peer[4].casefold()
            or any(_private(n) or _words(n) & blocked for n in identifiers + [folder, peer[4]])
            or not {root, source} <= bound(stmt, parents)
            or _projection(peer[-1]) != (name, "." + suffix)):
        return False
    return all(expected == after and before != after
               for expected, before, after in _trials(name, suffix, peer[-1]))


def guarded_value(node, name, suffix, stmt, owner, parents, bound, blocked):
    """Check that a guarded return preserves the input under a second projection."""
    if not isinstance(stmt, ast.Return):
        return False
    branch = parents[stmt]
    if (not isinstance(branch, ast.If) or branch.body != [stmt] or branch.orelse
            or branch not in owner.body):
        return False
    index = owner.body.index(branch)
    if stmt.value is node:
        # Zero padding must change only the representation. A completed
        # value must fall through the guard on a second pass.
        test = branch.test
        if not (suffix and not suffix.strip("0") and isinstance(test, ast.BoolOp)
                and isinstance(test.op, ast.And) and len(test.values) == 2
                and _simple(test.values[0]) == name):
            return False
        missing = test.values[1]
        if (not isinstance(missing, ast.Compare) or len(missing.ops) != 1
                or not isinstance(missing.ops[0], ast.NotIn) or _simple(missing.comparators[0]) != name
                or not isinstance(missing.left, ast.Constant) or missing.left.value != "."):
            return False
        tail = owner.body[index + 1:]
        if (not tail or not isinstance(tail[-1], ast.Return) or _simple(tail[-1].value) != name
                or any(not isinstance(line, ast.If) or line.orelse or len(line.body) != 1
                       or not isinstance(line.body[0], ast.Return) for line in tail[:-1])
                or any(_simple(v) == name and not isinstance(v.ctx, ast.Load)
                       for line in tail for v in ast.walk(line))):
            return False
        from decimal import Decimal
        for expected, before, after in _trials(name, suffix, test.values[0], ("0", "7", "120", "-14")):
            if ("." not in after or before == after or after.partition(".")[0] != expected
                    or Decimal(after) != Decimal(expected)):
                return False
        return True

    choice = stmt.value
    if (not isinstance(choice, ast.IfExp) or choice.body is not node or _simple(choice.test) != name
            or not isinstance(choice.orelse, ast.Constant) or choice.orelse.value is not None):
        return False

    def selector(line):
        if not isinstance(line, ast.If) or line.orelse or len(line.body) != 1:
            return None
        check = line.test
        if (not isinstance(check, ast.Compare) or len(check.ops) != 1
                or not isinstance(check.ops[0], ast.Eq) or not _simple(check.left)
                or not isinstance(check.comparators[0], ast.Constant)
                or not isinstance(check.comparators[0].value, str)):
            return None
        return check.left.id, check.comparators[0].value

    key = selector(branch)
    if (not key or key[0] == name or key[0] not in bound(branch, parents)
            or _private(key[0]) or _words(key[0]) & blocked):
        return False
    # A neighbouring alternative selected by a distinct tag returns the
    # same optional input without the suffix. Both must agree on absence.
    for peer in owner.body[max(0, index - 1):index + 2]:
        alt = selector(peer)
        if not alt or alt[0] != key[0] or alt[1] == key[1]:
            continue
        ret = peer.body[0]
        if not isinstance(ret, ast.Return) or not isinstance(ret.value, ast.BoolOp):
            continue
        expr = ret.value
        if (isinstance(expr.op, ast.Or) and len(expr.values) == 2 and _simple(expr.values[0]) == name
                and isinstance(expr.values[1], ast.Constant) and expr.values[1].value is None):
            return all(after.rpartition(".")[0] == expected != before.rpartition(".")[0]
                       for expected, before, after in _trials(name, suffix, expr.values[0]))
    return False


def suffix_candidates(node, name, suffix, stmt, owner, parents, blocked):
    """Infer the identity and normalized alternatives from an early return."""
    pair = parents[node]
    dest = _simple(_target(stmt))
    if (not dest or _private(dest) or _words(dest) & blocked or dest == name
            or not isinstance(stmt, ast.Assign) or not isinstance(pair, ast.Tuple) or len(pair.elts) != 2 or pair.elts[1] is not node
            or _simple(pair.elts[0]) != name or stmt.value is not pair or stmt not in owner.body):
        return False
    index = owner.body.index(stmt)
    if not index:
        return False
    guard = owner.body[index - 1]
    if (not isinstance(guard, ast.If) or guard.orelse or len(guard.body) != 1
            or not isinstance(guard.body[0], ast.Return)):
        return False
    check, result = guard.test, guard.body[0].value
    if (not isinstance(check, ast.Call) or not isinstance(check.func, ast.Attribute)
            or check.func.attr != "endswith" or _simple(check.func.value) != name
            or check.keywords or len(check.args) != 1 or not isinstance(check.args[0], ast.Constant)
            or check.args[0].value != "." + suffix or not isinstance(result, ast.Tuple)
            or len(result.elts) != 1 or _simple(result.elts[0]) != name):
        return False
    # The second alternative must reach the guard's identity branch and
    # round-trip to the original first alternative after stripping its tag.
    tag = check.args[0].value
    return all(after.endswith(tag) and after.removesuffix(tag) == raw
               and before.removesuffix(tag) != raw for raw, before, after in _trials(name, suffix, pair.elts[0]))


def _mapping(stmt):
    target = _target(stmt)
    if isinstance(target, ast.Subscript) and isinstance(stmt, ast.Assign):
        return _simple(target.value)
    return None


def _local_maps(block, names, parents, blocked):
    """Require one fresh dict per receiver, no rebinding or deferred formatting."""
    found = set()
    for part in block:
        dest = _target(part)
        pairs = [(dest, getattr(part, "value", None))]
        if (isinstance(dest, ast.Tuple) and isinstance(part.value, ast.Tuple)
                and len(dest.elts) == len(part.value.elts)):
            pairs = zip(dest.elts, part.value.elts)
        for key, value in pairs:
            if _simple(key) in names and isinstance(value, ast.Dict) and not value.keys:
                found.add(key)
    if {_simple(n) for n in found} != names or len(found) != len(names):
        return False
    owner = parents[block[0]]
    for count, v in enumerate(ast.walk(owner)):
        if (count >= 2048 or isinstance(v, ast.Call) and _words(_callee(v)) & blocked
                or isinstance(v, ast.BinOp) and isinstance(v.op, ast.Mod)):
            return False
        if (isinstance(v, (ast.Global, ast.Nonlocal)) and names.intersection(v.names)
                or isinstance(v, ast.alias) and (v.asname or v.name.split(".")[0]) in names
                or isinstance(v, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.ClassDef,
                                  ast.FunctionDef, ast.AsyncFunctionDef)) and v.name in names
                or isinstance(v, ast.MatchMapping) and v.rest in names):
            return False
        if _simple(v) not in names or v in found:
            continue
        if not isinstance(v.ctx, ast.Load):
            return False
        outer = parents[v]
        if isinstance(outer, ast.Attribute) and outer.attr in {"format", "format_map"}:
            return False
        while not isinstance(outer, ast.stmt):
            if (isinstance(outer, ast.Call) and (_words(_callee(outer)) & blocked or outer.func is v)
                    or isinstance(outer, ast.BinOp) and isinstance(outer.op, ast.Mod)
                    or isinstance(outer, ast.Attribute) and outer.attr in {"format", "format_map"}):
                return False
            outer = parents[outer]
        if isinstance(outer, (ast.Assign, ast.AnnAssign)) and outer.value is v:
            return False
    return True


def mapping_behavior(node, name, suffix, stmt, owner, parents, blocked, special):
    """Infer paired map key/value roles from adjacent writes in one region."""
    dest = _mapping(stmt)
    if (not dest or _private(dest) or _private(owner.name) or _words(dest) & blocked
            or name in {dest, "priv", "credential"}):
        return False
    key = _target(stmt).slice
    if node is not key and node is not stmt.value:
        return False
    anchor = stmt
    region = parents[stmt]
    if isinstance(region, ast.If) and region.body == [stmt]:
        anchor = region
        region = parents[anchor]
    if region is not owner and not (isinstance(region, ast.For) and parents[region] is owner):
        return False
    if anchor not in region.body:
        return False
    top = anchor if region is owner else region
    if top not in owner.body or owner.end_lineno - owner.lineno > 200:
        return False
    pos = region.body.index(anchor)
    for sibling in region.body[max(0, pos - 1):pos + 2]:
        if sibling is anchor:
            continue
        peer = sibling
        if isinstance(sibling, ast.If) and len(sibling.body) == 1:
            peer = sibling.body[0]
        other = _mapping(peer)
        if not other or _private(other) or _words(other) & blocked or other == name:
            continue
        index = _target(peer).slice
        if node is key:
            if dest != other:
                continue
            witness = index
        else:
            if not isinstance(region, ast.For):
                continue
            if dest == other:
                left, right = _projection(key), _projection(index)
                if not left or not right or left[0] != right[0] or left[1] == right[1]:
                    continue
            elif not _simple(key) or _simple(key) != _simple(index):
                continue
            witness = peer.value
        if not _preserves_stem(witness, name, suffix, blocked, special):
            continue
        if any(isinstance(v, (ast.NamedExpr, ast.Await, ast.Yield, ast.Lambda, ast.comprehension))
               or _simple(v) == name and not isinstance(v.ctx, ast.Load)
               or isinstance(v, ast.Call) and _words(_callee(v)) & blocked
               for item in (anchor, sibling) for v in ast.walk(item)):
            continue
        if _local_maps(owner.body[:owner.body.index(top)], {dest, other}, parents, blocked):
            return True
    return False


def indexed_writes(node, name, suffix, stmt, owner, parents, blocked, special):
    """Check all keys of a finite enumeration for accidental overwrites."""
    from ._repair_flow import plain_builtin

    expr = parents[node]
    if (not isinstance(expr, ast.BinOp) or not isinstance(expr.op, ast.Add)
            or expr.right is not node or not _simple(expr.left)):
        return False
    loop = parents[stmt]
    receiver = _mapping(stmt)
    if (not receiver or not isinstance(loop, ast.For) or len(loop.body) != 2 or stmt not in loop.body
            or _target(stmt).slice is not expr or not isinstance(loop.target, ast.Tuple)
            or len(loop.target.elts) != 2 or _simple(loop.target.elts[1]) != name):
        return False
    index = _simple(loop.target.elts[0])
    prefix = expr.left.id
    if (not index or len({receiver, prefix, index, name}) != 4
            or any(_private(n) or _words(n) & blocked for n in (prefix, receiver, index))):
        return False
    iterator = loop.iter
    if (not isinstance(iterator, ast.Call) or _simple(iterator.func) != "enumerate"
            or iterator.keywords or len(iterator.args) != 1
            or not isinstance(iterator.args[0], (ast.Tuple, ast.List))):
        return False
    module = owner
    while module in parents:
        module = parents[module]
    top = loop
    while parents[top] is not owner:
        top = parents[top]
    if (top not in owner.body or not _local_maps(owner.body[:owner.body.index(top)], {receiver}, parents, blocked)
            or not plain_builtin("enumerate", owner, parents, module)):
        return False
    domain = iterator.args[0].elts
    if not 2 <= len(domain) <= 32 or not all(
            isinstance(v, ast.Constant) and isinstance(v.value, str)
            and len(v.value) <= 64 and v.value.isidentifier() for v in domain):
        return False
    peer = next(v for v in loop.body if v is not stmt)
    if _mapping(peer) != receiver:
        return False
    other = _target(peer).slice
    if (not isinstance(other, ast.BinOp) or not isinstance(other.op, ast.Add)
            or _simple(other.left) != prefix
            or not _preserves_stem(other.right, name, suffix, blocked, special)):
        return False
    if not all(isinstance(v.value, ast.Subscript) and _simple(v.value.slice) == index
               and _simple(v.value.value) for v in loop.body):
        return False
    # The common prefix cancels. Require the candidate and independent
    # sibling to keep disjoint entries for every concrete iteration.
    before, after = set(), set()
    for part in domain:
        ref = _render(other.right, {name: part.value})
        before.update((ref, "{" + name + "}." + suffix))
        after.update((ref, part.value + "." + suffix))
    return len(before) < len(after) == 2 * len(domain)
