"""Structural witnesses for proposed value interpolations. Never run input code."""

import ast
import re

from ._contextual_names import contextual_edit
from ._projection_evidence import scoped_components
from ._usage_evidence import scoped_labels


def _name(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _contradictory_component(node, choice):
    """Do not infer a missing component from a branch that tests it as absent."""
    if not isinstance(choice, ast.IfExp):
        return False
    check = choice.test
    if isinstance(check, ast.UnaryOp) and isinstance(check.op, ast.Not):
        condition, absent, present = check.operand, choice.body, choice.orelse
    else:
        condition, absent, present = check, choice.orelse, choice.body
    if (node is not present or not isinstance(condition, ast.Name)
            or not isinstance(absent, ast.JoinedStr)):
        return False
    return any(isinstance(v, ast.FormattedValue) and _name(v.value, condition.id)
               for v in absent.values)


def _attribute(call, attr):
    return (isinstance(call, ast.Call) and not call.keywords
            and isinstance(call.func, ast.Attribute) and call.func.attr == attr)


def _unshadowed(names, module, table, fn, parents, global_check):
    if any(isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
           for n in module.body):
        return False
    for name in names:
        if not global_check(name, fn, parents):
            return False
        if name in table.get_identifiers():
            symbol = table.lookup(name)
            if symbol.is_imported() or symbol.is_assigned() or symbol.is_namespace():
                return False
    return True


def _bytes_return(node, name, parents):
    stmt = parents[node]
    guard = parents.get(stmt)
    if not (isinstance(stmt, ast.Return) and isinstance(guard, ast.If)
            and guard.body == [stmt]):
        return False
    test = guard.test
    return (isinstance(test, ast.Call) and _name(test.func, "isinstance")
            and not test.keywords and len(test.args) == 2
            and _name(test.args[0], name) and _name(test.args[1], "bytes"))


def _binary_case(node, name, parents):
    """Only allow capture-free class patterns that guarantee a binary value."""
    stmt = parents[node]
    case = parents.get(stmt)
    match = parents.get(case)
    if not (isinstance(stmt, ast.Return) and isinstance(case, ast.match_case)
            and case.guard is None and case.body == [stmt] and isinstance(match, ast.Match)
            and _name(match.subject, name)):
        return False
    patterns = case.pattern.patterns if isinstance(case.pattern, ast.MatchOr) else [case.pattern]
    return all(isinstance(p, ast.MatchClass) and isinstance(p.cls, ast.Name)
               and p.cls.id in {"bytes", "bytearray"} and not p.patterns and not p.kwd_patterns
               for p in patterns)


def _filename(node, name, parents):
    """Require a sibling basename with another extension and a path join consumer."""
    assignment = parents[node]
    loop = parents.get(assignment)
    if not (isinstance(assignment, ast.Assign) and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and isinstance(loop, ast.For) and _name(loop.target, name)
            and loop.body[0] is assignment):
        return False
    dest = assignment.targets[0].id
    if dest == name:
        return False
    if any(isinstance(n, ast.Name) and n.id in (name, dest) and not isinstance(n.ctx, ast.Load)
           for stmt in loop.body[1:] for n in ast.walk(stmt)):
        return False
    peer = None
    for stmt in loop.body[1:]:
        for call in ast.walk(stmt):
            if not (_attribute(call, "join") and len(call.args) >= 2
                    and isinstance(call.func.value, (ast.Name, ast.Attribute))):
                continue
            arg = call.args[-1]
            if peer == ast.dump(call.func.value) and _name(arg, dest):
                return True
            if not (isinstance(arg, ast.JoinedStr) and len(arg.values) == 2):
                continue
            field, suffix = arg.values
            if (isinstance(field, ast.FormattedValue) and _name(field.value, name)
                    and field.conversion == -1 and field.format_spec is None
                    and isinstance(suffix, ast.Constant)
                    and re.fullmatch(r"\.[a-zA-Z0-9]{1,12}", suffix.value)
                    and not node.value.endswith(suffix.value)):
                peer = ast.dump(call.func.value)
    return False


def _summary_cell(node, index, spec, parents):
    """Require the same table, column, index and numeric format in preceding rows."""
    row = parents[node]
    call = parents.get(row)
    if not (isinstance(row, ast.List) and _attribute(call, "append")
            and call.args == [row] and isinstance(call.func.value, ast.Name)):
        return False
    stmt = parents[call]
    loop = parents.get(stmt)
    if not (isinstance(stmt, ast.Expr) and isinstance(loop, ast.For)
            and _name(loop.target, index) and stmt in loop.body and loop.body.index(stmt)):
        return False
    inner = loop.body[loop.body.index(stmt) - 1]
    if not (isinstance(inner, ast.For) and len(inner.body) >= 2
            and isinstance(inner.target, ast.Name) and inner.target.id != index):
        return False
    assign, emit = inner.body[-2:]
    if not (isinstance(assign, ast.Assign) and len(assign.targets) == 1
            and isinstance(assign.targets[0], ast.Name) and isinstance(assign.value, ast.List)
            and len(assign.value.elts) == len(row.elts) and isinstance(emit, ast.Expr)
            and _attribute(emit.value, "append") and len(emit.value.args) == 1
            and _name(emit.value.func.value, call.func.value.id)
            and _name(emit.value.args[0], assign.targets[0].id)):
        return False
    peer = assign.value.elts[row.elts.index(node)]
    if not (isinstance(peer, ast.JoinedStr) and len(peer.values) == 1):
        return False
    field = peer.values[0]
    if not (isinstance(field, ast.FormattedValue) and field.conversion == -1
            and isinstance(field.value, ast.Subscript) and isinstance(field.format_spec, ast.JoinedStr)
            and len(field.format_spec.values) == 1
            and isinstance(field.format_spec.values[0], ast.Constant)
            and field.format_spec.values[0].value == spec):
        return False
    key = field.value.slice
    return _name(key, index) or (isinstance(key, ast.Tuple) and key.elts and _name(key.elts[0], index))


def _enumerated_cell(node, index, module, table, fn, parents, global_check):
    pair = parents[node]
    call = parents.get(pair)
    if not (isinstance(pair, ast.BinOp) and isinstance(pair.op, ast.Add) and pair.right is node
            and isinstance(pair.left, ast.Name) and _attribute(call, "append") and call.args == [pair]):
        return False
    stmt = parents[call]
    loop = parents.get(stmt)
    if not (isinstance(loop, ast.For) and isinstance(loop.target, ast.Tuple)
            and len(loop.target.elts) == 2 and _name(loop.target.elts[0], index)
            and _name(loop.target.elts[1], pair.left.id) and index != pair.left.id
            and isinstance(loop.iter, ast.Call) and _name(loop.iter.func, "enumerate")
            and len(loop.iter.args) == 1 and not loop.iter.keywords and stmt in loop.body
            and _unshadowed(("enumerate",), module, table, fn, parents, global_check)):
        return False
    return not any(isinstance(v, ast.Name) and v.id == index and not isinstance(v.ctx, ast.Load)
                   for prev in loop.body[:loop.body.index(stmt)] for v in ast.walk(prev))


def _conditional_cell(node, name, index, parents):
    """Require a matching indexed comparison in the enclosing conditional."""
    expr = parents[node]
    assign = parents.get(expr)
    guard = parents.get(assign)
    if not (isinstance(expr, ast.IfExp) and expr.body is node
            and isinstance(expr.orelse, ast.Constant) and expr.orelse.value == ""
            and isinstance(assign, ast.Assign) and isinstance(guard, ast.If)
            and guard.body[0] is assign
            and not any(isinstance(v, ast.NamedExpr) for test in (guard.test, expr.test)
                        for v in ast.walk(test))):
        return False
    test = expr.test
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        test = test.values[0]
    if not (isinstance(test, ast.Compare) and _name(test.left, name)
            and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot)
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None):
        return False
    terms = guard.test.values if isinstance(guard.test, ast.BoolOp) else [guard.test]
    return any(isinstance(c, ast.Compare) and isinstance(c.left, ast.Subscript)
               and _name(c.left.value, name) and _name(c.left.slice, index)
               for c in terms)


def _optional_cell(node, name, index, spec, parents):
    """Match the loop index and precision of a numeric column expanded in this row."""
    call = parents[node]
    if not (_attribute(call, "append") and call.args == [node] and isinstance(call.func.value, ast.Name)):
        return False
    stmt = parents[call]
    guard = parents.get(stmt)
    loop = parents.get(guard)
    if not (isinstance(guard, ast.If) and guard.body == [stmt] and isinstance(guard.test, ast.Compare)
            and _name(guard.test.left, name) and len(guard.test.ops) == 1
            and isinstance(guard.test.ops[0], ast.IsNot)
            and isinstance(guard.test.comparators[0], ast.Constant)
            and guard.test.comparators[0].value is None and isinstance(loop, ast.For)
            and _name(loop.target, index) and guard in loop.body):
        return False
    before = loop.body[:loop.body.index(guard)]
    if not before:
        return False
    row = before[-1]
    if not (isinstance(row, ast.Assign) and len(row.targets) == 1
            and _name(row.targets[0], call.func.value.id) and isinstance(row.value, ast.List)):
        return False
    expanded = {v.value.id for v in row.value.elts if isinstance(v, ast.Starred)
                and isinstance(v.value, ast.Name)}
    for producer in reversed(before[-5:-1]):
        if not (isinstance(producer, ast.Assign) and len(producer.targets) == 1
                and isinstance(producer.targets[0], ast.Name)):
            break
        if producer.targets[0].id not in expanded:
            continue
        source = producer.value
        if not (isinstance(source, ast.ListComp) and isinstance(source.elt, ast.JoinedStr)
                and len(source.elt.values) == 1):
            return False
        field = source.elt.values[0]
        return (isinstance(field, ast.FormattedValue) and field.conversion == -1
                and isinstance(field.value, ast.Subscript) and _name(field.value.slice, index)
                and isinstance(field.format_spec, ast.JoinedStr) and len(field.format_spec.values) == 1
                and isinstance(field.format_spec.values[0], ast.Constant)
                and field.format_spec.values[0].value == spec)
    return False


def _filtered_paths(comp, parents, bound, private):
    """Only inspect outer names in a direct filename predicate."""
    if len(comp.generators) != 1 or any(isinstance(v, ast.NamedExpr) for v in ast.walk(comp)):
        return
    gen = comp.generators[0]
    if not (isinstance(gen.target, ast.Name) and _name(comp.elt, gen.target.id)
            and gen.target.id.endswith(("file", "path")) and not gen.is_async):
        return
    for condition in gen.ifs:
        terms = condition.values if isinstance(condition, ast.BoolOp) and isinstance(condition.op, ast.And) else [condition]
        for call in terms:
            if not (_attribute(call, "endswith") and _name(call.func.value, gen.target.id)
                    and len(call.args) == 1 and isinstance(call.args[0], ast.Constant)
                    and isinstance(call.args[0].value, str)):
                continue
            match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.([A-Za-z0-9_]{1,64})", call.args[0].value)
            if (match and match[1] != gen.target.id and match[1] in bound(comp, parents)
                    and not private(match[1]) and not private(match[2])):
                yield call.args[0]


def _repeated_path_checks(comp, parents, bound, private):
    """Match a local filename to a separate use of the same path in a filter."""
    from .repair_learning import _BLOCKED, _SPECIAL, _callee, _words

    if len(comp.generators) != 1:
        return
    gen = comp.generators[0]
    targets = gen.target.elts if isinstance(gen.target, (ast.List, ast.Tuple)) else [gen.target]
    if gen.is_async or not all(isinstance(t, ast.Name) for t in targets):
        return
    local = {t.id for t in targets}
    if len(local) != len(targets):
        return
    for condition in gen.ifs:
        if not isinstance(condition, ast.BoolOp) or any(
                isinstance(v, (ast.NamedExpr, ast.Await, ast.Lambda, ast.comprehension))
                or isinstance(v, ast.Call) and _words(_callee(v)) & _BLOCKED
                for v in ast.walk(condition)):
            continue
        for term in condition.values:
            call = term.operand if isinstance(term, ast.UnaryOp) and isinstance(term.op, ast.Not) else term
            if (not isinstance(call, ast.Call) or call.args or call.keywords
                    or not isinstance(call.func, ast.Attribute) or call.func.attr not in {"is_file", "exists"}):
                continue
            path = call.func.value
            if not (isinstance(path, ast.BinOp) and isinstance(path.op, ast.Div)
                    and isinstance(path.left, ast.Name) and path.left.id not in local
                    and path.left.id in bound(comp, parents) and not private(path.left.id)
                    and isinstance(path.right, ast.Constant) and type(path.right.value) is str):
                continue
            match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.([A-Za-z0-9]{1,12})", path.right.value)
            if (not match or match[1] not in local or private(path.right.value)
                    or match[2].lower() in _SPECIAL or _words(match[1]) & _BLOCKED):
                continue
            # Build the expected AST directly, without evaluating any input.
            witness = ast.JoinedStr(values=[
                ast.FormattedValue(value=ast.Name(id=match[1], ctx=ast.Load()), conversion=-1, format_spec=None),
                ast.Constant(value="." + match[2]),
            ])
            if any(isinstance(v, ast.BinOp) and isinstance(v.op, ast.Div)
                   and _name(v.left, path.left.id) and ast.dump(v.right) == ast.dump(witness)
                   for other in condition.values if other is not term for v in ast.walk(other)):
                yield path.right


def _enumerated_paths(comp, parents, module, table, fn, global_check):
    """Match the enumerated record to its path, without entering nested scopes."""
    mapping = isinstance(comp, ast.DictComp)
    record = comp.value if mapping else comp.elt
    if len(comp.generators) != 1 or not isinstance(record, (ast.List, ast.Tuple)):
        return
    gen = comp.generators[0]
    if (gen.ifs or gen.is_async or not isinstance(gen.target, (ast.Tuple, ast.List))
            or len(gen.target.elts) != 2 or not all(isinstance(t, ast.Name) for t in gen.target.elts)
            or not isinstance(gen.iter, ast.Call) or not _name(gen.iter.func, "enumerate")
            or len(gen.iter.args) != 1 or gen.iter.keywords):
        return
    index, item = gen.target.elts
    if mapping:
        keys = comp.key.elts if isinstance(comp.key, ast.Tuple) else [comp.key]
        if not any(_name(k, index.id) for k in keys):
            return
    elif (len(record.elts) != 2 or not _name(record.elts[0], item.id)
          or any(isinstance(v, ast.NamedExpr) for v in ast.walk(comp))):
        return
    if index.id == item.id or not _unshadowed(("enumerate",), module, table, fn, parents, global_check):
        return
    for call in record.elts:
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == "join" and isinstance(call.func.value, ast.Attribute)
                and call.func.value.attr == "path" and _name(call.func.value.value, "os")
                and len(call.args) >= 2 and not call.keywords):
            continue
        leaf = call.args[-1]
        if (isinstance(leaf, ast.Constant) and isinstance(leaf.value, str)
                and leaf.value.startswith("{" + index.id + "}.")):
            yield leaf


def value_edits(fn, module, parents, table, lines, bound, private, global_check, contextual, sensitive, repair_policy=None):
    counters = set()
    labels = set()
    pending = list(fn.body)
    while pending:
        node = pending.pop()
        if contextual and isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
            extra = set(scoped_components(node, parents, bound, private))
            labels.update(extra)
            pending.extend(extra)
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
                checks = set(_repeated_path_checks(node, parents, bound, private))
                counters.update(checks)
                pending.extend(checks - extra)
        if (contextual and repair_policy is not None and isinstance(node, (ast.ListComp, ast.GeneratorExp))
                and isinstance(node.elt, ast.Call) and isinstance(node.elt.func, ast.Attribute)):
            join = node.elt.func.value
            if _attribute(join, "joinpath") and len(join.args) == 1:
                from .repair_learning import _BLOCKED, _FIELD, _shape, learned_kind, quantified_path
                from ._usage_evidence import _statement
                leaf = join.args[0]
                if (isinstance(leaf, ast.Constant) and isinstance(leaf.value, str)
                        and leaf not in counters and leaf not in labels
                        and (field := _FIELD.fullmatch(leaf.value))
                        and quantified_path(leaf, field[1], _statement(leaf, parents), parents, bound, _BLOCKED)
                        and _shape(leaf, leaf.value, parents, bound, intent=True)
                        and learned_kind(leaf, parents, bound, repair_policy) == "filename"):
                    counters.add(leaf)
                    pending.append(leaf)
        if contextual and isinstance(node, (ast.ListComp, ast.Lambda)):
            if isinstance(node, ast.ListComp):
                files = list(_filtered_paths(node, parents, bound, private))
                from .repair_learning import _SPECIAL
                files.extend(leaf for leaf in _enumerated_paths(node, parents, module, table, fn, global_check)
                             if not private(leaf.value) and leaf.value.rsplit(".", 1)[-1].lower() not in _SPECIAL)
                counters.update(files)
                pending.extend(set(files) - extra)
                if repair_policy is not None and isinstance(node.elt, ast.IfExp):
                    # Only visit a scoped literal after proving its local binding.
                    # Never expose the comprehension target as a function local.
                    from .repair_learning import _shape, learned_kind
                    for leaf in (node.elt.body, node.elt.orelse):
                        if (isinstance(leaf, ast.Constant) and isinstance(leaf.value, str)
                                and leaf not in labels and leaf not in counters
                                and _shape(leaf, leaf.value, parents, bound, intent=True)
                                and learned_kind(leaf, parents, bound, repair_policy) == "filename"):
                            counters.add(leaf)
                            pending.append(leaf)
            scoped = list(scoped_labels(node, parents, bound, private))
            labels.update(scoped)
            pending.extend(set(scoped) - extra)
            continue
        if contextual and isinstance(node, ast.DictComp):
            leaves = list(_enumerated_paths(node, parents, module, table, fn, global_check))
            if repair_policy is not None and isinstance(node.value, (ast.BinOp, ast.Call)):
                from .repair_learning import _shape, learned_kind
                value = node.value
                leaf = value.right if isinstance(value, ast.BinOp) else (value.args[-1] if value.args else None)
                if (isinstance(leaf, ast.Constant) and isinstance(leaf.value, str)
                        and leaf not in leaves and leaf not in labels
                        and _shape(leaf, leaf.value, parents, bound, intent=True)
                        and learned_kind(leaf, parents, bound, repair_policy) == "filename"):
                    leaves.append(leaf)
            counters.update(leaves)
            pending.extend(leaves)
            continue
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda,
                             ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp)):
            continue
        pending.extend(ast.iter_child_nodes(node))
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)
                and node.lineno == node.end_lineno and len(node.value) <= 256 and "{" in node.value):
            continue
        raw = lines[node.lineno - 1][node.col_offset:node.end_col_offset]
        if raw[:1] not in (b"'", b'"') or raw[-1:] != raw[:1] or raw[1:-1] != node.value.encode():
            continue
        if repair_policy is not None and _contradictory_component(node, parents.get(node)):
            continue
        kind = None
        match = re.fullmatch(r"""[^{}]*\{([A-Za-z]\w*)\.hex\(\)\}[^{}]*""", node.value)
        if match and _bytes_return(node, match[1], parents):
            if not _unshadowed(("isinstance", "bytes"), module, table, fn, parents, global_check):
                continue
            kind = "bytes_hex"
        elif (contextual and match and _binary_case(node, match[1], parents)
              and _unshadowed(("bytes", "bytearray"), module, table, fn, parents, global_check)):
            kind = "bytes_hex"
        if not kind:
            match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.[A-Za-z0-9]{1,12}", node.value)
            if match and _filename(node, match[1], parents):
                kind = "filename"
        if not kind:
            match = re.fullmatch(r"\{([A-Za-z]\w*)\[([A-Za-z]\w*)\]:(\.[0-9]f)\}", node.value)
            if (match and not private(match[2])
                    and (_summary_cell(node, match[2], match[3], parents)
                         or contextual and _optional_cell(node, *match.groups(), parents))):
                kind = "numeric_cell"
        if contextual and not kind:
            match = re.fullmatch(r"[:=, ]{1,4}\{([A-Za-z]\w*)\[([A-Za-z]\w*)\]:(\.[0-9]f)\}", node.value)
            if (match and not private(match[2])
                    and (_enumerated_cell(node, match[2], module, table, fn, parents, global_check)
                         or match[2] in bound(node, parents) and _conditional_cell(node, match[1], match[2], parents))):
                kind = "numeric_cell"
        restricted = ()
        if node in labels:
            kind = "dotted_name"
        elif node in counters:
            match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.[A-Za-z0-9]{1,12}", node.value)
            if not match or private(match[1]):
                continue
            kind = "filename"
        elif kind:
            if private(match[1]) or match[1] not in bound(node, parents):
                continue
        elif contextual:
            result = contextual_edit(node, fn, module, parents, bound, private, global_check, sensitive)
            if result is None and repair_policy is not None:
                from .repair_learning import learned_kind
                learned = learned_kind(node, parents, bound, repair_policy)
                if learned:
                    result = learned, ()
            if result is None:
                continue
            kind, restricted = result
        else:
            continue
        if repair_policy is not None:
            from .repair_learning import executable_return
            if executable_return(node, parents):
                from ._diagnostic import _reject
                _reject("unsupported")
        offset = sum(map(len, lines[:node.lineno - 1])) + node.col_offset
        yield node.lineno, offset, 0, b"f", restricted, kind
