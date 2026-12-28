"""Scoped evidence for reviewed interpolation of projected names."""

import ast
import re

from ._component_evidence import _IO, _LABEL, _PATH, _TEMPLATE, _roles, _target, _words
from ._path_evidence import _callee, _simple, _walk
from ._usage_evidence import _statement, _unchanged


def _peer(value, name, suffix=None):
    if not isinstance(value, ast.JoinedStr):
        return False
    for field, part in zip(value.values, value.values[1:]):
        if (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                and field.conversion == -1 and field.format_spec is None
                and isinstance(part, ast.Constant) and re.match(r"\.[A-Za-z0-9_]", part.value)
                and (suffix is None or part.value == "." + suffix)):
            return True
    return False


def _nearby(stmt, name, neighbors, parents):
    """Bound the search to neighboring statements without crossing a rebind."""
    before, after = neighbors(stmt, parents)
    yield from _walk(stmt)
    for group in (reversed(before[-6:]), after[:6]):
        for other in group:
            if not _unchanged(other, {name}) or isinstance(other, (ast.Break, ast.Continue)):
                break
            yield from _walk(other)
            if isinstance(other, (ast.Return, ast.Raise)):
                break


def _path_use(dest, after):
    if not dest:
        return False
    for stmt in after[:6]:
        if (isinstance(stmt, ast.If) and any(isinstance(v, ast.Attribute)
                and _simple(v.value) == dest and v.attr in ("is_file", "exists") for v in _walk(stmt.test))):
            return True
        if isinstance(stmt, (ast.For, ast.With)):
            if any(_callee(v).endswith("_ready") and v.args and _simple(v.args[0]) == dest
                   for part in stmt.body if isinstance(part, ast.If) for v in _walk(part.test)):
                return True
            return _path_use(dest, stmt.body[:1]) if isinstance(stmt, ast.With) else False
        if not _unchanged(stmt, {dest}):
            break
        for item in _walk(stmt):
            if (isinstance(item, ast.Attribute) and _simple(item.value) == dest
                    and item.attr in {"open", "exists", "is_file", "read_bytes", "read_text", "stat"}):
                return True
            if (isinstance(item, ast.Call) and _callee(item).endswith("_ready")
                    and item.args and _simple(item.args[0]) == dest):
                return True
            if (isinstance(item, ast.Call) and _callee(item) in {"join", "joinpath", "join_path"}
                    and item.args and _simple(item.args[-1]) == dest):
                return True
        if isinstance(stmt, (ast.Return, ast.Raise)):
            break
    return False


def _derived_base(stmt, name):
    if _simple(_target(stmt)) != name:
        return False
    value = stmt.value
    if isinstance(value, ast.Subscript) and isinstance(value.slice, ast.Slice):
        end = value.slice.upper
        if not (isinstance(end, ast.UnaryOp) and isinstance(end.op, ast.USub)):
            return False
        value = end.operand
        if _callee(value) != "len":
            return False
    elif _callee(value) != "removesuffix":
        return False
    return (len(value.args) == 1 and isinstance(value.args[0], ast.Constant)
            and isinstance(value.args[0].value, str) and value.args[0].value.startswith("."))


def _suffix_guard(stmt, name, suffix, parents):
    guard = parents[stmt]
    if not (isinstance(guard, ast.If) and guard.body == [stmt]
            and isinstance(guard.test, ast.UnaryOp) and isinstance(guard.test.op, ast.Not)):
        return False
    call = guard.test.operand
    if not (_callee(call) == "endswith" and isinstance(call.func, ast.Attribute)
            and len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Constant)
            and call.args[0].value == "." + suffix):
        return False
    value = call.func.value
    if isinstance(value, ast.Call) and _simple(value.func) == "str" and len(value.args) == 1:
        value = value.args[0]
    return _simple(value) == name


def _path_receiver(base):
    while isinstance(base, ast.BinOp) and isinstance(base.op, ast.Div):
        base = base.left
    return bool(_roles(base) & _PATH)


def _path_sink(call, path):
    return (isinstance(call, ast.Call) and path in call.args and not _roles(call) & _TEMPLATE
            and bool(_roles(call) & _IO or _callee(call).lower().endswith("save")
                     or _callee(call).lower() in {"imwrite", "fwrite"}))


def _path_projection(node, name, suffix, parents, stmt, after, joined):
    """Require a matching path construction and read, or two equivalent leaves."""
    parent = parents[node]
    if isinstance(parent, ast.IfExp) and node in (parent.body, parent.orelse):
        other = parent.orelse if node is parent.body else parent.body
        if isinstance(other, ast.JoinedStr) and len(other.values) >= 3:
            separator, field, end = other.values[-3:]
            if (isinstance(separator, ast.Constant) and separator.value.endswith(("/", "\\"))
                    and isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                    and field.conversion == -1 and field.format_spec is None
                    and isinstance(end, ast.Constant) and end.value == "." + suffix
                    and isinstance(stmt, ast.Return) and stmt.value is parent):
                return True
    if node is getattr(stmt, "value", None) and _simple(_target(stmt)):
        dest = _target(stmt).id
        if _words(dest) & _PATH:
            for part in after[:3]:
                if not _unchanged(part, {dest, name}):
                    break
                value = getattr(part, "value", None)
                if (_callee(value) == "join" and value.args and _simple(value.args[-1]) == dest
                        and isinstance(value.func, ast.Attribute)
                        and (_roles(value.func.value) & {"path", "url"}
                             or _roles(_target(part)) & _PATH)):
                    return True
                if isinstance(part, ast.With):
                    call = part.items[0].context_expr
                    if (_callee(call) == "open" and call.args and _simple(call.args[0]) == dest
                            and _words(name) & _PATH):
                        return True
    if isinstance(parent, ast.Return) and isinstance(parents[parent], ast.If):
        guard = parents[parent]
        if (parent in guard.body and isinstance(guard.test, ast.BoolOp)
                and isinstance(guard.test.op, ast.Or) and len(guard.test.values) >= 2):
            checks = guard.test.values
            if all(_callee(test) == "endswith" and isinstance(test.func, ast.Attribute)
                   and _simple(test.func.value) and len(test.args) == 1
                   and isinstance(test.args[0], ast.Constant) and test.args[0].value == "." + suffix
                   for test in checks):
                bases = {_simple(test.func.value) for test in checks}
                inputs = {}
                for part in guard.body[:guard.body.index(parent)]:
                    arg = _simple(_target(part))
                    if not arg or arg in inputs or arg in bases:
                        return False
                    inputs[arg] = part.value
                reduction = inputs.get(name)
                if _callee(reduction) not in {"min", "max"} or reduction.keywords:
                    return False
                consumed = set()
                for arg in reduction.args:
                    cast = inputs.get(_simple(arg))
                    if _callee(cast) != "int" or len(cast.args) != 1:
                        return False
                    part = cast.args[0]
                    if (not isinstance(part, ast.Subscript) or not isinstance(part.slice, ast.Slice)
                            or part.slice.lower or part.slice.step or not _drops_suffix(part.slice.upper, suffix)):
                        return False
                    consumed.add(_simple(part.value))
                return len(bases) >= 2 and consumed == bases
    if joined:
        keyword = parents[parent]
        if (isinstance(keyword, ast.keyword) and keyword.arg and {"file", "name"} <= _words(keyword.arg) and not _words(keyword.arg) & _TEMPLATE
                and _roles(parent.args[0]) & _PATH and _callee(parents[keyword])
                and not _roles(parents[keyword]) & (_TEMPLATE | {"exec", "remove", "rename", "delete"})):
            return True
    if not (isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node):
        return False
    root = parent.left
    while isinstance(root, ast.BinOp) and isinstance(root.op, ast.Div):
        root = root.left
    if isinstance(root, ast.Attribute) and root.attr == "parent":
        root = root.value
    dest = _simple(_target(stmt))
    if (dest and _words(dest) & _PATH and stmt.value is parent and _path_receiver(root)
            and after and isinstance(after[0], ast.If)):
        guard = after[0]
        if (_callee(guard.test) in {"exists", "is_file"} and isinstance(guard.test.func, ast.Attribute)
                and _simple(guard.test.func.value) == dest and isinstance(guard.body[0], ast.With)):
            stream = guard.body[0].items[0].context_expr
            if _callee(stream) == "open" and len(stream.args) == 1 and _simple(stream.args[0]) == dest:
                return not stream.keywords
    if _callee(root) != "Path" or not root.args:
        return False
    consumer = parents[parent]
    if (isinstance(consumer, ast.Attribute) and consumer.attr in {"read_text", "read_bytes", "is_file"}
            and isinstance(parents[consumer], ast.Call) and parents[consumer].func is consumer):
        return True
    dest = _simple(_target(stmt))
    if (dest and dest != name and stmt.value is parent and _words(dest) & _PATH
            and after and isinstance(after[0], ast.With)):
        call = after[0].items[0].context_expr
        return (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == "open" and _simple(call.func.value) == dest
                and not call.args and all(k.arg in {"encoding", "errors", "newline"} for k in call.keywords))
    return False


def projected_kind(node, name, suffix, parents, neighbors, joined):
    stmt = _statement(node, parents)
    parent = parents[node]
    dest = _target(stmt)
    before, after = neighbors(stmt, parents)
    roles = _words(name)
    if (isinstance(stmt, ast.Raise) or (_roles(dest) | roles | _words(suffix)) & _TEMPLATE
            or any(isinstance(v, ast.NamedExpr) for v in _walk(stmt))):
        return None
    from .repair_learning import _RISK, _SPECIAL
    if (suffix.lower() not in _SPECIAL and not (_words(name) | _roles(dest)) & _RISK
            and _path_projection(node, name, suffix, parents, stmt, after, joined)
            and not any(isinstance(v, ast.Call) and _roles(v) & _RISK
                        for part in (stmt, *after) for v in _walk(part))):
        return "filename"
    if isinstance(parent, ast.Call):
        if (_callee(parent) in {"open", "rename", "replace", "remove", "unlink", "rmdir"}
                or _roles(parent) & _TEMPLATE or any(_words(k.arg) & _TEMPLATE for k in parent.keywords)):
            return None
        if node in parent.args and parent.args[-1] is node and len(parent.args) >= 2:
            if _callee(parent) in {"join_path", "concat_path"} and _roles(dest) & _PATH:
                return "filename"
        if joined:
            outer = parents[parent]
            if isinstance(outer, ast.Call) and parent in outer.args:
                if any(_peer(v, name, suffix) for v in _walk(outer)):
                    return "filename"
                if (_roles(outer) & {"save", "load", "dump", "write", "read"}
                        and not _roles(outer) & _TEMPLATE):
                    return "filename"
                if "cache" in _roles(outer) and "digest" in roles:
                    return "filename"
            if (isinstance(dest, ast.Name) and "save" in _words(dest.id)
                    and any(isinstance(v, ast.Call) and _roles(v) & (_words(dest.id) - _PATH - {"save"})
                            and any(_simple(a) == dest.id for a in v.args)
                            for part in after[:6] for v in _walk(part))):
                return "filename"
            if (isinstance(dest, ast.Subscript) and isinstance(dest.slice, ast.Constant)
                    and isinstance(dest.slice.value, str) and _words(dest.slice.value) & (_PATH | {"dest"})
                    and after and any(isinstance(v, ast.Subscript) and isinstance(v.ctx, ast.Load)
                                      and ast.dump(v.value) == ast.dump(dest.value)
                                      and ast.dump(v.slice) == ast.dump(dest.slice)
                                      for v in _walk(after[0]))):
                return "filename"
            if isinstance(dest, ast.Name) and _roles(dest) & _PATH:
                for part in after[:6]:
                    if not _unchanged(part, {dest.id}):
                        break
                    if any(isinstance(c, ast.Call) and _roles(c) & {"download", "upload"}
                           and any(_simple(a) == dest.id for a in c.args) for c in _walk(part)):
                        return "filename"
            if isinstance(dest, ast.Name) and _path_use(dest.id, after):
                return "filename"
            if _path_flow(node, name, suffix, stmt, parents, before, after, joined):
                return "filename"
            return None
        if (_callee(parent) == "Path" and parent.args == [node] and _simple(dest) == name
                and _suffix_guard(stmt, name, suffix, parents)):
            return "filename"
        if (_callee(parent) == "startswith" and parent.args == [node]
                and isinstance(parent.func, ast.Attribute) and _simple(parent.func.value)
                and isinstance(parents[parent], ast.BoolOp) and isinstance(parents[parent].op, ast.Or)):
            if any(isinstance(v, ast.Compare) and _simple(v.left) == _simple(parent.func.value)
                   and len(v.ops) == 1 and isinstance(v.ops[0], ast.Eq)
                   and _simple(v.comparators[0]) == name for v in parents[parent].values):
                return "dotted_name"
        if (_callee(parent) == "Path" and len(parent.args) > 1 and parent.args[-1] is node
                and _words(name) & _PATH and isinstance(parents[parent], ast.Return)):
            return "filename"
        if ("builder" in _roles(parent) and name.endswith("name") and before
                and any(isinstance(v, ast.FormattedValue) and _simple(v.value) == name
                        for v in _walk(before[-1]))):
            return "filename"
        if (_roles(parent) & {"logger", "handler"} and roles & _LABEL
                and any(isinstance(v, ast.Attribute) and v.attr == suffix for v in _walk(parent))):
            return "dotted_name"
        if (roles & _PATH and node in parent.args and isinstance(parent.func, ast.Name)
                and any(isinstance(v, ast.Subscript) and isinstance(v.slice, ast.Constant)
                        and v.slice.value == suffix for v in parent.args)):
            fn = stmt
            while fn in parents and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = parents[fn]
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and _simple(parent.func) == fn.name:
                args = fn.args.posonlyargs + fn.args.args
                index = parent.args.index(node)
                if index < len(args) and args[index].arg == name:
                    return "dotted_name"
        if _callee(parent) in ("exists", "isfile", "isdir") and roles & _PATH:
            return "filename"
    if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node:
        consumer = parents[parent]
        if _path_receiver(parent.left):
            if (_simple(dest) and after and _callee(getattr(after[0], "value", None)) == "open"):
                stream = after[0].value
                if (stream.args and _simple(getattr(stream.args[0], "func", None)) == "str"
                        and len(stream.args[0].args) == 1 and _simple(stream.args[0].args[0]) == dest.id):
                    return "filename"
            if isinstance(consumer, ast.keyword) and _words(consumer.arg) & (_PATH | {"fpath"}):
                return "filename"
            path = parent
            if _simple(getattr(consumer, "func", None)) == "str" and consumer.args == [parent]:
                path, consumer = consumer, parents[consumer]
            if _path_sink(consumer, path):
                return "filename"
            if (isinstance(consumer, ast.IfExp) and consumer.body is parent
                    and isinstance(consumer.orelse, ast.Constant) and consumer.orelse.value is None
                    and _simple(dest) and after and isinstance(after[0], ast.If)
                    and _simple(after[0].test) == dest.id
                    and any(isinstance(c, ast.Call) and _roles(c) & _IO
                            and any(_simple(a) == dest.id for a in c.args) for c in _walk(after[0]))):
                return "filename"
            if isinstance(consumer, ast.Return):
                return "filename"
        if (_callee(parent.left) == "Path" and _simple(dest) and after
                and any(_simple(v) == dest.id and _callee(parents[v]) == "str" and
                        isinstance(parents[parents[v]], ast.Call) and
                        any(_simple(a) == name for a in parents[parents[v]].args)
                        for v in _walk(after[0]))):
            return "filename"
        if parent is getattr(stmt, "value", None) and _path_use(_simple(dest), after):
            return "filename"
    if (isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node
            and isinstance(stmt, ast.Assign) and stmt.value is parent and _simple(dest)
            and _roles(dest) & _PATH and after):
        consumer = getattr(after[0], "value", None)
        if (_callee(consumer) == "with_suffix" and isinstance(consumer.func, ast.Attribute)
                and _simple(consumer.func.value) == dest.id and len(consumer.args) == 1
                and not consumer.keywords and isinstance(consumer.args[0], ast.Constant)
                and isinstance(consumer.args[0].value, str)
                and re.fullmatch(r"\.[A-Za-z0-9]+", consumer.args[0].value)
                and consumer.args[0].value != "." + suffix and _simple(_target(after[0]))):
            return "filename"
    if (isinstance(parent, ast.Tuple) and parent is getattr(stmt, "value", None) and _simple(dest)
            and _words(name) & _PATH and after and _unchanged(after[0], {dest.id, name})):
        # Related file and directory alternatives used by the same suffix test.
        for alternative in parent.elts:
            if not isinstance(alternative, ast.JoinedStr) or len(alternative.values) != 2:
                continue
            field, tail = alternative.values
            if (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                    and field.conversion == -1 and field.format_spec is None
                    and isinstance(tail, ast.Constant)
                    and re.fullmatch(r"/[A-Za-z0-9_]+\." + re.escape(suffix), tail.value)
                    and any(_callee(v) == "endswith" and len(v.args) == 1
                            and _simple(v.args[0]) == dest.id for v in _walk(after[0]))):
                return "filename"
    if _path_flow(node, name, suffix, stmt, parents, before, after, joined):
        return "filename"
    if (_paired_alternatives(node, name, suffix, parents, stmt)
            or _guarded_projection(node, name, stmt, parents, after, neighbors)
            or _checked_lookup(node, name, parents, stmt)
            or _semantic_keyword(node, name, parents, before, stmt, neighbors)):
        return "dotted_name"
    if _correlated_field(node, name, suffix, stmt, parents, before, after):
        return "dotted_name"
    if _direct_usage(node, name, suffix, stmt, parents, before, after):
        return "dotted_name"
    if isinstance(parent, ast.Return) and isinstance(parents[parent], ast.If):
        _, siblings = neighbors(parents[parent], parents)
        if any(isinstance(v, ast.Return) and _peer(v.value, name)
               for s in siblings[:2] for v in _walk(s)):
            return "filename"
    if isinstance(parent, ast.Assign):
        if _simple(dest) == name and _suffix_guard(stmt, name, suffix, parents):
            return "filename"
        if (_simple(dest) == name and suffix.isdecimal() and "version" in roles
                and isinstance(parents[parent], ast.If) and parents[parent].body == [parent]):
            test = parents[parent].test
            if (isinstance(test, ast.Compare) and _callee(test.left) == "group"
                    and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is)
                    and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None):
                return "dotted_name"
        if (_simple(dest) == name and before and isinstance(_target(before[-1]), ast.Tuple)
                and _callee(before[-1].value) == "split" and _path_use(name, after[:1])):
            return "filename"
        if (_simple(dest) and _simple(dest) == suffix and roles & _LABEL
                and any(_simple(item) == suffix and isinstance(item.ctx, ast.Load)
                        for s in after[:4] for item in _walk(s))):
            return "dotted_name"
        if (_simple(dest) and _roles(dest) & _LABEL and roles & _LABEL and after
                and any(_simple(v) == dest.id and isinstance(parents[v], (ast.Call, ast.Tuple))
                        and isinstance(v.ctx, ast.Load) for s in after[:6] for v in _walk(s))):
            return "dotted_name"
        guard = parents[parent]
        if isinstance(guard, ast.If) and _simple(dest) and before and _simple(_target(before[-1])) == name:
            while isinstance(parents.get(guard), ast.If) and guard in parents[guard].orelse:
                guard = parents[guard]
            _, following = neighbors(guard, parents)
            if (any(_simple(_target(s)) == _simple(dest) and _callee(s.value) == "basename"
                    for s in guard.body) and _path_use(_simple(dest), following[:1])):
                return "filename"
        if (_simple(dest) and roles & _LABEL and any(
                suffix.lower() in _roles(c) and isinstance(c, ast.Call)
                and any(_simple(a) == dest.id for a in c.args) for part in after[:4] for c in _walk(part))):
            return "dotted_name"
        if roles & _PATH and _roles(dest) & _PATH and name != _simple(dest):
            return "filename"
        if (isinstance(dest, ast.Attribute) and dest.attr == "__qualname__"
                and _simple(dest.value) == suffix and before and _simple(_target(before[-1])) == name
                and isinstance(before[-1].value, ast.JoinedStr)):
            return "qualified_name"
    if (isinstance(parent, ast.IfExp) and roles & _PATH and _roles(dest) & _PATH
            and node is parent.orelse and _simple(parent.body) == name):
        return "filename"
    if isinstance(parent, ast.Subscript) and parent.slice is node:
        if (isinstance(parent.ctx, ast.Store) and isinstance(getattr(stmt, "value", None), ast.Attribute)
                and stmt.value.attr == suffix):
            return "dotted_name"
        if before and _derived_base(before[-1], name):
            return "dotted_name"
    if isinstance(parent, ast.Call) and _callee(parent) == "get" and before and _derived_base(before[-1], name):
        return "dotted_name"
    if (isinstance(parent, ast.Compare) and isinstance(parent.left, ast.Call)
            and _callee(parent.left).endswith("qualified_name") and parent.left.args
            and isinstance(parent.left.args[0], ast.Attribute) and parent.left.args[0].attr == suffix):
        return "qualified_name"

    # Explicit projections in the same scope. Do not treat arbitrary nearby
    # strings as corroboration of an unrelated lookup or path.
    if isinstance(parent, ast.Subscript) and isinstance(parent.ctx, ast.Store):
        if isinstance(stmt, ast.Assign) and _simple(parent.value):
            value = stmt.value
            if (isinstance(value, ast.Call) and suffix.lower() in _roles(value)
                    and _roles(value) & {"get", "make", "create"}):
                return "dotted_name"
            if (isinstance(value, ast.Call) and _callee(value) in {"float", "int", "str", "bool"}
                    and value.args and isinstance(value.args[0], ast.Subscript)):
                guard = parents[stmt]
                if (isinstance(guard, ast.If) and any(
                        isinstance(k, ast.Subscript) and isinstance(k.ctx, ast.Store)
                        and _simple(k.value) == parent.value.id and isinstance(k.slice, ast.Constant)
                        and isinstance(k.slice.value, str) and k.slice.value.endswith("." + suffix)
                        for part in guard.orelse for k in _walk(part))):
                    return "dotted_name"
                if before and _simple(_target(before[-1])) == name:
                    ident = before[-1].value
                    index = _simple(value.args[0].slice)
                    if (index and isinstance(ident, ast.Attribute) and ident.attr == "name"
                            and isinstance(ident.value, ast.Call)
                            and any(_simple(a) == index for a in ident.value.args)):
                        return "dotted_name"
        if (isinstance(parents[stmt], ast.If) and any(
                isinstance(c, ast.Compare) and _simple(c.left) == name and isinstance(c.ops[0], ast.Eq)
                for c in _walk(parents[stmt].test))):
            _, following = neighbors(parents[stmt], parents)
            if any(isinstance(v, ast.Subscript) and ast.dump(v.value) == ast.dump(parent.value)
                   and _peer(v.slice, name) for part in following[:2] for v in _walk(part)):
                return "dotted_name"
        if any(isinstance(v, ast.Subscript) and ast.dump(v.value) == ast.dump(parent.value)
               and _peer(v.slice, name) and not _peer(v.slice, name, suffix)
               for v in _nearby(stmt, name, neighbors, parents)):
            return "dotted_name"
        return None
    if isinstance(parent, (ast.Subscript, ast.Compare, ast.Dict, ast.Tuple, ast.Set)):
        if any(_peer(v, name) for v in _nearby(stmt, name, neighbors, parents)):
            return "dotted_name"
    if isinstance(parent, ast.Yield) and after and isinstance(after[0], ast.Expr):
        emit = after[0].value
        if isinstance(emit, ast.Yield) and _peer(emit.value, name) and not _peer(emit.value, name, suffix):
            return "filename"
    if (isinstance(parent, ast.Tuple) and isinstance(parents[parent], ast.Return)
            and before and _simple(_target(before[-1])) == name
            and any(_callee(c) in {"rsplit", "splitext"} for c in _walk(before[-1]))
            and any(isinstance(v, ast.JoinedStr) and len(v.values) > 1
                    and isinstance(v.values[0], ast.FormattedValue) and _simple(v.values[0].value) == name
                    for v in parent.elts)):
        return "filename"
    if isinstance(parent, ast.List) and isinstance(parents[parent], ast.BinOp):
        expr = parents[parent]
        other = expr.right if expr.left is parent else expr.left
        if (isinstance(expr.op, ast.Add) and isinstance(other, ast.ListComp)
                and _peer(other.elt, name) and not any(name in _local_targets(gen.target)
                                                        for gen in other.generators)):
            return "dotted_name"
    if isinstance(parent, ast.Assign) and _simple(dest) and _simple(dest) != name:
        for v in _nearby(stmt, name, neighbors, parents):
            if _peer(v, name) or _peer(v, dest.id):
                return "dotted_name"
    if isinstance(parent, ast.Call) and node in parent.args and not parent.keywords:
        if "load" in _roles(parent) and any(
                isinstance(v, ast.Constant) and v.value == suffix
                for arg in parent.args if isinstance(arg, ast.BinOp) for v in _walk(arg)):
            return "qualified_name"
        if _callee(parent) == "get":
            if isinstance(parent.func, ast.Attribute):
                for call in _nearby(stmt, name, neighbors, parents):
                    if (isinstance(call, ast.Call) and call is not parent and call.args
                            and ast.dump(call.func) == ast.dump(parent.func)
                            and _peer(call.args[0], name) and not _peer(call.args[0], name, suffix)):
                        return "dotted_name"
            return None
        if (_roles(parent) & {"mapping", "mapper", "map"} and
                any(isinstance(v, ast.Constant) and v.value == "." + suffix
                    for s in after[:2] for v in _walk(s))):
            return "dotted_name"
        if any(_peer(v, name) for v in _nearby(stmt, name, neighbors, parents)):
            return "dotted_name"
    if isinstance(parent, ast.keyword) and parent.arg:
        call = parents[parent]
        if (isinstance(call, ast.Call) and "filename" in _words(parent.arg)
                and not (_roles(call) | _words(parent.arg)) & _TEMPLATE
                and any(k.arg in ("stream", "fileobj") and isinstance(k.value, ast.Name)
                        for k in call.keywords)):
            return "filename"
        if (isinstance(call, ast.Call) and not (_roles(call) | _words(parent.arg)) & _TEMPLATE
                and _words(name) & _LABEL and _words(parent.arg) & {"name", "key", "label"}):
            if suffix.lower() in _words(parent.arg) & _roles(call):
                return "dotted_name"
            if any(_peer(peer, name) and not _peer(peer, name, suffix)
                   for peer in _nearby(stmt, name, neighbors, parents)):
                return "dotted_name"
    if isinstance(parent, ast.keyword) and _words(parent.arg) & _LABEL:
        loop = stmt
        while loop in parents and not isinstance(loop, (ast.For, ast.FunctionDef, ast.AsyncFunctionDef)):
            loop = parents[loop]
        if (isinstance(loop, ast.For) and _simple(loop.target) == name
                and _callee(loop.iter) == "range" and parent.arg == "prefix"):
            return "dotted_name"
        call = parents[parent]
        if (not _roles(call) & _TEMPLATE and isinstance(call, ast.Call)
                and any(_peer(v, name) for v in _nearby(stmt, name, neighbors, parents))):
            return "dotted_name"
    return None


def _local_targets(target):
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.List, ast.Tuple)):
        return set().union(*(_local_targets(t) for t in target.elts))
    return set()


def _round_trip(call, suffix, parents):
    """The projected suffix is stripped immediately from the transformed value."""
    result = parents.get(call)
    if isinstance(result, ast.Subscript):
        result = parents.get(result)
    if not isinstance(result, ast.Attribute) or result.attr != "removesuffix":
        return False
    outer = parents.get(result)
    return (isinstance(outer, ast.Call) and len(outer.args) == 1
            and isinstance(outer.args[0], ast.Constant) and outer.args[0].value == "." + suffix)


def _collection_field(scope, gen, node, name, parents):
    """Match the key/value binding, never another comprehension or outer name."""
    source = gen.iter
    if isinstance(scope, ast.DictComp) and node is scope.key:
        if (_callee(source) == "items" and not source.args and not source.keywords
                and isinstance(gen.target, ast.Tuple) and len(gen.target.elts) == 2
                and _simple(gen.target.elts[0]) == name and _simple(gen.target.elts[1])
                and _simple(scope.value) == _simple(gen.target.elts[1])):
            return True
        if _simple(scope.value) not in {"int", "float", "bool", "str", "bytes"}:
            return False
    elif isinstance(scope, ast.DictComp):
        return False
    elif isinstance(scope.elt, ast.Subscript) and scope.elt.slice is node:
        return (isinstance(scope.elt.value, ast.Name) and _simple(gen.target) == name
                and scope.elt.value.id != name and isinstance(source, (ast.Name, ast.Attribute))
                and bool(_roles(source) & {"names", "ids", "labels"}))
    elif not (node is scope.elt and (isinstance(scope, ast.ListComp)
                                    or _callee(parents[scope]) == "fromkeys")):
        return False
    if _simple(gen.target) != name or not isinstance(source, (ast.Name, ast.Attribute)):
        return False
    words = _roles(source)
    return bool((name + "s") in words or name in words and "names" in words
                or name == "name" and isinstance(source, ast.Name) and source.id.isupper()
                and _callee(parents[scope]) == "fromkeys")


def scoped_components(scope, parents, bound, private):
    """Recognize local projections without treating a nested binding as a function local."""
    if any(isinstance(v, ast.NamedExpr) for v in ast.walk(scope)):
        return
    if isinstance(scope, ast.Lambda):
        local = {a.arg for a in scope.args.args + scope.args.posonlyargs}
        roots = [scope.body]
        gen = None
    else:
        if len(scope.generators) != 1 or scope.generators[0].is_async:
            return
        gen = scope.generators[0]
        local = _local_targets(gen.target)
        roots = [scope.key, scope.value] if isinstance(scope, ast.DictComp) else [scope.elt]
        for predicate in gen.ifs:
            if (isinstance(predicate, ast.Compare) and len(predicate.ops) == 1
                    and isinstance(predicate.ops[0], ast.Eq) and _callee(predicate.left) == "basename"
                    and len(predicate.left.args) == 1 and _simple(predicate.left.args[0]) in local):
                leaf = predicate.comparators[0]
                if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str):
                    match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.([A-Za-z0-9_]{1,12})", leaf.value)
                    if (match and match[1] not in local and match[1] in bound(scope, parents)
                            and not private(match[1]) and not private(match[2])):
                        yield leaf
        if isinstance(scope, ast.GeneratorExp):
            terms = scope.elt.values if isinstance(scope.elt, ast.BoolOp) else [scope.elt]
            for term in terms:
                if not (isinstance(term, ast.Compare) and len(term.ops) == 1
                        and isinstance(term.ops[0], ast.In) and isinstance(term.comparators[0], ast.Set)):
                    continue
                choices = term.comparators[0].elts
                if len(choices) == 2 and _simple(choices[0]) in local and isinstance(choices[1], ast.Constant):
                    key = choices[0].id
                    if (not key.startswith("_") and not private(key) and isinstance(choices[1].value, str)
                            and re.fullmatch(r"\{" + re.escape(key) + r"\}\.[0-9]+", choices[1].value)):
                        yield choices[1]
        if isinstance(gen.iter, ast.Tuple):
            for leaf in gen.iter.elts:
                if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str):
                    match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.([A-Za-z0-9_]{1,12})", leaf.value)
                    if (match and match[1] in bound(scope, parents) and not private(match[1])
                            and not private(match[2]) and any(
                                _peer(v, *match.groups()) for v in _walk(gen.iter))):
                        yield leaf
    for root in roots:
        for node in _walk(root):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            match = re.fullmatch(r"\{([A-Za-z]\w*)\}\.([A-Za-z0-9_]{1,64})", node.value)
            if not match:
                continue
            name, suffix = match.groups()
            if (name not in local or private(name) or private(suffix)
                    or (_words(name) | _words(suffix)) & _TEMPLATE):
                continue
            parent = parents[node]
            if isinstance(parent, ast.Call) and node in parent.args and _round_trip(parent, suffix, parents):
                yield node
            elif gen is None:
                continue
            elif (isinstance(scope, ast.DictComp) and _simple(scope.key) == name
                  and _simple(gen.target) == name and isinstance(parent, ast.BinOp)
                  and isinstance(parent.op, ast.Add) and parent.right is node and _simple(parent.left)
                  and parents[parent] is scope.value and isinstance(scope.value, ast.Call)
                  and parent in scope.value.args and any(
                      isinstance(arg, ast.Subscript) and isinstance(arg.slice, ast.BinOp)
                      and isinstance(arg.slice.op, ast.Add) and _simple(arg.slice.left) == parent.left.id
                      and _peer(arg.slice.right, name, suffix) for arg in scope.value.args)):
                yield node
            elif (_extended_rows(scope, gen, node, name, suffix, parents)
                  or _parallel_projection(scope, gen, node, name, suffix, parents)):
                yield node
            elif _collection_field(scope, gen, node, name, parents):
                yield node
            elif (isinstance(parent, ast.IfExp) and node is parent.body
                  and _simple(parent.test) == name and isinstance(parent.orelse, ast.Constant)
                  and parent.orelse.value == suffix):
                yield node
            elif (isinstance(parent, ast.keyword) and parent.arg and _words(parent.arg) & _LABEL
                  and any(isinstance(v, ast.keyword) and v.arg == parent.arg and _simple(v.value) == name
                          for v in _walk(root))):
                yield node
            elif (isinstance(parent, ast.Call) and node in parent.args and "prefix" in _roles(parent)
                  and _callee(gen.iter) == "range" and isinstance(parents[parent], ast.keyword)
                  and parents[parent].arg == "prefix"):
                yield node
            elif (isinstance(scope, ast.DictComp) and node is scope.key
                  and any(_peer(scope.value, other, suffix) for other in local - {name})):
                yield node
            elif (node is root or isinstance(root, ast.Tuple) and node in root.elts) and (
                    _callee(gen.iter).startswith("named_")
                    or isinstance(gen.iter, ast.Attribute) and gen.iter.attr.endswith(name + "s")):
                yield node


def _siblings(node, name, suffix, parents):
    """Match projections of one receiver or base in the same lexical scope."""
    scope = node
    while scope in parents and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        scope = parents[scope]
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    peers = []
    writes = 0
    for stmt in scope.body:
        for item in _walk(stmt):
            if isinstance(item, ast.Name) and item.id == name and not isinstance(item.ctx, ast.Load):
                writes += 1
            if _peer(item, name) and not _peer(item, name, suffix):
                peers.append(item)
    return bool(peers) and writes <= 1


def _direct_usage(node, name, suffix, stmt, parents, before, after):
    """Check correspondence between the computed name and its actual use."""
    parent = parents[node]
    dest = _simple(_target(stmt))
    if isinstance(parent, ast.Call) and node in parent.args and _callee(parent) == "get":
        if isinstance(parent.func, ast.Attribute):
            before = before[-32:]
            for i, part in enumerate(before):
                local = _simple(_target(part))
                if (local and _peer(part.value, name) and not _peer(part.value, name, suffix)
                        and i + 1 < len(before) and all(_unchanged(v, {name}) for v in before[i + 1:])
                        and any(isinstance(c, ast.Call) and ast.dump(c.func) == ast.dump(parent.func)
                                and c.args and _simple(c.args[0]) == local for c in _walk(before[i + 1]))):
                    return True
        if after and isinstance(after[0], ast.If) and isinstance(parent.func, ast.Attribute):
            for other in _walk(after[0]):
                if (isinstance(other, ast.Call) and other.args
                        and ast.dump(other.func) == ast.dump(parent.func)
                        and isinstance(other.args[0], ast.JoinedStr)
                        and isinstance(other.args[0].values[-1], ast.Constant)
                        and other.args[0].values[-1].value == "." + suffix
                        and any(_simple(v) == name for v in _walk(other.args[0]))):
                    return True
    if isinstance(parent, ast.Subscript) and isinstance(parent.ctx, ast.Store):
        guard = parents[stmt]
        if isinstance(guard, ast.If) and stmt in guard.orelse:
            if any(isinstance(v, ast.Subscript) and isinstance(v.ctx, ast.Store)
                   and ast.dump(v.value) == ast.dump(parent.value)
                   and _peer(v.slice, name) and not _peer(v.slice, name, suffix)
                   for part in guard.body for v in _walk(part)):
                return True
        if isinstance(getattr(stmt, "value", None), ast.JoinedStr) and stmt.value.values:
            end = stmt.value.values[-1]
            return isinstance(end, ast.Constant) and end.value == "." + suffix
        if _words(name) & _LABEL and _siblings(node, name, suffix, parents):
            return bool(_simple(parent.value) and any(
                isinstance(v, ast.Compare) and isinstance(v.ops[0], (ast.In, ast.NotIn))
                and _simple(v.comparators[0]) == _simple(parent.value)
                for part in before for v in _walk(part)))
    if isinstance(parent, ast.Assign) and dest and dest != name and after:
        for value in _walk(after[0]):
            if (isinstance(value, ast.Compare) and _simple(value.left) == dest
                    and isinstance(value.ops[0], (ast.In, ast.NotIn)) and _words(name) & _LABEL):
                return True
            if (_callee(value) == "get" and value.args and _simple(value.args[0]) == dest
                    and (_siblings(node, name, suffix, parents)
                         or any(_derived_base(s, name) for s in before[-4:]))):
                return True
    return False


def _extended_rows(scope, gen, node, name, suffix, parents):
    """Match columns in a list initialization and an immediately following extension."""
    from ._diagnostic import _private
    from .repair_learning import _BLOCKED, _RISK, _SPECIAL

    if (not isinstance(scope, (ast.GeneratorExp, ast.ListComp)) or gen.ifs
            or not isinstance(scope.elt, ast.Tuple) or node not in scope.elt.elts
            or not isinstance(gen.target, ast.Tuple) or not _simple(gen.iter)
            or suffix.lower() in _SPECIAL or _words(suffix) & _BLOCKED):
        return False
    columns = [_simple(v) for v in gen.target.elts]
    if (not 2 <= len(columns) <= 8 or len(set(columns)) != len(columns) or name not in columns
            or any(not v or _private(v) or _words(v) & _BLOCKED for v in columns)
            or [name if v is node else _simple(v) for v in scope.elt.elts] != columns):
        return False
    call = parents[scope]
    if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
            or call.func.attr != "extend" or call.args != [scope] or call.keywords):
        return False
    dest = _simple(call.func.value)
    stmt = parents[call]
    owner = parents.get(stmt)
    if (not dest or _private(dest) or _words(dest) & _BLOCKED or not isinstance(stmt, ast.Expr)
            or not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef))
            or _words(owner.name) & _BLOCKED or stmt not in owner.body or not owner.body.index(stmt)):
        return False
    before = owner.body[owner.body.index(stmt) - 1]
    if not isinstance(before, ast.Assign) or _simple(_target(before)) != dest:
        return False
    peer = before.value
    if (not isinstance(peer, ast.ListComp) or not isinstance(peer.elt, ast.Tuple)
            or len(peer.elt.elts) != len(columns) or not 1 <= len(peer.generators) <= 2
            or any(g.ifs or g.is_async for g in peer.generators)
            or ast.dump(peer.generators[-1].target) != ast.dump(gen.target)
            or any(isinstance(v, ast.NamedExpr) for v in ast.walk(peer))):
        return False
    for col, value in zip(columns, peer.elt.elts):
        if col == name:
            if not _peer(value, name) or _peer(value, name, suffix):
                return False
        elif _simple(value) != col:
            return False
    return not any(isinstance(v, ast.Call) and _words(_callee(v)) & (_RISK | _TEMPLATE)
                   for part in owner.body for v in _walk(part))


def _parallel_projection(scope, gen, node, name, suffix, parents):
    """Match a second projection with the same iteration and consumer."""
    if gen.ifs or _simple(gen.target) != name or not _simple(gen.iter):
        return False
    if not isinstance(scope, ast.GeneratorExp) or scope.elt is not node:
        return False
    wrapper = parents[scope]
    starred = isinstance(wrapper, ast.Starred)
    call = parents[wrapper] if starred else wrapper
    if not isinstance(call, ast.Call) or not _simple(call.func) or len(call.args) != 1 or call.keywords:
        return False
    outer = parents[call]
    if (_roles(call) & _TEMPLATE or not starred and (
            not isinstance(outer, ast.keyword) or not outer.arg
            or (_words(outer.arg) | _roles(parents[outer])) & _TEMPLATE)):
        return False
    stmt = _statement(call, parents)
    block = getattr(parents[stmt], "body", None)
    if not isinstance(block, list) or stmt not in block:
        block = getattr(parents[stmt], "orelse", None)
    if not isinstance(block, list) or stmt not in block:
        return False
    i = block.index(stmt)
    names = {gen.iter.id, call.func.id}
    if not _unchanged(stmt, names):
        return False
    for part in block[max(i - 1, 0):i + 2]:
        if not _unchanged(part, names):
            continue
        for other in _walk(part):
            if (_callee(other) != call.func.id or not _simple(other.func)
                    or len(other.args) != 1 or other.keywords):
                continue
            arg = other.args[0]
            if starred:
                if not isinstance(arg, ast.Starred):
                    continue
                arg = arg.value
            else:
                keyword = parents[other]
                if (not isinstance(keyword, ast.keyword) or keyword.arg != outer.arg
                        or not _callee(parents[outer]) or not _callee(parents[keyword])
                        or ast.dump(parents[keyword].func) != ast.dump(parents[outer].func)):
                    continue
            if (isinstance(arg, ast.GeneratorExp) and len(arg.generators) == 1
                    and ast.dump(arg.generators[0]) == ast.dump(gen)
                    and _peer(arg.elt, name) and not _peer(arg.elt, name, suffix)):
                return True
    return False


def _correlated_field(node, name, suffix, stmt, parents, before, after):
    """Check branch, container and producer agreement before proposing a field."""
    parent = parents[node]
    dest = _target(stmt)
    if (isinstance(parent, ast.Subscript) and parent.slice is node and isinstance(parent.ctx, ast.Load)
            and _simple(parent.value) and before and after and _simple(_target(before[-1])) == name):
        producer = before[-1].value
        if (_callee(producer) == "join" and isinstance(producer.func, ast.Attribute)
                and isinstance(producer.func.value, ast.Constant) and producer.func.value.value == "."
                and len(producer.args) == 1 and isinstance(producer.args[0], ast.Subscript)):
            source = producer.args[0].value
            if (_callee(source) == "split" and isinstance(source.func, ast.Attribute)
                    and _simple(source.func.value) and len(source.args) == 1
                    and isinstance(source.args[0], ast.Constant) and source.args[0].value == "."
                    and any(isinstance(v, ast.Subscript) and isinstance(v.ctx, ast.Load)
                            and _simple(v.value) == parent.value.id and _simple(v.slice) == source.func.value.id
                            for v in _walk(after[0]))):
                return True
    if isinstance(parent, ast.Tuple) and isinstance(dest, ast.Subscript) and _simple(dest.slice) == name:
        guard = parents[stmt]
        if (isinstance(guard, ast.If) and _simple(dest.value) and stmt in guard.body
                and _unchanged(guard, {name, dest.value.id})):
            # Compare the complete assignment, changing only this literal.
            literal = ast.dump(node)
            shape = ast.dump(stmt)
            if shape.count(literal) == 1 and name.isascii() and name.isidentifier():
                peer = ast.JoinedStr(values=[
                    ast.FormattedValue(value=ast.Name(id=name, ctx=ast.Load()), conversion=-1, format_spec=None),
                    ast.Constant(value="." + suffix)])
                expected = shape.replace(literal, ast.dump(peer))
                return any(isinstance(v, ast.Assign) and ast.dump(v) == expected
                           for branch in guard.orelse for v in _walk(branch))
    if (_callee(parent) == "append" and isinstance(parent.func, ast.Attribute)
            and _simple(parent.func.value) and parent.args == [node] and re.fullmatch("0+", suffix)
            and before and _simple(_target(before[-1])) == name and after):
        conversion = before[-1].value
        following = getattr(after[0], "value", None)
        guard = parents[stmt]
        if (isinstance(guard, ast.If) and stmt in guard.body and isinstance(guard.test, ast.Compare)
                and len(guard.test.ops) == 1 and isinstance(guard.test.ops[0], ast.Eq)
                and _simple(guard.test.left) == name and ast.dump(guard.test.comparators[0]) == ast.dump(conversion)
                and _callee(conversion) == "int" and len(conversion.args) == 1
                and _simple(conversion.args[0]) == name and _callee(following) == "append"
                and ast.dump(following.func) == ast.dump(parent.func) and len(following.args) == 1
                and _callee(following.args[0]) == "str" and len(following.args[0].args) == 1
                and _simple(following.args[0].args[0]) == name):
            return True
    if isinstance(parent, ast.Compare) and parent.left is node and len(parent.ops) == 1:
        boolean = parents[parent]
        if isinstance(parent.ops[0], ast.In) and isinstance(boolean, ast.BoolOp) and isinstance(boolean.op, ast.Or):
            return any(isinstance(v, ast.Compare) and _simple(v.left) == name
                       and len(v.ops) == 1 and isinstance(v.ops[0], ast.In)
                       and _simple(v.comparators[0]) and _simple(v.comparators[0]) == _simple(parent.comparators[0])
                       for v in boolean.values)
    if isinstance(parent, ast.IfExp) and parent.body is node and _simple(parent.test) == name:
        keyword = parents[parent]
        return (isinstance(keyword, ast.keyword) and keyword.arg == name and _words(name) & _LABEL
                and isinstance(parent.orelse, ast.Constant) and parent.orelse.value is None)
    if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Add) and parent.right is node:
        lookup = parents[parent]
        if (isinstance(lookup, ast.Subscript) and isinstance(lookup.ctx, ast.Load)
                and lookup.slice is parent and _simple(lookup.value) and _simple(parent.left)):
            for part in after[:6]:
                if not _unchanged(part, {name, lookup.value.id, parent.left.id}):
                    break
                for other in _walk(part):
                    if (isinstance(other, ast.Subscript) and isinstance(other.ctx, ast.Load)
                            and _simple(other.value) == lookup.value.id and isinstance(other.slice, ast.BinOp)
                            and isinstance(other.slice.op, ast.Add) and _simple(other.slice.left) == parent.left.id
                            and _peer(other.slice.right, name) and not _peer(other.slice.right, name, suffix)):
                        return True
    if isinstance(parent, ast.Assign) and parent.value is node and _simple(dest):
        guard = parents[parent]
        if (isinstance(guard, ast.If) and guard.orelse == [stmt] and len(guard.body) == 1
                and _simple(_target(guard.body[0])) == dest.id and _simple(guard.body[0].value) == name
                and _words(dest.id) & _LABEL and _words(name) & _LABEL):
            return True
    if isinstance(parent, ast.Assign) and parent.value is node and _simple(dest) and before and after:
        if _derived_base(before[-1], name) and isinstance(after[0], ast.If):
            test = after[0].test
            if (isinstance(test, ast.Compare) and _simple(test.left) == dest.id and len(test.ops) == 1
                    and isinstance(test.ops[0], (ast.In, ast.NotIn)) and _simple(test.comparators[0])):
                return True
    if isinstance(parent, ast.Tuple) and len(parent.elts) == 2 and parent.elts[0] is node:
        if isinstance(parents[parent], ast.Yield) and isinstance(parents[stmt], ast.If):
            guard = parents[stmt]
            block = getattr(parents[guard], "body", None)
            if isinstance(block, list) and guard in block and _unchanged(guard, {name}):
                i = block.index(guard)
                return any(isinstance(part, ast.If) and _unchanged(part, {name})
                           and any(isinstance(v, ast.Yield) and isinstance(v.value, ast.Tuple)
                                   and len(v.value.elts) == 2 and _peer(v.value.elts[0], name)
                                   for v in _walk(part)) for part in block[max(0, i - 1):i + 2] if part is not guard)
    return False


def _same_reference(left, right):
    """Compare only stable-looking local names and direct attributes."""
    if isinstance(left, ast.Name):
        return _simple(right) == left.id
    return (isinstance(left, ast.Attribute) and isinstance(right, ast.Attribute)
            and left.attr == right.attr and _simple(left.value)
            and _simple(left.value) == _simple(right.value))


def _guarded_projection(node, name, stmt, parents, after, neighbors):
    """Require the membership test to govern consumption of this exact key."""
    owner = parents[stmt]
    if (isinstance(owner, ast.If) and owner.orelse == [stmt] and _simple(_target(stmt))
            and _simple(_target(owner.body[0])) == _simple(_target(stmt))
            and all(_unchanged(part, {_simple(_target(stmt))}) for part in owner.body[1:])):
        _, after = neighbors(owner, parents)
    if isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Compare) and stmt.test.left is node:
        guard = stmt
        key = None
    elif (isinstance(stmt, ast.Assign) and stmt.value is node and after
          and isinstance(after[0], ast.If) and _simple(_target(stmt))):
        guard = after[0]
        key = _target(stmt).id
        if key == name or _words(key) & _TEMPLATE:
            return False
    else:
        return False
    test = guard.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1
            and (key is None or _simple(test.left) == key)):
        return False
    registry = test.comparators[0]
    if not _same_reference(registry, registry) or _roles(registry) & _TEMPLATE:
        return False
    if isinstance(test.ops[0], ast.In):
        body = guard.body
    elif (isinstance(test.ops[0], ast.NotIn) and key and not guard.orelse
          and isinstance(guard.body[-1], (ast.Return, ast.Raise, ast.Break, ast.Continue))):
        body = after[1:]
    else:
        return False
    if not body:
        return False
    first = body[0]
    if isinstance(first, ast.Try):
        first = first.body[0]
    if isinstance(first, ast.Expr) and _callee(first.value) in {"add", "append"}:
        # A filter keeps the original item under its derived membership key.
        loop = parents.get(guard)
        return (isinstance(loop, ast.For) and _simple(loop.target) == name
                and len(first.value.args) == 1 and _simple(first.value.args[0]) == name
                and isinstance(first.value.func, ast.Attribute) and _simple(first.value.func.value)
                and not _same_reference(registry, first.value.func.value))
    if not key or not isinstance(first, (ast.Expr, ast.Assign, ast.Return)):
        return False
    value = first.value
    if not value or any(isinstance(v, ast.NamedExpr) for v in _walk(value)):
        return False
    accesses = [v for v in _walk(value) if isinstance(v, ast.Subscript)
                and _simple(v.slice) == key and isinstance(v.ctx, ast.Load)]
    return len(accesses) == 1 and _same_reference(registry, accesses[0].value)


def _checked_lookup(node, name, parents, stmt):
    """An explicit missing-key diagnostic must refer to the same component."""
    lookup = parents[node]
    block = parents[stmt]
    if not (isinstance(lookup, ast.Subscript) and lookup.slice is node
            and _simple(lookup.value) and isinstance(lookup.ctx, ast.Load)
            and isinstance(stmt, (ast.Expr, ast.Assign)) and stmt.value is lookup
            and isinstance(block, ast.Try) and block.body == [stmt] and len(block.handlers) == 1):
        return False
    handler = block.handlers[0]
    if (_simple(handler.type) != "KeyError" or handler.name == name or len(handler.body) != 1
            or not isinstance(handler.body[0], ast.Raise)):
        return False
    exc = handler.body[0].exc
    return (isinstance(exc, ast.Call) and bool(exc.args) and isinstance(exc.args[0], ast.JoinedStr)
            and any(isinstance(v, ast.FormattedValue) and _simple(v.value) == name
                    for v in exc.args[0].values))


def _semantic_keyword(node, name, parents, before, stmt, neighbors):
    """Trace a named argument to a producer describing both its role and field."""
    keyword = parents[node]
    if not isinstance(keyword, ast.keyword) or not keyword.arg or not name.islower():
        return False
    call = parents[keyword]
    if (not _callee(call) or _words(keyword.arg) & _TEMPLATE
            or keyword.arg not in _roles(call) or keyword.arg == name):
        return False
    owner = parents[stmt]
    if (not before and isinstance(owner, (ast.With, ast.AsyncWith)) and stmt in owner.body
            and all(item.optional_vars is None or isinstance(item.optional_vars, ast.Name)
                    and item.optional_vars.id != name for item in owner.items)):
        before, _ = neighbors(owner, parents)
    for part in reversed(before[-4:]):
        if _simple(_target(part)) == name:
            return isinstance(part.value, ast.Call) and _roles(part.value) >= {keyword.arg, name}
        if not _unchanged(part, {name}):
            break
    return False


def _resolves(call, name):
    return (_callee(call) == "resolve" and isinstance(call.func, ast.Attribute)
            and _simple(call.func.value) == name and not call.args and not call.keywords)


def _path_flow(node, name, suffix, stmt, parents, before, after, joined):
    """Recognize path transformations with a second, matching local use."""
    parent = parents[node]
    dest = _simple(_target(stmt))
    if joined and isinstance(parents[parent], ast.Call):
        outer = parents[parent]
        if parent in outer.args and len(outer.args) == 1 and not outer.keywords:
            if (isinstance(parents[outer], ast.Return) and _roles(outer) & _PATH
                    and _roles(parent.args[0]) & _PATH and len(parent.args) >= 3
                    and _roles(outer) & {"absolute", "normalize", "relative", "extended", "resolve"}):
                return True
        if (_roles(outer) & {"export", "save", "write"} and parent in outer.args
                and any(_simple(k.value) == name and _words(k.arg) & _LABEL for k in outer.keywords)):
            return True
    if joined and dest and _words(dest) & (_PATH | {"logfile"}):
        for part in reversed(before[-3:]):
            if _simple(_target(part)) == name:
                return (_callee(part.value) == "basename" and len(part.value.args) == 1
                        and isinstance(part.value.func, ast.Attribute)
                        and isinstance(part.value.func.value, ast.Attribute)
                        and part.value.func.value.attr == "path"
                        and _simple(part.value.func.value.value) == "os")
            if not _unchanged(part, {name}):
                break
    if not (isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node):
        return False
    outer = parents[parent]
    if (isinstance(outer, ast.Attribute) and outer.attr in {"exists", "is_file", "is_dir"}
            and isinstance(parents[outer], ast.Call) and isinstance(parent.left, ast.Call)
            and _roles(parent.left) & _PATH and any(_peer(v, name, suffix) for v in parent.left.args)):
        return True
    if not (dest and name != dest and after and _words(dest) & _PATH):
        return False
    following = after[0]
    if isinstance(following, ast.If) and isinstance(following.test, ast.Compare):
        test = following.test
        base = _simple(parent.left)
        return (stmt.value is parent and base and base != dest and len(test.ops) == 1
                and isinstance(test.ops[0], ast.NotEq) and isinstance(test.left, ast.Attribute)
                and test.left.attr == "parent" and _resolves(test.left.value, dest)
                and _resolves(test.comparators[0], base) and isinstance(following.body[0], ast.Raise))
    if isinstance(following, ast.Try):
        following = following.body[0]
    if not isinstance(following, ast.With):
        return False
    consumer = following.items[0].context_expr
    if _callee(consumer) not in {"open", "fopen"} or not consumer.args or not _path_receiver(parent.left):
        return False
    path = consumer.args[0]
    if _callee(path) == "str" and len(path.args) == 1 and not path.keywords:
        path = path.args[0]
    if _simple(path) != dest:
        return False
    if stmt.value is parent:
        return (len(consumer.args) == 2 and isinstance(consumer.args[1], ast.Constant)
                and consumer.args[1].value in ("r", "rb"))
    if not (_callee(stmt.value) == "str" and stmt.value.args == [parent] and not stmt.value.keywords):
        return False
    # Match independent loop bodies structurally, without borrowing their bindings.
    loop = parents[stmt]
    if (not isinstance(loop, ast.For) or name not in _local_targets(loop.target)
            or loop.body[0] is not stmt or len(loop.body) < 2 or loop.body[1] is not following
            or not _simple(parent.left)):
        return False
    scope = loop
    while scope in parents and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        scope = parents[scope]
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for part in scope.body:
        for sibling in _walk(part):
            if (not isinstance(sibling, ast.For) or sibling is loop or len(sibling.body) < 2
                    or ast.dump(sibling.target) != ast.dump(loop.target)):
                continue
            other, use = sibling.body[:2]
            if (_simple(_target(other)) == dest and _callee(other.value) == "str"
                    and len(other.value.args) == 1 and not other.value.keywords
                    and isinstance(use, ast.With)
                    and ast.dump(use.items[0].context_expr) == ast.dump(consumer)):
                arg = other.value.args[0]
                if (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Div)
                        and _same_reference(arg.left, parent.left) and _peer(arg.right, name, suffix)):
                    return True
    return False


def _paired_alternatives(node, name, suffix, parents, stmt):
    """Corroborate a projected alternative using the unchanged base or its inverse."""
    parent = parents[node]
    if isinstance(parent, (ast.Tuple, ast.List, ast.Set)) and len(parent.elts) == 2:
        test = parents[parent]
        other = next(v for v in parent.elts if v is not node)
        if (isinstance(test, ast.Compare) and _simple(other) == name and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.In, ast.NotIn)) and test.comparators[0] is parent
                and _simple(test.left) and test.left.id != name and _words(test.left.id) & _words(name)):
            return True
        if (isinstance(test, ast.For) and test.iter is parent and _simple(test.target)
                and isinstance(test.body[0], ast.If) and _callee(test.body[0].test) in {"isfile", "exists"}
                and len(test.body[0].test.args) == 1 and _simple(test.body[0].test.args[0]) == test.target.id
                and _callee(other) == "join" and len(other.args) == 2 and _simple(other.args[0]) == name
                and isinstance(other.args[1], ast.Constant) and isinstance(other.args[1].value, str)
                and other.args[1].value.endswith("." + suffix)):
            return True
    if not (isinstance(stmt, ast.Expr) and stmt.value is parent and _callee(parent) in {"add", "append"}
            and isinstance(parent.func, ast.Attribute) and _simple(parent.func.value)
            and parent.args == [node] and not parent.keywords):
        return False
    guard = parents[stmt]
    if not (isinstance(guard, ast.If) and guard.orelse == [stmt] and len(guard.body) == 1
            and isinstance(guard.body[0], (ast.Expr, ast.If))):
        return False
    if isinstance(guard.body[0], ast.If):
        inner = guard.body[0]
        check = guard.test
        if not (isinstance(check, ast.Compare) and len(check.ops) == 1 and isinstance(check.ops[0], ast.In)
                and isinstance(check.left, ast.Constant) and check.left.value == "."
                and _simple(check.comparators[0]) == name and not inner.orelse and len(inner.body) == 1):
            return False
        guard = inner
    if not isinstance(guard.body[0], ast.Expr):
        return False
    test, inverse = guard.test, guard.body[0].value
    if not (_callee(test) == "endswith" and isinstance(test.func, ast.Attribute)
            and _simple(test.func.value) == name and len(test.args) == 1 and not test.keywords
            and isinstance(test.args[0], ast.Constant) and test.args[0].value == "." + suffix
            and isinstance(inverse, ast.Call) and ast.dump(inverse.func) == ast.dump(parent.func)
            and len(inverse.args) == 1 and not inverse.keywords):
        return False
    part = inverse.args[0]
    if not (isinstance(part, ast.Subscript) and _simple(part.value) == name
            and isinstance(part.slice, ast.Slice) and part.slice.lower is None and part.slice.step is None):
        return False
    return _drops_suffix(part.slice.upper, suffix)


def _drops_suffix(end, suffix):
    return (isinstance(end, ast.UnaryOp) and isinstance(end.op, ast.USub)
            and isinstance(end.operand, ast.Constant) and type(end.operand.value) is int
            and end.operand.value == len(suffix) + 1)
