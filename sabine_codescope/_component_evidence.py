"""Independent syntax evidence for a single reviewed string component."""

import ast
import re

from ._path_evidence import _callee, _simple, _walk
from ._usage_evidence import _statement, _unchanged


def _words(identifier):
    return set(re.sub(r"([a-z])([A-Z])", r"\1_\2", identifier or "").lower().split("_"))


def _roles(node):
    if isinstance(node, ast.Call):
        return _words(_callee(node))
    return _words(node.attr if isinstance(node, ast.Attribute) else _simple(node))


_TEMPLATE = {"template", "format", "pattern", "placeholder", "literal", "regex", "fmt"}
_LABEL = {"name", "prefix", "suffix", "namespace", "scope", "module", "label", "package"}
_PATH = {"path", "dir", "directory", "root", "file", "filename", "filepath", "folder"}
_IO = {"open", "read", "write", "save", "load", "dump", "log", "writer", "reader"}


def _has_peer(fn, name):
    for stmt in fn.body:
        for value in _walk(stmt):
            if isinstance(value, ast.JoinedStr) and len(value.values) >= 2:
                field, part = value.values[:2]
                if (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                        and field.conversion == -1 and field.format_spec is None
                        and isinstance(part, ast.Constant) and part.value.startswith(".")):
                    return True
    return False


def _string_parameter(fn, name):
    if any(isinstance(v, ast.Name) and v.id == name and not isinstance(v.ctx, ast.Load)
           or isinstance(v, ast.alias) and (v.asname or v.name.split(".")[0]) == name
           for stmt in fn.body for v in _walk(stmt)):
        return False
    args = fn.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults
    for arg, default in zip(positional + args.kwonlyargs, defaults + args.kw_defaults):
        if arg.arg == name:
            if arg.annotation is not None:
                return _simple(arg.annotation) == "str"
            return isinstance(default, ast.Constant) and isinstance(default.value, str)
    return False


def _target(stmt):
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        return stmt.targets[0]
    if isinstance(stmt, ast.AnnAssign):
        return stmt.target
    return None


def _key_peer(sub, name, suffix, adjacent):
    for stmt in adjacent:
        if not _unchanged(stmt, {name}):
            continue
        for other in _walk(stmt):
            if not (isinstance(other, ast.Subscript) and ast.dump(other.value) == ast.dump(sub.value)
                    and isinstance(other.slice, ast.JoinedStr) and len(other.slice.values) == 2):
                continue
            field, tail = other.slice.values
            if (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                    and field.conversion == -1 and field.format_spec is None
                    and isinstance(tail, ast.Constant) and tail.value.startswith(".")
                    and tail.value != "." + suffix):
                return True
    return False


def _path_use(dest, after):
    """Trace direct IO arguments, stopping at rebinding and block boundaries."""
    if not dest:
        return False
    for stmt in after[:6]:
        if isinstance(stmt, ast.Try):
            return _path_use(dest, stmt.body[:1])
        if not _unchanged(stmt, {dest}):
            break
        for call in _walk(stmt):
            if isinstance(call, ast.Dict) and any(
                    isinstance(k, ast.Constant) and isinstance(k.value, str)
                    and _words(k.value) & _PATH and _simple(v) == dest
                    for k, v in zip(call.keys, call.values)):
                return True
            if not isinstance(call, ast.Call):
                continue
            if (isinstance(call.func, ast.Attribute) and call.func.attr == "mkdir"
                    and isinstance(call.func.value, ast.Attribute) and call.func.value.attr == "parent"
                    and _simple(call.func.value.value) == dest):
                return True
            if _roles(call) & _IO and any(_simple(a) == dest for a in call.args):
                return True
            if (isinstance(call.func, ast.Attribute) and _simple(call.func.value) == dest
                    and call.func.attr in {"open", "exists", "is_file", "read_bytes", "write_bytes"}):
                return True
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
    return False


def _path_component(parent, joined, parents, name, before, after):
    stmt = parents[parent]
    if joined:
        if isinstance(stmt, ast.Call) and parent in stmt.args:
            return bool((_roles(stmt) & _IO and _roles(stmt) & _PATH)
                        or _callee(stmt) in {"realpath", "abspath", "normpath"})
        dest = _simple(_target(stmt))
        if (dest and after and _simple(_target(after[0])) == dest
                and _callee(after[0].value) and _roles(after[0].value) & _PATH
                and any(_simple(a) == dest for a in after[0].value.args)):
            return _path_use(dest, after[1:])
        return bool(dest and _path_use(dest, after))
    if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div):
        base = parent.left
        while isinstance(base, ast.BinOp) and isinstance(base.op, ast.Div):
            base = base.left
        if not _roles(base) & _PATH:
            return False
        if isinstance(stmt, ast.Attribute) and stmt.attr in {"open", "unlink", "exists", "is_file"}:
            return isinstance(parents[stmt], ast.Call)
        if isinstance(stmt, ast.Return):
            return isinstance(base, ast.Call)
        dest = _simple(_target(stmt))
        if dest and after and isinstance(after[0], ast.Try) and after[0].body:
            first = after[0].body[0]
            if _unchanged(first, {dest}) and any(
                    _callee(c) == "str" and len(c.args) == 1 and _simple(c.args[0]) == dest
                    and isinstance(parents[c], ast.List) for c in _walk(first)):
                return True
        return bool(dest and _words(dest) & _PATH and _path_use(dest, after))
    if isinstance(parent, ast.Assign):
        dest = _simple(_target(parent))
        if not dest or not (_words(dest) & _PATH or dest.endswith("file")):
            return False
        if _path_use(dest, after):
            return True
        if before and _simple(_target(before[-1])) == name and isinstance(before[-1].value, ast.JoinedStr):
            return bool(_words(name) & _PATH and any(isinstance(v, ast.Constant) and "/" in v.value
                                                    for v in before[-1].value.values))
    return False


def component_kind(node, name, suffix, fn, parents, neighbors, joined):
    """Use roles only in reviewed mode, after scope and privacy checks."""
    parent = parents[node]
    stmt = _statement(node, parents)
    # A raised message belongs to diagnostic review, including its privacy rules.
    if isinstance(stmt, ast.Raise):
        return None
    before, after = neighbors(stmt, parents)
    roles = _words(name)
    if roles & _TEMPLATE or _words(suffix) & _TEMPLATE or _roles(_target(stmt)) & _TEMPLATE:
        return None
    if isinstance(parent, ast.IfExp):
        other = parent.orelse if parent.body is node else parent.body
        if (_simple(parent.test) == name and isinstance(other, ast.Constant)
                and isinstance(other.value, str) and (not other.value or other.value.split(".")[-1] == suffix)):
            return "dotted_name"
        if (isinstance(other, ast.JoinedStr) and len(other.values) >= 2
                and isinstance(other.values[0], ast.FormattedValue)
                and _simple(other.values[0].value) == name and _has_peer(fn, name)):
            return "dotted_name"
        if before and isinstance(before[-1], ast.Assign):
            split = before[-1]
            target = _target(split)
            if (isinstance(target, ast.Tuple) and len(target.elts) == 3
                    and _simple(target.elts[0]) == name and _simple(target.elts[1])
                    and _simple(target.elts[1]) == _simple(parent.test)
                    and _callee(split.value) in {"partition", "rpartition"} and split.value.args
                    and isinstance(split.value.args[0], ast.Constant)
                    and split.value.args[0].value == "." + suffix + "."):
                return "dotted_name"
    if isinstance(parent, ast.keyword):
        call = parents[parent]
        if (parent.arg and isinstance(call, ast.Call) and not _roles(call) & _TEMPLATE
                and not any(isinstance(v, ast.NamedExpr) for v in ast.walk(call))
                and not any(kw.arg in _TEMPLATE or _words(kw.arg) & _TEMPLATE and name in _words(kw.arg)
                            for kw in call.keywords)
                and not any(isinstance(v, ast.Name) and v.id == name
                            and isinstance(v.ctx, ast.Store) and v.lineno < node.lineno
                            for v in _walk(stmt))
                and not _words(parent.arg) & _TEMPLATE
                and (parent.arg == name and (roles & _LABEL and _string_parameter(fn, name)
                                             or _has_peer(fn, name))
                     or name.endswith("_" + parent.arg) and parent.arg in _LABEL
                     and any(_simple(_target(s)) == name and isinstance(s.value, ast.Call)
                             and isinstance(s.value.func, ast.Attribute)
                             and _simple(s.value.func.value) == parent.arg for s in before[-6:]))):
            return "dotted_name"
        return None
    if isinstance(parent, ast.Subscript) and parent.slice is node and isinstance(parent.ctx, ast.Store):
        if _key_peer(parent, name, suffix, before[-1:] + after[:1]):
            return "dotted_name"
    if isinstance(parent, ast.Tuple) and parent.elts[0] is node and len(parent.elts) == 2:
        if isinstance(parents[parent], ast.Yield) and before and isinstance(before[-1], ast.Expr):
            call = before[-1].value
            if _callee(call) == "add" and len(call.args) == 1 and _simple(call.args[0]) == name:
                return "dotted_name"
        if isinstance(_target(stmt), ast.Subscript):
            key = _target(stmt).slice
            if (isinstance(key, ast.Attribute) and _simple(key.value)
                    and _simple(key.value) == _simple(parent.elts[1]) and roles & _LABEL):
                return "dotted_name"
    if isinstance(parent, ast.Return) and roles & _LABEL and roles & _words(fn.name) and not _words(fn.name) & _TEMPLATE:
        return "dotted_name"
    if (isinstance(parent, ast.Assign) and _roles(_target(parent)) & _LABEL
            and roles & _LABEL and after and _simple(_target(parent))
            and all(_unchanged(part, {name, _simple(_target(parent))}) for part in after[:2])
            and any(_callee(c) == "get" and c.args and _simple(c.args[0]) == _simple(_target(parent))
                    for part in after[:2] for c in _walk(part))):
        return "dotted_name"
    if isinstance(parent, ast.Assign) and isinstance(_target(parent), ast.Attribute):
        if roles & _LABEL and _roles(_target(parent)) & _LABEL:
            return "dotted_name"
    if isinstance(parent, ast.Call) and node in parent.args and not joined:
        callee = _roles(parent)
        if callee & _TEMPLATE:
            return None
        if "import" in callee and (roles & _LABEL or "module" in callee):
            return "qualified_name"
        if _callee(parent) == "ModuleType" and roles & _LABEL:
            return "qualified_name"
        if _callee(parent) == "joinpath" and _path_use(_simple(_target(stmt)), after):
            return "filename"
        if roles & _PATH and callee & _IO:
            return "filename"
        if (isinstance(parent.func, ast.Attribute) and parent.func.attr in {"startswith", "endswith"}
                and _roles(parent.func.value) & (_PATH | {"basename"})):
            return "filename"
        if _callee(parent) == "get":
            if after and isinstance(after[0], ast.If) and any(
                    isinstance(v, ast.JoinedStr) and len(v.values) >= 2
                    and isinstance(v.values[0], ast.FormattedValue) and _simple(v.values[0].value) == name
                    and isinstance(v.values[1], ast.Constant) and v.values[1].value.startswith("." + suffix + " ")
                    for v in _walk(after[0])):
                return "dotted_name"
            return None
        if roles & _LABEL and (callee & {"layer", "key", "scope"} or _has_peer(fn, name)):
            return "dotted_name"
        if (roles & _LABEL and len(parent.args) > 1 and parent.args[-1] is node
                and isinstance(stmt, ast.Assign) and isinstance(_target(stmt), ast.Attribute)):
            return "dotted_name"
    if isinstance(parent, ast.BinOp) and parent.right is not node:
        return None
    if _path_component(parent, joined, parents, name, before, after):
        return "filename"
    return None
