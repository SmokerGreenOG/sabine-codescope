"""Conservative evidence for path components and related dotted labels."""

import ast
import re


def _walk(node):
    """Do not borrow evidence from a different scope."""
    pending = [node]
    while pending:
        cur = pending.pop()
        if isinstance(cur, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda,
                            ast.GeneratorExp, ast.ListComp, ast.DictComp, ast.SetComp)):
            continue
        yield cur
        pending.extend(ast.iter_child_nodes(cur))


def _simple(node):
    return node.id if isinstance(node, ast.Name) else None


def _callee(call):
    if not isinstance(call, ast.Call):
        return ""
    return call.func.attr if isinstance(call.func, ast.Attribute) else _simple(call.func) or ""


def _path_api(call, path):
    if not isinstance(call, ast.Call):
        return False
    if isinstance(call.func, ast.Attribute) and call.func.value is path:
        return call.func.attr in {"open", "exists", "read_text", "read_bytes", "write_text",
                                  "write_bytes", "is_file", "is_dir", "resolve"}
    args = call.args
    if args and args[0] is path and _callee(call) in {
            "open", "Path", "memmap", "add_file", "exists", "isfile", "isdir", "islink", "getsize", "abspath"}:
        return True
    return len(args) >= 2 and args[1] is path and _callee(call) == "save_file"


def _consumer(after, dest, name, parents, *, literal=None):
    """Look for actual use before a rebind or scope/control-flow boundary."""
    for stmt in after[:8]:
        nodes = list(_walk(stmt))
        if not nodes or any(
                isinstance(n, ast.Name) and n.id in (dest, name) and not isinstance(n.ctx, ast.Load)
                or isinstance(n, (ast.Import, ast.ImportFrom, ast.Try, ast.Match, ast.Global, ast.Nonlocal))
                for n in nodes):
            break
        for n in nodes:
            if _simple(n) != dest:
                continue
            parent = parents[n]
            if literal:
                # The proposed value is a string. It cannot itself implement
                # pathlib methods, and a call named open may be shadowed.
                if isinstance(parent, ast.Attribute):
                    continue
                if isinstance(parent, ast.Call) and _simple(parent.func) == "open":
                    from ._repair_flow import staged_write, trace_file
                    from .repair_learning import _BLOCKED
                    origin, fn = literal
                    if staged_write(after, dest, name, fn, parents):
                        return True
                    return trace_file(origin, fn, parents, _BLOCKED) is True
            if (_path_api(parent, n) or isinstance(parent, ast.Attribute)
                    and _path_api(parents.get(parent), n)):
                return True
            if (isinstance(parent, ast.keyword) and parent.arg
                    and parent.arg.endswith(("_path", "_file"))):
                return True
            if (isinstance(parent, ast.List) and isinstance(parents[parent], ast.BinOp)
                    and _callee(parents[parents[parent]]) in ("join", "joinpath")):
                return True
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
    return False


def path_evidence(expr, name, parents, neighbors, assignment):
    parent = parents[expr]
    if isinstance(parent, ast.Return) or _path_api(parent, expr):
        return True
    if _callee(parent) and expr in parent.args and re.search(r"(?:^|_)path(?:_|$)|filepath", _callee(parent)):
        parent = parents[parent]
    dest = _simple(assignment(parent))
    if not dest or dest == name:
        return False
    _, after = neighbors(parent, parents)
    if _consumer(after, dest, name, parents):
        return True
    if not after or not isinstance(expr, ast.Call):
        return False
    # Sibling filenames with a common directory and a different suffix.
    sibling = after[0]
    if not isinstance(sibling, ast.Assign) or not isinstance(sibling.value, ast.Call):
        return False
    peer = sibling.value
    if (peer.keywords or len(peer.args) != len(expr.args)
            or ast.dump(peer.func) != ast.dump(expr.func)
            or any(ast.dump(x) != ast.dump(y) for x, y in zip(peer.args[:-1], expr.args[:-1]))):
        return False
    other = peer.args[-1]
    if not isinstance(other, ast.JoinedStr) or len(other.values) != 2:
        return False
    field, suffix = other.values
    return (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
            and field.conversion == -1 and field.format_spec is None
            and isinstance(suffix, ast.Constant) and re.fullmatch(r"\.[A-Za-z0-9_]+", suffix.value)
            and not expr.args[-1].value.endswith(suffix.value))


def _paired_name(call, name, fn, parents, neighbors, assignment):
    stmt = parents[call]
    dest = _simple(assignment(stmt))
    if not dest or dest == name or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    _, after = neighbors(stmt, parents)
    if not after or not isinstance(after[0], ast.Assign):
        return False
    other = after[0].value
    if not isinstance(other, ast.Call):
        return False
    used = {_simple(a) for a in other.args}
    return name in used and dest in used


def _class_peer(node, name, fn, parents):
    owner = parents[fn]
    if not isinstance(owner, ast.ClassDef):
        return False
    for method in owner.body:
        if method is fn or not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if name not in {arg.arg for arg in method.args.args + method.args.kwonlyargs}:
            continue
        for stmt in method.body:
            for peer in _walk(stmt):
                if not isinstance(peer, ast.JoinedStr) or len(peer.values) != 2:
                    continue
                field, suffix = peer.values
                if (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                        and field.conversion == -1 and field.format_spec is None
                        and isinstance(suffix, ast.Constant)
                        and node.value == "{" + name + "}" + suffix.value
                        and isinstance(parents[peer], ast.Call)):
                    return True
    return False


def related_kind(node, name, fn, parents, neighbors, assignment):
    parent = parents[node]
    if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node:
        left = parent.left
        if (isinstance(left, ast.BinOp) and isinstance(left.op, ast.Div)) or (
                isinstance(left, ast.Name) and left.id.endswith(("_dir", "_path", "_root"))):
            if path_evidence(parent, name, parents, neighbors, assignment):
                return "filename"
    if isinstance(parent, ast.Tuple) and isinstance(parents[parent], ast.Return):
        before, _ = neighbors(parents[parent], parents)
        if (before and _simple(assignment(before[-1])) == name and any(_simple(a) == name for a in parent.elts)
                and any(_callee(n) in ("basename", "splitext") for n in _walk(before[-1]))):
            return "filename"
    if isinstance(parent, ast.Assign):
        dest = _simple(assignment(parent))
        _, after = neighbors(parent, parents)
        if dest and dest != name and _consumer(after, dest, name, parents, literal=(parent, fn)):
            return "filename"
        if dest == name and isinstance(parents[parent], ast.If):
            before, after = neighbors(parents[parent], parents)
            if (before and _simple(assignment(before[-1])) == name
                    and isinstance(before[-1].value, ast.JoinedStr)
                    and any(_callee(n) == "joinpath" and any(_simple(a) == name for a in n.args)
                            for stmt in after[:5] for n in _walk(stmt))):
                return "filename"
    if isinstance(parent, ast.Call) and node in parent.args:
        if (_paired_name(parent, name, fn, parents, neighbors, assignment)
                or _class_peer(node, name, fn, parents)):
            return "dotted_name"
    return None
