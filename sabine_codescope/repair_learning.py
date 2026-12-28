"""Bounded offline induction of reviewed, single-prefix interpolation repairs.

The host supplies trusted, correct modules. Nothing is imported or persisted.
Only aggregate syntax features can move from learning to a repair task.
"""
import ast
import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass

from ._component_evidence import _LABEL, _PATH, _TEMPLATE, _target, _words
from ._diagnostic import _private, _reviewed_bound
from ._path_evidence import _callee, _simple, _walk
from ._usage_evidence import _statement
from ._repair_behavior import (alternative_paths, branch_address, guarded_value, indexed_writes,
                               mapping_behavior, mapping_roundtrip, parallel_path_maps,
                               optional_projection, suffix_candidates)
from ._repair_contracts import (archive_loop, archive_member, collection_probe, contained_path,
                                forwarded_file, indexed_path, instance_file,
                                inverse_suffix, keyed_path, optional_component, paired_output,
                                padded_alternative, path_operation, quantified_path,
                                sibling_transform, suffix_decision)
from ._repair_flow import plain_builtin, trace_file

_FIELD = re.compile(r"\{([A-Za-z][A-Za-z0-9_]*)\}\.([A-Za-z0-9]{1,32})")
_RISK = {"exec", "execute", "script", "command", "lock", "delete", "remove", "unlink",
         "rename", "replace", "move", "evict", "backup", "symlink", "shell", "system",
         "rmdir", "rmtree", "popen", "spawn", "import", "eval", "compile", "run",
         "spec", "loader", "importlib", "executable", "plugin", "subprocess", "chmod",
         "cmd", "argv", "powershell", "interpreter", "cdll", "invoke", "dispatch"}
_BLOCKED = _TEMPLATE | _RISK
_NAMES = _PATH | _LABEL | {"filename", "basename", "version", "extension", "url"}
_EXECUTABLE = {"sh", "bat", "cmd", "exe", "ps1", "dll", "so",
            "py", "pyw", "pyc", "pyo", "pyz", "pyd", "js", "mjs", "cjs", "jar", "rb", "php",
            "pl", "lua", "bash", "zsh", "vbs", "com", "msi", "dylib", "wasm", "class", "scr"}
_SPECIAL = _EXECUTABLE | {"tmp", "temp", "bkp", "bak", "lock"}


def _sibling_text_edit(call, node, stmt, name, parents):
    """Distinguish a pre-existing, independent string projection from a file sink."""
    container = stmt.value
    if not isinstance(container, (ast.List, ast.Tuple)) or node not in container.elts:
        return False
    field = parents.get(call)
    peer = parents.get(field)
    if not (isinstance(field, ast.FormattedValue) and field.value is call
            and isinstance(peer, ast.JoinedStr) and peer in container.elts
            and container.elts.index(peer) < container.elts.index(node)
            and isinstance(call.func, ast.Attribute) and call.func.attr == "replace"
            and _simple(call.func.value) == name and not call.keywords and len(call.args) == 2
            and all(isinstance(a, ast.Constant) and type(a.value) is str for a in call.args)
            and call.args[0].value and not call.args[1].value):
        return False
    # Require local evidence of a text value, not just a method spelling.
    body = getattr(parents[stmt], "body", None)
    if not isinstance(body, list) or stmt not in body or body.index(stmt) == 0:
        return False
    prior = body[body.index(stmt) - 1]
    if _simple(_target(prior)) != name:
        return False
    value = prior.value
    if isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or):
        value = value.values[-1]
    return isinstance(value, ast.Constant) and type(value.value) is str


def executable_return(node, parents):
    """Keep only independently corroborated legacy filename returns.

    Learned candidates always exclude executable suffixes in _shape.
    This extra veto also applies to the pre-existing static inference.
    """
    match = _FIELD.fullmatch(node.value)
    stmt = _statement(node, parents)
    if not match or match[2].lower() not in _EXECUTABLE or not isinstance(stmt, ast.Return):
        return False
    owner = parents[stmt]
    while isinstance(owner, ast.If):
        owner = parents[owner]
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return True
    corroborated = False
    for part in owner.body:
        for other in _walk(part):
            if (isinstance(other, ast.Call) and _words(_callee(other)) & _RISK
                    and not _sibling_text_edit(other, node, stmt, match[1], parents)):
                return True
            if not isinstance(other, ast.Return):
                continue
            if isinstance(other.value, (ast.Tuple, ast.List)):
                peers = other.value.elts
            elif other is not stmt:
                peers = (other.value,)
            else:
                continue
            for peer in peers:
                if not (isinstance(peer, ast.JoinedStr)
                        or isinstance(peer, ast.BinOp) and isinstance(peer.op, ast.Div)):
                    continue
                values = list(_walk(peer))
                if (node not in values and not any(isinstance(v, ast.Call) for v in values)
                        and any(_simple(v) == match[1] for v in values)):
                    corroborated = True
    return not corroborated


def _parallel_return(node, name, parents, owner):
    """Match independently constructed labels returned by sibling branches."""
    statement = parents[node]
    if not isinstance(statement, ast.Return):
        return False

    def producer(ret):
        for depth in range(2):
            branch = parents.get(ret)
            if not isinstance(branch, ast.If) or ret not in branch.body + branch.orelse:
                return None
            body = branch.body if ret in branch.body else branch.orelse
            before = body[:body.index(ret)]
            if not before and depth == 0:
                ret = branch
                continue
            if len(before) == 2 and isinstance(before[-1], ast.If):
                guard = before[-1]
                if not guard.orelse and len(guard.body) == 1 and isinstance(guard.body[0], ast.Raise):
                    before = before[:-1]
            if not before:
                return None
            assign = before[-1]
            if (isinstance(assign, ast.Assign) and len(assign.targets) == 1
                    and _simple(assign.targets[0]) == name and isinstance(assign.value, ast.Call)
                    and isinstance(assign.value.func, ast.Name) and assign.value.func.id == owner.name):
                return ast.dump(assign.value)
        return None

    origin = producer(statement)
    if not origin:
        return False
    matched = False
    for part in owner.body:
        for peer in _walk(part):
            if not isinstance(peer, ast.Return) or peer is statement or producer(peer) != origin:
                continue
            value = peer.value
            if isinstance(value, ast.Constant) and str(value.value).startswith("{" + name + "}."):
                return False
            if isinstance(value, ast.JoinedStr) and len(value.values) >= 2:
                field, text = value.values[:2]
                if (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                        and field.conversion == -1 and field.format_spec is None
                        and isinstance(text, ast.Constant) and text.value.startswith(".")):
                    matched = True
    return matched


def _path_join(call, owner, parents):
    """Recognize only provable standard library bindings, including aliases."""
    from ._diagnostic import _global
    from ._keyword_repair import _binding
    from ._usage_evidence import path_alias

    module = owner
    while module in parents:
        module = parents[module]
    if path_alias(call, module, owner, parents, _global):
        return True
    func = call.func
    if isinstance(func, ast.Name):
        root = func.id
    elif (isinstance(func, ast.Attribute) and func.attr == "join"
          and isinstance(func.value, ast.Attribute) and func.value.attr == "path"
          and isinstance(func.value.value, ast.Name)):
        root = func.value.value.id
    else:
        return False
    if not _global(root, owner, parents):
        return False
    binding = _binding(module, root)
    if not binding or binding.lineno >= owner.lineno:
        return False
    if isinstance(func, ast.Name):
        return (isinstance(binding, ast.ImportFrom) and not binding.level and binding.module == "os.path"
                and any(a.name == "join" and (a.asname or a.name) == root for a in binding.names))
    return (isinstance(binding, ast.Import)
            and any(a.name == "os" and (a.asname or a.name) == root for a in binding.names))


def _file_role(node, name, stmt, owner, parents):
    """Normalize scalar file fields across equivalent syntax, with a checked sink."""
    current = node
    parent = parents[current]
    joined = False
    if isinstance(parent, ast.IfExp) and parent.orelse is node and parent is getattr(stmt, "value", None):
        # The override and the fallback must fill the same file slot.
        test = parent.test
        override = _simple(parent.body)
        if (not override or _private(override) or _words(override) & _BLOCKED
                or not isinstance(test, ast.Call) or _simple(test.func) != "isinstance"
                or test.keywords or len(test.args) != 2 or _simple(test.args[0]) != override
                or _simple(test.args[1]) != "str"
                or override not in _reviewed_bound(node, parents)):
            return None
        from ._diagnostic import _global
        from ._keyword_repair import _binding
        module = owner
        while module in parents:
            module = parents[module]
        if any(isinstance(v, ast.alias) and (v.name == "*" or (v.asname or v.name.split(".")[0])
                                              in {"str", "isinstance"}) for v in ast.walk(module)):
            return None
        if any(not _global(symbol, owner, parents) or _binding(module, symbol) is not None
               or any(isinstance(v, ast.Name) and v.id == symbol and not isinstance(v.ctx, ast.Load)
                      for v in ast.walk(module)) for symbol in ("str", "isinstance")):
            return None
        current = parent
    elif isinstance(parent, ast.Call) and parent.args[-1:] == [node]:
        if (len(parent.args) < 2 or parent.keywords or not _path_join(parent, owner, parents)
                or any(isinstance(v, ast.Starred) for v in parent.args)):
            return None
        current, joined = parent, True
    elif isinstance(parent, ast.Attribute) and parent.attr in {"rjust", "ljust", "zfill"}:
        call = parents[parent]
        if (not isinstance(call, ast.Call) or call.func is not parent or call.keywords
                or len(call.args) not in (1, 2) or not isinstance(call.args[0], ast.Constant)
                or type(call.args[0].value) is not int or not 1 <= call.args[0].value <= 256):
            return None
        if len(call.args) == 2 and (parent.attr == "zfill" or not isinstance(call.args[1], ast.Constant)
                                    or call.args[1].value not in ("0", " ")):
            return None
        current = call
    parent = parents[current]
    if isinstance(parent, ast.keyword):
        label = parent.arg
        call = parents[parent]
        if not isinstance(call, ast.Call) or not label or any(k.arg is None for k in call.keywords):
            return None
    elif isinstance(parent, ast.Dict) and current in parent.values:
        key = parent.keys[parent.values.index(current)]
        label = key.value if isinstance(key, ast.Constant) else None
    elif current is getattr(stmt, "value", None):
        target = _target(stmt)
        label = _simple(target)
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            container = _simple(target.value)
            if not container or _private(container) or _words(container) & _BLOCKED:
                return None
            # A mapping write needs independent evidence of the exact source.
            block = getattr(parents[stmt], "body", [])
            if stmt not in block or not block.index(stmt):
                return None
            before = block[block.index(stmt) - 1]
            prior = _target(before)
            if (not isinstance(prior, ast.Subscript) or _simple(prior.value) != container
                    or _simple(before.value) != name or not isinstance(prior.slice, ast.Constant)
                    or prior.slice.value == target.slice.value):
                return None
            label = target.slice.value
    else:
        return None
    if (not isinstance(label, str) or not label.isidentifier() or label.startswith("_")
            or _private(label) or _words(label) & _BLOCKED
            or not _words(label) & {"file", "filename", "filepath", "path"}):
        return None
    for part in owner.body:
        for use in _walk(part):
            if isinstance(use, ast.Call) and _words(_callee(use)) & _BLOCKED:
                return None
    for part in ast.walk(current):
        if isinstance(part, (ast.Name, ast.Attribute)):
            word = part.id if isinstance(part, ast.Name) else part.attr
            if _private(word) or _words(word) & _BLOCKED:
                return None
    return "role/path" if joined else "role/filename"


def _parallel_projection(node, name, suffix, owner, parents):
    """Require a second use of the same dotted projection before suggesting it."""
    from ._diagnostic import _global
    from ._keyword_repair import _binding

    parent = parents[node]
    scope = parents[owner]
    if isinstance(parent, ast.keyword) and parent.arg:
        call = parents[parent]
        stmt = parents.get(call)
        result = _simple(_target(stmt))
        if (not result or not isinstance(scope, ast.ClassDef) or not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Attribute) or _private(parent.arg)
                or _words(parent.arg) & _BLOCKED or _words(call.func.attr) & _BLOCKED):
            return False
        # The returned mapping must also be indexed by the projected name.
        body = getattr(parents[stmt], "body", [])
        if stmt not in body or body[-1] is stmt:
            return False
        next_stmt = body[body.index(stmt) + 1]
        if not any(isinstance(v, ast.Subscript) and _simple(v.slice) == name
                   and isinstance(v.value, ast.Attribute) and _simple(v.value.value) == result
                   for v in _walk(next_stmt)):
            return False
        writes = [v for part in owner.body for v in _walk(part)
                  if isinstance(v, ast.Name) and v.id == name and not isinstance(v.ctx, ast.Load)]
        if not writes or not all(isinstance(parents[v], ast.Assign)
                                 and isinstance(parents[v].value, ast.Constant)
                                 and type(parents[v].value.value) is str
                                 and parents[v].value.value.isidentifier()
                                 and not _private(parents[v].value.value) for v in writes):
            return False
        for method in scope.body:
            if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for part in method.body:
                for other in _walk(part):
                    if (isinstance(other, ast.Call) and other is not call
                            and ast.dump(other.func) == ast.dump(call.func)
                            and any(k.arg == parent.arg and isinstance(k.value, ast.Constant)
                                    and isinstance(k.value.value, str)
                                    and re.fullmatch(r"[A-Za-z]\w*\." + re.escape(suffix), k.value.value)
                                    for k in other.keywords)):
                        return True
        return False

    if (not isinstance(scope, ast.Module) or not isinstance(parent, ast.Call)
            or not isinstance(parent.func, ast.Attribute) or parent.func.attr != "get"
            or parent.args != [node] or parent.keywords):
        return False
    receiver = _simple(parent.func.value)
    if not receiver or _private(receiver) or not isinstance(_binding(scope, receiver), (ast.Import, ast.ImportFrom)):
        return False

    def producer(fn, site):
        if not _global(receiver, fn, parents):
            return None
        writes = [v for v in ast.walk(fn) if isinstance(v, ast.Name)
                  and v.id == name and not isinstance(v.ctx, ast.Load)]
        if len(writes) != 1 or parents[writes[0]] not in fn.body:
            return None
        assign = parents[writes[0]]
        value = getattr(assign, "value", None)
        if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                and value.func.attr == "get" and isinstance(value.func.value, ast.Name)
                and value.func.value.id.isupper() and _global(value.func.value.id, fn, parents)
                and assign.lineno < site.lineno):
            return ast.dump(value)
        return None

    origin = producer(owner, node)
    if not origin:
        return False
    for fn in scope.body:
        if fn is owner or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for part in fn.body:
            for other in _walk(part):
                if (not isinstance(other, ast.Call) or ast.dump(other.func) != ast.dump(parent.func)
                        or len(other.args) != 1 or other.keywords):
                    continue
                text = other.args[0]
                if isinstance(text, ast.JoinedStr) and len(text.values) == 2:
                    field, tail = text.values
                    if (isinstance(field, ast.FormattedValue) and _simple(field.value) == name
                            and field.conversion == -1 and field.format_spec is None
                            and isinstance(tail, ast.Constant) and re.fullmatch(r"\.[\w-]+", tail.value)
                            and producer(fn, other) == origin):
                        return True
    return False


def _paired_field(node, name, stmt, owner, parents):
    """Learn a relation only when an independent expression formats the same value."""
    if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr)):
        return None
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        target = _target(stmt)
        if isinstance(target, ast.Subscript) and target.slice is node:
            target = target.value
        dest = _simple(target)
        if not dest or dest == name or _private(dest) or _words(dest) & _BLOCKED:
            return None
    if isinstance(stmt, ast.Expr) and not isinstance(stmt.value, ast.Call):
        return None
    if any(isinstance(v, ast.Call) and _words(_callee(v)) & _BLOCKED
           for part in owner.body for v in _walk(part)):
        return None
    # Do not infer through deferred formatting, nested scopes or dynamic rebinding.
    parent = node
    while parent is not stmt:
        outer = parents[parent]
        if isinstance(outer, ast.Call):
            if outer.func is parent or not isinstance(outer.func, (ast.Name, ast.Attribute)):
                return None
        elif not isinstance(outer, (ast.stmt, ast.Subscript, ast.IfExp, ast.Tuple, ast.List,
                                    ast.keyword, ast.Dict, ast.BinOp)):
            return None
        if isinstance(outer, ast.BinOp) and not isinstance(outer.op, ast.Div):
            return None
        parent = outer

    found = False
    for part in _walk(stmt):
        if isinstance(part, (ast.NamedExpr, ast.Await, ast.Yield, ast.Starred)):
            return None
        if isinstance(part, ast.keyword) and (not part.arg or _private(part.arg)
                                             or _words(part.arg) & _BLOCKED):
            return None
        if isinstance(part, ast.Constant) and part is not node and isinstance(part.value, str):
            if "{" + name + "}" in part.value and not isinstance(parents[part], ast.JoinedStr):
                return None
        if not isinstance(part, ast.JoinedStr) or part is node:
            continue
        if any(isinstance(v, ast.FormattedValue) and _simple(v.value) == name
               and v.conversion == -1 and v.format_spec is None for v in part.values):
            found = True
    if found:
        return "relation/paired-field"
    # A prior statement may corroborate a projection only within a straight-line
    # block. Never borrow a value across a branch or a new binding.
    block = getattr(parents[stmt], "body", None)
    if not isinstance(block, list) or stmt not in block:
        return None
    index = block.index(stmt)
    for earlier in reversed(block[max(0, index - 2):index]):
        if not isinstance(earlier, (ast.Assign, ast.AnnAssign)) or not _simple(_target(earlier)):
            break
        if _simple(_target(earlier)) == name or any(isinstance(v, ast.NamedExpr) for v in ast.walk(earlier)):
            break
        if isinstance(earlier.value, ast.JoinedStr) and any(
                isinstance(v, ast.FormattedValue) and _simple(v.value) == name
                and v.conversion == -1 and v.format_spec is None for v in earlier.value.values):
            if isinstance(stmt, ast.Expr) and _callee(stmt.value) != "append":
                return None
            return "relation/adjacent-field"
    return None


# Only APIs whose first positional argument is a data file. Never import
# project dependencies or infer this role from an arbitrary method name.
_DATA_FILES = {
    "numpy": {"load", "loadtxt", "genfromtxt", "save", "savez", "savez_compressed", "savetxt"},
    "pandas": {"read_csv", "read_table", "read_json", "read_parquet", "read_excel"},
    "anndata": {"read_h5ad", "read_zarr", "read_csv", "read_text"},
    "h5py": {"File"},
    "meshio": {"read"},
    "io": {"open"},
}


def _data_file_argument(node, stmt, owner, parents):
    """Recognize a verified data-file slot, independently of its local spelling."""
    from ._diagnostic import _global
    from ._keyword_repair import _binding

    call = parents[node]
    if (not isinstance(call, ast.Call) or call.args[:1] != [node]
            or any(isinstance(v, ast.Starred) for v in call.args)
            or any(not k.arg or k.arg in {"opener", "driver", "allow_pickle"} for k in call.keywords)):
        return None
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        target = _target(stmt)
        dest = _simple(target)
        if isinstance(target, ast.Attribute) and _simple(target.value) == "self":
            dest = target.attr
        if not dest or dest.startswith("_") or _private(dest) or _words(dest) & _BLOCKED:
            return None
    elif isinstance(stmt, ast.With):
        if len(stmt.items) != 1 or stmt.items[0].context_expr is not call:
            return None
    elif not isinstance(stmt, (ast.Return, ast.Expr)):
        return None
    if not isinstance(stmt, ast.With) and stmt.value is not call:
        return None
    module = owner
    while module in parents:
        module = parents[module]
    if isinstance(call.func, ast.Attribute):
        root = _simple(call.func.value)
        operation = call.func.attr
    else:
        root = _simple(call.func)
        operation = None
    if not root or not _global(root, owner, parents):
        return None
    binding = _binding(module, root)
    if root == "open" and not operation and not binding:
        # _binding also returns None for ambiguous definitions.
        if any(isinstance(v, ast.Name) and v.id == root and not isinstance(v.ctx, ast.Load)
               or isinstance(v, ast.alias) and (v.name == "*" or (v.asname or v.name.split(".")[0]) == root)
               or isinstance(v, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.ExceptHandler,
                                  ast.MatchAs, ast.MatchStar)) and v.name == root
               for v in ast.walk(module)):
            return None
    elif not binding or binding.lineno >= owner.lineno:
        return None
    elif operation and isinstance(binding, ast.Import):
        if not any((a.asname or a.name) == root and operation in _DATA_FILES.get(a.name, ())
                   for a in binding.names):
            return None
    elif not operation and isinstance(binding, ast.ImportFrom) and not binding.level:
        if not any((a.asname or a.name) == root and a.name in _DATA_FILES.get(binding.module, ())
                   for a in binding.names):
            return None
    else:
        return None
    if any(isinstance(v, ast.Call) and _words(_callee(v)) & _BLOCKED
           for part in owner.body for v in _walk(part)):
        return None
    return "flow/data-file"


def _joined_reader(node, name, stmt, owner, parents, bound):
    """Require a single direct, imported reader of the assembled file name."""
    expr = parents[node]
    if (not isinstance(expr, ast.BinOp) or not isinstance(expr.op, ast.Add)
            or expr.right is not node or not isinstance(stmt, ast.Assign) or stmt.value is not expr):
        return False
    prefix, dest = _simple(expr.left), _simple(_target(stmt))
    if (not prefix or not dest or len({prefix, name, dest}) != 3
            or prefix not in bound(node, parents) or not _words(prefix) & _PATH
            or _private(prefix) or _private(dest) or _private(owner.name)
            or (_words(prefix) | _words(dest)) & _BLOCKED):
        return False
    block = getattr(parents[stmt], "body", None)
    if not isinstance(block, list) or stmt not in block:
        return False
    following = block[block.index(stmt) + 1:]
    if not following or not isinstance(following[0], (ast.Assign, ast.AnnAssign, ast.Return, ast.With)):
        return False
    use = following[0]
    call = use.items[0].context_expr if isinstance(use, ast.With) else use.value
    if not isinstance(call, ast.Call) or not call.args or _simple(call.args[0]) != dest:
        return False
    for part in ast.walk(owner):
        if isinstance(part, (ast.Global, ast.Nonlocal)) and dest in part.names:
            return False
        if _simple(part) == dest and part not in {_target(stmt), call.args[0]}:
            return False
    return _data_file_argument(call.args[0], use, owner, parents) == "flow/data-file"


def _path_flow(node, stmt, owner, parents):
    """Infer file construction across equivalent, statically bound producers."""
    from ._diagnostic import _global
    from ._keyword_repair import _binding

    call = parents[node]
    if (not isinstance(call, ast.Call) or call.keywords or not call.args
            or call.args[-1] is not node or any(isinstance(v, ast.Starred) for v in call.args)):
        return None
    if not (len(call.args) >= 2 and _path_join(call, owner, parents)):
        root = _simple(call.func)
        if not root or not _global(root, owner, parents):
            return None
        module = owner
        while module in parents:
            module = parents[module]
        source = _binding(module, root)
        if (not isinstance(source, ast.ImportFrom) or source.level or source.lineno >= owner.lineno
                or not any((a.asname or a.name) == root and (
                    source.module == "pathlib" and a.name in {"Path", "PurePath"}
                    or len(call.args) == 1 and (source.module, a.name) in {
                        ("logging", "FileHandler"), ("logging.handlers", "RotatingFileHandler"),
                        ("logging.handlers", "TimedRotatingFileHandler")})
                           for a in source.names)):
            return None
    if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is not call:
        return None
    target = _target(stmt)
    if isinstance(target, ast.Attribute):
        if _simple(target.value) != "self" or owner.name != "__init__":
            return None
        dest = target.attr
    else:
        dest = _simple(target)
    if (not dest or dest.startswith("_") or _private(dest) or not _words(dest) & _PATH
            or _words(dest) & _BLOCKED):
        return None
    if any(isinstance(v, ast.Call) and _words(_callee(v)) & _BLOCKED
           for part in owner.body for v in _walk(part)):
        return None
    for part in ast.walk(call):
        if isinstance(part, (ast.Name, ast.Attribute)):
            identifier = part.id if isinstance(part, ast.Name) else part.attr
            if _private(identifier) or _words(identifier) & _BLOCKED:
                return None
    return "flow/constructed-file"


def _structure(node, parents, stmt, owner):
    """Derive a bounded path from the field to a value sink, without user names."""
    if not isinstance(stmt, (ast.Return, ast.Assign, ast.AnnAssign)):
        return None
    if isinstance(stmt, ast.Assign) and len(stmt.targets) != 1:
        return None
    current = node
    steps = []
    while current is not stmt.value:
        if len(steps) >= 4:
            return None
        parent = parents[current]
        if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is current:
            base = parent.left
            while isinstance(base, ast.BinOp) and isinstance(base.op, ast.Div):
                base = base.left
            if not isinstance(base, (ast.Name, ast.Attribute)):
                return None
            if any(isinstance(v, ast.Call) for v in ast.walk(parent.left)):
                return None
            steps.append("divide")
        elif isinstance(parent, ast.Call) and parent.args[-1:] == [current]:
            from ._diagnostic import _global
            from ._usage_evidence import path_alias
            module = owner
            while module in parents:
                module = parents[module]
            receiver = getattr(parent.func, "value", None)
            standard = (isinstance(receiver, ast.Attribute) and receiver.attr == "path"
                        and _simple(receiver.value) == "os" and _global("os", owner, parents)
                        and any(isinstance(s, ast.Import) and s.lineno < owner.lineno
                                and any(a.name == "os" and not a.asname for a in s.names)
                                for s in module.body))
            if (not isinstance(parent.func, ast.Attribute) or parent.func.attr != "join"
                    or parent.keywords or len(parent.args) < 2
                    or any(isinstance(v, ast.Starred) for v in parent.args)
                    or not standard and not path_alias(parent, module, owner, parents, _global)):
                return None
            steps.append("join")
        elif isinstance(parent, (ast.List, ast.Tuple)) and isinstance(parent.ctx, ast.Load):
            steps.append(type(parent).__name__)
        elif isinstance(parent, ast.Dict) and current in parent.values:
            key = parent.keys[parent.values.index(current)]
            if not (isinstance(key, ast.Constant) and isinstance(key.value, str)
                    and not _private(key.value) and not _words(key.value) & _BLOCKED):
                return None
            steps.append("value")
        else:
            return None
        current = parent
    if not steps:
        return None
    # Keep nested templates, executable consumers and indirect writes out.
    if any(isinstance(v, (ast.Name, ast.Attribute))
           and (_private(v.attr if isinstance(v, ast.Attribute) else v.id)
                or _words(v.attr if isinstance(v, ast.Attribute) else v.id) & _BLOCKED)
           for v in ast.walk(current)):
        return None
    if any(isinstance(v, ast.Call) and _words(_callee(v)) & _BLOCKED
           for part in owner.body for v in _walk(part)):
        return None
    return "syntax/" + "/".join(steps + [type(stmt).__name__])


def _serialized_path(node, suffix, stmt, owner, parents, module):
    """Match the serializer, its imported constructor and the output extension."""
    from ._diagnostic import _global
    from ._keyword_repair import _binding

    join = parents[node]
    if (not isinstance(join, ast.Call) or join.args != [node] or join.keywords
            or not isinstance(join.func, ast.Attribute) or join.func.attr != "joinpath"
            or not isinstance(stmt, ast.Expr)):
        return False
    root = _simple(join.func.value)
    call = stmt.value
    if (not root or _private(root) or _words(root) & _BLOCKED
            or root not in _reviewed_bound(node, parents) or not _words(root) & _PATH
            or not isinstance(call, ast.Call) or call.args != [join]
            or not isinstance(call.func, ast.Attribute)
            or suffix not in {"csv", "json", "parquet", "html", "xml"}
            or call.func.attr != "to_" + suffix
            or any(k.arg not in {"index", "header"} or not isinstance(k.value, ast.Constant)
                   or type(k.value.value) is not bool for k in call.keywords)):
        return False
    receiver = _simple(call.func.value)
    if (not receiver or receiver == root or _private(receiver) or _words(receiver) & _BLOCKED
            or receiver not in _reviewed_bound(node, parents)):
        return False
    stores = []
    for v in ast.walk(owner):
        if _simple(v) == receiver and not isinstance(v.ctx, ast.Load):
            stores.append(v)
        if (isinstance(v, ast.Attribute) and v.attr == call.func.attr and not isinstance(v.ctx, ast.Load)
                or isinstance(v, ast.alias) and (v.asname or v.name.split(".")[0]) == receiver
                or isinstance(v, (ast.Global, ast.Nonlocal)) and receiver in v.names
                or isinstance(v, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler,
                                  ast.MatchAs, ast.MatchStar)) and v.name == receiver
                or isinstance(v, ast.MatchMapping) and v.rest == receiver):
            return False
    if len(stores) != 1:
        return False
    definition = parents[stores[0]]
    block = getattr(parents[stmt], "body", ())
    if (not isinstance(block, list) or stmt not in block or definition not in block[:block.index(stmt)]
            or _target(definition) is not stores[0] or not isinstance(definition.value, ast.Call)):
        return False
    factory = definition.value.func
    if not isinstance(factory, ast.Attribute) or factory.attr not in {"DataFrame", "Series"}:
        return False
    library = _simple(factory.value)
    if not library or not _global(library, owner, parents):
        return False
    binding = _binding(module, library)
    return (isinstance(binding, ast.Import) and binding.lineno < owner.lineno
            and any(a.name == "pandas" and (a.asname or a.name) == library for a in binding.names))


def _path_intent(node, name, suffix, stmt, owner, parents):
    """Infer a concrete path slot from a file API or a matching sibling operation."""
    from ._diagnostic import _global
    from ._keyword_repair import _binding

    module = owner
    while module in parents:
        module = parents[module]
    if _private(owner.name) or name in {"priv", "credential"}:
        return False

    if (archive_loop(node, name, suffix, stmt, owner, parents, module)
            or archive_member(node, name, stmt, owner, parents, module)
            or paired_output(node, name, stmt, owner, parents, module, _BLOCKED)
            or keyed_path(node, name, stmt, owner, parents, module, _BLOCKED, _path_join)
            or _serialized_path(node, suffix, stmt, owner, parents, module)
            or indexed_path(node, name, stmt, owner, parents, _reviewed_bound, _BLOCKED)
            or optional_component(node, name, suffix, owner, parents, _BLOCKED)
            or inverse_suffix(node, name, suffix, stmt, owner, parents)
            or forwarded_file(node, owner, parents, module, _BLOCKED)
            or path_operation(node, owner, parents, module, _BLOCKED)):
        return True

    def constructor(call):
        if not isinstance(call, ast.Call) or call.keywords or not call.args:
            return False
        if any(isinstance(v, ast.Starred) for v in call.args):
            return False
        return path_type(call.func)

    def direct(call, arg):
        return (isinstance(call, ast.Call) and call.args[:1] == [arg]
                and _simple(call.func) == "open" and plain_builtin("open", owner, parents, module)
                and len(call.args) <= 7 and not any(isinstance(a, ast.Starred) for a in call.args)
                and not any(k.arg in (None, "opener", "file") for k in call.keywords)
                and isinstance(stmt, ast.With) and stmt.items[0].context_expr is call)

    def path_type(expr):
        root = _simple(expr)
        if not root or not _global(root, owner, parents):
            return False
        binding = _binding(module, root)
        return (isinstance(binding, ast.ImportFrom) and binding.module == "pathlib"
                and not binding.level and binding.lineno < owner.lineno
                and any(a.name == "Path" and (a.asname or a.name) == root for a in binding.names))

    if instance_file(node, name, stmt, owner, parents, module, _BLOCKED, constructor):
        return True

    def consumer(expr):
        outer = parents[expr]
        if isinstance(outer, ast.Attribute) and outer.attr in {"expanduser", "absolute", "resolve"}:
            transform = parents[outer]
            if (not isinstance(transform, ast.Call) or transform.func is not outer
                    or transform.args or transform.keywords):
                return False
            expr = transform
            outer = parents[expr]
            if not isinstance(outer, (ast.Assign, ast.AnnAssign)):
                return False
        if direct(outer, expr):
            return True
        if isinstance(outer, ast.Return) and path_type(owner.returns):
            return True
        if (isinstance(outer, ast.NamedExpr) and _simple(outer.target)
                and not _private(outer.target.id) and not _words(outer.target.id) & _BLOCKED):
            attr = parents[outer]
            probe = parents.get(attr)
            return (isinstance(attr, ast.Attribute) and attr.attr in {"exists", "is_file", "is_dir"}
                    and isinstance(probe, ast.Call) and probe.func is attr and not probe.args
                    and not probe.keywords and isinstance(stmt, ast.If) and stmt.test is probe
                    and len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Return)
                    and same_input(stmt.body[0].value, outer.target.id))
        if not isinstance(outer, (ast.Assign, ast.AnnAssign)) or outer.value is not expr:
            return False
        dest = _simple(_target(outer))
        if not dest or dest == name or _private(dest) or _words(dest) & _BLOCKED:
            return False
        result = trace_file(outer, owner, parents, _BLOCKED, path_object=True)
        return result is True or (result is None and contained_path(expr, outer, owner))

    def same_input(expr, expected):
        return (_simple(expr) == expected
                or isinstance(expr, ast.Call) and _simple(expr.func) == "str"
                and len(expr.args) == 1 and _simple(expr.args[0]) == expected
                and not expr.keywords and plain_builtin("str", owner, parents, module))

    parent = parents[node]
    if isinstance(parent, ast.IfExp) and isinstance(stmt, ast.Assign) and stmt.value is parent:
        # Appending an extension must agree with the guard and preserve the
        # original input on the already-normalized branch.
        negative = isinstance(parent.test, ast.UnaryOp) and isinstance(parent.test.op, ast.Not)
        check = parent.test.operand if negative else parent.test
        missing, present = (parent.body, parent.orelse) if negative else (parent.orelse, parent.body)
        return (_simple(_target(stmt)) == name and missing is node and _simple(present) == name
                and isinstance(check, ast.Call) and isinstance(check.func, ast.Attribute)
                and check.func.attr == "endswith" and same_input(check.func.value, name)
                and len(check.args) == 1 and not check.keywords
                and isinstance(check.args[0], ast.Constant)
                and check.args[0].value == "." + suffix)
    if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node:
        root = parent.left
        while isinstance(root, ast.BinOp) and isinstance(root.op, ast.Div):
            root = root.left
        if not (constructor(root) or isinstance(root, (ast.Name, ast.Attribute))
                and not any(isinstance(v, ast.Call) for v in ast.walk(root))):
            return False
        return consumer(parent)
    if direct(parent, node):
        return True
    if (not isinstance(parent, ast.Call) or parent.args[-1:] != [node] or parent.keywords
            or any(isinstance(a, ast.Starred) for a in parent.args)):
        return False
    is_path = constructor(parent)
    if not is_path and not (len(parent.args) >= 2 and _path_join(parent, owner, parents)):
        return False
    outer = parents[parent]
    if (not is_path and len(parent.args) == 2 and _simple(parent.args[0])
            and collection_probe(parent, stmt, owner, parents, module, _BLOCKED)):
        return True
    if direct(outer, parent):
        return True
    if isinstance(outer, ast.Call) and parent in outer.args:
        # A positional group may contain unrelated arguments. Only compare
        # adjacent path operations, and never rely on a dynamic argument expansion.
        if (not isinstance(outer.func, (ast.Name, ast.Attribute)) or _private(_callee(outer))
                or _words(_callee(outer)) & _BLOCKED or len(outer.args) > 16
                or any(isinstance(v, ast.Starred) for v in outer.args)
                or any(k.arg is None for k in outer.keywords)):
            return False
        index = outer.args.index(parent)
        siblings = [item for pos, item in enumerate(outer.args) if abs(pos - index) == 1
                    and isinstance(item, ast.Call) and ast.dump(item.func) == ast.dump(parent.func)]
        if len(siblings) != 1:
            return False
    elif (isinstance(outer, (ast.Tuple, ast.List)) and len(outer.elts) <= 16
          and isinstance(stmt, (ast.Assign, ast.Return)) and stmt.value is outer):
        siblings = outer.elts
    else:
        siblings = None
    if siblings is not None:
        if len(parent.args) != 2 or not _simple(parent.args[0]):
            return False
        found = False
        for other in siblings:
            if other is parent:
                continue
            if isinstance(other, (ast.Constant, ast.Name)):
                if isinstance(other, ast.Constant) and "{" in str(other.value):
                    return False
                continue
            if (not isinstance(other, ast.Call) or other.keywords or len(other.args) != 2
                    or ast.dump(other.func) != ast.dump(parent.func)
                    or _simple(other.args[0]) != _simple(parent.args[0])):
                return False
            leaf = other.args[1]
            if not isinstance(leaf, ast.JoinedStr) or len(leaf.values) != 2:
                return False
            field, tail = leaf.values
            if (not isinstance(field, ast.FormattedValue) or field.conversion != -1 or field.format_spec
                    or _simple(field.value) != name or not isinstance(tail, ast.Constant)
                    or not re.fullmatch(r"\.[A-Za-z0-9]{1,32}", tail.value)
                    or tail.value[1:].lower() in _SPECIAL or _private(tail.value[1:])):
                return False
            found = True
        return found
    if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is not parent:
        return False
    dest = _simple(_target(stmt))
    if not dest or dest == name or _private(dest) or _words(dest) & _BLOCKED:
        return False
    return trace_file(stmt, owner, parents, _BLOCKED, path_object=is_path) is True


def _shape(node, text, parents, bound, *, structural=False, peer=False, role=False, flow=False, relation=False, behavior=False,
           intent=False):
    """Return a feature, never a concrete field name, suffix or source fragment."""
    match = _FIELD.fullmatch(text)
    if not match:
        return None
    name, suffix = match.groups()
    if (_private(name) or _private(suffix) or suffix.lower() in _SPECIAL
            or (_words(name) | _words(suffix)) & _BLOCKED):
        return None
    stmt = _statement(node, parents)
    normalized = intent and (
        suffix_decision(node, name, suffix, stmt, parents, bound, _BLOCKED)
        or quantified_path(node, name, stmt, parents, bound, _BLOCKED)
    )
    owner = stmt
    while owner in parents and not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        owner = parents[owner]
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)) or _words(owner.name) & _BLOCKED:
        return None
    if intent and not normalized:
        normalized = parallel_path_maps(node, name, suffix, stmt, owner, parents, bound, _BLOCKED, _path_join)
        # A comprehension target never borrows a same-named outer binding.
        container = parents.get(parents[node])
        if not normalized and isinstance(container, ast.DictComp) and isinstance(parents[node], ast.Call):
            return None
    if not normalized and name not in bound(node, parents):
        return None
    # Decline the entire learned path in a code-loading or execution scope.
    # A local variable can reach the sink indirectly through an alias.
    for part in owner.body:
        if any(isinstance(v, ast.Call) and _words(_callee(v)) & _RISK
               for v in _walk(part)):
            return None
    parent = parents[node]
    value = getattr(stmt, "value", None)
    if intent:
        if normalized and not _private(owner.name) and name not in {"priv", "credential"}:
            return "intent/file-slot"
        return "intent/file-slot" if _path_intent(node, name, suffix, stmt, owner, parents) else None
    if behavior:
        dest = _simple(_target(stmt))
        if (not dest or _private(dest) or _words(dest) & _BLOCKED
                or name in {"priv", "credential"} or _private(owner.name)):
            return None
        # The field must reach the assigned value through path-preserving
        # expressions only. Unknown calls are not assumed to be transparent.
        module = owner
        while module in parents:
            module = parents[module]
        cursor = node
        while cursor is not value:
            outer = parents[cursor]
            if isinstance(outer, ast.BinOp) and isinstance(outer.op, ast.Div) and outer.right is cursor:
                cursor = outer
            elif (isinstance(outer, ast.Call) and outer.args[-1:] == [cursor] and not outer.keywords
                  and (_path_join(outer, owner, parents)
                       or isinstance(outer.func, ast.Attribute) and outer.func.attr == "with_name"
                       and _simple(outer.func.value) == dest and len(outer.args) == 1
                       or _simple(outer.func) == "str" and len(outer.args) == 1
                       and plain_builtin("str", owner, parents, module))):
                cursor = outer
            else:
                return None
        if trace_file(stmt, owner, parents, _BLOCKED) is True:
            return "behavior/path-consumer"
        return None
    if relation:
        if (not _private(owner.name) and name not in {"priv", "credential"}
                and (indexed_writes(node, name, suffix, stmt, owner, parents, _BLOCKED, _SPECIAL)
                     or mapping_behavior(node, name, suffix, stmt, owner, parents, _BLOCKED, _SPECIAL)
                     or guarded_value(node, name, suffix, stmt, owner, parents, bound, _BLOCKED)
                     or branch_address(node, name, suffix, stmt, owner, parents, bound, _BLOCKED)
                     or alternative_paths(node, name, suffix, stmt, parents, _BLOCKED, _SPECIAL)
                     or optional_projection(node, name, suffix, stmt, parents, bound, _BLOCKED)
                     or mapping_roundtrip(node, name, suffix, owner, parents, bound, _BLOCKED)
                     or suffix_candidates(node, name, suffix, stmt, owner, parents, _BLOCKED))):
            return "relation/paired-field"
        if (not _private(owner.name) and padded_alternative(node, name, suffix, stmt, parents, _BLOCKED)
                or sibling_transform(node, name, suffix, stmt, parents, _BLOCKED, _SPECIAL)):
            return "relation/paired-field"
        return _paired_field(node, name, stmt, owner, parents)
    if flow:
        if _simple(_target(stmt)) == name:
            return None
        if _joined_reader(node, name, stmt, owner, parents, bound):
            return "flow/data-file"
        return (_path_flow(node, stmt, owner, parents)
                or _data_file_argument(node, stmt, owner, parents))
    if role:
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr)):
            return None
        target = _target(stmt)
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            dest = _simple(target)
            if (not dest and not isinstance(target, ast.Subscript)
                    or dest and (_private(dest) or dest == name or _words(dest) & _BLOCKED)):
                return None
        return _file_role(node, name, stmt, owner, parents)
    if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return)):
        return None
    dest = _simple(_target(stmt))
    if not isinstance(stmt, ast.Return) and (not dest or _private(dest) or dest == name
                                            or _words(dest) & _BLOCKED):
        return None
    if peer:
        if (not _private(owner.name) and not _words(owner.name) & _BLOCKED
                and (_parallel_return(node, name, parents, owner)
                     or _parallel_projection(node, name, suffix, owner, parents))):
            return "dotted_name"
        return None
    if structural:
        return _structure(node, parents, stmt, owner)
    if isinstance(value, ast.IfExp) and node in (value.body, value.orelse):
        other = value.orelse if node is value.body else value.body
        if not (isinstance(other, ast.JoinedStr) and other.values
                and isinstance(other.values[-1], ast.Constant)
                and other.values[-1].value.endswith("." + suffix)
                and any(isinstance(v, ast.FormattedValue) and _simple(v.value) == name
                        for v in other.values)):
            return None
        return "alternate"
    if parent is value and isinstance(parent, ast.Call) and parent.args[-1:] == [node]:
        if (len(parent.args) < 2 or parent.keywords or not isinstance(parent.func, ast.Attribute)
                or parent.func.attr != "join"):
            return None
        receiver = parent.func.value
        if not (isinstance(receiver, ast.Attribute) and receiver.attr == "path"
                and _simple(receiver.value) == "os"):
            from ._diagnostic import _global
            from ._usage_evidence import path_alias
            module = owner
            while module in parents:
                module = parents[module]
            if not path_alias(parent, module, owner, parents, _global):
                return None
        return "path"
    if parent is value and isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is node:
        root = parent.left
        while isinstance(root, ast.BinOp) and isinstance(root.op, ast.Div):
            root = root.left
        if isinstance(root, (ast.Name, ast.Attribute)):
            base = _simple(root) or root.attr
            if _words(base) & _PATH and not _private(base):
                return "path"
    if node is value and (_words(dest) | _words(name)) & _NAMES:
        return "component"
    return None


def _safe_use(node, parents):
    """Reject deferred formatting, dangerous consumers and unsupported data flow."""
    stmt = _statement(node, parents)
    dest = _simple(_target(stmt))
    if not dest:
        return True
    seen = False
    tail = []
    owner = stmt
    while owner in parents:
        scope = parents[owner]
        for field in ("body", "orelse"):
            block = getattr(scope, field, None)
            if isinstance(block, list) and owner in block:
                tail.extend(block[block.index(owner) + 1:])
                break
        # A failed lookup can still establish the binding on every exit.
        guarded = (isinstance(scope, ast.Try) and scope.body == [stmt] and not scope.finalbody
                   and not scope.orelse and scope.handlers and all(
                       h.name != dest and len(h.body) == 1 and isinstance(h.body[0], ast.Assign)
                       and _simple(_target(h.body[0])) == dest
                       and isinstance(h.body[0].value, ast.Constant) and h.body[0].value.value is None
                       for h in scope.handlers))
        # Only the successful path reaches later uses when every handler
        # exits immediately. Do not skip any statement after the assignment.
        exits = (isinstance(scope, ast.Try) and scope.body[-1:] == [stmt]
                 and not scope.finalbody and not scope.orelse and scope.handlers
                 and all(h.name != dest and isinstance(h.type, ast.Name)
                         and len(h.body) == 1 and isinstance(h.body[0], ast.Return)
                         and all(isinstance(v, (ast.Return, ast.Constant, ast.Dict, ast.List, ast.Tuple, ast.Load))
                                     for v in ast.walk(h.body[0])) for h in scope.handlers))
        if not isinstance(scope, ast.If) and not guarded and not exits:
            break
        owner = scope
    # Track possible copies transitively for vetoes only. A copy in just
    # one branch cannot by itself prove a downstream use.
    aliases = {dest}
    edges = {}
    for later in tail:
        for copy in _walk(later):
            if isinstance(copy, (ast.Assign, ast.AnnAssign)):
                src, dst = _simple(copy.value), _simple(_target(copy))
                if src and dst:
                    edges.setdefault(src, set()).add(dst)
    pending = [dest]
    while pending:
        for alias in edges.get(pending.pop(), ()):
            if alias not in aliases:
                if len(aliases) >= 64 or _private(alias) or _words(alias) & _BLOCKED:
                    return False
                aliases.add(alias)
                pending.append(alias)
    for later in tail:
        for use in _walk(later):
            if _simple(use) not in aliases:
                continue
            if use.id != dest and not isinstance(use.ctx, ast.Load):
                continue
            if not isinstance(use.ctx, ast.Load):
                return False
            owner = parents[use]
            if isinstance(owner, ast.Attribute) and owner.attr in {"format", "format_map"}:
                return False
            while not isinstance(owner, ast.stmt):
                if isinstance(owner, ast.Call) and (_words(_callee(owner)) & _BLOCKED or owner.func is use):
                    return False
                if isinstance(owner, ast.BinOp) and isinstance(owner.op, ast.Mod):
                    return False
                owner = parents[owner]
            seen |= use.id == dest
    return seen


@dataclass(frozen=True)
class RepairPolicy:
    """Immutable aggregate evidence. No executable callbacks or training text."""
    evidence: tuple

    @property
    def active(self):
        return frozenset(shape for shape, train, projects, validation, held, negatives in self.evidence
                         if train >= 3 and projects >= 2 and validation >= 2 and held >= 2 and not negatives)


class RepairLearner:
    """Learn only from approved modules. Reserve validation projects before observing."""

    def __init__(self, *, validation_projects, discover=False):
        self._discover = discover is True
        if isinstance(validation_projects, (str, bytes)):
            raise TypeError("expected separate project identifiers")
        self._held = frozenset(validation_projects)
        if len(self._held) < 2 or not all(type(p) is str and p.strip() for p in self._held):
            raise ValueError("reserve at least two validation projects")
        self._held = frozenset(p.strip().casefold() for p in self._held)
        if len(self._held) < 2:
            raise ValueError("distinct validation projects required")
        self._modules = set()
        self._seen = set()
        self._counts = defaultdict(lambda: [set(), set(), set(), set(), 0])
        self._sealed = False

    def observe(self, project, source):
        """Mask exact f-string prefixes and record intact plain strings as vetoes."""
        if self._sealed:
            raise RuntimeError("learner already frozen")
        if type(project) is not str or not project.strip() or type(source) is not bytes:
            raise TypeError("expected project name and trusted Python source bytes")
        if len(source) > 512_000 or len(self._modules) >= 4096:
            raise ValueError("repair learning budget exceeded")
        digest = hashlib.sha256(source).digest()
        if digest in self._modules:
            return 0
        project = project.strip().casefold()
        decoded = source.decode("utf-8-sig")
        lines = re.split(rb"\r\n?|\n", decoded.encode())
        tree = ast.parse(decoded)
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        events = []
        for node in parents:
            if not isinstance(node, (ast.JoinedStr, ast.Constant)) or node.lineno != node.end_lineno:
                continue
            raw = lines[node.lineno - 1][node.col_offset:node.end_col_offset]
            positive = isinstance(node, ast.JoinedStr)
            token = raw[1:] if positive else raw
            if (positive and raw[:1] != b"f" or token[:1] not in (b"'", b'"')
                    or token[-1:] != token[:1] or len(token) > 256):
                continue
            text = token[1:-1].decode()
            if not _FIELD.fullmatch(text):
                continue
            stmt = _statement(node, parents)
            shape = _shape(node, text, parents, _reviewed_bound)
            shapes = {shape} - {None}
            if self._discover:
                syntax = _shape(node, text, parents, _reviewed_bound, structural=True)
                role = _shape(node, text, parents, _reviewed_bound, role=True)
                flow = _shape(node, text, parents, _reviewed_bound, flow=True)
                relation = _shape(node, text, parents, _reviewed_bound, relation=True)
                behavior = _shape(node, text, parents, _reviewed_bound, behavior=True)
                intent = _shape(node, text, parents, _reviewed_bound, intent=True)
                shapes.update(key for key in (syntax, role, flow, relation, behavior, intent) if key)
            if not shapes or not _safe_use(node, parents):
                continue
            if positive:
                # Replay a masked copy without changing the source or its AST.
                masked_lines = lines.copy()
                index, start = node.lineno - 1, node.col_offset
                masked_lines[index] = lines[index][:start] + lines[index][start + 1:]
                try:
                    masked = ast.parse(b"\n".join(masked_lines).decode())
                except SyntaxError:
                    continue
                links = {c: p for p in ast.walk(masked) for c in ast.iter_child_nodes(p)}
                leaf = next((v for v in links if isinstance(v, ast.Constant)
                             and v.lineno == node.lineno and v.col_offset == start and v.value == text), None)
                if (leaf is None or _shape(leaf, text, links, _reviewed_bound) != shape
                        or self._discover and _shape(leaf, text, links, _reviewed_bound,
                                                    structural=True) != syntax
                        or self._discover and _shape(leaf, text, links, _reviewed_bound,
                                                    role=True) != role
                        or self._discover and _shape(leaf, text, links, _reviewed_bound,
                                                    flow=True) != flow
                        or self._discover and _shape(leaf, text, links, _reviewed_bound,
                                                    relation=True) != relation
                        or self._discover and _shape(leaf, text, links, _reviewed_bound,
                                                    behavior=True) != behavior
                        or self._discover and _shape(leaf, text, links, _reviewed_bound,
                                                    intent=True) != intent
                        or not _safe_use(leaf, links)
                        or ast.dump(ast.parse(b"f" + token, mode="eval").body) != ast.dump(node)):
                    continue
            signature = hashlib.sha256(ast.dump(stmt).encode()).digest()
            events.append((shapes, signature, positive))
            if len(events) > 64:
                raise ValueError("too many repair examples")
        self._modules.add(digest)
        accepted = 0
        for shapes, signature, positive in events:
            if (signature, positive) in self._seen:
                continue
            self._seen.add((signature, positive))
            for shape in shapes:
                row = self._counts[shape]
                if positive:
                    offset = 2 if project in self._held else 0
                    row[offset].add(signature)
                    row[offset + 1].add(project)
                else:
                    row[4] += 1
            accepted += 1
        return accepted

    @classmethod
    def fit(cls, modules, *, validation_projects, discover=False):
        """Consume a finite stream of trusted (project, bytes) pairs exactly once.

        No early promotion: a later literal can veto even an eligible family.
        Abort on invalid input or an over-budget stream, including duplicates.
        A partial policy is never returned.
        """
        learner = cls(validation_projects=validation_projects, discover=discover)
        for index, (project, source) in enumerate(modules):
            if index >= 4096:
                raise ValueError("repair learning budget exceeded")
            learner.observe(project, source)
        return learner.freeze()

    def freeze(self):
        self._sealed = True
        return RepairPolicy(tuple((shape, len(a), len(b), len(c), len(d), veto)
                                  for shape, (a, b, c, d, veto) in sorted(self._counts.items())))


def learned_kind(node, parents, bound, policy):
    shape = _shape(node, node.value, parents, bound)
    active = policy.active
    if shape:
        if shape in active and _safe_use(node, parents):
            return "filename" if shape == "path" else "dotted_name"
        # An unseen conditional may have an independent, validated paired
        # projection. Never override even weak or negative direct evidence.
        if (shape != "alternate" or any(row[0] == shape for row in policy.evidence)
                or "relation/paired-field" not in active):
            return None
    if not _FIELD.fullmatch(node.value) or not _safe_use(node, parents):
        return None
    if isinstance(parents[node], (ast.Return, ast.keyword, ast.Call)) and _shape(
            node, node.value, parents, bound, peer=True):
        return "dotted_name"
    if not any("/" in key for key in active):
        return None

    # Compare every matching representation before promotion. A negative in
    # one view must not be bypassed by choosing a more general view first.
    kinds = ("structural", "role", "flow", "relation", "behavior", "intent")
    matches = {kind: _shape(node, node.value, parents, bound, **{kind: True}) for kind in kinds}
    if any(row[-1] and row[0] in matches.values() for row in policy.evidence):
        return None
    parent = parents[node]
    if (isinstance(parent, ast.IfExp) and parent.orelse is node
            and isinstance(parent.body, ast.JoinedStr)
            and getattr(_statement(node, parents), "value", None) is parent):
        name, suffix = _FIELD.fullmatch(node.value).groups()
        if (matches["relation"] == "relation/paired-field" and matches["relation"] in active
                and optional_projection(node, name, suffix, _statement(node, parents), parents, bound, _BLOCKED)):
            return "dotted_name"
        return None
    if isinstance(parent, (ast.List, ast.Tuple)) and any(
            isinstance(part, ast.JoinedStr) for part in ast.walk(parent)):
        # Similar containers can format unrelated variables or shadow the field.
        if matches["relation"] != "relation/paired-field":
            return None
    syntax = matches["structural"]
    if syntax in active:
        return "filename" if "/divide/" in syntax or "/join/" in syntax else "dotted_name"
    if any(matches[kind] in active for kind in ("role", "flow", "behavior", "intent")):
        return "filename"
    if matches["relation"] in active:
        return "dotted_name"
    return None
