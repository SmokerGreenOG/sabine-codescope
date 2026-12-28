"""Independent syntax witnesses for missing interpolation in names and paths."""

import ast
import re

from ._projection_evidence import projected_kind
from ._component_evidence import component_kind
from ._keyword_repair import _binding
from ._usage_evidence import path_alias, usage_kind
from ._path_evidence import _walk, path_evidence, related_kind


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        if base:
            return base + "." + node.attr
    return None


def _call(node, *names):
    return isinstance(node, ast.Call) and _dotted(node.func) in names


def _assignment(node):
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        return node.targets[0]
    if isinstance(node, ast.AnnAssign):
        return node.target
    return None


def _neighbors(stmt, parents):
    parent = parents.get(stmt)
    for field in ("body", "orelse"):
        block = getattr(parent, field, None)
        if isinstance(block, list) and stmt in block:
            index = block.index(stmt)
            return block[:index], block[index + 1:]
    return [], []


def _uses(value, name):
    return any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)
               for n in ast.walk(value))


def _starts_with(node, name, delimiter):
    if not isinstance(node, ast.JoinedStr) or len(node.values) < 2:
        return False
    field, suffix = node.values[:2]
    return (isinstance(field, ast.FormattedValue) and _dotted(field.value) == name
            and field.conversion == -1 and field.format_spec is None
            and isinstance(suffix, ast.Constant) and suffix.value.startswith(delimiter))


def _literal_prefix(name, fn, module, parents, global_check):
    """Require a single, earlier module-level constant."""
    if not name.isupper() or not global_check(name, fn, parents):
        return False
    writes = [n for n in ast.walk(module) if isinstance(n, ast.Name)
              and n.id == name and not isinstance(n.ctx, ast.Load)]
    if len(writes) != 1:
        return False
    assignment = parents[writes[0]]
    if (assignment not in module.body or _assignment(assignment) is not writes[0]
            or assignment.lineno >= fn.lineno or not isinstance(assignment.value, ast.Constant)
            or not isinstance(assignment.value.value, str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+", assignment.value.value)):
        return False
    for stmt in module.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)) and any(
                a.name == "*" or (a.asname or a.name.split(".")[0]) == name for a in stmt.names):
            return False
    return not any(isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                   and n.name == name for n in module.body)


def _literal_dependency(peer, name, module, fn, parents, global_check):
    if not peer.isupper() or not global_check(peer, fn, parents):
        return False
    sources = [s for s in module.body if _dotted(_assignment(s)) == peer]
    return (len(sources) == 1 and sources[0].lineno < fn.lineno
            and isinstance(sources[0].value, ast.JoinedStr)
            and any(isinstance(v, ast.FormattedValue) and _dotted(v.value) == name
                    for v in sources[0].value.values))


def _shared_prefix(call, name, fn, module, parents, global_check):
    if not _literal_prefix(name, fn, module, parents, global_check):
        return False
    callee = _dotted(call.func)
    return bool(callee and "." in callee and any(
        _call(peer, callee) and peer.args and _starts_with(peer.args[0], name, ".")
        for peer in ast.walk(module)))


def _derived_label(stmt, name, suffix, parents):
    before, after = _neighbors(stmt, parents)
    target = _assignment(stmt)
    if isinstance(target, ast.Attribute) and target.attr == "__qualname__":
        child = target.value
        if not isinstance(child, ast.Attribute) or child.attr != suffix:
            return None
        owner = _dotted(child.value)
        if owner:
            for prev in reversed(before):
                dest = _dotted(_assignment(prev))
                if dest == owner + ".__qualname__":
                    return "qualified_name" if _dotted(prev.value) == name else None
                if dest in (name, owner) or not isinstance(prev, ast.Assign):
                    break
    if not isinstance(target, ast.Name) or not before or not after:
        return None
    producer = before[-1]
    if (_dotted(_assignment(producer)) != name or not isinstance(producer.value, ast.JoinedStr)
            or target.id == name):
        return None
    # A generated label is also the directory prefix of a related item.
    peer = False
    for other in after:
        if any(isinstance(n, ast.Name) and n.id in (name, target.id)
               and not isinstance(n.ctx, ast.Load) for n in ast.walk(other)):
            break
        if peer and isinstance(other, ast.Return) and isinstance(other.value, ast.Call):
            if any(_dotted(a) == target.id for a in other.value.args):
                return "filename"
        if any(_starts_with(n, name, "/") for n in ast.walk(other)):
            peer = True
    return None


def _generated_digest(before, name, module, fn, parents, private, global_check):
    """Recognize a local hex filename derived from non-private metadata."""
    if any(arg.arg == name for arg in fn.args.args + fn.args.posonlyargs + fn.args.kwonlyargs):
        return False
    if not global_check("hashlib", fn, parents):
        return False
    bindings = [a for stmt in module.body if isinstance(stmt, (ast.Import, ast.ImportFrom))
                for a in stmt.names if (a.asname or a.name.split(".")[0]) in ("hashlib", "*")]
    if (len(bindings) != 1 or bindings[0].name != "hashlib"
            or not isinstance(parents[bindings[0]], ast.Import) or bindings[0].lineno >= fn.lineno):
        return False
    if any(isinstance(v, ast.Name) and v.id == "hashlib" and not isinstance(v.ctx, ast.Load)
           for v in ast.walk(module)):
        return False
    for stmt in reversed(before[-6:]):
        if not isinstance(stmt, (ast.Assign, ast.Expr)):
            break
        if _dotted(_assignment(stmt)) != name:
            if any(isinstance(v, ast.Name) and v.id == name for v in ast.walk(stmt)):
                break
            continue
        call = stmt.value
        if isinstance(call, ast.Subscript):
            part = call.slice
            if not (isinstance(part, ast.Slice) and part.lower is None and part.step is None
                    and isinstance(part.upper, ast.Constant) and type(part.upper.value) is int
                    and 1 <= part.upper.value <= 128):
                return False
            call = call.value
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == "hexdigest" and not call.args and not call.keywords):
            return False
        digest = call.func.value
        if not (isinstance(digest, ast.Call) and len(digest.args) == 1 and not digest.keywords
                and re.fullmatch(r"hashlib\.(?:sha1|sha224|sha256|sha384|sha512|blake2b|blake2s)",
                                 _dotted(digest.func) or "")):
            return False
        data = digest.args[0]
        if not (isinstance(data, ast.Call) and isinstance(data.func, ast.Attribute)
                and data.func.attr == "encode" and not data.args and not data.keywords
                and isinstance(data.func.value, ast.JoinedStr)):
            return False
        if any(isinstance(v, ast.Constant) and not re.fullmatch(r"[:/._ |-]*", v.value)
               for v in data.func.value.values):
            return False
        fields = [v for v in data.func.value.values if isinstance(v, ast.FormattedValue)]
        return bool(fields) and all(
            field.conversion == -1 and field.format_spec is None
            and (isinstance(field.value, (ast.Attribute, ast.Name))
                 or _call(field.value, "os.path.abspath", "os.path.realpath", "os.path.basename"))
            and not any(isinstance(v, ast.Name) and (private(v.id) or v.id.startswith("_"))
                        or isinstance(v, ast.Attribute) and (private(v.attr) or v.attr.startswith("_"))
                        or isinstance(v, ast.Call) and v is not field.value
                        or isinstance(v, (ast.Subscript, ast.NamedExpr, ast.Lambda, ast.Constant))
                        for v in ast.walk(field.value))
            for field in fields)
    return False


def _cache_identifier(name):
    return (re.fullmatch(r"(?:[a-z]+_)?key", name)
            and not re.search(r"auth|token|password|passwd|secret|credential|cookie|api|access|private", name, re.I))


def _path_consumer(call, name, parents, private, module, fn, global_check):
    stmt = parents[call]
    dest = _dotted(_assignment(stmt))
    if not dest or dest == name:
        return False
    before, after = _neighbors(stmt, parents)
    if not after:
        return False
    following = after[0]
    if isinstance(following, ast.With):
        use = following.items[0].context_expr
        if not (_call(use, "open") and use.args and _dotted(use.args[0]) == dest):
            return False
    elif isinstance(following, ast.If):
        test = following.test
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            test = test.operand
        if not (_call(test, "os.path.exists", "os.path.isfile") and len(test.args) == 1
                and _dotted(test.args[0]) == dest):
            return False
    else:
        return False
    if not private(name):
        return True
    # A possibly sensitive name needs a local generated basename AND explicit
    # privacy review. Never interpolate a credential parameter or object field.
    if not _cache_identifier(name) or not before:
        return False
    if _generated_digest(before, name, module, fn, parents, private, global_check):
        return True
    if _dotted(_assignment(before[-1])) != name:
        return False
    source = before[-1].value
    return (isinstance(source, ast.JoinedStr) and len(source.values) > 1
            and isinstance(source.values[0], ast.Constant)
            and all((isinstance(x, ast.Constant) and re.fullmatch(r"[a-zA-Z0-9_-]+", x.value))
                    or (isinstance(x, ast.FormattedValue) and isinstance(x.value, ast.Name)
                        and not private(x.value.id) and not x.value.id.startswith("_")
                        and x.format_spec is None and x.conversion == -1)
                    for x in source.values))


def _companion_path(call, name, suffix, parents):
    item = parents[call]
    stmt = parents.get(item)
    if not (isinstance(item, ast.withitem) and isinstance(stmt, ast.With) and len(stmt.items) == 1):
        return False
    before, after = _neighbors(stmt, parents)
    if _call(call, "open") and after and isinstance(after[0], ast.Expr):
        move = after[0].value
        if _call(move, "os.replace", "os.rename") and len(move.args) == 2:
            src, dst = move.args
            return (_dotted(dst) == name and _starts_with(src, name, ".")
                    and len(src.values) == 2 and src.values[1].value == "." + suffix
                    and not any(isinstance(n, ast.Name) and n.id == name
                                and not isinstance(n.ctx, ast.Load) for n in ast.walk(stmt)))
    if not before or not isinstance(before[-1], ast.If):
        return False
    guard = before[-1]
    return (any(_call(n, "os.path.islink") and len(n.args) == 1 and _dotted(n.args[0]) == name
                for n in ast.walk(guard.test))
            and guard.body and isinstance(guard.body[-1], ast.Raise)
            and stmt.body and _uses(stmt.body[0], name))


def _missing_path(node, name, parents):
    call = parents[node]
    if not (_call(call, "FileNotFoundError") and call.args == [node]
            and isinstance(parents[call], ast.Raise)):
        return False
    cur = parents[call]
    while cur in parents:
        parent = parents[cur]
        if isinstance(parent, ast.If) and cur in parent.body:
            test = parent.test
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                check = test.operand
                if (_call(check, "os.path.exists", "os.path.isfile", "os.path.isdir")
                        and len(check.args) == 1 and _dotted(check.args[0]) == name):
                    return True
        cur = parent
    return False


def _observed_label(node, name, fn, module, parents, global_check, private):
    """Corroborate public static labels at matching observation call sites."""
    if fn not in module.body or not name.isupper() or private(name):
        return False
    parent = parents[node]
    keyword = isinstance(parent, ast.keyword)
    call = parents[parent] if keyword else parent
    if not isinstance(call, ast.Call) or (keyword and parent.arg != "name"):
        return False
    target = _dotted(call.func)
    if not target or not re.fullmatch(
            r"(?:(?:metrics?|statsd?|traces?|tracer|telemetry|monitoring)\.)?(?:(?:metrics?|record|start|observe)_)?(?:count|incr|increment|timing|histogram|gauge|span)", target):
        return False
    root = target.split(".")[0]
    if private(target) or not global_check(root, fn, parents):
        return False

    def argument(site):
        if any(isinstance(v, ast.Starred) for v in site.args) or any(not k.arg for k in site.keywords):
            return None
        if keyword:
            return next((k.value for k in site.keywords if k.arg == "name"), None)
        return site.args[0] if site.args else None

    if argument(call) is not node:
        return False
    # Resolve at most one level of composition from previously defined literals.
    writes = [s for s in module.body if isinstance(_assignment(s), ast.Name)
              and _assignment(s).id == name]
    if len(writes) != 1 or writes[0].lineno >= fn.lineno or not global_check(name, fn, parents):
        return False
    stmt = writes[0]
    if not _literal_prefix(name, fn, module, parents, global_check):
        if not isinstance(stmt.value, ast.JoinedStr) or len(stmt.value.values) != 2:
            return False
        head, field = stmt.value.values
        if not (isinstance(head, ast.Constant) and re.fullmatch(r"[\w.-]+", head.value)
                and isinstance(field, ast.FormattedValue) and isinstance(field.value, ast.Name)
                and field.conversion == -1 and field.format_spec is None
                and not private(field.value.id)
                and _literal_prefix(field.value.id, stmt, module, parents, global_check)):
            return False
    for part in ast.walk(module):
        if (isinstance(part, ast.Name) and part.id == name and not isinstance(part.ctx, ast.Load)
                and part is not _assignment(stmt)
                or isinstance(part, ast.alias) and (part.name == "*" or (part.asname or part.name.split(".")[0]) == name)
                or isinstance(part, ast.Global) and name in part.names
                or isinstance(part, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and part.name == name):
            return False
    found = False
    for peer in module.body:
        if (not isinstance(peer, (ast.FunctionDef, ast.AsyncFunctionDef)) or peer.lineno <= stmt.lineno
                or not global_check(name, peer, parents) or not global_check(root, peer, parents)):
            continue
        for line in peer.body:
            for site in _walk(line):
                if not isinstance(site, ast.Call) or site is call or _dotted(site.func) != target:
                    continue
                other = argument(site)
                if isinstance(other, ast.Constant) and str(other.value).startswith("{" + name + "}."):
                    return False
                if isinstance(other, ast.JoinedStr) and len(other.values) == 2:
                    field, tail = other.values
                    if (isinstance(field, ast.FormattedValue) and _dotted(field.value) == name
                            and field.conversion == -1 and field.format_spec is None
                            and isinstance(tail, ast.Constant) and re.fullmatch(r"\.[\w.]+", tail.value)):
                        found = True
    return found


def _constant_use(node, name, suffix, fn, module, parents, global_check, private):
    """Match an unconditional constant with an independent use in the same scope."""
    if not name.isupper() or not global_check(name, fn, parents):
        return None
    if _observed_label(node, name, fn, module, parents, global_check, private):
        return "dotted_name"
    local = _literal_prefix(name, fn, module, parents, global_check)
    binding = None if local else _binding(module, name)
    if not local and not (isinstance(binding, ast.ImportFrom) and binding.lineno < fn.lineno
                          and any((a.asname or a.name) == name and a.name.isupper()
                                  and not private(a.name) for a in binding.names)):
        return None
    parent = parents[node]
    if local and isinstance(parent, ast.Return) and parent.value is node and fn in module.body:
        # A longer static module-level projection confirms the returned prefix.
        for stmt in module.body:
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is None:
                continue
            for other in _walk(stmt.value):
                if not isinstance(other, ast.JoinedStr) or len(other.values) != 2:
                    continue
                field, tail = other.values
                if (isinstance(field, ast.FormattedValue) and isinstance(field.value, ast.Name)
                        and field.value.id == name and field.conversion == -1 and field.format_spec is None
                        and isinstance(tail, ast.Constant) and tail.value.startswith("." + suffix + ".")):
                    return "dotted_name"
    if (local and isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div)
            and parent.right is node and isinstance(parents[parent], ast.Attribute)
            and parents[parent].attr in {"exists", "is_file", "is_dir"}
            and isinstance(parents[parents[parent]], ast.Call)):
        return "filename"
    lookup = (isinstance(parent, ast.Call)
              and isinstance(parent.func, ast.Attribute) and parent.func.attr == "get"
              and parent.args and parent.args[0] is node)
    if not lookup and not isinstance(parent, (ast.Compare, ast.Subscript, ast.keyword, ast.BoolOp)):
        return None
    if isinstance(parent, ast.keyword) and (not parent.arg or private(parent.arg)
                                           or re.search("pattern|template|format|regex", parent.arg, re.I)):
        return None
    if isinstance(parent, ast.BoolOp) and not isinstance(parent.op, ast.Or):
        return None
    owner = parents.get(fn)
    if isinstance(parent, ast.Compare) and isinstance(owner, ast.ClassDef) and len(parent.ops) == 1:
        for method in owner.body:
            if (method is fn or not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
                    or not global_check(name, method, parents)):
                continue
            for part in method.body:
                for other in _walk(part):
                    if (isinstance(other, ast.Compare) and len(other.ops) == 1
                            and type(parent.ops[0]) is type(other.ops[0])
                            and ast.dump(other.left) == ast.dump(parent.left)
                            and isinstance(other.comparators[0], ast.JoinedStr)
                            and len(other.comparators[0].values) == 2):
                        field, end = other.comparators[0].values
                        if (isinstance(field, ast.FormattedValue) and _dotted(field.value) == name
                                and field.format_spec is None and field.conversion == -1
                                and isinstance(end, ast.Constant) and end.value == "." + suffix):
                            return "dotted_name"
    for stmt in fn.body:
        for peer in _walk(stmt):
            if not (isinstance(peer, ast.JoinedStr) and len(peer.values) >= 2):
                continue
            field, tail = peer.values[:2]
            if not (isinstance(field, ast.FormattedValue) and field.format_spec is None
                    and field.conversion == -1 and isinstance(field.value, ast.Name)
                    and isinstance(tail, ast.Constant) and tail.value.startswith(".")):
                continue
            other = field.value.id
            if other == name and (not lookup or tail.value == "." + suffix):
                return "dotted_name"
            if (binding is not None and isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.Or)
                    and len(peer.values) == 2 and tail.value == "." + suffix
                    and isinstance(parents[peer], ast.BoolOp) and isinstance(parents[peer].op, ast.Or)
                    and other.isupper() and not private(other) and global_check(other, fn, parents)
                    and _binding(module, other) is binding):
                return "filename"
    return None


def contextual_edit(node, fn, module, parents, bound, private, global_check, sensitive):
    """Select an edit only with an independent producer, consumer or peer."""
    match = re.fullmatch(r"\{([A-Za-z_]\w*)\}\.([A-Za-z0-9_]{1,64})", node.value)
    parent = parents[node]
    if not match:
        # Keep the broad privacy filter for diagnostics. A substring collision
        # can only be reviewed in a path error after checking that exact path.
        match = re.fullmatch(r"[^{}\\]*\{([A-Za-z]\w*)\}[^{}\\]*", node.value)
        if not match or not private(match[1]) or not _missing_path(node, match[1], parents):
            return None
        name = match[1]
        parts = re.sub(r"([a-z])([A-Z])", r"\1_\2", name).split("_")
        if (parts[-1].lower() not in ("path", "file", "dir", "directory")
                or any(re.fullmatch(sensitive, p, re.I) for p in parts)):
            return None
        if name in bound(node, parents):
            return "path_error", (name,)
        return None
    name, suffix = match.groups()
    if name.startswith("__") or private(suffix):
        return None
    if name.isupper() and not global_check(name, fn, parents) and any(
            (isinstance(stmt, (ast.Import, ast.ImportFrom))
             and any((a.asname or a.name.split(".")[0]) == name for a in stmt.names))
            or _dotted(_assignment(stmt)) == name for stmt in module.body):
        return None
    if (isinstance(parent, ast.Call) and parent.args and parent.args[0] is node
            and not private(name) and _shared_prefix(parent, name, fn, module, parents, global_check)):
        return "dotted_name", ()
    joined = (_call(parent, "os.path.join") and len(parent.args) >= 2
              and parent.args[-1] is node and not parent.keywords)
    if name.startswith("_"):
        return None
    if name not in bound(node, parents):
        if not private(name):
            kind = _constant_use(node, name, suffix, fn, module, parents, global_check, private)
            if kind:
                return kind, ()
        if not private(name) and _literal_prefix(name, fn, module, parents, global_check):
            if (isinstance(parent, ast.Call) and node in parent.args and any(
                    isinstance(arg, ast.Name) and _literal_dependency(arg.id, name, module, fn, parents, global_check)
                    for arg in parent.args)):
                return "filename", ()
            if joined and path_evidence(parent, name, parents, _neighbors, _assignment):
                return "filename", ()
            if (isinstance(parent, ast.Call) and node in parent.args and any(
                    isinstance(arg, ast.Tuple) and len(arg.elts) == 1
                    and _dotted(arg.elts[0]) == name for arg in parent.args)):
                return "filename", ()
        return None
    if joined and _cache_identifier(name) and isinstance(parents[parent], ast.Return):
        before, _ = _neighbors(parents[parent], parents)
        if _generated_digest(before, name, module, fn, parents, private, global_check):
            return "filename", (name,)
    if joined and _path_consumer(parent, name, parents, private, module, fn, global_check):
        return "filename", (name,) if private(name) else ()
    if private(name):
        return None
    if joined and path_evidence(parent, name, parents, _neighbors, _assignment):
        return "filename", ()
    alias = (path_alias(parent, module, fn, parents, global_check)
             and len(parent.args) >= 2 and parent.args[-1] is node and not parent.keywords)
    if alias and path_evidence(parent, name, parents, _neighbors, _assignment):
        return "filename", ()
    kind = component_kind(node, name, suffix, fn, parents, _neighbors, joined or alias)
    if kind:
        return kind, ()
    kind = projected_kind(node, name, suffix, parents, _neighbors, joined or alias)
    if kind:
        return kind, ()
    kind = usage_kind(node, name, suffix, parents, _neighbors, joined or alias)
    if kind:
        return kind, ()
    kind = related_kind(node, name, fn, parents, _neighbors, _assignment)
    if kind:
        return kind, ()
    if isinstance(parent, ast.Call) and parent.args and parent.args[0] is node:
        if _companion_path(parent, name, suffix, parents):
            return "companion_path", ()
    elif isinstance(parent, ast.Assign):
        kind = _derived_label(parent, name, suffix, parents)
        if kind:
            return kind, ()
    return None
