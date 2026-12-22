"""Compact structural facts. Never persist function bodies or argument values."""

import ast
import hashlib
from collections import Counter
import re

from . import fivem, parsers
from .security import _redact_secrets_from_text

DECL = re.compile(
    r"\b(class|interface|struct|function|func|fn|fun|const|let|var|local(?!\s+function\b))\s+([A-Za-z_]\w*)"
)
IMPORT = re.compile(r"""(?:\bfrom\s+|\b(?:require|import)\s*\(?\s*)['"]([\w./@-]+)['"]""")
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _python(text, result):
    tree = ast.parse(text)
    symbols, refs = result["symbols"], result["refs"]
    aliases = {}
    local_names = set()
    signatures = result["signatures"] = {}
    result["exports"] = []
    globals_ = {
        target.id
        for stmt in tree.body
        if isinstance(stmt, ast.Assign)
        for target in stmt.targets
        if isinstance(target, ast.Name)
    }
    # Store only positions in refs. Keep conditional, local and whole-module
    # imports in the general graph without treating them as eager bindings.
    eager = {node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module}
    bindings = result["eager_bindings"] = []
    imported, values = {}, set()
    reexports = set()
    shadowed = set()
    public = set()
    type_guards = {a.asname or a.name for node in eager if node.module == "typing"
                   and not node.level for a in node.names if a.name == "TYPE_CHECKING"}
    result["type_only_lines"] = [
        target.lineno for node in tree.body if isinstance(node, ast.If)
        and isinstance(node.test, ast.Name) and node.test.id in type_guards - globals_
        for stmt in node.body if isinstance(stmt, ast.Assign)
        for target in stmt.targets if isinstance(target, ast.Name)
    ]
    returned = set()
    result["returned_calls"] = []
    for stmt in tree.body:
        if (isinstance(stmt, ast.Assign) and isinstance(stmt.value, (ast.List, ast.Tuple))
                and any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets)):
            public = {v.value for v in stmt.value.elts
                      if isinstance(v, ast.Constant) and isinstance(v.value, str)}
    callbacks = set()
    callback_shadows = set()
    stack = [(tree, "")]
    while stack:
        node, scope = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if scope:
                callback_shadows.add((scope, node.name))
            scope = (scope + "." + node.name).lstrip(".")
            args = []
            if isinstance(node, ast.ClassDef):
                kind = "class"
                for base in node.bases:
                    if isinstance(base, ast.Name):
                        refs.append(["inherits", base.id, base.lineno, scope])
            else:
                kind = "function"
                a = node.args
                parameters = a.posonlyargs + a.args + a.kwonlyargs
                args = [p.arg for p in parameters]
                local_names.update((scope, name) for name in args)
                signatures[scope] = {
                    "async": isinstance(node, ast.AsyncFunctionDef),
                    "positional_only": len(a.posonlyargs),
                    "keyword_only": len(a.kwonlyargs),
                    "default_count": len(a.defaults),
                    "keyword_defaults": [d is not None for d in a.kw_defaults],
                    "annotations": [
                        t.id if isinstance(t, ast.Name) else type(t).__name__
                        for t in [*(p.annotation for p in parameters), node.returns]
                    ],
                }
                if a.vararg:
                    args.append("*" + a.vararg.arg)
                if a.kwarg:
                    args.append("**" + a.kwarg.arg)
            if "." not in scope and not scope.startswith("_"):
                result["exports"].append(scope)
            symbols.append([scope, kind, node.lineno, node.end_lineno, args])
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                target = item.name
                if isinstance(node, ast.ImportFrom):
                    prefix = "." * node.level + (node.module + "." if node.module else "")
                    target = prefix + target
                if item.asname or isinstance(node, ast.ImportFrom):
                    aliases[scope, item.asname or item.name] = target
                if not scope and node not in eager:
                    shadowed.add(item.asname or item.name.split(".")[0])
                if node in eager:
                    if item.asname == item.name:
                        reexports.add(len(refs))
                    bindings.append(len(refs))
                    local = item.asname or item.name
                    imported[local] = None if local in imported else len(refs)
                refs.append(["import", target, node.lineno, scope])
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and scope:
            local_names.add((scope, node.id))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and not scope:
            symbols.append([node.id, "variable", node.lineno, node.lineno, []])
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in globals_:
            refs.append(["reference", node.id, node.lineno, scope])
        elif isinstance(node, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
            entries = node.values if isinstance(node, ast.Dict) else node.elts
            values.update((scope, v.id) for v in entries
                          if isinstance(v, ast.Name) and isinstance(v.ctx, ast.Load))
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
            returned.add(node.value)
        elif isinstance(node, ast.arg) and scope:
            callback_shadows.add((scope, node.arg))
        elif isinstance(node, ast.Call):
            # A function passed to another callable is a use, not a call edge.
            # Resolve it after walking the entire scope to see later bindings.
            if scope:
                callbacks.update((scope, arg.id) for arg in node.args if isinstance(arg, ast.Name))
                callbacks.update((scope, kw.value.id) for kw in node.keywords if isinstance(kw.value, ast.Name))
            fn = node.func
            if isinstance(fn, ast.Attribute):
                if fn.attr in {"execute", "executemany", "commit", "rollback"}:
                    result["signals"].append(["database", fn.attr, node.lineno])
                if (
                    fn.attr in {"route", "post", "get", "put", "delete"}
                    and isinstance(fn.value, ast.Name)
                    and fn.value.id in {"app", "router"}
                ):
                    result["signals"].append(["endpoint", fn.attr, node.lineno])
                if fn.attr == "getenv" and node.args and isinstance(node.args[0], ast.Constant):
                    key = node.args[0].value
                    if isinstance(key, str) and re.fullmatch("[A-Z_][A-Z_0-9]{0,80}", key):
                        result["signals"].append(["config", key, node.lineno])
            if node in returned and isinstance(fn, (ast.Name, ast.Attribute)):
                result["returned_calls"].append(len(refs))
            if isinstance(fn, ast.Name):
                refs.append(["call", fn.id, node.lineno, scope])
            elif isinstance(fn, ast.Attribute):
                name = (fn.value.id + "." if isinstance(fn.value, ast.Name) else "") + fn.attr
                refs.append(["call", name, node.lineno, scope])
        elif isinstance(node, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.IfExp)):
            result["branches"] += 1
        if scope and isinstance(node, ast.ExceptHandler) and node.name:
            callback_shadows.add((scope, node.name))
        stack.extend((child, scope) for child in ast.iter_child_nodes(node))
    # Record only reference offsets. Keys, literal values and aliases stay local.
    registered = set()
    callback_globals = shadowed | {s[0] for s in symbols}
    for scope, name in values | callbacks:
        callback_only = (scope, name) not in values
        if callback_only and (name in callback_globals or "*" in imported or "*" in shadowed):
            continue
        index = imported.get(name)
        if index is None or name in globals_:
            continue
        while scope:
            if ((scope, name) in local_names or (scope, name) in aliases
                    or (callback_only and (scope, name) in callback_shadows)):
                break
            scope = scope.rpartition(".")[0]
        else:
            registered.add(index)
    # Strong runtime evidence requires a unique, earlier module-level import.
    definitions = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    shadowed.update(s[0] for s in symbols)
    stores = Counter(s[2] for s in symbols if s[1] == "variable")

    def prior_import(node):
        index = imported.get(node.id)
        if "*" not in imported and "*" not in shadowed and node.id not in shadowed and index is not None and refs[index][2] < node.lineno:
            return index
        return None

    # A guarded accelerator can replace a Python fallback without changing
    # its exporting module. Keep both definitions in the general index.
    optional = result["optional_overrides"] = []
    functions = set()
    # An earlier wildcard cannot overwrite a subsequent explicit definition.
    # Only the file is resolved, never the runtime identity of the extension.
    last_star = max((n.lineno for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
                     and any(a.name == "*" for a in n.names)), default=0)
    modules = Counter(a.asname or a.name.split(".")[0] for stmt in tree.body
                      if isinstance(stmt, ast.Import) for a in stmt.names)
    available = set()
    assigned = {s[0] for s in symbols}
    decorators, forwards = set(), []
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            available.update(a.asname or a.name.split(".")[0] for a in stmt.names)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.lineno > last_star:
                functions.add(stmt.name)
        match stmt:
            case ast.Try(
                body=[ast.Assign(targets=[ast.Name(id=name)], lineno=line,
                                 value=ast.Attribute(value=ast.Name(id=module), attr=attr))],
                handlers=[ast.ExceptHandler(type=ast.Name(id="AttributeError"),
                                            name=None, body=[ast.Pass()])],
                orelse=[], finalbody=[]
            ):
                if (name in functions and name == attr and stores[line] == 1
                        and module in available and modules[module] == 1
                        and module not in assigned and module not in imported
                        and name not in imported):
                    optional.append(line)
        # Passing an import directly to a module-level call consumes it,
        # without implying that the imported object was itself called.
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr)) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            for arg in [*call.args, *(kw.value for kw in call.keywords)]:
                if isinstance(arg, ast.Name) and (index := prior_import(arg)) is not None:
                    registered.add(index)
        if isinstance(stmt, definitions):
            for dec in stmt.decorator_list:
                if isinstance(dec, ast.Name) and (index := prior_import(dec)) is not None:
                    decorators.add(index)
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
            if (isinstance(target, ast.Name) and stores[target.lineno] == 1
                    and isinstance(value, ast.Attribute)
                    and isinstance(value.value, ast.Name) and value.attr == target.id
                    and (index := prior_import(value.value)) is not None):
                forwards.append([target.lineno, index])
    # Compare a transparent constructor wrapper with an adapter subclass
    # without persisting argument values or adding speculative graph edges.
    module_names = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for item in stmt.names:
                local = item.asname or item.name.split(".")[0]
                if modules[local] == 1 and local not in assigned and local not in imported:
                    module_names[local] = (item.name if item.asname else local, stmt.lineno)
    origins = {}
    for stmt in tree.body:
        if not isinstance(stmt, definitions) or stmt.decorator_list or stmt.lineno <= last_star:
            continue
        if isinstance(stmt, ast.ClassDef):
            if len(stmt.bases) != 1 or stmt.keywords:
                continue
            expr = stmt.bases[0]
        else:
            body = stmt.body[1:] if ast.get_docstring(stmt, clean=False) is not None else stmt.body
            if (len(body) != 1 or not isinstance(body[0], ast.Return)
                    or not isinstance(body[0].value, ast.Call)):
                continue
            expr = body[0].value.func
        if not isinstance(expr, ast.Attribute) or expr.attr != stmt.name:
            continue
        parts = []
        while isinstance(expr, ast.Attribute):
            parts.append(expr.attr)
            expr = expr.value
        if not isinstance(expr, ast.Name) or expr.id not in module_names:
            continue
        module, line = module_names[expr.id]
        if line >= stmt.lineno or (stmt.name, expr.id) in callback_shadows:
            continue
        qualified = ".".join([module, *reversed(parts)])
        origins[str(stmt.lineno)] = hashlib.sha256(qualified.encode()).hexdigest()
    if origins:
        result["constructor_origins"] = origins
    result["alias_bindings"] = forwards
    result["decorator_bindings"] = sorted(decorators)
    # An explicit identity alias declares forwarding even without a call.
    result["reexport_bindings"] = sorted(i for local, i in imported.items()
                                         if i in reexports and local not in shadowed
                                         and refs[i][2] > last_star)
    result["container_bindings"] = sorted(registered)
    result["public_bindings"] = sorted(i for name, i in imported.items()
                                       if i is not None and name in public and name not in globals_
                                       and refs[i][1].rsplit(".", 1)[-1] == name)
    for ref in refs:
        if ref[0] != "import":
            head, dot, tail = ref[1].partition(".")
            owner = ref[3]
            while True:
                if (owner, head) in local_names:
                    ref[0] = "local_" + ref[0]
                    break
                if (owner, head) in aliases:
                    ref[1] = aliases[owner, head] + dot + tail
                    break
                if not owner:
                    break
                owner = owner.rpartition(".")[0]
    result.update(method="ast", confidence="high")


def extract(text, ext, manifest=False):
    """Emit structural names only. Remove recognized credentials in names too."""
    row = _extract(text, ext, manifest)
    for symbol in row["symbols"]:
        for name in (symbol[0], *symbol[4]):
            if _redact_secrets_from_text(name) != name:
                raise ValueError("sensitive symbol")
    for signature in row.get("signatures", {}).values():
        signature["annotations"] = [_redact_secrets_from_text(a) for a in signature["annotations"]]
    # Values of assignments and arguments never enter a structural row.
    for group in ("refs", "signals"):
        for ref in row[group]:
            ref[1] = _redact_secrets_from_text(ref[1])
            if len(ref) > 3:
                ref[3] = _redact_secrets_from_text(ref[3])
    return row


def _extract(text, ext, manifest):
    result = {
        "symbols": [],
        "refs": [],
        "signals": [],
        "method": "regex",
        "confidence": "low",
        "lines": len(text.splitlines()),
        "branches": 0,
    }
    if ext == ".py":
        try:
            _python(text, result)
            return result
        except (SyntaxError, ValueError, RecursionError):
            result["fallback"] = True
    if ext in {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}:
        for line, code in enumerate(text.splitlines(), 1):
            for target in re.findall(r"""['"]([\w./-]+\.(?:py|js|ts|lua|cs|php|html))['"]""", code):
                result["signals"].append(["configuration", target, line])
        return result
    if ext == ".lua":
        result["signals"] = fivem.observations(text, manifest)
    if ext in {".js", ".ts", ".tsx", ".mjs", ".cjs"}:
        try:
            definitions = parsers.ts_extract_definitions(text, ext)
            for kind, group in definitions.items():
                for item in group:
                    result["symbols"].append(
                        [
                            item["name"],
                            "function" if kind == "functions" else "class",
                            item["line"],
                            None,
                            [],
                        ]
                    )
            if result["symbols"]:
                result.update(method="tree-sitter+regex", confidence="medium")
        except (ValueError, RuntimeError, RecursionError, TypeError):
            result["fallback"] = True
    seen = {(s[0], s[2]) for s in result["symbols"]}
    for line, code in enumerate(text.splitlines(), 1):
        if ext in {".java", ".cs", ".cpp", ".cc", ".c", ".hpp", ".h"}:
            match = re.match(r"\s*(?:[\w:<>*&]+\s+){1,8}(\w+)\s*\([^)]*\)\s*(?:const\s*)?\{", code)
            if match:
                result["symbols"].append([match[1], "function", line, None, []])
        if ext == ".go":
            match = re.match(r"\s*func\s*\([^)]*\)\s*(\w+)", code)
            if match:
                result["symbols"].append([match[1], "method", line, None, []])
        for kind, name in re.findall(r"\b(extends|implements)\s+(\w+)", code):
            result["refs"].append([kind, name, line, ""])
        if ext == ".html":
            for value in re.findall(
                r"""<script\b[^>]*\bsrc\s*=\s*['"]([\w./-]+)['"]""", code, re.IGNORECASE
            ):
                result["signals"].append(["script", value, line])
        for kind, name in DECL.findall(code):
            if (name, line) not in seen and name != "function":
                result["symbols"].append([name, kind, line, None, []])
        for name in IMPORT.findall(code):
            result["refs"].append(["import", name, line, ""])
        declared = {name for _, name in DECL.findall(code)}
        for name in CALL.findall(code):
            if name in declared:
                continue
            if name not in {"if", "while", "for", "switch", "function"}:
                result["refs"].append(["call", name, line, ""])
        for name in re.findall(r"GetParentResourceName\(\)\}/([\w.-]+)", code):
            result["signals"].append(["fetch", name, line])
    return result
