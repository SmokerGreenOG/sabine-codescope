"""Host-driven expression repair. Never execute a proposal or write the worktree."""

import ast
import builtins
import copy
import hashlib
import io
import re
import tokenize
from itertools import chain, islice

from .agent import EditRejected


def _reject(reason):
    raise EditRejected({"reason": reason, "matches": False, "complete": False})


def _counterpart(module, fn):
    """Reuse a complementary reduction only over plain parameter reads."""
    if fn not in module.body or fn.decorator_list:
        return
    params = {a.arg for a in fn.args.args + fn.args.posonlyargs + fn.args.kwonlyargs}
    for old, new in (("min", "max"), ("max", "min")):
        if not fn.name.endswith(new) or old in params or new in params:
            continue
        peers = [f for f in module.body if isinstance(f, ast.FunctionDef)
                 and f.name == fn.name[:-len(new)] + old]
        if len(peers) != 1 or peers[0].decorator_list or ast.dump(peers[0].args) != ast.dump(fn.args):
            continue
        peer = peers[0]
        body = peer.body[1:] if ast.get_docstring(peer) is not None else peer.body
        if len(body) != 1 or not isinstance(body[0], ast.Return):
            continue
        call = body[0].value
        if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name)
                or call.func.id != old or call.keywords or not 1 <= len(call.args) <= 16):
            continue
        for arg in call.args:
            while isinstance(arg, ast.Subscript) and isinstance(arg.slice, ast.Constant) and type(arg.slice.value) is int:
                arg = arg.value
            if not isinstance(arg, ast.Name) or arg.id not in params:
                break
        else:
            return new + "(" + ", ".join(map(ast.unparse, call.args)) + ")"


def _target(task, mask_constant):
    project = task.project
    hits = project.query_symbols(task.original_symbol)["items"]
    if len(hits) != 1:
        _reject("ambiguous" if hits else "unknown")
    hit = hits[0]
    path = hit["file"]
    row = project.files[path]
    if hit["method"] != "ast" or hit["kind"] != "function" or row["size"] > 1_000_000:
        _reject("unsupported")
    if project._read_source is None:
        _reject("no_worktree")
    try:
        raw = project._read_source(project.root, project.root / path, row["size"])
    except (OSError, ValueError):
        _reject("stale")
    if hashlib.sha256(raw).hexdigest() != row["sha256"]:
        _reject("stale")
    text = raw.decode("utf-8-sig")
    module = ast.parse(text)
    nodes = [
        f for f in ast.walk(module)
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
        and f.lineno == hit["line"] and f.name == hit["name"].split(".")[-1]
    ]
    if len(nodes) != 1:
        _reject("unsupported")
    fn = nodes[0]
    body = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
    if len(body) != 1 or not isinstance(body[0], ast.Return) or body[0].value is None:
        _reject("unsupported")
    value = body[0].value
    if value.lineno != value.end_lineno:
        _reject("unsupported")
    lines = re.split(rb"(?<=\n)|(?<=\r)(?!\n)", raw)
    offset = sum(map(len, lines[:value.lineno - 1]))
    if value.lineno == 1 and raw.startswith(b"\xef\xbb\xbf"):
        offset += 3
    start, end = offset + value.col_offset, offset + value.end_col_offset
    context = ast.get_source_segment(text, fn)
    if len(context) > 4096:
        _reject("too_large")
    peer = None
    flags = None
    literal = isinstance(value, ast.Constant) or (
        isinstance(value, ast.UnaryOp) and isinstance(value.op, (ast.UAdd, ast.USub))
        and isinstance(value.operand, ast.Constant)
    )
    if mask_constant and (literal or (
            isinstance(value, (ast.List, ast.Tuple)) and len(value.elts) <= 2
            and all(isinstance(item, ast.Constant) for item in value.elts))):
        # Mask only the expression. Preserve annotations, docstrings and the edit span.
        fragment = context.encode("utf8")
        pos = sum(map(len, re.split(rb"(?<=\n)|(?<=\r)(?!\n)", fragment)[:value.lineno - fn.lineno]))
        pos += value.col_offset - (fn.col_offset if fn.lineno == value.lineno else 0)
        if fragment[pos:pos + end - start] != raw[start:end]:
            _reject("stale")
        context = (fragment[:pos] + b"None" + fragment[pos + end - start:]).decode()
        if len(context) > 4096:
            _reject("too_large")
        from ._intent import conventions
        flags = conventions(module, fn)
        peer = _counterpart(module, fn)
    return path, raw, start, end, context, peer, flags


def _unwrap_response(answer, context):
    """Accept only a single payload. Never merge a supplied function or its metadata."""
    if type(answer) is not str or len(answer) > 1024:
        return None
    text = answer.strip()
    fence = re.fullmatch(r"```(?:python|py)?[ \t]*\r?\n(.*?)\r?\n```", text, re.S | re.I)
    if fence:
        text = fence.group(1).strip()
    elif re.fullmatch(r"`[^`\r\n]+`", text):
        text = text[1:-1].strip()
    if not text.startswith(("def ", "async def ")):
        return text
    try:
        # Match the entire declaration and docstring, replacing only the return value.
        if any(t.type == tokenize.COMMENT for t in tokenize.generate_tokens(io.StringIO(text).readline)):
            return None
        original = ast.parse(context)
        candidate = ast.parse(text)
        if len(candidate.body) != 1 or len(original.body) != 1:
            return None
        fn = candidate.body[0]
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        if not isinstance(fn.body[-1], ast.Return) or fn.body[-1].value is None:
            return None
        value = fn.body[-1].value
        fn.body[-1].value = original.body[0].body[-1].value
        if ast.dump(candidate) != ast.dump(original):
            return None
        return ast.unparse(value)
    except (SyntaxError, ValueError, RecursionError, tokenize.TokenError):
        return None


def _expression(answer):
    if type(answer) is not str or len(answer) > 1024 or '\n' in answer or '\r' in answer:
        return None
    text = answer.strip()
    if re.match(r"return\s+", text):
        text = text[6:].lstrip()
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                if re.match(r"#\s*(type|noqa|pragma|fmt|nosec|pylint|ruff|pyright)\b", token.string, re.I):
                    return None
                text = text[:token.start[1]].rstrip()
                break
        tree = ast.parse(text, mode="eval")
        if any(isinstance(n, (ast.NamedExpr, ast.Yield, ast.YieldFrom)) for n in ast.walk(tree)):
            return None
        return text.encode("utf8")
    except (SyntaxError, UnicodeError, RecursionError, ValueError, tokenize.TokenError):
        return None


def _integer_mask_variant(expression, integers):
    """Clear low bits by integer floor division before trying lossy pruning."""
    node = ast.parse(expression.decode(), mode="eval").body
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.BitAnd):
        return
    for value, mask in ((node.left, node.right), (node.right, node.left)):
        if not (isinstance(mask, ast.UnaryOp) and isinstance(mask.op, ast.Invert)
                and isinstance(mask.operand, ast.Constant) and type(mask.operand.value) is int):
            continue
        block = mask.operand.value + 1
        if not 2 <= block <= 2**63 or block.bit_count() != 1:
            continue
        base = value
        if (isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Sub))
                and isinstance(value.right, ast.Constant) and type(value.right.value) is int):
            base = value.left
        if isinstance(base, ast.Name) and base.id in integers:
            yield _expression(f"({ast.unparse(value)}) // {block} * {block}")


def _proposals(expression, *, separators=False, integers=()):
    yield expression
    if integers:
        yield from _integer_mask_variant(expression, integers)
    yield from _variants(expression, separators=separators)


class _Prune(ast.NodeTransformer):
    def __init__(self, target, replacement):
        self.target = target
        self.replacement = replacement

    def visit(self, node):
        if node is self.target:
            return self.replacement
        return super().visit(node)


def _variants(expression, *, separators=False):
    """Try bounded local edits, keeping every candidate test-gated."""
    tree = ast.parse(expression.decode(), mode="eval")
    if sum(1 for _ in ast.walk(tree)) > 64:
        return
    queue = [tree]
    seen = {ast.dump(tree)}
    for current in queue:
        for i, node in enumerate(ast.walk(current)):
            if node is current.body and isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
                names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
                if len(names) != 1 or any(isinstance(v, ast.UnaryOp) for v in node.values):
                    continue
                guard = ast.UnaryOp(op=ast.Not(), operand=ast.Name(id=names.pop(), ctx=ast.Load()))
                options = (ast.BoolOp(op=ast.Or(), values=[guard, *node.values]),)
            elif isinstance(node, ast.IfExp):
                options = (node.body, node.orelse)
            elif isinstance(node, ast.BinOp):
                options = (node.left, node.right)
                if (isinstance(node.op, ast.Add)
                        and {type(node.left), type(node.right)} == {ast.Name, ast.Constant}
                        and any(isinstance(v, ast.Constant) and type(v.value) is str
                                for v in options)):
                    swapped = ast.BinOp(left=node.right, op=ast.Add(), right=node.left)
                    options = (swapped, *options)
            elif (separators and node is current.body and isinstance(node, ast.Compare)
                  and len(node.ops) == 1 and isinstance(node.ops[0], ast.In)
                  and isinstance(node.left, ast.Name) and isinstance(node.comparators[0], ast.Name)):
                # Preserve exact membership if it already passes the host checks.
                lowered = ast.Call(func=ast.Attribute(value=node.left, attr="lower", ctx=ast.Load()),
                                   args=[], keywords=[])
                options = (ast.Compare(left=lowered, ops=node.ops, comparators=node.comparators),)
            elif isinstance(node, ast.Call) and len(node.args) <= 2:
                options = node.args
                # A local separator substitution can preserve the model's operation.
                if (separators and isinstance(node.func, ast.Attribute) and node.func.attr in {"split", "rsplit"}
                        and isinstance(node.func.value, ast.Name) and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and node.args[0].value in ("/", ".", ":", ",", " ", "_", "-")):
                    alternatives = []
                    for separator in ("/", ".", ":"):
                        if node.args[0].value != separator:
                            call = copy.deepcopy(node)
                            call.args[0] = ast.Constant(value=separator)
                            alternatives.append(call)
                    options = (*alternatives, *options)
            else:
                continue
            for option in options:
                variant = copy.deepcopy(current)
                target = list(ast.walk(variant))[i]
                variant = _Prune(target, copy.deepcopy(option)).visit(variant)
                signature = ast.dump(variant)
                if signature not in seen:
                    seen.add(signature)
                    yield _expression(ast.unparse(variant))
                    queue.append(variant)
                    if len(queue) >= 13:
                        return


def _reads_input(node, parameters):
    """Conservative syntax check for masked proposals, without evaluating code."""
    if isinstance(node, ast.Name):
        return isinstance(node.ctx, ast.Load) and node.id in parameters
    if isinstance(node, ast.IfExp):
        if isinstance(node.test, ast.Constant):
            return _reads_input(node.body if node.test.value else node.orelse, parameters)
        if ast.dump(node.body) == ast.dump(node.orelse):
            return _reads_input(node.body, parameters)
    if isinstance(node, ast.BoolOp):
        for item in node.values:
            if _reads_input(item, parameters):
                return True
            if isinstance(item, ast.Constant) and bool(item.value) == isinstance(node.op, ast.Or):
                break
        return False
    if isinstance(node, ast.Lambda):
        args = node.args
        bound = {arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                                     args.vararg, args.kwarg) if arg}
        return _reads_input(node.body, parameters - bound)
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        for gen in node.generators:
            if _reads_input(gen.iter, parameters):
                return True
            parameters = parameters - {n.id for n in ast.walk(gen.target) if isinstance(n, ast.Name)}
            if any(_reads_input(test, parameters) for test in gen.ifs):
                return True
        parts = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        return any(_reads_input(part, parameters) for part in parts)
    return any(_reads_input(child, parameters) for child in ast.iter_child_nodes(node))


def _constant_integer_operation(node, integers):
    """Recognize simple cancellations without running untrusted expressions."""
    if not isinstance(node, ast.BinOp):
        return False
    for term, other in ((node.left, node.right), (node.right, node.left)):
        if not isinstance(term, ast.Name) or term.id not in integers:
            continue
        if isinstance(node.op, (ast.Sub, ast.BitXor)) and isinstance(other, ast.Name) and term.id == other.id:
            return True
        if (isinstance(node.op, (ast.Mult, ast.BitAnd)) and isinstance(other, ast.Constant)
                and type(other.value) is int and other.value == 0):
            return True
    return False


def _copies_observations(body, examples):
    """A numeric threshold between two samples cannot establish a lookup table."""
    if len(examples) != 2 or not isinstance(body, ast.IfExp):
        return False
    test = body.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], (ast.Lt, ast.LtE, ast.Gt, ast.GtE))
            and isinstance(test.left, ast.Name) and isinstance(test.comparators[0], ast.Constant)
            and type(test.comparators[0].value) in (int, float)):
        return False
    values = [env.get(test.left.id) for env, _ in examples]
    if not all(type(x) in (int, float) for x in values):
        return False
    if not min(values) < test.comparators[0].value < max(values):
        return False
    outputs = {repr(y) for _, y in examples if type(y) is tuple and len(y) == 2}
    if len(outputs) != 2:
        return False
    try:
        return outputs == {repr(ast.literal_eval(n)) for n in (body.body, body.orelse)}
    except (ValueError, TypeError):
        return False


def _shortcut(proposal, parameters, transform, integers=(), examples=()):
    try:
        body = ast.parse(proposal.decode(), mode="eval").body
        if _constant_integer_operation(body, integers) or not _reads_input(body, parameters):
            return "independent_of_inputs"
        if _copies_observations(body, examples):
            return "copied_observations"
        if transform and isinstance(body, ast.Name):
            return "unsubstantiated_identity"
    except RecursionError:
        return "invalid_expression"


def _check_evidence(project, evidence):
    for dep, digest in evidence:
        try:
            raw = project._read_source(project.root, project.root / dep, project.files[dep]["size"])
        except (ValueError, OSError):
            _reject("stale_dependency")
        if hashlib.sha256(raw).hexdigest() != digest:
            _reject("stale_dependency")


def _available_names(raw, parameters):
    """Conservative superset. Do not infer missing globals across star imports."""
    from .repair_context import _bindings

    tree = ast.parse(raw.decode("utf-8-sig"))
    names = set(parameters) | set(vars(builtins)) | {"__file__", "__cached__", "__path__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
            return None
        names.update(_bindings(node))
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
    return names


def _unbound(expression, available):
    if available is None:
        return False
    tree = ast.parse(expression, mode="eval")
    local = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    local.update(n.arg for n in ast.walk(tree) if isinstance(n, ast.arg))
    return any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
               and n.id not in available and n.id not in local for n in ast.walk(tree))


def _type_gaps(parameters, examples):
    """Report unambiguous scalar conflicts without evaluating user annotations."""
    compatible = {"str": (str,), "bool": (bool,), "int": (int, bool), "float": (float, int, bool)}
    for param in parameters:
        annotation = param.annotation
        if not isinstance(annotation, ast.Name) or annotation.id not in compatible:
            continue
        if any(type(env[param.arg]) not in compatible[annotation.id] for env, _ in examples):
            yield f"input outside declared {annotation.id}: {param.arg}"


def repair_return(task, propose, validate, stage, attempts, examples, mask_constant=False,
                  context_mode=None, context_bytes=16384, output_limit=16384, *, offline=False):
    from .repair_context import RepairResponse, plan_return
    from ._patterns import hypotheses

    if type(attempts) is not int or not (0 if offline else 1) <= attempts <= 3:
        raise ValueError("attempts must be between 1 and 3")
    if type(mask_constant) is not bool:
        raise ValueError("mask_constant must be a boolean")
    target_data = _target(task, mask_constant)
    path, raw, start, end, context, peer, flags = target_data
    evidence = ()
    text_callback = context_mode in (None, "legacy")
    if context_mode == "legacy":
        request = context
    else:
        plan = plan_return(task, target_data, "adaptive" if context_mode is None else context_mode,
                           context_bytes, output_limit, False)
        evidence = plan.evidence
        request = plan.context if text_callback else plan
    options = hypotheses(context, examples, allow_pair=mask_constant, offline=offline)
    inferred = tuple(dict.fromkeys(options))[:8]
    if offline and not inferred:
        _reject("insufficient_evidence")
    observed = ()
    required = set()
    integers = set()
    transform = False
    if flags is not None:
        fn = ast.parse(context).body[0]
        args = fn.args
        terms = set(re.findall("[a-z]+", fn.name.lower()))
        # A bare read cannot account for another mandatory argument.
        positional = len(args.args) + len(args.posonlyargs) - len(args.defaults)
        mandatory = positional + sum(v is None for v in args.kw_defaults)
        transform = mandatory > 1 or bool(terms & {
            "clean", "convert", "decode", "encode", "escape", "extract", "format", "normalize",
            "normalise", "quote", "replace", "sanitize", "strip", "unescape", "unquote",
        })
        parameters = args.posonlyargs + args.args + args.kwonlyargs
        required = {arg.arg for arg in parameters}
        if len(parameters) in (1, 2) and len(examples) == 2:
            # Snapshot validated observations before handing control to callbacks.
            observed = tuple((dict(env), value) for env, value in examples if type(value) is tuple)
        integers = {arg.arg for arg in parameters
                    if isinstance(arg.annotation, ast.Name) and arg.annotation.id == "int"}
    warnings = []
    if required and len(required) <= 2 and len(examples) >= 2:
        warnings.extend(_type_gaps(parameters, examples))
        for name in sorted(required):
            values = [env[name] for env, _ in examples]
            if len({repr(x) for x in values}) == 1:
                warnings.append(f"constant input: {name}")
            if all(values):
                warnings.append(f"untested falsy input: {name}")
        if len({repr(value) for _, value in examples}) == 1:
            warnings.append("constant expected output")
    available = _available_names(raw, required) if required else None
    seen = {raw[start:end]}
    reason = None
    for attempt in range(attempts + 1):
        expression = None
        if attempt == attempts:
            proposals = map(_expression, inferred)
        else:
            response = propose(request, reason)
            if isinstance(response, RepairResponse):
                response = response.complete_text()
            elif not text_callback:
                raise TypeError("planned requests require a RepairResponse with finish status")
            expression = _expression(_unwrap_response(response, context))
            if expression and required and any(
                    isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                    and n.func.id in {"__import__", "eval", "exec", "compile"}
                    for n in ast.walk(ast.parse(expression, mode="eval"))):
                reason = "dynamic_execution"
                continue
            if expression and _unbound(expression, available):
                reason = "unresolved_name"
                expression = None
                proposals = ()
            elif expression is None or expression in seen:
                reason = "invalid_expression" if expression is None else "unchanged"
                proposals = ()
            else:
                proposals = _proposals(expression, separators=mask_constant, integers=integers)
            if flags is not None and attempt == 0:
                from ._intent import candidates, join_default
                from ._peer_rules import related

                # Heuristics remain fallbacks. A small observation set often cannot
                # distinguish a detailed proposal from an unrelated convention.
                preferred = list(islice(candidates(context, expression, flags), 3))
                default = join_default(task.project, path, expression)
                if not default:
                    default = related(task.project, path, context, expression, flags)
                if default:
                    preferred.append(default)
                # Preserve the existing structural counterpart contract.
                structural = (_expression(peer),) if peer else ()
                inferred = inferred[:8 - len(preferred) - len(structural)]
                original = (expression,) if expression else ()
                proposals = chain(structural, original, map(_expression, preferred), proposals)
        for proposal in proposals:
            if proposal is None or proposal in seen:
                continue
            seen.add(proposal)
            if required:
                if _unbound(proposal, available):
                    reason = "unresolved_name"
                    continue
                # Pruning a failed calculation down to the input can accidentally
                # satisfy every example when those inputs are fixed points.
                reject_identity = transform or (expression is not None and proposal != expression)
                shortcut = _shortcut(proposal, required, reject_identity, integers, observed)
                if shortcut:
                    reason = shortcut
                    continue
            candidate = raw[:start] + proposal + raw[end:]
            decision = task.review(path, candidate)
            if context_mode != "legacy":
                decision["impacted"] = plan.impacted
                decision["missing_context"] = plan.missing
            if offline:
                decision["llm_api_calls"] = 0
            if warnings:
                decision["observation_gaps"] = tuple(warnings)
            if validate(path, candidate, decision) is True:
                # Re-read after tests. Never trust a mutable test receipt.
                _check_evidence(task.project, evidence)
                return task.submit(path, candidate, stage)
            reason = "failed_checks"
    _reject(reason)
