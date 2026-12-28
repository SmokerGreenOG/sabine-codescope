"""Local planning for a host-owned, single-expression repair request."""

import ast
import builtins
from collections import deque
import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from .agent import EditRejected


@dataclass(frozen=True)
class RepairPlan:
    context: str
    max_tokens: int
    mode: str
    included: tuple
    omitted: tuple
    missing: tuple = ()
    impacted: tuple = ()
    evidence: tuple = ()

    def measure(self, count_tokens):
        """Measure locally with a trusted tokenizer. Output budgets are not usage."""
        tokens = count_tokens(self.context)
        if type(tokens) is not int or tokens < 0:
            raise ValueError("expected a nonnegative token count")
        return {"mode": self.mode, "context_bytes": len(self.context.encode()),
                "context_tokens": tokens, "output_limit": self.max_tokens,
                "missing": len(self.missing), "omitted": len(self.omitted)}


@dataclass(frozen=True)
class RepairResponse:
    text: str
    finish_reason: str

    @classmethod
    def from_chat_completion(cls, response):
        """Read one non-streaming chat choice without retaining hidden reasoning."""
        choices = response.get("choices") if isinstance(response, dict) else None
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            return cls("", "invalid_response")
        choice = choices[0]
        message = choice.get("message")
        text = message.get("content") if isinstance(message, dict) else None
        return cls(text if isinstance(text, str) else "", choice.get("finish_reason"))

    @staticmethod
    def usage(response):
        """Read optional counters from a host receipt. Never infer missing usage."""
        usage = response.get("usage") if isinstance(response, dict) else None
        if not isinstance(usage, dict):
            return None
        details = usage.get("completion_tokens_details") or {}
        if not isinstance(details, dict):
            raise ValueError("invalid token details")
        prompt = usage.get("prompt_tokens")
        completion = usage.get("completion_tokens")
        reasoning = details.get("reasoning_tokens")
        if any(type(n) is not int or n < 0 for n in (prompt, completion)):
            raise ValueError("invalid token usage")
        if reasoning is not None and (type(reasoning) is not int or not 0 <= reasoning <= completion):
            raise ValueError("invalid reasoning usage")
        return {"prompt": prompt, "completion": completion, "reasoning": reasoning,
                "total": prompt + completion}

    @property
    def truncated(self):
        return self.finish_reason in ("length", "max_tokens", "max_output_tokens")

    def complete_text(self):
        if self.truncated:
            raise EditRejected({"reason": "truncated_response", "complete": False, "matches": False})
        if self.finish_reason != "stop" or not isinstance(self.text, str) or not self.text.strip():
            raise EditRejected({"reason": "incomplete_response", "complete": False, "matches": False})
        return self.text


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_DEFS = _FUNCTIONS + (ast.ClassDef,)


def _bindings(node):
    if isinstance(node, _DEFS):
        return [node.name]
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [a.asname or a.name.split(".")[0] for a in node.names]
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        return [t.id for t in targets if isinstance(t, ast.Name)]
    return []


def _reads(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}


def _resolve(project, path, name, level):
    """Only follow unique indexed modules, including src layouts."""
    stem = name.replace(".", "/")
    if level:
        parents = PurePosixPath(path).parents
        if level > len(parents):
            return
        roots = (parents[level - 1],)
    else:
        roots = (PurePosixPath("."), PurePosixPath("src"))
    matches = {str(root / (stem + suffix)) for root in roots for suffix in (".py", "/__init__.py")}
    if not stem:
        matches = {str(root / "__init__.py") for root in roots}
    matches = [p for p in matches if p in project.files]
    if len(matches) == 1:
        return matches[0]


def _test_file(path):
    return any(part.lower() in {"test", "tests"} or part.lower().startswith("test_")
               or part.lower().endswith("_test.py") for part in PurePosixPath(path).parts)


def _globals(node):
    reads = _reads(node)
    if isinstance(node, _FUNCTIONS):
        local = {a.arg for a in ast.walk(node) if isinstance(a, ast.arg)}
        local.update(n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
        reads -= local
        reads.update(_reads(node.args))
        for expr in node.decorator_list:
            reads.update(_reads(expr))
    return reads


def _call_context(module, line):
    """Select the call, direct input definitions and first use of its result."""
    statements = [n for n in ast.walk(module) if isinstance(n, ast.stmt)
                  and n.lineno <= line <= n.end_lineno]
    if not statements:
        return
    call = min(statements, key=lambda n: (n.end_lineno - n.lineno, -n.col_offset))
    if not isinstance(call, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr, ast.Assert)):
        # Preserve the condition without including either branch.
        if isinstance(call, (ast.If, ast.While)):
            yield call.test
        return
    yield call
    # Keep branch polarity, including the else side of a guard. A single
    # statement alone can suggest that conditional use is unconditional.
    guards = [s for s in statements if isinstance(s, (ast.If, ast.While))]
    for guard in sorted(guards, key=lambda n: n.end_lineno - n.lineno)[:2]:
        if any(stmt.lineno <= line <= stmt.end_lineno for stmt in guard.body):
            yield guard.test
        elif isinstance(guard, ast.If):
            yield ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=guard.test), guard.test)
    for parent in statements + [module]:
        body = next((items for _, items in ast.iter_fields(parent)
                     if isinstance(items, list) and call in items), None)
        if body is None:
            continue
        index = body.index(call)
        inputs = _reads(call)
        for stmt in reversed(body[max(0, index - 4):index]):
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                break
            if inputs.intersection(_bindings(stmt)):
                yield stmt
                inputs.difference_update(_bindings(stmt))
                inputs.update(_reads(stmt))
        outputs = set(_bindings(call))
        if outputs:
            for stmt in body[index + 1:index + 5]:
                if isinstance(stmt, (ast.If, ast.While)):
                    if outputs & _reads(stmt.test):
                        yield stmt.test
                    break
                if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr, ast.Assert)):
                    break
                if outputs & _reads(stmt):
                    yield stmt
                    break
                if outputs.intersection(_bindings(stmt)):
                    break
        return


def _peer_locations(project, path, target, terms):
    """Rank nearby production definitions using identifiers, never test data."""
    if not terms:
        return
    parent = PurePosixPath(path).parent
    ranked = []
    for name, entries in project.names.items():
        words = set(re.findall(r"[a-z]{3,}", name.lower()))
        overlap = words & terms
        if not overlap:
            continue
        for row in entries:
            dep = row["file"]
            if (dep == path or row["kind"] != "function" or row["name"] != name
                    or not dep.endswith(".py") or _test_file(dep)):
                continue
            nearby = PurePosixPath(dep).parent == parent
            if not nearby and len(overlap) < 2:
                continue
            score = len(overlap) / len(words | terms)
            if score >= 0.4:
                ranked.append((-(score + 0.25 * nearby), dep, row["line"]))
    yield from sorted(ranked)[:4]


def _contract_uses(module, anchors):
    """Match exact protocol values in executable expressions, never in sample inputs."""
    if not anchors:
        return
    matches = []
    for node in ast.walk(module):
        if not isinstance(node, (ast.Call, ast.Compare, ast.Subscript)):
            continue
        if node.end_lineno - node.lineno > 2:
            continue
        literals = [child.value for child in ast.iter_child_nodes(node)
                    if isinstance(child, ast.Constant) and isinstance(child.value, str)]
        if not any(value in anchors for value in literals):
            continue
        if isinstance(node, ast.Call) and not isinstance(node.func, ast.Attribute):
            continue
        if any(isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value not in anchors
               for n in ast.walk(node)):
            continue
        matches.append(node)
        if len(matches) >= 3:
            break
    yield from matches


def _contract_words(compact):
    # Use only the already masked function. Include punctuation-bearing
    # identifiers documented in comments or docstrings.
    words = re.findall(r"(?<![\w-])[A-Za-z_][\w-]{3,63}(?![\w-])", compact)
    return {w for w in words if "_" in w or "-" in w or any(c.isdigit() for c in w)}


def _related(task, path, tree, target, omitted, missing, impacted, evidence, anchors, priority):
    """Follow explicit bindings, then call sites and semantic peers."""
    project = task.project
    cache = {}
    remaining = 1_000_000

    def load_module(dep):
        nonlocal remaining
        if dep == path:
            return tree
        if _test_file(dep):
            omitted.append(dep)
            return
        row = project.files[dep]
        if dep not in cache:
            if len(cache) >= 8 or row["size"] > remaining or row["method"] != "ast":
                omitted.append(dep)
                return
            remaining -= row["size"]
            try:
                raw = project._read_source(project.root, project.root / dep, row["size"])
                if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                    raise ValueError("stale")
                cache[dep] = ast.parse(raw.decode("utf-8-sig"))
                evidence[dep] = row["sha256"]
            except (OSError, ValueError, SyntaxError, RecursionError):
                omitted.append(dep)
                cache[dep] = None
        return cache[dep]

    used = {target}
    queue = deque([(path, tree, target, _globals(target), 0)])
    visited = set()
    while queue:
        origin, module, consumer, names, depth = queue.popleft()
        if not names:
            continue
        if depth > 4 or len(visited) >= 48:
            missing.append(f"dependency limit in {origin}")
            continue
        key = (origin, consumer, frozenset(names))
        if key in visited:
            continue
        visited.add(key)
        unresolved = names - set(vars(builtins))
        for node in module.body:
            hits = names.intersection(_bindings(node))
            if not hits:
                continue
            unresolved -= hits
            if node is target or any(child is target for child in ast.walk(node)):
                continue
            if node not in used:
                used.add(node)
                yield origin, node
                if not isinstance(node, (ast.Import, ast.ImportFrom)):
                    queue.append((origin, module, node, _globals(node), depth + 1))
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if local not in hits:
                    continue
                attrs = {n.attr for n in ast.walk(consumer) if isinstance(n, ast.Attribute)
                         and isinstance(n.value, ast.Name) and n.value.id == local}
                if isinstance(node, ast.ImportFrom):
                    name = node.module or ""
                    dep = _resolve(project, origin, name, node.level)
                    symbols = {alias.name}
                    if attrs:
                        sub = _resolve(project, origin, (name + "." if name else "") + alias.name, node.level)
                        if sub:
                            dep, symbols = sub, attrs
                else:
                    dep = _resolve(project, origin, alias.name, 0)
                    symbols = attrs
                imported = load_module(dep) if dep and symbols else None
                if imported is None:
                    missing.append(f"{origin}: unresolved import {local}")
                else:
                    queue.append((dep, imported, consumer, symbols, depth + 1))
        missing.extend(f"{origin}: unresolved {name}" for name in sorted(unresolved)[:16])

    # Only direct calls resolved to this definition. Never pull in tests as extra examples.
    try:
        callers = project.graph[1].get(path, ())
    except ValueError:
        callers = ()
        omitted.append("caller graph unavailable")
    if priority:
        callers = sorted(callers, key=lambda e: -priority.get(e["source"], 0))
    emitted = set()
    consumers = {path: tree}
    for edge in callers:
        dep = edge["source"]
        if (dep == path or edge["kind"] != "call" or edge["definition"] != target.lineno
                or not dep.endswith(".py") or _test_file(dep)):
            continue
        impacted.append(f"{dep}:{edge['line']}")
        if len(emitted) >= 6:
            omitted.append(dep)
            break
        module = load_module(dep)
        if module is None:
            continue
        consumers[dep] = module
        line = edge["line"]
        for stmt in _call_context(module, line):
            if (dep, stmt.lineno) not in emitted and len(emitted) < 6:
                emitted.add((dep, stmt.lineno))
                yield dep, stmt
    terms = set(re.findall(r"[a-z]{3,}", target.name.lower()))
    caller_reads = set()
    for node in sorted(tree.body, key=lambda n: abs(n.lineno - target.lineno)):
        if node in used or any(n is target for n in ast.walk(node)):
            continue
        if target.name in _reads(node):
            used.add(node)
            impacted.append(f"{path}:{node.lineno}")
            for call in ast.walk(node):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == target.name:
                    caller_reads.update(_reads(call))
            if isinstance(node, _DEFS) and node.end_lineno - node.lineno > 18:
                omitted.append(f"{path}:{node.lineno}")
                emitted_here = set()
                for call in ast.walk(node):
                    if len(emitted_here) >= 6:
                        break
                    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                            and call.func.id == target.name):
                        continue
                    for stmt in _call_context(node, call.lineno):
                        if stmt not in emitted_here and len(emitted_here) < 6:
                            emitted_here.add(stmt)
                            yield path, stmt
                if emitted_here:
                    continue
            yield path, node
    # At most four additional operations across already verified sources.
    # Avoid duplicate snippets and avoid spending the caller budget on weak peers.
    local_defs = used.intersection(tree.body)
    remaining_uses = 4
    for dep, module in consumers.items():
        for expr in _contract_uses(module, anchors):
            if not remaining_uses:
                break
            if (dep, expr.lineno) in emitted or (dep == path and any(
                    n.lineno <= expr.lineno <= n.end_lineno for n in local_defs)):
                continue
            emitted.add((dep, expr.lineno))
            remaining_uses -= 1
            yield dep, expr
    # Expand sparse targets with related named constants and typed peers.
    sparse = not ast.get_docstring(target) and isinstance(target.body[-1], ast.Return)
    annotations = {ast.dump(a.annotation) for a in target.args.args if a.annotation}
    if sparse:
        for node in tree.body:
            if node in used or not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            names = _bindings(node)
            if caller_reads.intersection(names) or any(
                    name.isupper() and terms & set(re.findall(r"[a-z]{3,}", name.lower())) for name in names):
                yield path, node
    # For sparse specifications, a repeated parameter name can be stronger
    # evidence than a generic verb shared by unrelated helpers.
    parameters = {a.arg for a in target.args.posonlyargs + target.args.args + target.args.kwonlyargs
                  if len(a.arg) >= 5 and "_" in a.arg}
    # Weak name overlap should not crowd out directly linked code.
    peers = []
    for node in tree.body:
        if node in used or not isinstance(node, _FUNCTIONS):
            continue
        words = set(re.findall(r"[a-z]{3,}", node.name.lower()))
        common = terms & words
        shared = parameters.intersection(a.arg for a in
                                         node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
        if not common and not (sparse and shared):
            continue
        if any(n is target for n in ast.walk(node)):
            continue
        score = len(common) / max(1, len(terms | words))
        if shared:
            score += 0.5
        if annotations and any(a.annotation and ast.dump(a.annotation) in annotations for a in node.args.args):
            score += 0.25
        if target.returns and node.returns and ast.dump(target.returns) == ast.dump(node.returns):
            score += 0.25
        peers.append((-score, abs(node.lineno - target.lineno), node.lineno, node))
    for _, _, _, node in sorted(peers)[:3]:
        # Keep the relevant operation in a long peer instead of copying its
        # whole implementation, which can crowd out other evidence.
        if node.end_lineno - node.lineno > 24:
            omitted.append(f"{path}:{node.lineno}")
            selected = 0
            shared = parameters.intersection(a.arg for a in
                                             node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
            for stmt in node.body:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return)) and shared & _reads(stmt):
                    yield path, stmt
                    selected += 1
                    if selected >= 2:
                        break
            if selected or not ast.get_docstring(node):
                continue
            yield path, node.body[0]
            continue
        yield path, node
    if len(used) == 1 and not impacted and not peers and not ast.get_docstring(target):
        missing.append("no direct callers or local peers")
        count = 0
        for _, dep, line in _peer_locations(project, path, target, terms):
            module = load_module(dep)
            if module is None:
                continue
            for node in module.body:
                if isinstance(node, _FUNCTIONS) and node.lineno == line and node.end_lineno - line <= 12:
                    yield dep, node
                    count += 1
                    if count >= 2:
                        return


def plan_return(task, target_data, mode, context_bytes, output_limit, previous_truncated, *, priority=None):
    if mode not in ("compact", "adaptive", "full"):
        raise ValueError("unknown context mode")
    if type(context_bytes) is not int or not 1 <= context_bytes <= 1_000_000:
        raise ValueError("invalid context budget")
    if type(output_limit) is not int or not 1 <= output_limit <= 65536:
        raise ValueError("invalid output limit")
    path, raw, start, end, compact, _, flags = target_data
    masked = raw[:start] + b"None" + raw[end:] if flags is not None else raw
    source = masked.decode("utf-8-sig")
    tree = ast.parse(source)
    line = task.project.query_symbols(task.original_symbol)["items"][0]["line"]
    target = next(n for n in ast.walk(tree) if isinstance(n, _FUNCTIONS) and n.lineno == line)
    included, omitted = [], []
    missing, impacted, evidence = [], [], {}
    context = source if mode == "full" else compact
    if mode == "adaptive":
        parts = []
        used = len(compact.encode())
        if target.decorator_list:
            decorators = "\n".join("@" + ast.unparse(d) for d in target.decorator_list)
            context = decorators + "\n" + compact
            used = len(context.encode())
        anchors = _contract_words(compact) if flags is not None else set()
        for origin, node in _related(task, path, tree, target, omitted, missing, impacted, evidence, anchors, priority):
            label = f"{origin}:{node.lineno}"
            if label in included:
                continue
            try:
                snippet = ast.unparse(node)
            except RecursionError:
                omitted.append(label)
                continue
            block = "# " + label.replace("\n", " ").replace("\r", " ") + "\n" + snippet + "\n\n"
            size = len(block.encode())
            if used + size > context_bytes and origin == path and isinstance(node, _FUNCTIONS):
                # Prefer a complete call statement over a partial or discarded large caller.
                calls = (stmt for stmt in ast.walk(node)
                         if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr, ast.Assert))
                         and target.name in _reads(stmt))
                stmt = next(calls, None)
                if stmt:
                    omitted.append(label)
                    label = f"{path}:{stmt.lineno}"
                    block = "# " + label.replace("\n", " ").replace("\r", " ") + "\n" + ast.unparse(stmt) + "\n\n"
                    size = len(block.encode())
            if used + size > context_bytes or len(parts) >= 20:
                omitted.append(label)
                continue
            parts.append(block)
            used += size
            included.append(label)
        if not parts and not ast.get_docstring(target):
            missing.append("no supporting context")
        if omitted:
            missing.append("incomplete context")
        if flags is not None:
            # Preserve the enclosing module and any contiguous contract comments.
            lines = source.splitlines()
            first = min([target.lineno, *(d.lineno for d in target.decorator_list)]) - 1
            header = "# " + path.replace("\n", " ").replace("\r", " ") + f":{target.lineno}\n"
            comments = []
            for line_text in reversed(lines[max(0, first - 4):first]):
                if not line_text.lstrip().startswith("#"):
                    break
                comments.insert(0, line_text)
            if comments and sum(map(len, comments)) <= 512:
                header += "\n".join(comments) + "\n"
            if used + len(header.encode()) <= context_bytes:
                context = header + context
        context = "".join(parts) + context
    if len(context.encode()) > context_bytes:
        raise EditRejected({"reason": "context_budget", "complete": False, "matches": False})
    # Reserve room for reasoning and a final answer. Sparse specifications need more headroom.
    args = target.args
    arity = len(args.args + args.posonlyargs + args.kwonlyargs)
    budget = 4096 + 1024 * min(arity, 4)
    if not ast.get_docstring(target):
        budget += 2048
    if target.returns is None or omitted:
        budget += 1024
    if not included and mode == "adaptive" and not ast.get_docstring(target):
        budget += 1024
    if mode == "adaptive" and (missing or omitted):
        budget = max(budget, 8192)
    if previous_truncated:
        budget *= 2
    return RepairPlan(context, min(output_limit, budget), mode, tuple(included), tuple(omitted),
                      tuple(dict.fromkeys(missing)), tuple(dict.fromkeys(impacted)), tuple(evidence.items()))
