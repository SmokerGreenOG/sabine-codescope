"""Independent static reference tasks. Never import or execute the checkout."""

import ast
import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import chain
from pathlib import PurePosixPath


@dataclass(frozen=True)
class Reference:
    symbol: str
    expected: tuple[str, ...]
    budget: int = 800


def _imports(path, source):
    """Collect module bindings and calls without evaluating the checkout."""
    tree = ast.parse(source)
    parts = PurePosixPath(path).parts[:-1]
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    definitions = {node.name for node in tree.body if isinstance(node, functions)}
    bindings = defaultdict(list)
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level <= len(parts):
            base = parts[:len(parts) + 1 - node.level] if node.level else ()
            tail = node.module.split(".") if node.module else ()
            module = "/".join((*base, *tail)) + ".py"
            for alias in node.names:
                bindings[alias.asname or alias.name].append((module, alias.name))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname or "." not in alias.name:
                    bindings[alias.asname or alias.name].append((alias.name.replace(".", "/") + ".py", None))
    calls = set()
    owners = defaultdict(set)
    scopes = []
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            scopes.extend((child, stmt.name + ".") for child in stmt.body)
        else:
            scopes.append((stmt, ""))
    for stmt, prefix in scopes:
        hidden = set()
        used, qualified = set(), set()
        for node in ast.walk(stmt):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                used.add(node.func.id)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and isinstance(node.func.value, ast.Name)):
                qualified.add((node.func.value.id, node.func.attr))
            elif isinstance(node, ast.arg):
                hidden.add(node.arg)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                hidden.add(node.id)
            elif isinstance(node, (ast.Import, ast.ImportFrom)) and node is not stmt:
                hidden.update(a.asname or a.name.split(".")[0] for a in node.names)
        calls.update(used - hidden - definitions)
        if used or qualified:
            owner = prefix + stmt.name if isinstance(stmt, functions) else ""
            for name in used - hidden - definitions:
                if len(bindings.get(name, ())) == 1 and bindings[name][0][1]:
                    owners[bindings[name][0]].add((path, owner))
            for name, member in qualified:
                if name in hidden or name in definitions or len(bindings.get(name, ())) != 1:
                    continue
                module, imported = bindings[name][0]
                if imported:
                    module = module[:-3] + "/" + imported + ".py"
                owners[module, member].add((path, owner))
    links = [v[0] for k, v in bindings.items() if k in calls and len(v) == 1 and v[0][1]]
    return definitions, links, owners


def _source_cases(defs, owners, reserved, checkpoint):
    """Sample disjoint call families independently of retrieval scores."""
    origins = defaultdict(set)
    for path, names in defs.items():
        for name in names:
            origins[name].add(path)
    taken = {path for ref in reserved for path in ref.expected}
    used = {ref.symbol for ref in reserved}
    for path, name in sorted(owners, key=lambda x: hashlib.sha256(repr(x).encode()).digest()):
        checkpoint()
        if name in used or origins.get(name) != {path} or path in taken:
            continue
        direct = owners[path, name]
        files = {path} | {caller for caller, _ in direct}
        if len(files) < 2 or len(files) > 32:
            continue
        for caller in direct:
            files.update(p for p, _ in owners.get(caller, ()))
            if len(files) > 32:
                break
        if len(files) <= 32 and files.isdisjoint(taken):
            taken.update(files)
            used.add(name)
            yield Reference(name, tuple(sorted(files)))


def synthesize(sources, checkpoint):
    """Extract test chains and source call families independently of Project.graph."""
    defs, links, tests = {}, {}, []
    owners = defaultdict(set)
    for path, source in sources:
        checkpoint()
        if not path.endswith(".py"):
            continue
        definitions, imports, calls = _imports(path, source)
        for target, callers in calls.items():
            owners[target].update(callers)
        defs[path] = definitions
        links[path] = imports
        if PurePosixPath(path).name.startswith("test_") and any(x.startswith("test_") for x in definitions):
            tests.append(path)
    truth = defaultdict(set)
    origins = defaultdict(set)
    for path in sorted(tests):
        checkpoint()
        # A simple chain has an independently observable terminal definition.
        chain = [path]
        for _ in range(4):
            if len(links[path]) != 1:
                break
            dest, symbol = links[path][0]
            if dest in chain or symbol not in defs.get(dest, ()):
                break
            chain.append(dest)
            if not links[dest]:
                truth[symbol].update(chain)
                origins[symbol].add(dest)
                break
            path = dest
    # A test chain is evidence of reachability, not an exhaustive caller
    # list. Include independent call sites before grouping connected cases.
    for name, paths in origins.items():
        checkpoint()
        for path in paths:
            truth[name].update(p for p, _ in owners.get((path, name), ()))
    references = [Reference(name, tuple(sorted(files))) for name, files in sorted(truth.items())
                  if len(origins[name]) == 1 and len(files) <= 32]
    return references + list(_source_cases(defs, owners, references, checkpoint))


def partition(cases):
    """Keep connected reference sets together; never split repetitions across folds."""
    parents = {}

    def root(path):
        while parents[path] != path:
            parents[path] = parents[parents[path]]
            path = parents[path]
        return path

    for case in cases:
        for path in case.expected:
            parents.setdefault(path, path)
        for other in case.expected[1:]:
            a, b = root(case.expected[0]), root(other)
            parents[max(a, b)] = min(a, b)
    groups = defaultdict(list)
    for case in cases:
        groups[root(case.expected[0])].append(case)
    # Reject repeated queries spanning otherwise distinct file groups.
    ordered = sorted(groups, key=lambda x: hashlib.sha256(x.encode()).digest())
    train, dev = [], []
    for i, key in enumerate(ordered):
        (dev if i % 3 == 0 else train).extend(groups[key])
    if {r.symbol for r in train} & {r.symbol for r in dev}:
        raise ValueError("overlapping validation queries")
    return train, dev


def _consumers(project, path, definition, checkpoint, symbol, groups):
    """Separate static bindings from speculative module and lazy references."""
    strong, weak, called = {}, {}, set()
    for edge in chain.from_iterable(groups):
        checkpoint()
        source = edge["source"]
        if source == path:
            continue
        target_line = edge["definition"]
        if definition is not None and target_line is not None and definition != target_line:
            continue
        if not source.endswith(".py"):
            strong[source] = 1
            continue
        if definition is not None and target_line is None:
            # A same-file method can make the graph line ambiguous.
            # Require both a matching import edge and the exact declared owner.
            if (edge["kind"] != "import" or edge["name"].rsplit(".", 1)[-1] != symbol
                    or source not in project._binding_index[2].get((path, symbol), ())):
                continue
        if edge["kind"] == "import" and (source, edge["name"], edge["line"]) in project._binding_index[0]:
            # The imported name may also be the name of a child module.
            # Expand the declared owner, not a coincidentally named file.
            if project._binding_index[0][source, edge["name"], edge["line"]] == path:
                strong[source] = 1
                if (source, edge["name"], edge["line"]) in project._binding_index[3]:
                    called.add(source)
        elif definition is not None and target_line is not None:
            weak[source] = 0
            if edge["kind"] == "call":
                called.add(source)
    if definition is None and path.endswith("/__init__.py"):
        for source in project._binding_index[1].get(path, ()):
            checkpoint()
            strong[source] = 1
    return strong or weak, called


def _shared_consumers(project, seed, direct, scores, work, checkpoint):
    """Preserve consumers independently linked to both sides of an import."""
    consumers, eager = project._module_consumers
    owners = consumers.get(seed, ())
    if len(owners) < 2:
        return work
    for path in direct:
        checkpoint()
        if path not in owners:
            continue
        downstream = eager.get(path, ())
        small, large = sorted((owners, downstream), key=len)
        work += len(small)
        if work > 4096:
            return work
        for source in small:
            checkpoint()
            if source in large:
                scores.setdefault(source, 6)
    return work


def _call_chain(project, seed, line, checkpoint):
    """Follow resolved calls to the exact function and its named wrappers."""
    scores = {seed: 9}
    imported = set()
    frontier = {seed: {line}}
    work = 0
    for step in range(2):
        following = defaultdict(set)
        for path, lines in frontier.items():
            edges = project.graph[1].get(path, ())
            work += len(edges)
            if work > 4096:
                return None
            for edge in edges:
                checkpoint()
                source = edge["source"]
                if (not step and source != path and edge["kind"] == "import"
                        and edge["definition"] == line
                        and project._binding_index[0].get((source, edge["name"], edge["line"])) == path):
                    imported.add(source)
                if (source == path or edge["kind"] != "call"
                        or edge["definition"] not in lines):
                    continue
                scores.setdefault(source, 8 - step * 2)
                if not step and edge["caller"]:
                    matches = project.names.get(edge["caller"], ())
                    work += len(matches)
                    if work > 4096:
                        return None
                    local = [hit["line"] for hit in matches if hit["file"] == source]
                    if len(local) == 1:
                        following[source].add(local[0])
        frontier = following
    # A qualified call in another module must not displace every eager
    # binding of the same symbol. These edges were charged on the first hop.
    if len(scores) > 1 and imported.isdisjoint(scores):
        for source in imported:
            scores[source] = 7
    if len(scores) <= 1:
        return None
    if _shared_consumers(project, seed, imported, scores, work, checkpoint) > 4096:
        return None
    return scores


def resolved_hits(project, symbol, *, file_only=False):
    """Distinguish a directly imported global from unrelated qualified methods."""
    hits = project.names.get(symbol, ())
    if len(hits) > 1:
        runtime = [h for h in hits if h["line"] not in
                   project.files[h["file"]].get("type_only_lines", ())]
        if runtime:
            hits = runtime
        imported = [h for h in hits if h["name"] == symbol and h["method"] == "ast"
                    and project._binding_index[2].get((h["file"], symbol))]
        if len(imported) == 1:
            return imported
        if len(imported) > 1:
            if file_only and len(imported) == 2 and imported[0]["file"] == imported[1]["file"]:
                owner = project.files[imported[0]["file"]]
                functions = [h for h in imported if h["kind"] == "function"]
                if len(functions) == 1 and any(
                    h["kind"] == "variable" and h["line"] in owner.get("optional_overrides", ())
                    for h in imported
                ):
                    return functions
            # Several bindings in a single owner can represent conditional
            # definitions. Never guess which of those would execute.
            counts = Counter(h["file"] for h in imported)
            unique = [h for h in imported if counts[h["file"]] == 1]
            functions = [h for h in unique if h["kind"] == "function"]
            if len(unique) == len(imported) and len(functions) == 1:
                # A transparent module alias refers to the same implementation.
                forwarded = project._binding_index[6]
                if all(h == functions[0] or (h["kind"] == "variable" and
                       forwarded.get((h["file"], h["line"])) == functions[0]["file"])
                       for h in unique):
                    return functions
            if len(unique) == len(imported) == 2 and len(functions) == 1:
                classes = [h for h in unique if h["kind"] == "class"]
                if classes:
                    # An explicit export or a wrapper returning the competing
                    # implementation can disambiguate a public factory.
                    named, public = project._binding_index[2], project._binding_index[4]
                    exported = [h for h in unique if any(
                        (source, h["file"], symbol) in public
                        for source in named[h["file"], symbol]
                    )]
                    factory = project._returns_instance(functions[0], classes[0])
                    # For file discovery a thin factory may return the same
                    # imported type its namesake subclass specializes. This
                    # does not resolve a runtime call to either declaration.
                    if file_only:
                        def origin(hit):
                            row = project.files[hit["file"]]
                            return row.get("constructor_origins", {}).get(str(hit["line"]))

                        source_type = origin(functions[0])
                        factory = factory or (source_type is not None and source_type == origin(classes[0]))
                    decorated = [h for h in unique if (h["file"], symbol) in project._binding_index[5]]
                    preferred = exported + decorated + (functions if factory else [])
                    if preferred and all(h == preferred[0] for h in preferred):
                        return preferred[:1]
            if len(functions) == 1:
                fn = functions[0]
                owner = fn["file"]
                if len(unique) == 1:
                    if project._has_external_call(owner, fn["line"]):
                        return functions
                elif all(h["kind"] in {"function", "variable"} for h in unique):
                    # Prefer a declared function over assigned names only
                    # with a unique public forwarding contract.
                    names = project._binding_index[2]
                    public = [h for h in unique if not names[h["file"], symbol].isdisjoint(
                        names.get((h["file"], "__all__"), ())
                    )]
                    if public == functions:
                        return functions
    return hits


def rank(project, symbol, policy, checkpoint):
    """Bounded traversal from an exact, uniquely resolved symbol."""
    if policy == "stable":
        return None
    hits = resolved_hits(project, symbol, file_only=policy != "calls")
    if len(hits) != 1:
        return None
    seed = hits[0]["file"]
    if policy == "calls":
        return _call_chain(project, seed, hits[0]["line"], checkpoint)
    scores = {seed: 9}
    frontier = [seed]
    seed_calls = set()
    depth = {"direct": 1, "callers": 2, "closure": 4, "balanced": 2}[policy]
    work = 0
    for step in range(depth):
        following = []
        for path in frontier:
            checkpoint()
            definition = hits[0]["line"] if step == 0 else None
            groups = project._incoming_groups(path, definition)
            work += sum(map(len, groups))
            if step and path.endswith("/__init__.py"):
                work += len(project._binding_index[1].get(path, ()))
            if work > 4096:
                return None
            neighbors, called = _consumers(project, path, definition, checkpoint, hits[0]["name"], groups)
            if step == 0:
                seed_calls = called
            if policy == "balanced":
                forward = project.graph[0].get(path, ())
                work += len(forward)
                if work > 4096:
                    return None
                for edge in forward:
                    neighbors.setdefault(edge["target"], 0)
            for other, strength in neighbors.items():
                if other not in scores:
                    scores[other] = 7 - step * 2 + strength
                    following.append(other)
        frontier = following
        if not frontier:
            break
    if policy == "direct" and seed.endswith(".py"):
        work = _shared_consumers(project, seed, (p for p in frontier if scores[p] == 8),
                                 scores, work, checkpoint)
        if work > 4096:
            return None
        # A declared public re-export is another spelling of the same
        # binding. Include only exact consumers, never arbitrary siblings.
        for path in frontier:
            if (path, seed, symbol) not in project._binding_index[4]:
                continue
            users = project._binding_index[2].get((path, symbol), ())
            work += len(users)
            if work > 4096:
                return None
            for source in users:
                checkpoint()
                scores.setdefault(source, 6)
    # A terminal facade needs no expansion. Fall back when consumers
    # only import unrelated declarations local to the package initializer.
    direct = [path for path, value in scores.items() if value in (7, 8)]
    if depth > 1 and direct and all(path.endswith("/__init__.py") for path in direct):
        for path in direct:
            row = project.files[path]
            forwarded = {row["refs"][i][1].rsplit(".", 1)[-1]
                         for i in row.get("eager_bindings", ())}
            consumers = project._binding_index[1].get(path, {})
            local = {item[0] for item in row["symbols"]}
            # A package that calls the seed itself is an implementation
            # dependency, even if it exports only its own declarations.
            explicit = any(row["refs"][i][1].rsplit(".", 1)[-1] == symbol
                           and project._binding_index[0].get(
                               (path, row["refs"][i][1], row["refs"][i][2])) == seed
                           for i in row.get("reexport_bindings", ()))
            if explicit or path in seed_calls or not consumers or any(
                names - local or names & forwarded for names in consumers.values()
            ):
                break
        else:
            return None
    return scores


def score(result, expected):
    found = {row["file"] for row in result["items"]}
    hits = len(found.intersection(expected))
    return (hits / max(1, len(found)), hits / len(expected), result["estimated_tokens"])


def metrics(rows):
    if not rows:
        return {"cases": 0}
    p, r, size = (sum(x) / len(rows) for x in zip(*rows))
    return {"cases": len(rows), "precision": p, "recall": r, "bytes": size,
            "f1": 2 * p * r / (p + r) if p + r else 0.0}


def worse(old, new, tolerance):
    return any(b + tolerance < a for a, b in zip(old[:2], new[:2])) or (
        new[1] <= old[1] and new[2] > old[2] * (1 + tolerance))
