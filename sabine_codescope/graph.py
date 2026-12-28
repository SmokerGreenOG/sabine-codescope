"""Evidence-based queries on one published generation."""

import ast
import hashlib
import io
import json
import posixpath
import re
import time
import tokenize
from collections import defaultdict, deque
from functools import cached_property, wraps
from pathlib import PurePosixPath

from . import baseline, fivem
from .deps import _find_cycles_iterative
from .security import _redact_secrets_from_text


def query(fn):
    @wraps(fn)
    def run(self, *args, **kwargs):
        start = time.monotonic()
        result = fn(self, *args, **kwargs)
        return dict(
            schema=1,
            status="partial" if result.get("truncated") else "ok",
            complete=not result.get("truncated"),
            snapshot=self.header["created"],
            scope="indexed observations only",
            seconds=time.monotonic() - start,
            warnings=self.header["warnings"],
            methods=self.header["methods"],
            errors=[],
            **result,
        )

    return run


def _safe_excerpt(text, start, stop, python):
    lines = text.splitlines()
    hidden = set()
    if python:
        try:
            for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                if (
                    tok.type in (tokenize.STRING, tokenize.COMMENT, tokenize.NUMBER)
                    or "STRING" in tokenize.tok_name[tok.type]
                ):
                    hidden.update(range(tok.start[0], tok.end[0] + 1))
        except (tokenize.TokenError, SyntaxError):
            return "[withheld]"
    else:
        # A regex hit may be inside a multiline literal. Never expose raw text.
        return "[withheld: heuristic declaration]"
    # Withhold literal-bearing lines, comments and assignments even when a
    # credential has no recognizable provider-specific format.
    result = []
    for n, line in enumerate(lines[start - 1 : stop], start):
        if n in hidden or any(c in line for c in ("'", '"', chr(96), "#", "=", "//", "--", "/*")):
            result.append("[withheld]")
        else:
            result.append(_redact_secrets_from_text(line))
    return "\n".join(result)


def _test(path):
    return bool(re.search(r"(^|/)(tests?/|test_|spec/)|[._](test|spec)\.", path, re.IGNORECASE))


def _outside_body(raw, definition):
    """Compare exact bytes outside a function and the surrounding Python AST."""
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    if encoding not in {"utf-8", "utf-8-sig"}:
        raise ValueError("unsupported source encoding")
    text = raw.decode("utf-8-sig")
    tree = ast.parse(text)
    nodes = [
        n for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.lineno == definition["line"]
        and n.name == definition["name"].split(".")[-1]
    ]
    if len(nodes) != 1:
        raise ValueError("function changed")
    node = nodes[0]
    # AST columns count UTF-8 bytes. Preserve BOM, CRLF and final newline.
    lines = re.split(rb"(?<=\n)|(?<=\r)(?!\n)", raw)
    first = node.body[0]
    # A nested definition starts with its decorators. The outer function's
    # own decorators and signature must always remain outside the editable span.
    decorators = getattr(first, "decorator_list", ())
    start_line = decorators[0].lineno if decorators else first.lineno
    start = sum(map(len, lines[: start_line - 1])) + first.col_offset
    end = sum(map(len, lines[: node.end_lineno - 1])) + node.end_col_offset
    if raw.startswith(b"\xef\xbb\xbf"):
        start += 3 * (first.lineno == 1)
        end += 3 * (node.end_lineno == 1)
    node.body = []
    return raw[:start], raw[end:], ast.dump(tree)


class Project:
    def __init__(self, root, files, header, *, read_source=None):
        self._read_source = read_source
        self.root, self.files, self.header = root, files, header

    @cached_property
    def names(self):
        names = defaultdict(list)
        for path, row in self.files.items():
            for name, kind, line, end, args in row["symbols"]:
                names[name.split(".")[-1]].append(
                    {
                        "file": path,
                        "name": name,
                        "kind": kind,
                        "line": line,
                        "end": end,
                        "args": args,
                        "signature": row.get("signatures", {}).get(name),
                        "exported": name in row.get("exports", []),
                        "method": row["method"],
                        "confidence": row["confidence"],
                    }
                )
        return names

    @query
    def query_symbols(self, symbol):
        return {
            "items": [
                s
                for s in self.names.get(symbol.split(".")[-1], ())
                if "." not in symbol or s["name"] == symbol
            ]
        }

    def agent_task(self, original_symbol):
        """Bind agent submissions to a host-selected symbol across subsequent lookups."""
        from .agent import AgentTask

        return AgentTask(self, original_symbol)

    @query
    def review_symbol_edit(self, symbol, path, candidate):
        """Check proposed file bytes against the original task symbol, without writing."""
        return self._review_edit(symbol, path, candidate, functions_only=False)

    @query
    def _review_function_edit(self, symbol, path, candidate):
        """For function-specific tasks, exclude unrelated variable names only."""
        return self._review_edit(symbol, path, candidate, functions_only=True)

    @query
    def _review_diagnostic(self, symbol, path, candidate, anchor):
        """Check against the unique diagnostic site selected before validation."""
        return self._review_edit(symbol, path, candidate, functions_only=False, anchor=anchor)

    def _review_edit(self, symbol, path, candidate, *, functions_only, anchor=None):
        if not (
            isinstance(symbol, str) and isinstance(path, str) and isinstance(candidate, bytes)
        ):
            raise TypeError("expected a symbol, an indexed path and candidate bytes")
        definitions = self.query_symbols(symbol)["items"]
        if anchor is not None:
            definitions = [s for s in definitions if (s["file"], s["line"]) == anchor]
        if functions_only:
            definitions = [s for s in definitions if s["kind"] != "variable"]
        result = {"matches": False, "tests_executed": False}
        if len(definitions) != 1:
            return dict(result, reason="ambiguous" if definitions else "unknown")
        target = definitions[0]
        if target["method"] != "ast" or target["kind"] != "function":
            return dict(result, reason="unsupported")
        expected = target["file"]
        result.update(file=expected, line=target["line"], end=target["end"])
        if path != expected:
            return dict(result, reason="wrong_file")
        row = self.files[expected]
        if self._read_source is None:
            return dict(result, reason="no_worktree")
        if max(len(candidate), row["size"]) > 1_000_000:
            return dict(result, reason="too_large")
        try:
            raw = self._read_source(self.root, self.root / expected, row["size"])
        except (OSError, ValueError):
            return dict(result, reason="stale")
        if hashlib.sha256(raw).hexdigest() != row["sha256"]:
            return dict(result, reason="stale")
        if raw == candidate:
            return dict(result, reason="unchanged")
        try:
            if _outside_body(raw, target) != _outside_body(candidate, target):
                return dict(result, reason="outside_body")
        except (ValueError, SyntaxError, RecursionError, OverflowError):
            return dict(result, reason="invalid_edit")
        result.update(
            matches=True,
            reason="body_only",
            source_sha256=row["sha256"],
            candidate_sha256=hashlib.sha256(candidate).hexdigest(),
        )
        return result

    @cached_property
    def _binding_index(self):
        imports = {}
        initializers = defaultdict(lambda: defaultdict(set))
        named = defaultdict(set)
        registered, public = set(), set()
        decorated, forwarded = set(), {}
        for path, row in self.files.items():
            containers = set(row.get("container_bindings", ()))
            decorators = set(row.get("decorator_bindings", ()))
            aliases = defaultdict(list)
            for assignment, ref in row.get("alias_bindings", ()):
                aliases[ref].append(assignment)
            exports = set(row.get("public_bindings", ()))
            for i in row.get("eager_bindings", ()):
                _, name, line, _ = row["refs"][i]
                # Importing a child also loads the parent package, even when
                # the ordinary graph resolves the edge directly to child.py.
                module = name.rsplit(".", 1)[0]
                dots = len(module) - len(module.lstrip("."))
                base = posixpath.join(posixpath.dirname(path), "../" * (dots - 1)) if dots else ""
                package = posixpath.normpath(posixpath.join(base, module[dots:].replace(".", "/")))
                init = posixpath.join(package, "__init__.py")
                owner = init if init in self.files else package + ".py"
                imports[path, name, line] = owner
                member = name.rsplit(".", 1)[-1]
                if i in aliases:
                    child = posixpath.join(package, member)
                    targets = [p for p in (child + ".py", child + "/__init__.py") if p in self.files]
                    if len(targets) == 1 and not any(
                        s[0] == member for s in self.files.get(owner, {}).get("symbols", ())
                    ):
                        for assignment in aliases[i]:
                            key = path, assignment
                            forwarded[key] = targets[0] if key not in forwarded else None
                if i in decorators:
                    decorated.add((owner, member))
                if i in containers or i in decorators:
                    registered.add((path, name, line))
                if i in exports:
                    public.add((path, owner, name.rsplit(".", 1)[-1]))
                if owner in self.files and owner != path:
                    named[owner, name.rsplit(".", 1)[-1]].add(path)
                if owner == init and init != path:
                    initializers[init][path].add(name.rsplit(".", 1)[-1])
        return imports, initializers, named, registered, public, decorated, forwarded

    @cached_property
    def _module_consumers(self):
        """Index distinct importers. Lazy imports only corroborate an eager link."""
        consumers, eager = defaultdict(set), defaultdict(set)
        for owner, edges in self.graph[1].items():
            if not owner.endswith(".py"):
                continue
            for edge in edges:
                source = edge["source"]
                if edge["kind"] != "import" or source == owner or not source.endswith(".py"):
                    continue
                consumers[owner].add(source)
                key = source, edge["name"], edge["line"]
                if self._binding_index[0].get(key) == owner:
                    eager[owner].add(source)
        return consumers, eager

    @cached_property
    def graph(self):
        def resource_name(file):
            for folder in PurePosixPath(file).parents:
                if str(folder / "fxmanifest.lua") in self.files:
                    return folder.name or self.root.name
            return None

        modules = defaultdict(set)
        handlers = defaultdict(list)
        forward, reverse, unresolved = defaultdict(list), defaultdict(list), []
        for path, row in self.files.items():
            stem = posixpath.splitext(path)[0]
            if stem.endswith(("/__init__", "/index")):
                modules[posixpath.dirname(stem)].add(path)
            modules[stem].add(path)
            if PurePosixPath(path).name == "fxmanifest.lua":
                handlers["resource", resource_name(path)].append((path, 1))
            for kind, name, line in row["signals"]:
                if kind in {"handler", "network", "export", "nui", "callback"}:
                    handlers[kind, name].append((path, line))

        edge_count = 0
        by_definition = defaultdict(lambda: defaultdict(list))
        external_calls = set()
        factories = set()

        def link(target, kind, name, line, scope="", confidence="low", definition=None):
            nonlocal edge_count
            edge_count += 1
            if edge_count > 2_000_000:
                raise ValueError("graph budget exceeded")
            edge = {
                "source": path,
                "target": target,
                "kind": kind,
                "name": name,
                "line": line,
                "caller": scope,
                "confidence": confidence,
                "definition": definition,
            }
            if target:
                forward[path].append(edge)
                reverse[target].append(edge)
                if kind == "call" and definition is not None and path != target:
                    external_calls.add((target, definition))
                    if ref_index in returned:
                        factories.add((path, scope, target, definition))
                if target.endswith(".py") and len(self.files[target]["symbols"]) > 1:
                    by_definition[target][definition].append(edge)
            else:
                unresolved.append(edge)

        for path, row in self.files.items():
            parent = posixpath.dirname(path)
            returned = set(row.get("returned_calls", ()))
            for ref_index, (kind, name, line, scope) in enumerate(row["refs"]):
                if kind.startswith("local_"):
                    continue
                if path.endswith(".py"):
                    dots = len(name) - len(name.lstrip("."))
                    base = posixpath.join(parent, "../" * (dots - 1)) if dots else ""
                    stem = posixpath.normpath(posixpath.join(base, name[dots:].replace(".", "/")))
                else:
                    stem = (
                        posixpath.normpath(posixpath.join(parent, name))
                        if name.startswith(".")
                        else name
                    )
                candidates = modules.get(stem) or ({stem} if stem in self.files else set())
                if not candidates and "/" in stem:
                    candidates = modules.get(posixpath.dirname(stem), set())
                if len(candidates) == 1 and (kind == "import" or "." in name):
                    destination = next(iter(candidates))
                    definitions = [
                        s
                        for s in self.names.get(name.rsplit(".", 1)[-1], ())
                        if s["file"] == destination
                    ]
                    definition = definitions[0]["line"] if len(definitions) == 1 else None
                    link(destination, kind, name, line, scope, "medium", definition)
                elif kind != "import":
                    matches = self.names.get(name.split(".")[-1], ())
                    # An unqualified Python call provides no cross-module evidence.
                    # Imported aliases have already been expanded by the AST pass.
                    if path.endswith(".py"):
                        matches = [s for s in matches if s["file"] == path]
                    if len(matches) == 1:
                        link(
                            matches[0]["file"],
                            kind,
                            name,
                            line,
                            scope,
                            definition=matches[0]["line"],
                        )
                else:
                    link(None, kind, name, line, scope)
            for kind, name, line in row["signals"]:
                if kind in {"server", "client", "shared", "page", "configuration", "script"}:
                    target = posixpath.normpath(posixpath.join(parent, name))
                    if kind == "configuration" and target not in self.files and name in self.files:
                        target = name
                    targets = [target] if target in self.files else []
                    if "*" in name or "?" in name:
                        targets = list(fivem.script_matches(target, self.files))
                    for destination in targets or [None]:
                        link(destination, kind, name, line)
                wanted = {
                    "server_event": ["network"],
                    "client_event": ["network"],
                    "event": ["handler", "network"],
                    "fetch": ["nui"],
                    "invoke": ["callback"],
                    "use": ["export"],
                    "resource": ["resource"],
                }
                if kind in wanted:
                    targets = [
                        (p, n)
                        for key in wanted[kind]
                        for p, n in handlers.get(
                            (key, name.split(":")[-1] if kind == "use" else name), ()
                        )
                        if (kind != "use" or name.split(":")[0] == resource_name(p))
                        and (kind != "fetch" or resource_name(path) == resource_name(p))
                    ]
                    if not targets:
                        link(None, kind, name, line)
                    for target, n in targets:
                        link(target, kind, name, line, definition=n)
        # Index references while building the graph, never by scanning a
        # high-fan-in module during a bounded traversal. Edges are shared.
        self._external_calls = external_calls
        self._factories = factories
        self._definition_edges = {
            path: (reverse[path], len(reverse[path]), groups)
            for path, groups in by_definition.items()
        }
        return forward, reverse, unresolved

    def _returns_instance(self, factory, target):
        return bool(self.graph[0].get(factory["file"])) and (
            factory["file"], factory["name"], target["file"], target["line"]
        ) in self._factories

    def _has_external_call(self, path, line):
        """Use the call evidence collected during graph construction."""
        if not self.graph[1].get(path):
            return False
        return (path, line) in self._external_calls

    def _incoming_groups(self, path, definition):
        """Keep unresolved references and all edges on unqualified hops."""
        edges = self.graph[1].get(path, ())
        entry = self._definition_edges.get(path)
        if definition is None or not entry or entry[0] is not edges or entry[1] != len(edges):
            return (edges,)
        groups = entry[2]
        return groups.get(definition, ()), groups.get(None, ())

    @cached_property
    def _test_stems(self):
        stems = defaultdict(list)
        for path in self.files:
            stem = PurePosixPath(path).stem
            if stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec")):
                stems[stem].append(path)
        return stems

    def _walk(self, seeds, reverse, transitive):
        graph = self.graph[int(reverse)]
        queue = deque(sorted(seeds))
        depth = dict.fromkeys(sorted(seeds), 0)
        edges = []
        while queue:
            path = queue.popleft()
            for edge in graph.get(path, ()):
                other = edge["source" if reverse else "target"]
                edges.append(edge)
                if other not in depth:
                    depth[other] = depth[path] + 1
                    if transitive:
                        queue.append(other)
        return depth, edges

    @query
    def get_dependencies(self, path, *, reverse=False, transitive=False):
        if path not in self.files:
            raise ValueError("unknown file")
        depth, edges = self._walk({path}, reverse, transitive)
        return {
            "depth": depth,
            "evidence": edges,
            "unresolved": [e for e in self.graph[2] if e["source"] in depth],
        }

    def get_reverse_dependencies(self, path, **options):
        return self.get_dependencies(path, reverse=True, **options)

    @query
    def analyze_impact(self, symbol=None, *, paths=(), diff="", coverage=None):
        definitions = self.query_symbols(symbol)["items"] if symbol else []
        seeds = set(paths) | {s["file"] for s in definitions}
        diff_paths = {
            name.rstrip("\r")
            for name in re.findall(r"^(?:--- a/|\+\+\+ b/)([^\t\n]+)", diff, re.MULTILINE)
        }
        seeds.update(diff_paths.intersection(self.files))
        unknown = diff_paths.difference(self.files)
        if not seeds or seeds.difference(self.files):
            raise ValueError("use indexed paths or a known symbol in the pre-change snapshot")
        depth, edges = self._walk(seeds, True, True)
        tests = {p for p in depth if _test(p)}
        # Keep symbol reachability separate from conservative file impact.
        callers = []
        todo = deque((s["file"], s["name"]) for s in definitions)
        visited = set(todo)
        while todo:
            location, callee = todo.popleft()
            for edge in self.graph[1].get(location, ()):
                if (
                    edge["kind"] not in {"call", "inherits", "reference"}
                    or edge["name"].split(".")[-1] != callee.split(".")[-1]
                ):
                    continue
                callers.append(edge)
                origin = edge["source"], edge["caller"]
                if origin[1] and origin not in visited:
                    visited.add(origin)
                    todo.append(origin)
        reasons = {p: "static dependency" for p in sorted(tests)}
        for path in sorted(seeds):
            stem = PurePosixPath(path).stem
            for alias in (f"test_{stem}", f"{stem}_test", f"{stem}.test", f"{stem}.spec"):
                for other in self._test_stems.get(alias, ()):
                    reasons.setdefault(other, "filename heuristic")
        # A caller may supply trusted coverage.py JSON with per-test contexts.
        # Contexts are evidence of execution, never of test success.
        if coverage:
            for path in sorted(seeds):
                details = coverage.get("files", {}).get(path, {})
                for contexts in details.get("contexts", {}).values():
                    for label in contexts:
                        test = label.split("::", 1)[0].replace(chr(92), "/")
                        if test in self.files and _test(test):
                            reasons[test] = "supplied coverage context"
        tests = sorted(
            reasons,
            key=lambda p: (
                reasons[p] != "supplied coverage context",
                depth.get(p, len(self.files) + 1),
                p,
            ),
        )
        observations = [
            {"file": p, "kind": k, "name": n, "line": line, "confidence": "low"}
            for p in sorted(depth)
            for k, n, line in self.files[p]["signals"]
        ]
        return {
            "definitions": definitions,
            "symbol_callers": callers,
            "changed": sorted(seeds),
            "unindexed_changes": len(unknown),
            "truncated": bool(unknown),
            "evidence": edges,
            "related": observations,
            "risks": sorted({e["kind"] for e in edges} | {s["kind"] for s in observations}),
            "direct": sorted(p for p in depth if depth[p] == 1),
            "indirect": sorted(p for p in depth if depth[p] > 1),
            "recommended_tests": tests,
            "test_evidence": reasons,
            "tests_executed": False,
            "verification": [
                "Review affected file contracts",
                "Run relevant tests and the full suite",
            ],
        }

    def recommend_tests(self, *args, **kwargs):
        return self.analyze_impact(*args, **kwargs)["recommended_tests"]

    @query
    def export_graph(self):
        return {
            "nodes": sorted(self.files),
            "edges": [edge for group in self.graph[0].values() for edge in group],
            "unresolved": self.graph[2],
        }

    @query
    def analyze_fivem(self):
        from .fivem import review

        return review(self.files, *self.graph)

    @query
    def analyze_architecture(
        self, *, forbidden=(), max_lines=800, coupling=10, coverage=None, churn=None
    ):
        forward, reverse, missing = self.graph
        adj = {p: {e["target"] for e in edges if e["target"] != p} for p, edges in forward.items()}
        hashes = defaultdict(list)
        for path, row in self.files.items():
            if row["size"] and row["method"] != "metadata":
                hashes[row["sha256"]].append(path)
        referenced = {edge["name"].split(".")[-1] for group in forward.values() for edge in group}
        gaps = {}
        if coverage:
            for path, entry in coverage.get("files", {}).items():
                if path in self.files and entry.get("missing_lines"):
                    gaps[path] = entry["missing_lines"]
        return {
            "cycles": _find_cycles_iterative(adj, set(self.files)),
            "coverage_supplied": coverage is not None,
            "uncovered_lines": gaps,
            "churn_complexity": sorted(
                (
                    {"file": p, "commits": count, "branches": self.files[p]["branches"]}
                    for p, count in (churn or {}).items()
                    if p in self.files and self.files[p].get("branches")
                ),
                key=lambda r: (-r["commits"] * r["branches"], r["file"]),
            )[:20],
            "duplicate_files": [paths for paths in hashes.values() if len(paths) > 1],
            "possibly_unreferenced": sorted(set(self.names) - referenced),
            "hotspots": sorted(
                p
                for p in self.files
                if len(adj.get(p, ())) >= coupling
                or len({e["source"] for e in reverse.get(p, ())}) >= coupling
            ),
            "large": sorted(p for p, r in self.files.items() if r.get("lines", 0) > max_lines),
            "unresolved": missing,
            "violations": [
                e
                for p, edges in forward.items()
                for e in edges
                if any(p.startswith(a) and e["target"].startswith(b) for a, b in forbidden)
            ],
        }

    @query
    def get_relevant_context(self, task, *, budget=1000, level="symbols", changed=()):
        """Budget covers compact ASCII JSON items. One byte per estimated token."""
        if budget < 2 or level not in {"summary", "symbols", "excerpts", "dependencies", "full"}:
            raise ValueError("invalid level or budget")
        if len(task) > 8192:
            raise ValueError("task exceeds 8192 characters")
        scores, terms = self._context_scores(task, changed)
        return self._render_context(scores, terms, budget, level)

    def _context_scores(self, task, changed=()):
        terms = set(re.findall(r"\w+", task.lower())) - {"the", "a", "to", "and", "in"}
        scores = defaultdict(int)
        changed = set(changed)
        for path, row in self.files.items():
            score = 5 * (path in changed) + sum(t in path.lower() for t in terms)
            if path.lower() in task.lower():
                score += 12
            score += 8 * any(s[0].lower().split(".")[-1] in terms for s in row["symbols"])
            if score:
                scores[path] = score
        for path in list(scores):
            for edge in self.graph[0].get(path, ()):
                if edge["target"] != path:
                    scores[edge["target"]] = max(scores[edge["target"]], 1)
            for edge in self.graph[1].get(path, ()):
                other = edge["source"]
                if other != path:
                    scores[other] = max(scores[other], 1 + _test(other))
        return scores, terms

    def learning(self, **options):
        """Open an opt-in, model-independent learning session for this snapshot."""
        from .learning import LearningEngine

        return LearningEngine(self, **options)

    @query
    def _ranked_context(self, scores, symbol, budget, level):
        return self._render_context(scores, {symbol.lower()}, budget, level, ranked=True)

    def _render_context(self, scores, terms, budget, level, *, ranked=False):
        items, used, truncated = [], 2, False
        crowded = ranked and level == "symbols" and len(scores) * 256 > budget

        def order(path):
            # Cost only breaks equal semantic ranks under budget pressure.
            cost = 0
            if crowded:
                row = self.files[path]
                first = min(row["symbols"], key=lambda s: (
                    s[0].lower().split(".")[-1] not in terms, s[2]
                ), default=None)
                cost = len(json.dumps([path, first], separators=(",", ":")))
            return -scores[path], cost, path

        for path in sorted(scores, key=order):
            if used >= budget:
                truncated = True
                break
            row = self.files[path]
            item = {
                "file": path,
                "score": scores[path],
                "method": row["method"],
                "confidence": row["confidence"],
            }
            symbols = sorted(
                row["symbols"], key=lambda s: (s[0].lower().split(".")[-1] not in terms, s[2])
            )
            if level != "summary":
                # In learned symbol views preserve one representative when the
                # candidate list leaves little room for unrelated declarations.
                slots = 3
                if ranked and level == "symbols" and (
                    crowded
                    or not any(s[0].lower().split(".")[-1] in terms for s in symbols)
                ):
                    slots = 1
                item["symbols"] = symbols if level == "full" else symbols[:slots]
            if level in {"dependencies", "full"}:
                item["dependencies"] = self.graph[0].get(path, [])
            if level in {"excerpts", "full"} and symbols:
                if self._read_source is None:
                    raise ValueError("source excerpts unavailable for object snapshots")
                raw = self._read_source(self.root, self.root / path, row["size"])
                if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                    raise ValueError("stale source")
                text = raw.decode("utf-8-sig")
                start = symbols[0][2]
                item["line"] = start
                stop = (symbols[0][3] or start) if level == "full" else start + 2
                item["excerpt"] = _safe_excerpt(text, start, stop, row["method"] == "ast")
            size = len(json.dumps(item, separators=(",", ":"))) + bool(items)
            if used + size > budget:
                truncated = True
                continue
            items.append(item)
            used += size
        return {
            "items": items,
            "estimated_tokens": used,
            "estimator": "compact ASCII JSON bytes",
            "truncated": truncated,
        }


def compare_snapshots(before, after, *, previous_analysis=None, current_analysis=None):
    def signatures(project):
        return {
            (s["file"], s["name"], tuple(s["args"]))
            for group in project.names.values()
            for s in group
            if not s["name"].startswith("_")
        }

    def edges(project):
        return {(p, e["target"], e["kind"]) for p, group in project.graph[0].items() for e in group}

    old_api = {
        (p, name): shape
        for p, row in before.files.items()
        for name, shape in row.get("signatures", {}).items()
    }
    new_api = {
        (p, name): shape
        for p, row in after.files.items()
        for name, shape in row.get("signatures", {}).items()
    }
    delta = None
    if previous_analysis is not None or current_analysis is not None:
        if not all(
            report and report.get("success") is True
            for report in (previous_analysis, current_analysis)
        ):
            raise ValueError("two successful analyses required")
        previous = baseline._extract_findings_for_baseline(previous_analysis)
        delta = baseline.compute_delta(current_analysis, {"findings": previous})
    return {
        "schema": 1,
        "status": "ok",
        "complete": True,
        "findings_delta": delta,
        "changed_signatures": sorted(
            key for key in old_api.keys() & new_api.keys() if old_api[key] != new_api[key]
        ),
        "added_files": sorted(after.files.keys() - before.files.keys()),
        "removed_files": sorted(before.files.keys() - after.files.keys()),
        "before": before.header["created"],
        "after": after.header["created"],
        "warnings": sorted(set(before.header["warnings"] + after.header["warnings"])),
        "removed_or_changed": sorted(signatures(before) - signatures(after)),
        "added_edges": sorted(edges(after) - edges(before)),
        "removed_edges": sorted(edges(before) - edges(after)),
        "new_cycles": sorted(
            set(after.analyze_architecture()["cycles"])
            - set(before.analyze_architecture()["cycles"])
        ),
        "increased_branches": sorted(
            p
            for p in before.files.keys() & after.files.keys()
            if after.files[p].get("branches", 0) > before.files[p].get("branches", 0)
        ),
    }
