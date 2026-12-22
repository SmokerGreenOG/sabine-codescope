"""Independent static import-closure labels from three installed Python distributions."""
import ast
import json
import shutil
import socket
import subprocess
import sysconfig
import tempfile
from collections import defaultdict
from pathlib import Path
from unittest.mock import patch

from sabine_codescope._learning_tasks import score, worse
from sabine_codescope.learning import LearningConfig, LearningEngine, Reference


def references(root):
    # Build labels from actual module-level named imports, not the product's graph.
    modules, paths = {}, {}
    for path in sorted(root.rglob("*.py")):
        name = path.relative_to(root).with_suffix("").parts
        module = name[:-1] if name[-1] == "__init__" else name
        modules[module] = ast.parse(path.read_bytes())
        paths[module] = path.relative_to(root).as_posix()
    definitions, callers = defaultdict(list), defaultdict(set)
    for module, tree in modules.items():
        package = module if paths[module].endswith("/__init__.py") else module[:-1]
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                definitions[node.name].append(module)
            if isinstance(node, ast.ImportFrom) and node.module:
                parent = package[:len(package) - node.level + 1] if node.level else ()
                target = parent + tuple(node.module.split("."))
                if target in paths:
                    for item in node.names:
                        callers[target, item.name].add(module)
    cases = []
    for symbol, owners in sorted(definitions.items()):
        if len(owners) != 1:
            continue
        owner = owners[0]
        direct = callers.get((owner, symbol), set()) - {owner}
        if not direct:
            continue
        dependencies = {owner} | direct
        for (target, _), consumers in callers.items():
            if target in direct:
                dependencies.update(consumers)
        if len(dependencies) <= 64:
            cases.append(Reference(symbol, tuple(sorted(paths[m] for m in dependencies)), 1600))
    return cases[:64]


def run(strategy):
    results = []
    def deny(*args, **kwargs):
        raise AssertionError("offline boundary violated")

    with (tempfile.TemporaryDirectory() as work, patch.object(socket, "socket", deny),
          patch.object(socket, "getaddrinfo", deny), patch.object(subprocess, "Popen", deny)):
        base = Path(work)
        for package in ("_pytest", "pluggy", "coverage"):
            folder = Path(sysconfig.get_paths()["purelib"]) / package
            if not folder.is_dir():
                raise RuntimeError("run in the existing CodeScope development environment")
            root = base / package
            for source in sorted(folder.rglob("*.py")):
                if not source.resolve().is_relative_to(folder.resolve()):
                    raise ValueError("outside package")
                target = root / package / source.relative_to(folder)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            cases = references(root)
            engine = LearningEngine.open(root, config=LearningConfig(mode="evaluation"), cache_dir=base / "cache")
            baseline = engine.evaluate(cases, "stable")
            candidate = engine.evaluate(cases, strategy)
            def measurements(policy):
                return [score(engine._retrieve(c.symbol, policy, c.budget, "symbols", lambda: None), c.expected)
                        for c in cases]
            a, b = measurements("stable"), measurements(strategy)
            results.append(dict(package=package, snapshot=engine.snapshot, files=len(engine.project.files),
                                stable=baseline, candidate=candidate,
                                precision_losses=sum(y[0] < x[0] for x, y in zip(a, b)),
                                recall_losses=sum(y[1] < x[1] for x, y in zip(a, b)),
                                regression_gate=sum(worse(x, y, 0) for x, y in zip(a, b))))
            assert not engine.store.path.exists()
    return results


if __name__ == "__main__":
    print(json.dumps(run("callers"), indent=2))
