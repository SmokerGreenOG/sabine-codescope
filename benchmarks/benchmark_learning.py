"""Isolated offline retrieval experiment. No external tasks or repository code executed."""
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import time
import tracemalloc
from pathlib import Path
from unittest.mock import patch

from sabine_codescope.learning import LearningConfig, LearningEngine, Reference
from sabine_codescope._learning_tasks import metrics, score


def development(root):
    root.mkdir()
    for i in range(24):
        (root / f"lib_{i}.py").write_text(f"def compute_{i}(x): return x+1\n")
        (root / f"worker_{i}.py").write_text(
            f"from lib_{i} import compute_{i}\ndef handle_{i}(x): return compute_{i}(x)\n")
        (root / f"test_worker_{i}.py").write_text(
            f"from worker_{i} import handle_{i}\ndef test_flow_{i}(): assert handle_{i}(1)==2\n")
    return [Reference(f"compute_{i}", (f"lib_{i}.py", f"worker_{i}.py", f"test_worker_{i}.py"))
            for i in range(24)]


def independent(root, language, count, branches, depth, budget, noise):
    """Write from a separate manifest. Expectations are fixed before indexing."""
    root.mkdir()
    cases = []
    for i in range(count):
        name = "convert_" + hashlib.sha256(f"{root.name}:{i}".encode()).hexdigest()[:10]
        seed = f"units{i}"
        expected = [seed + "." + language]
        code = (f"def {name}(cost): return cost * 7" if language == "py" else
                f"export function {name}(cost) {{ return cost * 7; }}")
        (root / expected[0]).write_text(code + "\n")
        for branch in range(branches):
            prev, func = seed, name
            for j in range(depth):
                stem = f"route_{i}_{branch}_{j}"
                alias = f"step_{i}_{branch}_{j}"
                if j == depth - 1:
                    stem = "test_" + stem
                expected.append(stem + "." + language)
                code = (f"from {prev} import {func} as fn\ndef {alias}(z): return fn(z)\n"
                        if language == "py" else
                        f"import {{ {func} }} from './{prev}';\nexport function {alias}(v) {{ return {func}(v); }}\n")
                (root / expected[-1]).write_text(code)
                prev, func = stem, alias
        cases.append(Reference(name, tuple(expected), budget))
    for i in range(noise):
        (root / f"unrelated_{i}.{language}").write_text(
            f"def side_{i}(): return 42\n" if language == "py" else f"export const side_{i} = 42;\n")
    return cases


def run():
    blocked = []
    def deny(*args, **kwargs):
        blocked.append(True)
        raise AssertionError("offline boundary violated")

    with (tempfile.TemporaryDirectory() as work, patch.dict(os.environ, {}, clear=False),
          patch.object(socket, "socket", deny), patch.object(socket, "getaddrinfo", deny),
          patch.object(subprocess, "Popen", deny)):
        for key in list(os.environ):
            if "API_KEY" in key or "DEEPSEEK" in key:
                os.environ.pop(key)
        base = Path(work)
        train = base / "development"
        refs = development(train)
        cache = base / "cache"
        tracemalloc.start()
        start = time.process_time()
        engine = LearningEngine.open(train, cache_dir=cache)
        before = engine.evaluate(refs, "stable")
        cycle = engine.cycle()
        policy = engine.inspect()["active"].get("Python", "stable")
        reopened = LearningEngine.open(train, cache_dir=cache)
        assert reopened.inspect()["active"].get("Python", "stable") == policy
        times = []
        for _ in range(2):
            stamp = time.perf_counter()
            results = reopened.batch([r.symbol for r in refs], budget=800)
            times.append(time.perf_counter() - stamp)
        after = metrics([score(q, c.expected) for q, c in zip(results, refs)])
        cpu = time.process_time() - start
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        # Freeze the configuration before creating any independent project.
        checks = []
        for spec in [
            ("py", 10, 2, 2, 1000, 3),
            ("js", 12, 1, 2, 700, 27),
            ("ts", 10, 2, 2, 900, 12),
            ("py", 8, 1, 3, 500, 1000),
            ("py", 8, 1, 1, 260, 8),
        ]:
            root = base / ("independent" + str(len(checks)))
            cases = independent(root, *spec)
            trial = LearningEngine.open(root, cache_dir=cache, config=LearningConfig(mode="evaluation"))
            cold = trial.evaluate(cases, "stable")
            frozen = trial.evaluate(cases, policy)
            assert not trial.store.path.exists()
            checks.append(dict(spec=spec, files=len(trial.project.files), baseline=cold, frozen=frozen))
        return dict(policy=policy, before=before, cycle=cycle, after=after, cache=reopened.inspect()["cache"],
                    batch_wall_seconds=times, development_cpu_seconds=cpu, peak_python_bytes=peak,
                    independent=checks, forbidden_attempts=len(blocked), llm_api_calls=0,
                    model_tokens=None, scope="synthetic file retrieval, not coding performance")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
