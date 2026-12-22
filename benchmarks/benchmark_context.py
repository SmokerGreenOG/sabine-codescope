"""Deterministic retrieval replay. No model, network, or agent claims."""

import json
import tempfile
import time
from pathlib import Path

from sabine_codescope import build_index, open_index


def run():
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / "src"
        cache = Path(work) / "cache"
        root.mkdir()
        for i in range(100):
            (root / f"component_{i}.py").write_text(f"def operation_{i}(data):\n    return data\n")
        cases = []
        for i in [3, 20, 40, 70, 89]:
            name = f"operation_{i}"
            module = f"component_{i}"
            caller = f"entry_{i}"
            test = f"test_entry_{i}"
            (root / f"{caller}.py").write_text(
                f"from {module} import {name}\ndef launch_{i}(data): return {name}(data)\n"
            )
            (root / f"{test}.py").write_text(
                f"from {caller} import launch_{i}\ndef test_flow_{i}(): assert launch_{i}(1)==1\n"
            )
            cases.append((name, [f"{s}.py" for s in (module, caller, test)]))
        build = build_index(root, cache_dir=cache)
        assert build["complete"]
        project = open_index(root, cache_dir=cache)
        records = []
        for name, expected in cases:
            start = time.perf_counter()
            sources = {p.name: p.read_text() for p in sorted(root.glob("*.py"))}
            full = time.perf_counter() - start
            start = time.perf_counter()
            data = project.get_relevant_context("review " + name, budget=800)
            impact = project.analyze_impact(name)
            elapsed = time.perf_counter() - start
            observed = {item["file"] for item in data["items"]} | set(impact["recommended_tests"])
            truth = set(expected)
            assert data["complete"] and impact["complete"]
            assert impact["direct"] == expected[1:2] and impact["indirect"] == expected[2:]
            assert impact["recommended_tests"] == expected[2:] and observed == truth

            def size(payload):
                return len(json.dumps(payload, separators=(",", ":")).encode())

            records.append(
                {
                    "symbol": name,
                    "read_all_files": len(sources),
                    "read_all_bytes": size(sources),
                    "read_all_seconds": full,
                    "query_calls": 2,
                    "query_bytes": size([data, impact]),
                    "query_seconds": elapsed,
                    "expected": expected,
                    "observed": sorted(observed),
                    "precision": len(observed & truth) / len(observed),
                    "recall": len(observed & truth) / len(truth),
                }
            )
        return {
            "method": "synthetic read-all versus two indexed queries; compact ASCII JSON bytes",
            "model_tokens": None,
            "agent_task_success": None,
            "index_seconds": build["seconds"],
            "cases": records,
        }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
