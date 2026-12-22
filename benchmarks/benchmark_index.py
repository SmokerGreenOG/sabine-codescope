"""Run in a new interpreter for each size. Source projects are read-only."""

import argparse
import json
import platform
import tempfile
import time
from pathlib import Path

from benchmark_large_repo import (
    _process_peak_rss_mb,
    generate_project,
    parsers,
    wrapper,
)

from sabine_codescope.index import build_index, open_index


def run(files, source=None):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        root = Path(source).resolve() if source else base / "fixture"
        cache = base / "cache"
        result = {
            "platform": platform.platform(),
            "cpu": platform.processor(),
            "python": platform.python_version(),
            "version": wrapper.__version__,
            "tree_sitter": parsers.is_available(),
            "profile": "balanced",
            "repeats": 1,
        }
        if not source:
            result["fixture"] = generate_project(root, files, 1337)
        for stage in ("cold", "warm", "edit"):
            if stage == "edit":
                if source:
                    break
                with (root / "pkg/pkg_000/mod_00000.py").open("a") as out:
                    out.write("\ndef benchmark_probe(): pass\n")
            result[stage] = build_index(root, cache_dir=cache)
            if not result[stage]["complete"]:
                return result
        start = time.perf_counter()
        project = open_index(root, cache_dir=cache)
        result["open"] = time.perf_counter() - start
        path = next((p for p, row in project.files.items() if row["symbols"]), None)
        if path is None:
            result["query_skipped"] = "no symbols"
            return result
        if not source:
            path = "pkg/pkg_000/mod_00000.py"
        symbol = project.files[path]["symbols"][0][0] if source else "benchmark_probe"
        result["query"] = {"file": path, "symbol": symbol}
        for key, operation in [
            ("symbols", lambda: project.query_symbols(symbol)),
            ("dependencies", lambda: project.get_dependencies(path)),
            ("impact", lambda: project.analyze_impact(paths=[path])),
            ("context", lambda: project.get_relevant_context(symbol)),
        ]:
            for mode in ("first", "repeat"):
                start = time.perf_counter()
                value = operation()
                result[key + "_" + mode] = time.perf_counter() - start
            if key == "context":
                result["estimated_tokens"] = value["estimated_tokens"]
        result["peak_rss_mb"] = _process_peak_rss_mb()
        return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--files", type=int, default=1000)
    cli.add_argument("--source")
    args = cli.parse_args()
    print(json.dumps(run(args.files, args.source), indent=2))
