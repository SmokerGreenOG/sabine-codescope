#!/usr/bin/env python3
"""Reproducible performance benchmark for Sabine CodeScope.

Generates a deterministic synthetic repository (fixed seed, fixed file contents
and a SHA-256 manifest) and measures the public ``analyze`` API on it.

Example:
    python benchmarks/benchmark_large_repo.py --files 1000 --seed 1337 --repeats 3
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sabine_codescope import parsers, wrapper  # noqa: E402

DEFAULT_FILES = 1000
DEFAULT_SEED = 1337
SCHEMA_VERSION = 1
BENCHMARK_MAX_FILES = 1_000_000
BENCHMARK_TIMEOUT_SECONDS = 3600


def _py_module(index: int, sibling: int | None, variant: int) -> str:
    lines = [f'"""Synthetic benchmark module {index}."""', ""]
    if sibling is not None:
        lines.append(f"from .mod_{sibling:05d} import compute_{sibling}")
        lines.append("")
    for fn in range(2 + variant % 2):
        lines.extend([
            f"def compute_{index}_{fn}(value, limit={3 + variant}):",
            "    total = 0",
            "    if value > 0 and value < limit:",
            "        for item in range(limit):",
            "            if item % 2 == 0:",
            "                total += item * (value % 7)",
            "    elif value == 0 or value < -limit:",
            "        total = -1",
            "    return total",
            "",
        ])
    lines.append(f"RESULT_{index} = compute_{index}_0({variant}, {3 + variant})")
    lines.append("")
    return "\n".join(lines)


def _js_module(index: int, variant: int) -> str:
    return (
        f"// Synthetic benchmark module {index}\n"
        f"export function process_{index}(items) {{\n"
        "  let total = 0;\n"
        "  for (const item of items) {\n"
        "    if (item && item.active) {\n"
        "      total += item.value || 0;\n"
        "    } else if (item && item.value > 0) {\n"
        "      total -= 1;\n"
        "    }\n"
        "  }\n"
        "  return total ? total : 0;\n"
        "}\n"
        f"export const result_{index} = process_{index}([{{active: true, value: {variant}}}]);\n"
    )


def _ts_module(index: int, variant: int) -> str:
    return (
        f"// Synthetic benchmark module {index}\n"
        f"interface Item_{index} {{ active: boolean; value: number; }}\n"
        f"export function summarize_{index}(items: Item_{index}[]): number {{\n"
        "  let total = 0;\n"
        "  for (const item of items) {\n"
        "    if (item.active && item.value > 0) {\n"
        "      total += item.value;\n"
        "    }\n"
        "  }\n"
        "  return total;\n"
        "}\n"
        f"export const total_{index} = summarize_{index}([{{active: true, value: {variant}}}]);\n"
    )


def _md_module(index: int, variant: int) -> str:
    return (
        f"# Synthetic document {index}\n\n"
        f"Deterministic benchmark documentation ({variant}).\n"
    )


def generate_project(root: Path, files: int = DEFAULT_FILES, seed: int = DEFAULT_SEED) -> dict:
    """Create a deterministic synthetic project and return its manifest."""
    if files < 1:
        raise ValueError("files must be >= 1")
    root.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    contents: dict[str, str] = {}
    last_python: dict[int, int] = {}

    for index in range(files):
        kind_slot = index % 10
        variant = rng.randrange(1, 10)
        if kind_slot < 6:
            package_number = index // 25
            package = f"pkg_{package_number:03d}"
            init_rel = f"pkg/{package}/__init__.py"
            if init_rel not in contents:
                contents[init_rel] = f'"""Synthetic package {package}."""\n'
            sibling = last_python.get(package_number)
            rel = f"pkg/{package}/mod_{index:05d}.py"
            contents[rel] = _py_module(index, sibling, variant)
            last_python[package_number] = index
        elif kind_slot < 8:
            rel = f"web/src/mod_{index:05d}.js"
            contents[rel] = _js_module(index, variant)
        elif kind_slot == 8:
            rel = f"web/src/mod_{index:05d}.ts"
            contents[rel] = _ts_module(index, variant)
        else:
            rel = f"docs/doc_{index:05d}.md"
            contents[rel] = _md_module(index, variant)

    digest = hashlib.sha256()
    total_bytes = 0
    for rel in sorted(contents):
        data = contents[rel].replace("\r\n", "\n").encode("utf-8")
        target = root / Path(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        total_bytes += len(data)
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(data)
        digest.update(b"\0")

    return {
        "requested_files": files,
        "total_files": len(contents),
        "total_bytes": total_bytes,
        "seed": seed,
        "sha256": digest.hexdigest(),
    }


def _process_peak_rss_mb() -> float | None:
    """Best-effort OS peak resident memory of this benchmark process.

    Unlike tracemalloc this includes untraced interpreter structures and
    C-level allocations, but is a process-lifetime peak (including generated
    files and imports). It is an upper-bound diagnostic, not the scan-only
    delta.
    """
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
            get_info = ctypes.windll.psapi.GetProcessMemoryInfo
            get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessMemoryCounters), wintypes.DWORD]
            get_info.restype = wintypes.BOOL
            process = ctypes.windll.kernel32.GetCurrentProcess()
            if get_info(process, ctypes.byref(counters), counters.cb):
                return round(counters.PeakWorkingSetSize / (1024 * 1024), 3)
            return None
        import resource
        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        scale = 1024 * 1024 if sys.platform == "darwin" else 1024
        return round(usage / scale, 3)
    except Exception:
        return None


def _safe_counts(result: dict) -> dict:
    security = result.get("security") or {}
    dead = result.get("dead_code") or {}
    deps = result.get("dependencies_graph") or {}
    complexity = result.get("complexity") or {}
    health = result.get("health_score") or {}
    files = result.get("files") or {}
    return {
        "files_total": files.get("total"),
        "code_files": files.get("code_files"),
        "health_score": health.get("score"),
        "health_grade": health.get("grade"),
        "secrets": len(security.get("secrets", [])),
        "unsafe_patterns": len(security.get("unsafe_patterns", [])),
        "dead_functions": len(dead.get("functions", [])),
        "graph_nodes": deps.get("nodes"),
        "graph_edges": deps.get("edges") if isinstance(deps.get("edges"), int)
        else len(deps.get("edges", [])),
        "total_loc": complexity.get("total_loc"),
    }


def run_benchmark(files: int = DEFAULT_FILES, seed: int = DEFAULT_SEED,
                  repeats: int = 1, measure_memory: bool = True,
                  security_cache: bool = False,
                  security_workers: int = 0,
                  content_cache_bytes: int | None = None) -> dict:
    """Generate the synthetic project and benchmark ``wrapper.analyze``."""
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    if content_cache_bytes is not None and (
            not isinstance(content_cache_bytes, int) or isinstance(content_cache_bytes, bool)
            or content_cache_bytes < 0):
        raise ValueError("content_cache_bytes must be a non-negative integer")
    with tempfile.TemporaryDirectory(prefix="codescope_bench_") as tmp:
        root = Path(tmp) / "project"
        manifest = generate_project(root, files=files, seed=seed)
        policy_kwargs: dict = {
            "max_files": BENCHMARK_MAX_FILES,
            "timeout_seconds": BENCHMARK_TIMEOUT_SECONDS,
            "security_cache": security_cache,
            "cache_dir": str(Path(tmp) / "security_cache") if security_cache else None,
            "security_workers": security_workers,
        }
        if content_cache_bytes is not None:
            policy_kwargs["content_cache_bytes"] = content_cache_bytes
        policy = wrapper.ScanPolicy(**policy_kwargs)
        timings: list[float] = []
        result: dict = {}
        for _ in range(repeats):
            started = time.perf_counter()
            result = wrapper.analyze(str(root), include_git=False, include_reports=True, policy=policy)
            timings.append(time.perf_counter() - started)
            if not result.get("success"):
                raise RuntimeError(
                    "benchmark analysis did not complete: "
                    + "; ".join((result.get("scan_metadata") or {}).get("errors", []))
                )

        peak_memory_mb = None
        if measure_memory:
            tracemalloc.start()
            try:
                memory_result = wrapper.analyze(str(root), include_git=False, include_reports=True,
                                                policy=policy)
            finally:
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
            if not memory_result.get("success"):
                raise RuntimeError("benchmark memory run did not complete")
            peak_memory_mb = round(peak / (1024 * 1024), 3)

        metadata = result.get("scan_metadata") or {}
        module_stats = metadata.get("module_stats") or {}
        module_durations = {
            name: round(float(stats.get("duration_ms", 0.0)), 3)
            for name, stats in sorted(module_stats.items())
            if isinstance(stats, dict)
        }
        security_result = result.get("security") or {}
        warm_runs = timings[1:]
        # First timed run is cold (fresh files), later runs are warm rescans.
        phase_times = {
            "cold_seconds": round(timings[0], 4),
            "warm_seconds": [round(t, 4) for t in warm_runs],
            "warm_seconds_median": round(statistics.median(warm_runs), 4) if warm_runs else None,
        }
        return {
            "schema_version": SCHEMA_VERSION,
            "generator": manifest,
            "environment": {
                "codescope_version": wrapper.version(),
                "python": platform.python_version(),
                "platform": platform.platform(),
                "machine": platform.machine(),
                "processor": platform.processor(),
                "tree_sitter": bool(parsers.is_available()),
                "policy": {
                    "max_files": BENCHMARK_MAX_FILES,
                    "timeout_seconds": BENCHMARK_TIMEOUT_SECONDS,
                    "security_cache": bool(security_cache),
                    "security_workers": security_workers,
                    "content_cache_bytes": policy.content_cache_bytes,
                },
            },
            "timings": {
                "repeats": repeats,
                "analyze_seconds_median": round(statistics.median(timings), 4),
                "analyze_seconds_min": round(min(timings), 4),
                "analyze_seconds_max": round(max(timings), 4),
                "analyze_seconds_runs": [round(t, 4) for t in timings],
                "cold_seconds": phase_times["cold_seconds"],
                "warm_seconds": phase_times["warm_seconds"],
                "warm_seconds_median": phase_times["warm_seconds_median"],
                "total_duration_ms": metadata.get("duration_ms"),
                "module_durations_ms": module_durations,
                "security_timings_ms": security_result.get("timings_ms"),
                "security_cache_stats": security_result.get("cache_stats"),
                "content_cache_stats": metadata.get("content_cache"),
                "peak_memory_mb": peak_memory_mb,
                "memory_measured": bool(measure_memory),
                "process_peak_rss_mb": _process_peak_rss_mb(),
            },
            "counts": _safe_counts(result),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=DEFAULT_FILES,
                        help=f"requested synthetic files (default {DEFAULT_FILES})")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED,
                        help=f"deterministic generator seed (default {DEFAULT_SEED})")
    parser.add_argument("--repeats", type=int, default=1,
                        help="timed analyze runs (default 1)")
    parser.add_argument("--no-memory", action="store_true",
                        help="skip the tracemalloc peak-memory run")
    parser.add_argument("--output", type=Path, default=None,
                        help="optional JSON output path")
    parser.add_argument("--security-cache", action="store_true",
                        help="enable the optional content-addressed security cache")
    parser.add_argument("--security-workers", type=int, default=0,
                        help="security worker threads; 0 selects automatic (default 0)")
    parser.add_argument("--content-cache-bytes", type=int, default=None,
                        help="maximum decoded-text cache bytes per scan (default library policy)")
    args = parser.parse_args(argv)
    if args.files < 1:
        parser.error("--files must be >= 1")
    if args.repeats < 1:
        parser.error("--repeats must be >= 1")
    if args.security_workers < 0:
        parser.error("--security-workers must be >= 0")
    if args.content_cache_bytes is not None and (
            args.content_cache_bytes < 0 or args.content_cache_bytes > 1_000_000_000):
        parser.error("--content-cache-bytes must be between 0 and 1000000000")
    payload = run_benchmark(files=args.files, seed=args.seed, repeats=args.repeats,
                            measure_memory=not args.no_memory,
                            security_cache=args.security_cache,
                            security_workers=args.security_workers,
                            content_cache_bytes=args.content_cache_bytes)
    text = json.dumps(payload, indent=2, sort_keys=True)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
