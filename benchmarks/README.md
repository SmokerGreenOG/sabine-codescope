# Reproducible benchmarks

`benchmarks/benchmark_large_repo.py` generates a synthetic repository from a
fixed seed and measures the public `analyze()` API. The generated file contents,
file count and SHA-256 manifest are deterministic, so two machines running the
same seed analyse the same input.

```bash
python benchmarks/benchmark_large_repo.py --files 1000 --seed 1337 --repeats 3
python benchmarks/benchmark_large_repo.py --files 1000 --seed 1337 --output benchmark.json
```

The JSON output contains:

- `generator`: requested files, total files (including package `__init__.py`),
  byte size, seed and SHA-256 manifest of the generated tree.
- `environment`: CodeScope version, Python version, platform, machine and
  whether tree-sitter is active.
- `timings`: wall-clock seconds for `analyze()` (median/min/max and individual
  runs), module durations in milliseconds and optional `tracemalloc` peak
  memory in MiB.
- `counts`: analysed file totals, health score/grade, security findings, dead
  functions, dependency graph nodes/edges and LOC.

Use `--no-memory` to skip the second (tracemalloc) pass. CI runs a small smoke
benchmark and uploads its JSON; it does not enforce wall-clock thresholds
because shared runners vary in speed. Compare results on the same machine with
the same seed.
