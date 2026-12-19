# Reproducible benchmarks

`benchmarks/benchmark_large_repo.py` generates a synthetic repository from a
fixed seed and measures the public `analyze()` API. The generated file contents,
file count and SHA-256 manifest are deterministic, so two machines running the
same seed analyse the same input.

```bash
python benchmarks/benchmark_large_repo.py --files 1000 --seed 1337 --repeats 3
python benchmarks/benchmark_large_repo.py --files 10000 --seed 1337 --repeats 3
python benchmarks/benchmark_large_repo.py --files 100000 --seed 1337 --repeats 3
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

The default CodeScope policy caps scans at 100,000 files and 300 seconds. The
benchmark explicitly uses a higher benchmark policy (1,000,000 files, 3,600
seconds) so the 100,000-file measurement can finish and report actual timings.
On 2026-12-19 the measured runs took 4.4 s (1,000 requested files), 72.1 s
(10,000) and 729.8 s (100,000), with security scanning taking 606.9 s of the
last run. A default-policy 100,000-file run is cut off at 300 seconds and its
104,000-file tree exceeds the default 100,000-file cap. Keep the default limits
for normal API use and raise them explicitly through `ScanPolicy` for very
large trees.
