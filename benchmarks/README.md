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
- `timings`: wall-clock seconds for each `analyze()` run, `cold_seconds` (first
  run), `warm_seconds`/`warm_seconds_median` (later runs), module durations,
  security worker read/scan timings, content-cache and security-cache stats,
  optional `tracemalloc` peak memory in MiB and best-effort
  `process_peak_rss_mb` (OS peak working set/RSS for the benchmark process,
  including generated files and imports; not a scan-only delta). Inventory
  counts are reported for cold/warm comparison.
- `counts`: analysed file totals, health score/grade, security findings, dead
  functions, dependency graph nodes/edges and LOC.

Use `--no-memory` to skip the second (tracemalloc) pass. Pass `--security-cache`
to benchmark the opt-in content-addressed security cache,
`--security-workers N` to pin the security worker count (`0` = automatic), and
`--content-cache-bytes N` to bound the decoded-text cache (for example `0` to
measure without cached text). `process_peak_rss_mb` is still reported with
`--no-memory`; it is a process-lifetime peak, so it is an upper-bound diagnostic
rather than the memory added by a single scan.
CI runs a small smoke benchmark and uploads its JSON; it does not enforce
wall-clock thresholds because shared runners vary in speed. Compare results on
the same machine with the same seed.

The default CodeScope policy caps scans at 100,000 files and 300 seconds. The
benchmark explicitly uses a higher benchmark policy (1,000,000 files, 3,600
seconds) so the 100,000-file measurement can finish and report actual timings.
On 2026-12-19 the post20 runs (seed 1337) took:

| Requested files | Generated files | Cold | Warm rescan | Post19 baseline |
|---:|---:|---:|---:|---:|
| 1,000 | 1,040 | 1.32 s | 1.00 s | 4.4 s |
| 10,000 | 10,400 | 16.46 s | 9.61 s | 72.1 s |
| 100,000 | 104,000 | 175.72 s (1 repeat, `--no-memory`) | — | 729.8 s |

The 100,000-file post20 security phase was 92.5 s wall time with 8 workers
(`worker_read_ms` sums 717.4 s across threads; the first module populates the
shared content cache, later modules hit it 282,000 times). Post19 was 606.9 s
for security. Benchmark counts stayed identical (104,000 files, health score
52 / grade C, 2,303,460 LOC, 0 secrets, 0 unsafe patterns). Default-policy
100,000-file runs are still cut off at 300 seconds and the 104,000-file tree
exceeds the default 100,000-file cap; keep the default limits for normal API use
and raise them explicitly through `ScanPolicy` for very large trees.
