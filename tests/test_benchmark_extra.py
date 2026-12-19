"""Benchmark reproducibility tests for the synthetic large-repository generator."""
import sys
import tempfile
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parents[1] / "benchmarks"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import benchmark_large_repo as bench  # noqa: E402


def _tmp() -> Path:
    return Path(tempfile.mkdtemp(prefix="cs_bench_"))


def test_generator_is_deterministic_and_policy_complete():
    base = _tmp()
    first = bench.generate_project(base / "one", files=24, seed=7)
    second = bench.generate_project(base / "two", files=24, seed=7)
    other = bench.generate_project(base / "three", files=24, seed=8)
    assert first == second
    assert first["sha256"] != other["sha256"]
    assert first["total_files"] > first["requested_files"]
    assert first["total_bytes"] > 0
    assert (base / "one" / "pkg" / "pkg_000" / "__init__.py").exists()
    assert list((base / "one" / "web" / "src").glob("*.js"))
    assert list((base / "one" / "web" / "src").glob("*.ts"))
    assert list((base / "one" / "docs").glob("*.md"))


def test_generator_rejects_empty_request():
    try:
        bench.generate_project(_tmp(), files=0)
    except ValueError as exc:
        assert "files must be >= 1" in str(exc)
    else:
        raise AssertionError("files=0 must be rejected")


def test_benchmark_output_schema_and_consistency():
    result = bench.run_benchmark(files=20, seed=5, repeats=2, measure_memory=False)
    assert result["schema_version"] == bench.SCHEMA_VERSION
    assert result["generator"]["requested_files"] == 20
    assert result["generator"]["seed"] == 5
    assert len(result["generator"]["sha256"]) == 64
    timings = result["timings"]
    assert timings["repeats"] == 2
    assert len(timings["analyze_seconds_runs"]) == 2
    assert timings["analyze_seconds_min"] <= timings["analyze_seconds_median"]
    assert timings["analyze_seconds_median"] <= timings["analyze_seconds_max"]
    assert timings["memory_measured"] is False
    assert timings["peak_memory_mb"] is None
    assert timings["process_peak_rss_mb"] > 0
    assert "content_cache_bytes" in result["environment"]["policy"]
    assert "security" in timings["module_durations_ms"]
    assert "dead_code" in timings["module_durations_ms"]
    assert result["counts"]["files_total"] == result["generator"]["total_files"]
    assert result["counts"]["code_files"] is not None
    assert result["counts"]["code_files"] <= result["counts"]["files_total"]
    assert isinstance(result["environment"]["tree_sitter"], bool)
    assert result["environment"]["codescope_version"]


def test_benchmark_memory_run_and_reproducible_digest():
    base = _tmp()
    dir_a = base / "a"
    dir_b = base / "b"
    a = bench.generate_project(dir_a, files=12, seed=99)
    b = bench.generate_project(dir_b, files=12, seed=99)
    assert a["sha256"] == b["sha256"]
    result = bench.run_benchmark(files=12, seed=99, repeats=1, measure_memory=True)
    assert result["generator"]["sha256"] == a["sha256"]
    assert result["timings"]["memory_measured"] is True
    assert result["timings"]["peak_memory_mb"] > 0


def test_benchmark_content_cache_budget_option():
    result = bench.run_benchmark(
        files=10, seed=3, repeats=1, measure_memory=False, content_cache_bytes=0
    )
    assert result["environment"]["policy"]["content_cache_bytes"] == 0
    assert result["timings"]["content_cache_stats"]["max_bytes"] == 0
    try:
        bench.run_benchmark(files=5, seed=3, repeats=1, measure_memory=False,
                            content_cache_bytes=-1)
    except ValueError as exc:
        assert "content_cache_bytes" in str(exc)
    else:
        raise AssertionError("negative cache budget must be rejected")


def test_benchmark_cli_rejects_bad_arguments():
    try:
        bench.main(["--files", "0"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("--files 0 must fail")
