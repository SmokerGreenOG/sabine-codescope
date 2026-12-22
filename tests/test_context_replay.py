from benchmarks.benchmark_context import run


def test_retrieval_corpus():
    result = run()
    assert len(result["cases"]) == 5
    assert all(row["recall"] == row["precision"] == 1 for row in result["cases"])
