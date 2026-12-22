"""Offline contracts for the optional learning engine."""
import json
import os
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from sabine_codescope import build_index, open_index
from sabine_codescope import security_cache
from sabine_codescope._learning_tasks import partition
from sabine_codescope.cli import main
from sabine_codescope.context import ScanCancelledError, ScanContext
from sabine_codescope.learning import LearningConfig, LearningEngine, Reference


def fixture(root, count=9):
    root.mkdir()
    for i in range(count):
        (root / f"code{i}.py").write_text(f"def unit{i}(x): return x + 1\n")
        (root / f"use{i}.py").write_text(f"from code{i} import unit{i}\ndef wrap{i}(x): return unit{i}(x)\n")
        (root / f"test_use{i}.py").write_text(f"from use{i} import wrap{i}\ndef test_flow{i}(): assert wrap{i}(2)==3\n")
    return root


@pytest.fixture
def engine(tmp_path):
    return LearningEngine.open(fixture(tmp_path / "source"), cache_dir=tmp_path / "trusted")


def reference(i, test=True):
    paths = (f"code{i}.py", f"use{i}.py")
    return Reference(f"unit{i}", paths + ((f"test_use{i}.py",) if test else ()))


def test_no_network_or_process_or_credentials(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network or subprocess operation")

    for key in list(os.environ):
        if "API_KEY" in key or "DEEPSEEK" in key:
            monkeypatch.delenv(key)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    root, cache = fixture(tmp_path / "app"), tmp_path / "cache"
    (root / "guard.py").write_text("raise RuntimeError('never execute sources')")
    first = LearningEngine.open(root, cache_dir=cache)
    assert first.context("unit1")["items"] == first.project.get_relevant_context("unit1")["items"]
    result = first.cycle()
    assert result["llm_api_calls"] == 0
    winner, = [r for r in result["experiments"] if r["action"] == "promoted"]
    assert winner["validation"]["after"]["recall"] == 1
    assert winner["validation"]["before"]["recall"] < 1
    second = LearningEngine.open(root, cache_dir=cache)
    assert second.inspect()["active"] == {"Python": "callers"}
    assert second.inspect()["cache"]["index_reused"] == 28
    assert {r["file"] for r in second.context("unit1")["items"]} == set(reference(1).expected)
    assert second.knowledge("unit1")["definitions"][0]["dependents"]
    assert second.plan_return("unit1").context.endswith("def unit1(x): return x + 1")
    assert second.plan_return("unit1", mode="compact") == second.project.agent_task("unit1").plan_return(mode="compact")
    assert b"guard.py" not in second.export_state()


def test_regression_rolls_back_and_quarantines(engine):
    engine.cycle()
    engine.feedback(reference(1, False))
    state = engine.inspect()
    assert state["active"]["Python"] == "stable"
    assert state["failures"]["regression"] == 1
    assert state["history"][-1]["action"] == "rollback"
    engine.cycle()
    assert engine.inspect()["active"]["Python"] != "callers"


def test_reject_on_single_validation_regression(engine):
    refs = [reference(i) for i in range(9)]
    _, dev = partition(refs)
    candidate = dev[0]
    refs[refs.index(candidate)] = Reference(candidate.symbol, candidate.expected[:2])
    report = engine.cycle(refs)
    assert not report["active"]
    assert any(r.get("validation", {}).get("regressions") for r in report["experiments"])


def test_evaluate_disabled_hybrid_and_shadow(engine):
    engine.cycle()
    raw = engine.store.path.read_bytes()

    def session(**kw):
        return engine.project.learning(config=LearningConfig(**kw), state_dir=engine.store.path.parent)

    read = session(mode="evaluation")
    assert read.cycle()["llm_api_calls"] == 0
    with pytest.raises(ValueError):
        read.reset()
    assert raw == engine.store.path.read_bytes()
    off = session(mode="disabled")
    assert not off.cycle()["experiments"]
    assert not off.inspect()["active"]
    with pytest.raises(ValueError):
        engine.feedback(external=True, failure="model_error")
    hybrid = session(mode="hybrid")
    hybrid.feedback(external=True, failure="model_error")
    assert hybrid.inspect()["active"] == engine.inspect()["active"]
    with pytest.raises(ValueError):
        hybrid.feedback(reference(2), external=True)
    no_disk = session(promote=False, persist=False)
    assert any(r["action"] == "shadow" for r in no_disk.cycle()["experiments"])
    assert not no_disk.inspect()["active"]


def test_recovery_import_migration_and_isolation(engine, tmp_path):
    engine.cycle()
    data = engine.export_state()
    other = LearningEngine.open(fixture(tmp_path / "other"), cache_dir=engine.store.path.parent)
    with pytest.raises(ValueError):
        other.import_state(data)
    engine.store.path.write_bytes(data[:-6])
    assert not engine.inspect()["active"] and engine.inspect()["failures"]["recovery"] == 1
    with pytest.raises(ValueError):
        engine.import_state(b'{"active":{"Python":"closure"}}')
    engine.import_state(data)
    assert not engine.inspect()["active"]
    engine.cycle()
    engine.rollback()
    assert engine.inspect()["active"]["Python"] == "stable"
    state = json.loads(data)
    del state["integrity"], state["feedback"]
    state["schema"] = 1
    state["integrity"] = security_cache._sign_payload(engine.store.key.read_bytes(), state)
    engine.store.path.write_text(json.dumps(state))
    assert engine.inspect()["schema"] == 2 and not engine.inspect()["active"]
    engine.reset()
    assert not engine.inspect()["history"]
    with pytest.raises(ValueError):
        engine.project.learning(state_dir=engine.project.root / "storage")


def test_stale_same_size_and_mtime_never_reused(engine):
    engine.cycle()
    engine.context("unit0")
    file = engine.project.root / "code0.py"
    stamp = file.stat()
    file.write_text(file.read_text().replace("+ 1", "+ 2"))
    os.utime(file, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    with pytest.raises(ValueError, match="stale_cache"):
        engine.context("unit0")
    assert engine.cycle()["status"] == "aborted"
    updated = LearningEngine.open(engine.project.root, cache_dir=engine.store.path.parent)
    assert not updated.inspect()["active"]
    assert updated.inspect()["cache"]["index_refreshed"] == 1
    assert updated.inspect()["failures"]["stale_cache"]


def test_cache_limits_and_mutation(engine):
    e = engine.project.learning(config=LearningConfig(persist=False, cache_entries=1))
    e.cycle()
    e.context("unit2")["items"].clear()
    assert e.context("unit2")["items"]
    e.batch(["unit3", "unit4"])
    assert e.inspect()["cache"]["hits"] == 1
    assert e.inspect()["cache"]["evictions"] == 2
    e.cycle()
    assert e.inspect()["cache"]["synthetic_hits"] == 1
    with pytest.raises(ValueError):
        e.batch(["unit1"] * 400)


def test_no_evidence_no_promotion(engine):
    assert not engine.cycle([reference(1)])["active"]
    with pytest.raises(ValueError, match="duplicate"):
        engine.cycle([reference(1)] * 8)
    with pytest.raises(ValueError):
        engine.cycle([Reference("unit1", ("../outside.py",))])
    assert not engine.cycle([reference(i, False) for i in range(9)])["active"]


def test_cancel_background_and_retention(engine):
    ctx = ScanContext("stop")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        engine.cycle(context=ctx)
    assert not engine.store.path.exists()
    e = engine.project.learning(config=LearningConfig(persist=False, background=True, retention=2,
                                                     interval_seconds=60))
    assert e.start().result(timeout=10)["active"]
    assert e.cycle()["status"] == "deferred"
    assert len(e.inspect()["history"]) == 2


def test_atomic_write_interruption(engine, monkeypatch):
    engine.cycle()
    data = engine.store.path.read_bytes()
    def fail(*args):
        raise OSError("disk unavailable")
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        engine.reset()
    assert engine.store.path.read_bytes() == data


def test_serialized_writers(engine):
    def record(_):
        session = engine.project.learning(state_dir=engine.store.path.parent)
        session.feedback(failure="unknown")
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(record, range(9)))
    assert engine.inspect()["failures"]["unknown"] == 9


@pytest.mark.parametrize("options", [dict(mode="cloud"), dict(memory_mb=0), dict(workers=99),
                                     dict(cpu_seconds=float("nan")), dict(promote=1), dict(experiments=50)])
def test_bad_configuration(options):
    with pytest.raises(ValueError):
        LearningConfig(**options)


def test_cli(engine, capsys):
    args = ["learn", str(engine.project.root), "--cache-dir", str(engine.store.path.parent)]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["active"]
    assert main(args + ["--action", "context", "--symbol", "unit3"]) == 0
    assert len(json.loads(capsys.readouterr().out)["items"]) == 3
    assert main(args + ["--learning-config", '{"workers":false}']) == 2


def test_cache_policy_shadow_and_limits(engine):
    from sabine_codescope._learning_cache import experiment
    # Expensive old key versus frequent recent working set.
    trace = [(str(i), 100 if i == 0 else 1, 10) for i in [0, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1] * 2]
    result = experiment(trace, 2, 1000, "weighted")
    assert result["action"] == "shadow" and result["strategy"] == "lru"
    bounded = engine.project.learning(config=LearningConfig(persist=False, experiments=2, cache_entries=2))
    bounded.batch(["unit0", "unit1", "unit2"] * 8)
    report = bounded.cycle()
    assert report["stats"]["experiments"] <= 2
    assert any(x.get("kind") == "cache" for x in report["experiments"])


def test_daily_limit_survives_reset(engine):
    with engine._state(True) as state:
        import time
        state.update(day=int(time.time() // 86400), spent=engine.config.daily_seconds)
    engine.reset()
    assert engine.cycle()["status"] == "deferred"


def test_repeated_worker_is_cancellable(engine):
    import time
    worker = engine.project.learning(config=LearningConfig(background=True, interval_seconds=60, persist=False))
    future = worker.start(cycles=2)
    deadline = time.monotonic() + 4
    while not worker.inspect()["cycles"] and time.monotonic() < deadline:
        time.sleep(0.01)
    with pytest.raises(RuntimeError):
        worker.start()
    worker.cancel()
    with pytest.raises(ScanCancelledError):
        future.result(timeout=5)


def test_cache_invalidated_by_config_and_file_addition(engine):
    engine.cycle()
    other = engine.project.learning(state_dir=engine.store.path.parent,
                                    config=LearningConfig(min_gain=0.1))
    assert not other.inspect()["active"]
    with pytest.raises(ValueError):
        other.import_state(engine.export_state())
    (engine.project.root / "additional.py").write_text("def extra(): pass")
    with pytest.raises(ValueError, match="stale_cache"):
        engine.context("unit1")


def test_synthetic_validation_is_independent_of_index_edges(engine):
    engine.project.graph[1].clear()
    report = engine.cycle()
    assert not report["active"]
    assert report["stats"]["cases"] == 9
    assert report["experiments"][0]["training"]["after"]["recall"] < 1


def test_unseen_fixture_evaluation_never_promotes(tmp_path):
    from benchmarks.benchmark_learning import independent
    root = tmp_path / "web"
    cases = independent(root, "js", 8, 1, 2, 700, 8)
    engine = LearningEngine.open(root, config=LearningConfig(mode="evaluation"), cache_dir=tmp_path / "trusted")
    assert engine.evaluate(cases, "callers")["metrics"]["cases"] == 8
    assert not engine.inspect()["active"]
    assert not engine.store.path.exists()


def test_memory_budget_and_minimum_support(engine):
    oversized = engine.project.root / "huge.py"
    oversized.write_bytes(b"#" * (1024**2 + 1))
    limited = engine.project.learning(config=LearningConfig(memory_mb=1, persist=False))
    assert limited.cycle()["status"] == "aborted"
    assert not limited.inspect()["active"]
    assert limited.inspect()["failures"]["incomplete_index"] == 1


def test_source_families_use_aliases_and_exclude_shadowed_calls():
    from sabine_codescope._learning_tasks import synthesize

    files = [
        ("pkg/unit.py", "def produce(): pass"),
        ("pkg/routes.py", "from . import unit as m\ndef render(): return m.produce()"),
        ("pkg/top.py", "from .routes import render as r\ndef dispatch(): return r()"),
        ("pkg/other.py", "import pkg.unit as u\ndef local(u): return u.produce()"),
    ]
    # The generator samples disjoint families before seeing any retrieval score.
    refs = synthesize(files, lambda: None)
    assert refs == synthesize(reversed(files), lambda: None)
    assert len(refs) == 1
    assert "pkg/other.py" not in refs[0].expected
    refs = synthesize(files[:2], lambda: None)
    assert refs == [Reference("produce", ("pkg/routes.py", "pkg/unit.py"))]


def test_exact_call_chain_and_import_noise(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    files = {
        "lib": "def serve(): pass\ndef sibling(): pass",
        "front": "from lib import serve as run\ndef wrap(): run()\ndef other(): pass",
        "top": "from front import wrap\ndef outer(): wrap()",
        "noise": "from front import other\ndef unused(): other()",
        "sibling_use": "from lib import sibling\ndef wrong(): sibling()",
        "module": "import lib",
    }
    for name, body in files.items():
        (root / f"{name}.py").write_text(body)
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    def paths(policy):
        result = session._retrieve("serve", policy, 1600, "symbols", lambda: None)
        return {row["file"] for row in result["items"]}
    assert paths("calls") == {"lib.py", "front.py", "top.py"}
    assert paths("direct") == {"lib.py", "front.py"}


def test_previous_retrieval_policy_requires_revalidation(engine):
    engine.cycle()
    state = json.loads(engine.export_state())
    del state["integrity"]
    state["algorithm"] = "retrieval-1"
    assert state["active"]
    state["integrity"] = security_cache._sign_payload(engine.store.key.read_bytes(), state)
    engine.store.path.write_text(json.dumps(state))
    migrated = engine.inspect()
    assert migrated["algorithm"] == "retrieval-2"
    assert not migrated["active"]
    assert migrated["history"] == state["history"]


def test_facade_ambiguity_falls_back_to_original(tmp_path):
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "core.py").write_text("def entry(): pass")
    (root / "pkg" / "__init__.py").write_text("from .core import entry\nother = 3")
    (root / "app.py").write_text("from pkg import other")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    def items(policy):
        return session._retrieve("entry", policy, 800, "symbols", lambda: None)["items"]
    assert items("callers") == items("stable")


def test_test_imports_and_production_methods_share_evidence():
    from sabine_codescope._learning_tasks import synthesize

    files = [
        ("catalog.py", "def lookup(): pass"),
        ("test_catalog.py", "from catalog import lookup\ndef test_lookup(): lookup()"),
        ("test_proxy.py", "from catalog import lookup\ndef test_proxy(lookup): lookup()"),
        ("view.py", "from catalog import lookup\nclass View:\n    def draw(self): lookup()"),
    ]
    assert synthesize(files, lambda: None) == [
        Reference("lookup", ("catalog.py", "test_catalog.py", "view.py"))
    ]


def test_eager_binding_priority_keeps_conditional_edges(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    for name, body in {
        "base": "def compute(): pass",
        "client": "from base import compute as run\ndef serve(): run()",
        "lazy": "if TYPE_CHECKING:\n    from base import compute",
        "plugin": "def activate():\n    from base import compute\n    compute()",
        "api": "from client import *",
    }.items():
        (root / f"{name}.py").write_text(body)
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine._retrieve("compute", "callers", 1600, "symbols", lambda: None)
    assert {row["file"] for row in result["items"]} == {"base.py", "client.py", "api.py"}
    assert {"lazy.py", "plugin.py"} <= {e["source"] for e in engine.project.graph[1]["base.py"]}
    assert "eager_bindings" in engine.project.files["base.py"]
    assert engine.project.files["lazy.py"]["eager_bindings"] == []


def test_package_reexport_does_not_skip_a_hop(tmp_path):
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    for name, body in {
        "pkg/render": "def render(): pass",
        "pkg/__init__": "from .render import render",
        "pkg/style": "class Theme: pass",
        "view": "from pkg import render\ndef show(): render()",
        "theme": "from pkg import style",
        "app": "from view import show",
    }.items():
        (root / f"{name}.py").write_text(body)
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    def files(strategy):
        result = engine._retrieve("render", strategy, 1600, "symbols", lambda: None)
        return {row["file"] for row in result["items"]}
    assert files("direct") == {"pkg/render.py", "pkg/__init__.py"}
    assert files("callers") == files("direct") | {"view.py", "theme.py"}
    assert "app.py" in files("closure")


def test_binding_scope_changes_invalidate_policy(tmp_path):
    root = fixture(tmp_path / "source")
    cache = tmp_path / "cache"
    first = LearningEngine.open(root, cache_dir=cache)
    assert first.cycle()["active"]
    (root / "use0.py").write_text("if DEBUG:\n    from code0 import unit0\n")
    second = LearningEngine.open(root, cache_dir=cache)
    assert second.snapshot != first.snapshot
    assert not second.inspect()["active"]
    assert second.project.files["use0.py"]["eager_bindings"] == []


def test_cost_only_breaks_ties_in_crowded_learned_view(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "seed.py").write_text("def entry(): pass")
    (root / "a.py").write_text("def expensive(one, two, three, four): pass")
    (root / "z.py").write_text("def f(): pass")
    project = LearningEngine.open(root, cache_dir=tmp_path / "cache").project
    scores = {"a.py": 6, "z.py": 6, "seed.py": 9}
    def paths(budget):
        return [r["file"] for r in project._ranked_context(scores, "entry", budget, "symbols")["items"]]
    assert paths(700) == ["seed.py", "z.py", "a.py"]
    assert paths(1200) == ["seed.py", "a.py", "z.py"]
    scores["a.py"] = 7
    assert paths(700) == ["seed.py", "a.py", "z.py"]


def test_shadow_validation_reverts_on_changed_host_evidence(engine):
    refs = [reference(i) for i in range(9)]
    assert engine.cycle(refs)["active"] == {"Python": "callers"}
    _, dev = partition(refs)
    changed = dev[0]
    refs[refs.index(changed)] = Reference(changed.symbol, changed.expected[:2])
    report = engine.cycle(refs)
    assert report["active"]["Python"] == "stable"
    assert report["experiments"][0]["action"] == "regression"
    assert ["Python", "callers"] in engine.inspect()["blocked"]


def test_rejected_feedback_and_bad_queries_leave_state_unchanged(engine):
    engine.cycle()
    before = engine.export_state()
    for options in ({"external": 1}, {}, {"failure": "unauthorized_label"}):
        with pytest.raises(ValueError):
            engine.feedback(**options)
    for options in ({"budget": True}, {"level": "unsupported"}):
        with pytest.raises(ValueError):
            engine.context("unit0", **options)
    with pytest.raises(ValueError, match="duplicate"):
        engine.cycle([reference(1), reference(1)])
    with pytest.raises(ValueError, match="too many"):
        engine.cycle([reference(1)] * 65)
    with pytest.raises(ValueError, match="evaluation budget"):
        engine.evaluate([reference(1)] * 65, "stable")
    assert before == engine.export_state()


def test_no_implicit_worker_and_disabled_mode_uses_original_view(engine):
    session = engine.project.learning(config=LearningConfig(persist=False, mode="disabled"))
    for cycles in (False, 0, 65, 2, 1):
        with pytest.raises(ValueError):
            session.start(cycles=cycles)
    assert session.context("unit1")["items"] == engine.project.get_relevant_context("unit1")["items"]
    with pytest.raises(ValueError):
        session.evaluate([reference(1)], "callers")
    with pytest.raises(ValueError, match="persistence disabled"):
        session.export_state()
    with pytest.raises(ValueError, match="persistence disabled"):
        session.import_state(engine.export_state())


def test_independent_partition_rejects_repeated_query_across_groups():
    with pytest.raises(ValueError, match="overlapping"):
        partition([Reference("entry", ("one.py",)), Reference("entry", ("two.py",))])


def test_traversal_limits_fall_back_without_partial_expansion(engine):
    from sabine_codescope._learning_tasks import rank
    project = engine.project
    reverse = project.graph[1]
    edge = reverse["code0.py"][0]
    reverse["code0.py"] = [edge] * 4097
    for policy in ("direct", "callers", "closure", "calls", "balanced"):
        assert rank(project, "unit0", policy, lambda: None) is None


def test_file_pages_preserve_complete_selection_and_first_page_limit(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "worker.py").write_text("def dispatch(): pass")
    for i in range(60):
        (root / f"consumer_{i}.py").write_text("from worker import dispatch")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    assert session._retrieve("dispatch", "callers", 250, "symbols", lambda: None)["truncated"]
    result = session.file_pages("dispatch", budget=250, strategy="callers")
    assert len(result["pages"]) > 1
    assert result["pages"][0][0] == "worker.py"
    paths = [p for page in result["pages"] for p in page]
    assert len(paths) == len(set(paths)) == result["files"] == 61
    assert set(paths) == set(session.project.files)
    sizes = [len(json.dumps(page, separators=(",", ":"))) for page in result["pages"]]
    assert sizes == result["page_bytes"] and max(sizes) <= 250
    assert result["total_bytes"] == sum(sizes) > 250
    assert not session.inspect()["active"]
    assert session.file_pages("dispatch", strategy="callers", budget=250) == result
    assert session.file_pages("dispatch")["strategy"] == "stable"
    with pytest.raises(ValueError, match="exceeds page budget"):
        session.file_pages("dispatch", budget=3)
    for options in ({"budget": True}, {"strategy": "missing"}):
        with pytest.raises(ValueError):
            session.file_pages("dispatch", **options)
    (root / "consumer_0.py").write_text("from worker import other")
    with pytest.raises(ValueError, match="stale_cache"):
        session.file_pages("dispatch")


def test_import_evidence_resolves_name_collisions_but_never_guesses(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "a.py").write_text("def build(): pass")
    (root / "b.py").write_text("build = 1")
    (root / "c.py").write_text("class Client:\n    def build(self): pass")
    (root / "use.py").write_text("from a import build as make")
    cache = tmp_path / "cache"
    first = LearningEngine.open(root, cache_dir=cache)
    assert first.file_pages("build", strategy="direct")["pages"] == [["a.py", "use.py"]]
    assert first._language("build") == "Python"
    (root / "other.py").write_text("from b import build")
    second = LearningEngine.open(root, cache_dir=cache)
    assert second.file_pages("build", strategy="direct")["strategy"] == "stable"
    assert second._language("build") == "unknown"


def test_terminal_package_export_stops_without_sibling_noise(tmp_path):
    root = tmp_path / "source"
    (root / "feature").mkdir(parents=True)
    (root / "feature" / "__init__.py").write_text("from .core import create")
    (root / "feature" / "core.py").write_text("from common import base\ndef create(): base()")
    (root / "common.py").write_text("def base(): pass")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = session.file_pages("create", strategy="callers")
    assert result["pages"] == [["feature/core.py", "feature/__init__.py"]]
    assert not session.store.path.exists()


def test_definition_index_charges_uncertain_and_followup_edges(tmp_path):
    from sabine_codescope._learning_tasks import rank

    root = tmp_path / "source"
    root.mkdir()
    (root / "library.py").write_text("def dispatch(): pass\ndef unrelated(): pass")
    # The first hop reaches the exact limit including an unresolved binding.
    (root / "bridge.py").write_text(
        "from library import unrelated\n" * 100
        + "from library import dispatch\n" * 4095
        + "from library import unknown\ndef wrapper(): dispatch\n"
    )
    (root / "client.py").write_text("from bridge import wrapper")
    project = LearningEngine.open(root, cache_dir=tmp_path / "cache").project
    reverse = project.graph[1]["library.py"]
    assert len(reverse) == 4196
    groups = project._incoming_groups("library.py", 1)
    assert [len(g) for g in groups] == [4095, 1]
    assert all(edge["definition"] == 1 for edge in groups[0])
    assert groups[1][0]["definition"] is None
    assert project._incoming_groups("library.py", None) == (reverse,)
    assert set(rank(project, "dispatch", "direct", lambda: None)) == {"library.py", "bridge.py"}
    assert rank(project, "dispatch", "callers", lambda: None) is None
    assert rank(project, "dispatch", "balanced", lambda: None) is None
    assert len(project.graph[1]["library.py"]) == 4196


def test_definition_index_preserves_lazy_call_and_nested_ambiguity(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "api.py").write_text(
        "def serve(): pass\nclass Local:\n    def serve(self): pass\ndef schedule(): pass"
    )
    (root / "worker.py").write_text("from api import serve")
    (root / "lazy.py").write_text("def run():\n    from api import schedule\n    schedule()")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    assert session.file_pages("serve", strategy="direct")["pages"] == [["api.py", "worker.py"]]
    assert session.file_pages("schedule", strategy="direct")["pages"] == [["api.py", "lazy.py"]]


def test_public_forwarding_distinguishes_imported_function_from_assignment(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    for name, body in {
        "impl": "__all__ = ['route']\ndef route(): pass",
        "public": "from impl import __all__, route",
        "other": "__all__ = ['route']\nroute = decorator(handler)",
        "client": "from other import route\nroute()",
    }.items():
        (root / f"{name}.py").write_text(body)
    cache = tmp_path / "cache"
    first = LearningEngine.open(root, cache_dir=cache)
    assert first.file_pages("route", strategy="callers")["pages"] == [["impl.py", "public.py"]]
    # Two equally public namespaces must remain ambiguous.
    (root / "second.py").write_text("from other import __all__, route")
    second = LearningEngine.open(root, cache_dir=cache)
    assert second.file_pages("route", strategy="callers")["strategy"] == "stable"


def test_rebound_name_requires_unique_called_owner(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    for name, body in {
        "platform_impl": "if native:\n    def adapt(): pass\nelse:\n    adapt = fallback",
        "compat": "from platform_impl import adapt",
        "engine": "def adapt(): pass",
        "view": "from engine import adapt",
    }.items():
        (root / f"{name}.py").write_text(body)
    cache = tmp_path / "cache"
    first = LearningEngine.open(root, cache_dir=cache)
    assert first.file_pages("adapt", strategy="direct")["strategy"] == "stable"
    (root / "view.py").write_text("from engine import adapt as convert\ndef run(): convert()")
    second = LearningEngine.open(root, cache_dir=cache)
    assert second.file_pages("adapt", strategy="direct")["pages"] == [["engine.py", "view.py"]]
    (root / "compat_impl.py").write_text("def adapt(): pass")
    (root / "extra.py").write_text("from compat_impl import adapt\nadapt()")
    third = LearningEngine.open(root, cache_dir=cache)
    assert third.file_pages("adapt", strategy="direct")["strategy"] == "stable"


def test_initializer_call_retains_package_consumers(tmp_path):
    root = tmp_path / "source"
    (root / "service").mkdir(parents=True)
    (root / "service" / "core.py").write_text("def encode(): pass")
    (root / "service" / "__init__.py").write_text(
        "from .core import encode as pack\ndef send(): return pack()"
    )
    (root / "client.py").write_text("from service import send")
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    assert engine.file_pages("encode", strategy="callers")["pages"] == [
        ["service/core.py", "service/__init__.py", "client.py"]
    ]


@pytest.mark.parametrize("value", ["{'action': handler}", "[handler]", "(handler,)", "{handler}"])
def test_container_registration_is_a_use_not_a_call(tmp_path, value):
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "core.py").write_text("def run(): pass")
    init = root / "pkg" / "__init__.py"
    init.write_text(f"from .core import run as handler\ndef routes(): return {value}")
    (root / "app.py").write_text("from pkg import routes")
    cache = tmp_path / "cache"
    session = LearningEngine.open(root, cache_dir=cache)
    assert session.file_pages("run", strategy="callers")["pages"] == [
        ["pkg/core.py", "pkg/__init__.py", "app.py"]
    ]
    assert not any(e["kind"] == "call" for e in session.project.graph[1]["pkg/core.py"])
    assert "action" not in json.dumps(session.project.files["pkg/__init__.py"])
    init.write_text(f"from .core import run as handler\ndef routes(handler): return {value}")
    shadowed = LearningEngine.open(root, cache_dir=cache)
    assert shadowed.file_pages("run", strategy="callers")["strategy"] == "stable"


def test_calls_retain_explicit_bindings_when_call_comes_from_elsewhere(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "lib.py").write_text("def publish(): pass\ndef ignore(): pass")
    (root / "api.py").write_text("from lib import publish")
    (root / "worker.py").write_text("import lib\ndef do_work(): lib.publish()")
    (root / "other.py").write_text("from lib import ignore")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    assert session.file_pages("publish", strategy="calls")["pages"] == [
        ["lib.py", "worker.py", "api.py"]
    ]


def test_public_forwarding_only_includes_named_consumers(tmp_path):
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "core.py").write_text("def read(): pass\ndef write(): pass")
    (root / "pkg" / "__init__.py").write_text(
        "from .core import read, write\n__all__ = ['read']"
    )
    (root / "client.py").write_text("from pkg import read")
    (root / "other.py").write_text("from pkg import write")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    assert session.file_pages("read", strategy="direct")["pages"] == [
        ["pkg/core.py", "pkg/__init__.py", "client.py"]
    ]
    assert session.file_pages("write", strategy="direct")["pages"] == [
        ["pkg/core.py", "pkg/__init__.py"]
    ]


def test_build_sources_match_live_inventory_and_git_objects(tmp_path):
    from sabine_codescope import compare_revisions

    root = tmp_path / "source"
    root.mkdir()

    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "user.name=CodeScope", "-c", "user.email=test@example.invalid",
             "-c", "commit.gpgsign=false", *args], cwd=root
        )

    git("init", "-q")
    git("commit", "-qm", "empty", "--allow-empty")
    included = {
        "pkg/__init__.py", "pkg/build/__init__.py", "pkg/build/compiler.py",
        "pkg/build/internal/__init__.py", "pkg/build/internal/target.py",
    }
    excluded = {
        "build/__init__.py", "build/lib/temp.py", "pkg/build/out.js", "pkg/build/key.json",
        "pkg/build/lib/generated.py", "pkg/build/dist/__init__.py", "loose/build/__init__.py",
        "loose/build/script.py", "other/__init__.txt", "other/build/output.py",
    }
    for name in included | excluded:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("pass\n")
    git("add", "-f", ".")
    git("commit", "-qm", "sources")
    cache = tmp_path / "cache"
    session = LearningEngine.open(root, cache_dir=cache)
    assert {f for f in session.project.files if f.endswith((".py", ".js", ".json"))} == included
    (root / "pkg/build/__init__.py").unlink()
    assert set(compare_revisions(root, "HEAD^", "HEAD")["added_files"]) == included
    updated = LearningEngine.open(root, cache_dir=cache)
    assert not any("/build/" in f for f in updated.project.files)
    assert updated.snapshot != session.snapshot


@pytest.mark.parametrize("evidence", ["return", "export", "neither", "conflict"])
def test_function_class_collision_needs_consistent_public_evidence(tmp_path, evidence):
    root = tmp_path / "source"
    root.mkdir()
    (root / "implementation.py").write_text("class Widget: pass")
    action = "return Impl()" if evidence in ("return", "conflict") else "Impl()"
    (root / "factory.py").write_text(
        f"from implementation import Widget as Impl\ndef Widget(): {action}"
    )
    (root / "expose.py").write_text(
        "from factory import Widget\n" + ("__all__ = ['Widget']" if evidence == "export" else "")
    )
    (root / "other.py").write_text(
        "from implementation import Widget\n" + ("__all__ = ['Widget']" if evidence == "conflict" else "")
    )
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = session.file_pages("Widget", strategy="direct")
    if evidence in ("return", "export"):
        assert result["pages"] == [["factory.py", "expose.py"]]
    else:
        assert result["strategy"] == "stable"


def test_typing_only_alias_does_not_shadow_imported_runtime_function(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    lib = root / "lib.py"
    template = "from typing import TYPE_CHECKING as checking\ndef adapt(): pass\nif {}:\n    adapt = fallback"
    lib.write_text(template.format("checking"))
    (root / "client.py").write_text("from lib import adapt")
    cache = tmp_path / "cache"
    session = LearningEngine.open(root, cache_dir=cache)
    assert len(session.project.names["adapt"]) == 2
    assert session.file_pages("adapt", strategy="direct")["pages"] == [["lib.py", "client.py"]]
    lib.write_text(template.format("runtime_option"))
    session = LearningEngine.open(root, cache_dir=cache)
    assert session.file_pages("adapt", strategy="direct")["strategy"] == "stable"


def test_link_cannot_admit_excluded_build_output(tmp_path):
    root = tmp_path / "source"
    build = root / "pkg" / "build"
    build.mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("")
    (build / "generated.py").write_text("def generated(): pass")
    marker = tmp_path / "outside.py"
    marker.write_text("pass")
    try:
        (build / "__init__.py").symlink_to(marker)
    except OSError:
        pytest.skip("symlink creation unavailable")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    assert set(session.project.files) == {"pkg/__init__.py"}

@pytest.mark.parametrize("usage", ["bare", "shadow", "conflict", "late"])
def test_imported_decorator_requires_consistent_evidence(tmp_path, usage):
    root = tmp_path / "source"
    root.mkdir()
    (root / "typeset.py").write_text("class hook: pass")
    (root / "actions.py").write_text("def hook(fn): return fn")
    (root / "types_api.py").write_text(
        "from typeset import hook\n" + ("__all__ = ['hook']" if usage == "conflict" else "")
    )
    binding = "from actions import hook as register\n"
    decoration = "@register\ndef process(): pass\n"
    shadow = "if flag: register = replacement\n" if usage == "shadow" else ""
    (root / "client.py").write_text(
        decoration + binding if usage == "late" else binding + shadow + decoration
    )
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine.file_pages("hook", strategy="callers")
    if usage == "bare":
        assert result["pages"] == [["actions.py", "client.py"]]
    else:
        assert result["strategy"] == "stable"


@pytest.mark.parametrize("rhs", ["lib.normalize", "lib.other", "lib.normalize()", "another.normalize"])
def test_forwarded_function_requires_the_exact_module_and_attribute(tmp_path, rhs):
    root = tmp_path / "source"
    package = root / "pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "core.py").write_text("def normalize(): pass")
    (package / "another.py").write_text("")
    (root / "bridge.py").write_text(f"from pkg import core as lib, another\nnormalize = {rhs}")
    (root / "client.py").write_text("from pkg.core import normalize\nnormalize()")
    (root / "legacy.py").write_text("from bridge import normalize\nnormalize()")
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine.file_pages("normalize", strategy="direct")
    if rhs == "lib.normalize":
        assert set(result["pages"][0]) == {"pkg/core.py", "client.py"}
    else:
        assert result["strategy"] == "stable"


@pytest.mark.parametrize("usage", ["positional", "keyword", "rebound", "lazy", "late"])
def test_callback_argument_is_consumed_only_with_a_visible_import(tmp_path, usage):
    root = tmp_path / "source"
    package = root / "pkg"
    package.mkdir(parents=True)
    (package / "core.py").write_text("def process(): pass")
    binding = "from .core import process as cb\n"
    use = {
        "positional": "job = register(cb)",
        "keyword": "job = build.Job(callback=cb)",
        "rebound": "cb = replacement\njob = register(cb)",
        "lazy": "def job(cb): return register(cb)",
        "late": "job = register(cb)\n",
    }[usage]
    (package / "__init__.py").write_text(use + binding if usage == "late" else binding + use)
    (root / "worker.py").write_text("from pkg import job")
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine.file_pages("process", strategy="callers")
    if usage in ("positional", "keyword"):
        assert set(result["pages"][0]) == {"pkg/core.py", "pkg/__init__.py", "worker.py"}
        assert not any(r[0] == "call" and r[1].endswith("process")
                       for r in engine.project.files["pkg/__init__.py"]["refs"])
    else:
        assert result["strategy"] == "stable"


@pytest.mark.parametrize("kind", ["optional", "different", "handler", "shadow", "unimported"])
def test_optional_module_override_only_resolves_the_exporting_file(tmp_path, kind):
    from sabine_codescope._learning_tasks import resolved_hits

    root = tmp_path / "source"
    root.mkdir()
    prefix = "" if kind == "unimported" else "import accelerator as ext\n"
    if kind == "shadow":
        prefix += "ext = plugin\n"
    attr = "other" if kind == "different" else "convert"
    handler = "raise" if kind == "handler" else "pass"
    (root / "codec.py").write_text(
        prefix + f"def convert(): pass\ntry: convert = ext.{attr}\nexcept AttributeError: {handler}"
    )
    (root / "main.py").write_text("from codec import convert")
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    assert len(resolved_hits(engine.project, "convert")) == 2
    result = engine.file_pages("convert", strategy="callers")
    if kind == "optional":
        assert result["pages"] == [["codec.py", "main.py"]]
    else:
        assert result["strategy"] == "stable"


@pytest.mark.parametrize("early", [True, False])
def test_wildcard_order_for_optional_file_owner(tmp_path, early):
    root = tmp_path / "source"
    root.mkdir()
    wildcard = "from config import *\n"
    definition = "def operate(): pass\n"
    (root / "ops.py").write_text(
        "import plugin\n" + (wildcard + definition if early else definition + wildcard)
        + "try: operate = plugin.operate\nexcept AttributeError: pass"
    )
    (root / "client.py").write_text("from ops import operate")
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine.file_pages("operate", strategy="callers")
    assert result["strategy"] == ("callers" if early else "stable")


@pytest.mark.parametrize("binding", ["identity", "renamed", "shadow"])
def test_identity_reexport_needs_an_unshadowed_binding(tmp_path, binding):
    root = tmp_path / "source"
    pkg = root / "pkg"
    pkg.mkdir(parents=True)
    (pkg / "core.py").write_text("def load(): pass")
    alias = "other" if binding == "renamed" else "load"
    suffix = "load = replacement" if binding == "shadow" else ""
    (pkg / "__init__.py").write_text(f"from .core import load as {alias}\nkey = 1\n{suffix}")
    (root / "user.py").write_text("from pkg import key")
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine.file_pages("load", strategy="callers")
    assert result["strategy"] == ("callers" if binding == "identity" else "stable")


@pytest.mark.parametrize("policy", ["calls", "direct"])
@pytest.mark.parametrize("shared", ["eager", "lazy"])
def test_joint_import_preserves_shared_consumer_without_siblings(tmp_path, policy, shared):
    root = tmp_path / "source"
    root.mkdir()
    (root / "codec.py").write_text("def encode(): pass\ndef version(): pass")
    (root / "bridge.py").write_text(
        "from codec import encode\ndef pack(): encode()\ndef describe(): pass"
    )
    link = "from codec import version"
    if shared == "lazy":
        link = "def details():\n    " + link
    (root / "both.py").write_text("from bridge import describe\n" + link)
    (root / "unrelated.py").write_text("from bridge import describe")
    (root / "single.py").write_text("from codec import version")
    (root / "deferred.py").write_text(
        "from codec import version\ndef run():\n    from bridge import describe"
    )
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine.file_pages("encode", strategy=policy)
    assert set(result["pages"][0]) == {"codec.py", "bridge.py", "both.py"}


def test_symbol_page_preserves_ranked_paths_with_a_shared_prefix(tmp_path):
    root = tmp_path / "source"
    pkg = root / "long_subsystem_name" / "dispatching"
    pkg.mkdir(parents=True)
    (pkg / "core.py").write_text("def apply(x): return x")
    for i in range(52):
        (pkg / f"worker_{i}.py").write_text("from .core import apply")
    session = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    page = session.context_page("apply", budget=800, strategy="callers")
    raw = json.dumps(page, separators=(",", ":"), ensure_ascii=True)
    assert len(raw) <= 800
    assert not page["truncated"] and page["definition"] == ["function", 1, 1]
    expected = session.file_pages("apply", budget=800, strategy="callers")
    assert len(expected["pages"]) > 1
    assert session.page_paths(json.loads(raw)) == sum(expected["pages"], [])
    small = session.context_page("apply", budget=210, strategy="callers")
    assert small["truncated"] and len(json.dumps(small, separators=(",", ":"))) <= 210
    paths = session.page_paths(small)
    assert paths and paths == session.page_paths(page)[:len(paths)]
    with pytest.raises(ValueError):
        session.context_page("apply", budget=2)


def test_symbol_page_roundtrip_unicode_whitespace_and_suffixes(engine):
    from sabine_codescope._learning_page import render

    names = ["src/name with spaces.py", "src/a.b.py", "src/é.py", "lib/a.js", "plain"]
    scores = dict.fromkeys(names, 8)
    project = type("Project", (), {"files": {p: {"symbols": []} for p in names}})
    page = render(project, scores, "é", 500, lambda: None)
    raw = json.dumps(page, separators=(",", ":"))
    assert raw.isascii() and len(raw) <= 500
    assert engine.page_paths(json.loads(raw)) == sorted(names)
    assert not page["truncated"]


def test_symbol_page_cli_counts_the_complete_json(engine, capsys):
    args = ["learn", str(engine.project.root), "--cache-dir", str(engine.store.path.parent),
            "--action", "page", "--symbol", "unit3", "--strategy", "callers", "--budget", "400"]
    assert main(args) == 0
    raw = capsys.readouterr().out
    assert len(raw.encode("ascii")) <= 400
    page = json.loads(raw)
    assert page == engine.context_page("unit3", budget=400, strategy="callers")
    assert page["symbols"][0][0] == "unit3"
    assert engine.page_paths(page) == ["code3.py", "use3.py", "test_use3.py"]


def test_page_inline_dictionary_is_self_contained_ordered_and_bounded():
    from types import SimpleNamespace
    from sabine_codescope._learning_page import encoded, paths, render

    names = [f"bundle!/unit{i}/pipeline/handlers/Stage{i}ProcessResults.py" for i in range(32)]
    project = SimpleNamespace(files={p: {"symbols": []} for p in names})
    scores = {p: 9 - i // 10 for i, p in enumerate(names)}
    page = render(project, scores, "dispatch", 750, lambda: None)
    wire = encoded(page)
    assert len(wire) <= 750 and not page["truncated"]
    assert page["keys"]
    assert not set(page["keys"]).intersection("".join(names))
    assert list(paths(json.loads(wire))) == sorted(names, key=lambda p: (-scores[p], p))
    assert render(project, scores, "dispatch", 750, lambda: None) == page
    assert "keys" not in render(project, scores, "dispatch", 5000, lambda: None)
    small = render(project, scores, "dispatch", 210, lambda: None)
    assert small["truncated"] and len(encoded(small)) <= 210
    assert list(paths(small)) == list(paths(page))[:len(list(paths(small)))]


def test_page_dictionary_is_literal_and_rejects_excessive_expansion():
    from sabine_codescope._learning_page import paths

    page = dict(groups=[[9, "", "!"]], root="", suffix=".py", keys={"!": "+", "+": "nested"})
    assert list(paths(page)) == ["+.py"]
    page["keys"]["!"] = "x" * 512
    page["groups"][0][2] = "!" * 100
    with pytest.raises(ValueError, match="expanded path"):
        list(paths(page))


def test_positional_path_column_preserves_scores_paths_and_definition():
    from types import SimpleNamespace
    from sabine_codescope._learning_page import encoded, layout, paths, render

    scores = {f"workspace/pack{i}/processor/RecordHandler{i}ValidateInput.py": 9 - i // 12
              for i in range(36)}
    project = SimpleNamespace(files={
        path: {"symbols": [["transform", "function", 3, 5, []]]} for path in scores
    })
    page = render(project, scores, "transform", 450, lambda: None)
    data = encoded(page).encode("ascii")
    assert len(data) <= 450
    decoded = json.loads(data)
    assert "paths" in decoded and not decoded["truncated"]
    assert decoded["definition"] == ["function", 3, 5]
    expected = sorted(scores, key=lambda p: (-scores[p], p))
    assert list(paths(decoded)) == expected
    root, suffix, groups, keys = layout(decoded)
    assert (root, suffix) == ("workspace", ".py") and keys
    assert [rank for rank, _, names in groups for _ in names.split()] == [scores[p] for p in expected]
    assert encoded(render(project, scores, "transform", len(data), lambda: None)) == encoded(page)
    smaller = render(project, scores, "transform", 250, lambda: None)
    assert smaller["truncated"] and len(encoded(smaller)) <= 250
    assert list(paths(smaller)) == expected[:len(list(paths(smaller)))]


@pytest.mark.parametrize("data", [None, "x" * 32769, "a|b|c", "a|b||bad score", "a|b||1 ",
                                  "a|b|" + "key " * 100 + "|3 x"])
def test_invalid_path_column_is_rejected(data):
    with pytest.raises(ValueError):
        LearningEngine.page_paths({"paths": data})


def test_compressed_path_runs_preserve_complete_order_and_scores():
    from types import SimpleNamespace
    from sabine_codescope._learning_page import encoded, layout, render

    names = [f"source/unit {i}/views/Controller{i}Check.py" for i in range(52)]
    scores = {p: 9 - i // 16 for i, p in enumerate(names)}
    project = SimpleNamespace(files={
        path: {"symbols": [["update", "function", 3, 5, []]]} for path in names
    })
    page = render(project, scores, "update", 800, lambda: None)
    wire = encoded(page).encode("ascii")
    assert len(wire) <= 800 and "zlib85" in page and not page["truncated"]
    decoded = json.loads(wire)
    assert decoded["definition"] == ["function", 3, 5]
    expected = sorted(names, key=lambda p: (-scores[p], p))
    assert LearningEngine.page_paths(decoded) == expected
    assert [rank for rank, _, group in layout(decoded)[2] for _ in group] == [scores[p] for p in expected]
    assert "zlib85" not in render(project, scores, "update", 4000, lambda: None)
    prefix = render(project, scores, "update", 250, lambda: None)
    assert prefix["truncated"] and len(encoded(prefix)) <= 250
    actual = LearningEngine.page_paths(prefix)
    assert actual and actual == expected[:len(actual)]


def test_compressed_page_rejects_bad_streams_and_invalid_rank_runs():
    import base64
    import zlib

    valid = zlib.compress(b'[[9,["entry"]]]')
    for data in (valid[:-1], valid + valid, valid + b"garbage", zlib.compress(b"x" * 32769),
                 zlib.compress(b'[[true,["file"]]]'), zlib.compress(b'[[1,["../file"]]]'),
                 zlib.compress(b'[[1,[]]]'), zlib.compress(b'not JSON')):
        with pytest.raises(ValueError, match="invalid compressed paths"):
            LearningEngine.page_paths(dict(root="", suffix="", zlib85=base64.b85encode(data).decode("ascii")))
    for data in ("", " ", "a" * 32769, None):
        with pytest.raises(ValueError):
            LearningEngine.page_paths(dict(root="", suffix="", zlib85=data))


@pytest.mark.parametrize("kind", ["argument", "keyword", "parameter", "later", "nested", "local_import"])
def test_scoped_callback_respects_lexical_shadowing(tmp_path, kind):
    root = tmp_path / "source"
    package = root / "pkg"
    package.mkdir(parents=True)
    (package / "core.py").write_text("def convert(): pass")
    arguments = "self, cb" if kind == "parameter" else "self"
    use = "callback=cb" if kind == "keyword" else "cb"
    extra = {"later": "cb = replacement", "nested": "def cb(): pass",
             "local_import": "from other import cb"}.get(kind, "pass")
    (package / "__init__.py").write_text(
        "from .core import convert as cb\nclass Queue:\n"
        f"    async def run({arguments}):\n        await submit({use})\n        {extra}"
    )
    (root / "worker.py").write_text("from pkg import Queue")
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    page = engine.file_pages("convert", strategy="callers")
    if kind in ("argument", "keyword"):
        assert set(page["pages"][0]) == {"pkg/core.py", "pkg/__init__.py", "worker.py"}
    else:
        assert page["strategy"] == "stable"


@pytest.mark.parametrize("kind", ["match", "other", "shadow", "conflict", "conditional"])
def test_adapter_subclass_and_transparent_factory_share_an_import(tmp_path, kind):
    from sabine_codescope._learning_tasks import resolved_hits

    root = tmp_path / "source"
    root.mkdir()
    module = "different" if kind == "other" else "library"
    args = "lib" if kind == "shadow" else "x"
    prefix = "    if x: return None\n" if kind == "conditional" else ""
    (root / "factory.py").write_text(
        f"import {module} as lib\ndef Record({args}):\n{prefix}    return lib.types.Record()\n"
    )
    (root / "adapter.py").write_text("import library.types as types\nclass Record(types.Record): pass")
    (root / "client.py").write_text("from factory import Record")
    (root / "api.py").write_text(
        "from adapter import Record\n" + ("__all__ = ['Record']" if kind == "conflict" else "")
    )
    engine = LearningEngine.open(root, cache_dir=tmp_path / "cache")
    result = engine.file_pages("Record", strategy="callers")
    if kind == "match":
        assert set(result["pages"][0]) == {"factory.py", "client.py"}
        assert len(resolved_hits(engine.project, "Record")) == 2
    else:
        assert result["strategy"] == "stable"


def test_repeated_suffix_can_move_inside_compressed_runs():
    from sabine_codescope._learning_page import _compressed, encoded, paths

    names = [f"record{i}" for i in range(32)]
    page = dict(root="src", suffix=".py", groups=[[8, "", names]], symbol="record", truncated=False)
    initial = _compressed(page, 1600, lambda: None)
    assert initial["suffix"] == ".py"
    budget = len(encoded(initial)) - 1
    packed = _compressed(page, budget, lambda: None)
    assert packed is not None and "suffix" not in packed
    assert len(encoded(packed)) <= budget
    assert list(paths(packed)) == list(paths(initial)) == list(paths(page))
