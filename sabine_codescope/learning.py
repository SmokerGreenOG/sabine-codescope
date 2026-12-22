"""Opt-in CPU-only retrieval learning. No model interface, subprocess or source writes."""

import copy
import hashlib
import json
import math
import threading
import time
from collections import Counter
from concurrent.futures import Future
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from types import SimpleNamespace

from . import inventory, _learning_cache
from ._learning_store import ALGORITHM, FAILURES, POLICIES, Store, empty
from ._learning_tasks import (
    Reference, metrics, partition, rank, resolved_hits, score, synthesize, worse,
)
from .context import ScanContext
from .index import GENERATED_DIRS


@dataclass(frozen=True)
class LearningConfig:
    mode: str = "autonomous"
    persist: bool = True
    promote: bool = True
    rollback: bool = True
    background: bool = False
    workers: int = 1
    experiments: int = 4
    min_gain: float = 0.02
    tolerance: float = 0.0
    min_cases: int = 6
    max_cases: int = 64
    memory_mb: int = 64
    cpu_seconds: float = 10.0
    daily_seconds: float = 120.0
    interval_seconds: float = 0.0
    retention: int = 64
    cache_entries: int = 64

    def __post_init__(self):
        if self.mode not in ("autonomous", "hybrid", "evaluation", "disabled"):
            raise ValueError("unknown learning mode")
        for name in ("persist", "promote", "rollback", "background"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(name)
        for name, low, high in [
            ("workers", 1, 8), ("experiments", 1, 4), ("min_cases", 6, 256),
            ("max_cases", self.min_cases, 256), ("memory_mb", 1, 1024),
            ("retention", 1, 256), ("cache_entries", 0, 512),
        ]:
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(name)
        for name, low, high in [
            ("min_gain", 0.001, 1), ("tolerance", 0, 0.1), ("cpu_seconds", 0.001, 3600),
            ("daily_seconds", 0.001, 86400), ("interval_seconds", 0, 31536000),
        ]:
            value = getattr(self, name)
            if type(value) not in (int, float) or not low <= value <= high or not math.isfinite(value):
                raise ValueError(name)


class LearningEngine:
    """Host-owned references only. Synthetic tasks are independent of graph scoring."""

    def __init__(self, project, *, config=None, state_dir=None):
        self.project = project
        self.config = config or LearningConfig()
        if not isinstance(self.config, LearningConfig):
            raise TypeError("expected LearningConfig")
        self.store = Store(project.root, state_dir)
        if project.header.get("project") != self.store.project or project._read_source is None:
            raise ValueError("a local index is required")
        self.session = empty(self.store.project)
        self._lock = threading.RLock()
        self._job_lock = threading.Lock()
        self._job = None
        self._cache = {}
        self._stats = Counter()
        self._clock = 0
        self._facts = {}
        self._settings = asdict(self.config)
        for field in ("mode", "persist", "background", "workers", "interval_seconds", "daily_seconds"):
            self._settings.pop(field)
        self.snapshot = self._fingerprint()
        self._trace = []
        self._policy = "weighted"

    def _fingerprint(self):
        revision = [ALGORITHM, "binding-resolution-6", self.project.header["parser"], self._settings]
        h = hashlib.sha256(json.dumps(revision, sort_keys=True).encode())
        for path, row in sorted(self.project.files.items()):
            h.update(json.dumps([path, row["sha256"]]).encode())
        return h.hexdigest()

    @property
    def _write(self):
        return self.config.mode in ("hybrid", "autonomous")

    @contextmanager
    def _state(self, write=False):
        if write and not self._write:
            raise ValueError("learning is read-only")
        disk = self.config.persist and self.config.mode != "disabled"
        with self._lock, (self.store.guard() if disk and write else nullcontext()):
            state = self.store.load() if disk else copy.deepcopy(self.session)
            if state["snapshot"] != self.snapshot:
                if state["snapshot"]:
                    self._failure(state, "stale_cache")
                state.update(snapshot=self.snapshot, cache_policy="weighted", active={}, previous={}, blocked=[], feedback=[], last=0.0)
            self._policy = state["cache_policy"]
            yield state
            if write:
                state["serial"] += 1
                if disk:
                    self.store.save(state)
                self.session = state

    def _failure(self, state, reason):
        if type(reason) is not str or reason not in FAILURES:
            raise ValueError("unknown failure class")
        state["failures"][reason] = state["failures"].get(reason, 0) + 1

    def _log(self, state, record):
        state["history"].append(dict(record, generation=state["serial"] + 1,
                                     snapshot=self.snapshot, algorithm=ALGORITHM))
        state["history"] = state["history"][-self.config.retention:]

    def _verify(self, context, *, sources=False):
        # Never rely on mtimes for admission, even on a cache hit.
        project = self.project
        limit = self.config.memory_mb * 1024**2
        policy = SimpleNamespace(max_files=len(project.files) + 1, max_file_bytes=limit,
                                 max_total_bytes=limit, generated_dirs=GENERATED_DIRS,
                                 follow_symlinks=False)
        inv = inventory.collect_project_files(project.root, policy, context=context)
        if any(sf.relative not in project.files for sf in inv.included):
            raise ValueError("stale_cache")
        if inv.skipped or inv.errors or inv.truncated:
            raise ValueError("incomplete_index")
        if set(project.files) != {sf.relative for sf in inv.included} or self._fingerprint() != self.snapshot:
            raise ValueError("stale_cache")
        for sf in inv.included:
            context.checkpoint()
            row = project.files[sf.relative]
            try:
                raw = project._read_source(project.root, sf.path, row["size"])
            except (OSError, ValueError) as exc:
                raise ValueError("stale_cache") from exc
            if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                raise ValueError("stale_cache")
            if sources and sf.relative.endswith(".py") and row["method"] == "ast":
                if len(raw) > min(limit // 8, 1_000_000):
                    raise ValueError("incomplete_index")
                yield sf.relative, raw.decode("utf-8-sig")
        if inventory.find_changed_files(inv):
            raise ValueError("stale_cache")

    def _check(self, context):
        for _ in self._verify(context):
            pass

    def _language(self, symbol):
        hits = resolved_hits(self.project, symbol)
        if len(hits) != 1:
            return "unknown"
        return self.project.files[hits[0]["file"]]["language"]

    def _reference(self, case):
        if (not isinstance(case, Reference) or type(case.symbol) is not str
                or not case.symbol or len(case.symbol) > 512 or type(case.expected) is not tuple
                or not 1 <= len(case.expected) <= 64
                or not all(type(p) is str and p in self.project.files for p in case.expected)
                or len(set(case.expected)) != len(case.expected)
                or type(case.budget) is not int or not 2 <= case.budget <= 100000):
            raise ValueError("invalid trusted reference")
        return case

    def _retrieve(self, symbol, policy, budget, level, checkpoint, cache=False):
        if type(budget) is not int or not 2 <= budget <= 100000 or len(symbol) > 8192:
            raise ValueError("invalid learning query")
        if level not in ("summary", "symbols", "dependencies", "excerpts", "full"):
            raise ValueError("invalid level")
        cache = cache and self.config.cache_entries and level not in ("excerpts", "full")
        key = (self.snapshot, policy, symbol, budget, level)
        if cache:
            self._clock += 1
            if key in self._cache:
                entry = self._cache[key]
                self._access(key, entry)
                entry[1] += 1
                entry[2] = self._clock
                self._stats["hits"] += 1
                result = copy.deepcopy(entry[0])
                result["seconds"] = 0.0
                return result
            self._stats["misses"] += 1
        scores = rank(self.project, symbol, policy, checkpoint)
        if scores is None:
            result = self.project.get_relevant_context(symbol, budget=budget, level=level)
        else:
            result = self.project._ranked_context(scores, symbol, budget, level)
        if cache and result["items"] and result["estimated_tokens"] <= 16384:
            size = len(json.dumps(result, separators=(",", ":")))
            cap = self.config.memory_mb * 1024**2 // 8
            if size <= cap:
                while self._cache and (len(self._cache) >= self.config.cache_entries
                                       or self._stats["bytes"] + size > cap):
                    victim = _learning_cache.victim(self._cache, self._clock, self._policy)
                    self._stats["bytes"] -= self._cache.pop(victim)[4]
                    self._stats["evictions"] += 1
                self._cache[key] = [copy.deepcopy(result), 0, self._clock,
                                    max(result["seconds"], 0.000001), size]
                self._stats["bytes"] += size
                self._access(key, self._cache[key])
        return result

    def _access(self, key, entry):
        self._trace.append((hashlib.sha256(repr(key).encode()).digest(), entry[3], entry[4]))
        del self._trace[:-256]

    def context(self, symbol, *, budget=1000, level="symbols"):
        """Query a symbol's impact neighborhood. Free text retains the old fallback."""
        if self.config.mode == "disabled":
            return self.project.get_relevant_context(symbol, budget=budget, level=level)
        ctx = ScanContext("learning-query", deadline=time.monotonic() + self.config.cpu_seconds)
        with self._state() as state:
            self._check(ctx)
            policy = state["active"].get(self._language(symbol), "stable")
            return self._retrieve(symbol, policy, budget, level, ctx.checkpoint, True)

    def context_page(self, symbol, *, budget=1000, strategy=None):
        """Return one compact JSON page. The byte limit covers the entire object."""
        if self.config.mode == "disabled" or (strategy is not None and strategy not in POLICIES):
            raise ValueError("invalid file selection mode")
        if type(symbol) is not str or len(symbol) > 8192 or type(budget) is not int or not 2 <= budget <= 100000:
            raise ValueError("invalid file selection query")
        ctx = ScanContext("learning-page", deadline=time.monotonic() + self.config.cpu_seconds)
        with self._state() as state:
            self._check(ctx)
            policy = strategy or state["active"].get(self._language(symbol), "stable")
            return self._context_page(symbol, budget, policy, ctx.checkpoint)

    def _context_page(self, symbol, budget, policy, checkpoint):
        from ._learning_page import render

        scores = rank(self.project, symbol, policy, checkpoint)
        if scores is None:
            scores, _ = self.project._context_scores(symbol)
        return render(self.project, scores, symbol, budget, checkpoint)

    @staticmethod
    def page_paths(page):
        """Return the exact ordered filenames from a compact context page."""
        from ._learning_page import paths

        return list(paths(page))

    def file_pages(self, symbol, *, budget=1000, strategy=None):
        """Return the complete ranked file list in bounded JSON arrays for one snapshot.

        The budget covers each array, not the combined result. An explicit
        strategy is read-only and never activates a policy.
        """
        if self.config.mode == "disabled" or (strategy is not None and strategy not in POLICIES):
            raise ValueError("invalid file selection mode")
        if type(symbol) is not str or len(symbol) > 8192 or type(budget) is not int or not 2 <= budget <= 100000:
            raise ValueError("invalid file selection query")
        ctx = ScanContext("learning-files", deadline=time.monotonic() + self.config.cpu_seconds)
        with self._state() as state:
            self._check(ctx)
            policy = strategy or state["active"].get(self._language(symbol), "stable")
            return self._file_pages(symbol, budget, policy, ctx.checkpoint)

    def _file_pages(self, symbol, budget, policy, checkpoint):
        scores = rank(self.project, symbol, policy, checkpoint)
        if scores is None:
            policy = "stable"
            scores, _ = self.project._context_scores(symbol)
        pages, sizes, current = [], [], []
        size, total = 2, 0
        for path in sorted(scores, key=lambda p: (-scores[p], p)):
            checkpoint()
            cost = len(json.dumps(path))
            if cost + 2 > budget:
                raise ValueError("file path exceeds page budget")
            if size + cost + bool(current) > budget:
                pages.append(current)
                sizes.append(size)
                total += size
                current, size = [], 2
            size += cost + bool(current)
            if total + size > self.config.memory_mb * 1024**2:
                raise ValueError("file selection exceeds memory budget")
            current.append(path)
        if current:
            pages.append(current)
            sizes.append(size)
        return dict(pages=pages, page_bytes=sizes, total_bytes=sum(sizes),
                    snapshot=self.snapshot, strategy=policy, files=len(scores))

    def plan_return(self, symbol, **options):
        """Use learned caller order only inside the adaptive, digest-checked planner."""
        task = self.project.agent_task(symbol)
        if options.get("mode", "adaptive") != "adaptive" or self.config.mode == "disabled":
            return task.plan_return(**options)
        with self._state() as state:
            policy = state["active"].get(self._language(symbol), "stable")
            if policy == "stable":
                return task.plan_return(**options)
            ctx = ScanContext("learning-plan", deadline=time.monotonic() + self.config.cpu_seconds)
            self._check(ctx)
            scores = rank(self.project, symbol, policy, ctx.checkpoint)
            return task.plan_return(_priority=scores, **options)

    def inspect(self):
        with self._state() as state:
            return dict(state, mode=self.config.mode, cache=dict(self._stats),
                        scope="local indexed retrieval", llm_api_calls=0,
                        policies=list(POLICIES), config=asdict(self.config))

    def export_state(self):
        if not self.config.persist or self.config.mode == "disabled":
            raise ValueError("persistence disabled")
        with self._state() as state:
            return self.store.encode(state)

    def import_state(self, raw):
        if not self.config.persist:
            raise ValueError("persistence disabled")
        restored = self.store.decode(raw)
        if restored["snapshot"] != self.snapshot:
            raise ValueError("incompatible snapshot")
        with self._state(True) as state:
            self._check(ScanContext("learning-import"))
            for k in ("history", "failures", "stats", "cycles", "feedback"):
                state[k] = restored[k]
            # Never reactivate an archived policy without a fresh shadow evaluation.
            state.update(active={}, previous={}, cache_policy="weighted", last=0.0)
            self._log(state, {"action": "import", "requires_revalidation": True})

    def reset(self):
        with self._state(True) as state:
            old = {k: state[k] for k in ("day", "spent", "serial", "snapshot")}
            state.update(empty(self.store.project))
            state.update(old)
            self._cache.clear()
            self._stats.clear()
            self._facts.clear()
            self._trace.clear()

    def _revert(self, state, language, reason):
        current = state["active"].get(language, "stable")
        if current == "stable":
            return
        previous = state["previous"].pop(language, "stable")
        state["active"][language] = previous
        key = [language, current]
        if key not in state["blocked"]:
            state["blocked"].append(key)
        self._log(state, dict(action="rollback", language=language, parent=current,
                              strategy=previous, reason=reason))

    def rollback(self):
        with self._state(True) as state:
            state["cache_policy"] = "weighted"
            for language in list(state["active"]):
                self._revert(state, language, "host")

    def feedback(self, case=None, *, failure=None, external=False):
        """Only explicit host references can verify regressions; no source text is logged."""
        if type(external) is not bool:
            raise ValueError("invalid evidence type")
        if external and (self.config.mode != "hybrid" or case is not None):
            raise ValueError("external observations require hybrid mode and cannot be labels")
        if case is None and not failure:
            raise ValueError("missing observation")
        with self._state(True) as state:
            if failure:
                self._failure(state, failure)
            item = {"external": external, "failure": failure}
            if case is not None:
                self._reference(case)
                ctx = ScanContext("learning-monitor", deadline=time.monotonic() + self.config.cpu_seconds)
                self._check(ctx)
                lang = self._language(case.symbol)
                active = state["active"].get(lang, "stable")
                old = state["previous"].get(lang, "stable")
                a, b = [score(self._retrieve(case.symbol, p, case.budget, "symbols", ctx.checkpoint),
                              case.expected) for p in (old, active)]
                item.update(language=lang, strategy=active, baseline=a, observed=b)
                if b[1] < 1:
                    self._failure(state, "missing_context")
                if b[0] < 1:
                    self._failure(state, "incorrect_context")
                if worse(a, b, self.config.tolerance):
                    self._failure(state, "regression")
                    if self.config.rollback:
                        self._revert(state, lang, "verified_feedback")
            state["feedback"] = (state["feedback"] + [item])[-self.config.retention:]
            return item

    def evaluate(self, cases, strategy, *, context=None):
        """Frozen, evaluation-only comparison on independent host-labelled references."""
        if strategy not in POLICIES or self.config.mode == "disabled":
            raise ValueError("invalid evaluation")
        ctx = context or ScanContext("learning-evaluate")
        start = time.process_time()
        self._check(ctx)
        rows = []
        for i, case in enumerate(cases):
            ctx.checkpoint()
            if i >= self.config.max_cases or time.process_time() - start > self.config.cpu_seconds:
                raise ValueError("evaluation budget exceeded")
            self._reference(case)
            rows.append(score(self._retrieve(case.symbol, strategy, case.budget, "symbols",
                                             ctx.checkpoint), case.expected))
        return dict(strategy=strategy, metrics=metrics(rows), llm_api_calls=0,
                    cpu_seconds=time.process_time() - start)

    def _experiment(self, state, cases, language, checkpoint, report, limit):
        cfg = self.config
        train, dev = partition(cases)
        current = state["active"].get(language, "stable")
        if len(train) < 3 or len(dev) < 2 or len(cases) < cfg.min_cases:
            report.append(dict(action="insufficient_evidence", language=language,
                               training=len(train), validation=len(dev)))
            return

        def measure(policy, group):
            results = []
            for case in group:
                checkpoint()
                results.append(score(self._retrieve(case.symbol, policy, case.budget, "symbols",
                                                    checkpoint), case.expected))
            return results

        def compare(before, after):
            regressions = sum(worse(a, b, cfg.tolerance) for a, b in zip(before, after))
            a, b = metrics(before), metrics(after)
            gain = b["f1"] - a["f1"]
            saving = 1 - b["bytes"] / a["bytes"]
            passes = not regressions and (gain >= cfg.min_gain or (gain >= 0 and saving >= cfg.min_gain))
            return dict(before=a, after=b, gain=gain, saving=saving,
                        regressions=regressions, accepted=passes)

        baseline = measure(current, train)
        control = measure(current, dev)
        if current != "stable":
            parent = state["previous"].get(language, "stable")
            if compare(measure(parent, dev), control)["regressions"]:
                self._failure(state, "regression")
                if cfg.rollback:
                    self._revert(state, language, "shadow_regression")
                report.append(dict(action="regression", language=language))
                return
        if any(r[1] < 1 for r in baseline):
            self._failure(state, "missing_context")
        if any(r[0] < 1 for r in baseline):
            self._failure(state, "incorrect_context")
        # Prefer untried candidates; empirical wins order subsequent bounded searches.
        def priority(policy):
            observations = [x["training"]["gain"] for x in state["history"]
                            if x.get("strategy") == policy and x.get("language") == language
                            and x.get("snapshot") == self.snapshot and "training" in x]
            return (bool(observations), -sum(observations) / max(1, len(observations)),
                    len(observations), POLICIES.index(policy))

        candidates = [p for p in POLICIES if p != current and [language, p] not in state["blocked"]]
        choices = []
        for policy in sorted(candidates, key=priority)[:limit - sum("strategy" in x for x in report)]:
            outcome = compare(baseline, measure(policy, train))
            row = dict(language=language, strategy=policy, parent=current, training=outcome,
                       action="rejected", confidence="training_only")
            report.append(row)
            if outcome["accepted"]:
                choices.append((outcome["gain"], outcome["saving"], -POLICIES.index(policy), row))
        if not choices:
            return
        selected = max(choices)[-1]
        policy = selected["strategy"]
        check = compare(control, measure(policy, dev))
        selected.update(validation=check, confidence="local_validation")
        if not check["accepted"]:
            if check["regressions"]:
                self._failure(state, "regression")
            return
        selected["action"] = "shadow"
        if cfg.promote and self._write:
            state["previous"][language] = current
            state["active"][language] = policy
            selected["action"] = "promoted"

    def cycle(self, cases=None, *, context=None):
        """Run a bounded shadow experiment; never consumes external feedback as truth."""
        if self.config.mode == "disabled":
            return dict(mode="disabled", experiments=[], llm_api_calls=0)
        ctx = context or ScanContext("learning-cycle")
        cfg = self.config
        with self._state(self._write) as state:
            now = time.time()
            day = int(now // 86400)
            if day > state["day"]:
                state.update(day=day, spent=0.0)
            available = min(cfg.cpu_seconds, cfg.daily_seconds - state["spent"])
            if available <= 0 or now - state["last"] < cfg.interval_seconds:
                return dict(mode=cfg.mode, status="deferred", llm_api_calls=0, experiments=[])
            start = time.process_time()
            wall = time.monotonic()
            report = []
            original = copy.deepcopy(state)

            def checkpoint():
                ctx.checkpoint()
                if time.process_time() - start >= available or time.monotonic() - wall > 4 * cfg.cpu_seconds:
                    raise TimeoutError("learning budget exhausted")

            try:
                checkpoint()
                if cases is None:
                    source = "synthetic"
                    if self.snapshot in self._facts:
                        self._check(ctx)
                        references = self._facts[self.snapshot]
                        self._stats["synthetic_hits"] += 1
                    else:
                        references = synthesize(self._verify(ctx, sources=True), checkpoint)
                        self._facts[self.snapshot] = references[:cfg.max_cases]
                        self._stats["synthetic_misses"] += 1
                    references = references[:cfg.max_cases]
                else:
                    source = "host"
                    self._check(ctx)
                    references = []
                    for case in cases:
                        checkpoint()
                        if len(references) >= cfg.max_cases:
                            raise ValueError("too many references")
                        references.append(self._reference(case))
                unique = {r.symbol for r in references}
                if len(unique) != len(references):
                    raise ValueError("duplicate training task")
                languages = {self._language(r.symbol) for r in references}
                if not languages:
                    report.append(dict(action="insufficient_evidence"))
                # The experiment limit applies to the whole cycle, across languages.
                trial_slot = len(self._trace) >= 24 and (cfg.experiments > 1 or state["cycles"] % 2)
                limit = cfg.experiments - int(bool(trial_slot))
                for lang in sorted(languages):
                    checkpoint()
                    group = [r for r in references if self._language(r.symbol) == lang]
                    if lang == "unknown":
                        self._failure(state, "unsupported")
                        continue
                    if sum("strategy" in x for x in report) >= limit:
                        break
                    self._experiment(state, group, lang, checkpoint, report, limit)
                if trial_slot:
                    trial = _learning_cache.experiment(self._trace, cfg.cache_entries,
                                                       cfg.memory_mb * 1024**2 // 8, state["cache_policy"])
                    if trial:
                        self._trace.clear()
                        if trial["action"] == "shadow" and self._write:
                            if (cfg.rollback if trial["strategy"] == "weighted" else cfg.promote):
                                state["cache_policy"] = trial["strategy"]
                                trial["action"] = "promoted" if trial["strategy"] == "lru" else "rollback"
                        report.append(trial)
                self._check(ctx)
                checkpoint()
            except (TimeoutError, ValueError, SyntaxError, RecursionError) as exc:
                state.update(original)
                reason = str(exc) if str(exc) in FAILURES else "validation_limit"
                self._failure(state, reason)
                report = [dict(action="aborted", failure=reason)]
                references = []
                source = "synthetic" if cases is None else "host"
                if isinstance(exc, ValueError) and str(exc) not in FAILURES:
                    raise
            spent = time.process_time() - start
            state.update(last=float(now), spent=float(state["spent"] + spent), cycles=state["cycles"] + 1)
            for record in report:
                self._log(state, dict(record, source=source, cycle_cpu=spent))
            stats = dict(cpu_seconds=spent, wall_seconds=time.monotonic() - wall,
                         cases=len(references), indexed_files=len(self.project.files),
                         source_bytes=sum(r["size"] for r in self.project.files.values()),
                         cache=dict(self._stats), source=source,
                         experiments=sum("strategy" in x for x in report),
                         memory_budget_bytes=cfg.memory_mb * 1024**2)
            state["stats"] = stats
            return dict(mode=cfg.mode, status=report[0]["action"] if report and
                        report[0]["action"] == "aborted" else "ok", experiments=report,
                        active=dict(state["active"]), stats=stats, llm_api_calls=0)

    def start(self, *, cycles=1):
        """Single-flight background cycle. Cancel via cancel(), join via Future.result()."""
        if type(cycles) is not int or not 1 <= cycles <= 64:
            raise ValueError("invalid cycle count")
        if cycles > 1 and self.config.interval_seconds < 1:
            raise ValueError("background interval must be at least one second")
        if not self.config.background or self.config.mode == "disabled":
            raise ValueError("background learning disabled")
        with self._job_lock:
            if self._job and not self._job[0].done():
                raise RuntimeError("learning already running")
            ctx = ScanContext("learning-worker")
            future = Future()
            self._job = future, ctx

            def work():
                if not future.set_running_or_notify_cancel():
                    return
                try:
                    for index in range(cycles):
                        if index:
                            ctx.cancel_event.wait(self.config.interval_seconds)
                        ctx.checkpoint()
                        result = self.cycle(context=ctx)
                        if result.get("status") != "ok":
                            break
                    future.set_result(result)
                except BaseException as exc:
                    future.set_exception(exc)

            threading.Thread(target=work, name="codescope-learning", daemon=True).start()
            return future

    def cancel(self):
        with self._job_lock:
            if self._job:
                self._job[1].cancel()

    @classmethod
    def open(cls, root, *, config=None, cache_dir=None, state_dir=None, allowed_root=None):
        """Refresh only changed index facts and open a verified local session."""
        from .index import open_index, update_index

        cfg = config or LearningConfig()
        opts = dict(cache_dir=cache_dir, allowed_root=allowed_root)
        result = update_index(root, max_workers=cfg.workers, timeout=cfg.cpu_seconds,
                              max_total_bytes=cfg.memory_mb * 1024**2, **opts)
        if not result["complete"]:
            raise ValueError("incomplete_index")
        engine = cls(open_index(root, **opts), config=cfg, state_dir=state_dir or cache_dir)
        engine._stats.update(index_reused=result["reused"], index_refreshed=result["refreshed"])
        return engine

    def batch(self, symbols, *, budget=1000, level="symbols"):
        """Amortize verified inventory reads over a bounded group of queries."""
        if not isinstance(symbols, (list, tuple)) or len(symbols) > self.config.max_cases:
            raise ValueError("batch exceeds budget")
        ctx = ScanContext("learning-batch", deadline=time.monotonic() + self.config.cpu_seconds)
        with self._state() as state:
            self._check(ctx)
            results = []
            size = 0
            for symbol in symbols:
                ctx.checkpoint()
                policy = state["active"].get(self._language(symbol), "stable")
                result = self._retrieve(symbol, policy, budget, level, ctx.checkpoint,
                                        self.config.mode != "disabled")
                size += result["estimated_tokens"]
                if size > self.config.memory_mb * 1024**2 // 4:
                    raise ValueError("batch exceeds memory budget")
                results.append(result)
            self._check(ctx)
            return results

    def knowledge(self, symbol):
        """Project the existing signed facts, never upgrade inferred edges to proof."""
        ctx = ScanContext("learning-knowledge", deadline=time.monotonic() + self.config.cpu_seconds)
        self._check(ctx)
        project = self.project
        definitions = project.query_symbols(symbol)["items"]
        evidence = []
        for row in definitions[:32]:
            path = row["file"]
            facts = project.files[path]
            evidence.append(dict(file=path, digest=facts["sha256"], method=facts["method"],
                                 confidence=facts["confidence"], symbol=row,
                                 exports=facts["exports"][:64], signals=facts["signals"][:64],
                                 dependencies=project.graph[0].get(path, [])[:64],
                                 dependents=project.graph[1].get(path, [])[:64]))
        return copy.deepcopy(dict(snapshot=self.snapshot, definitions=evidence,
                                  impact=project.analyze_impact(symbol),
                                  scope="indexed observations; edges sampled up to 64 per direction",
                                  verified_runtime=False))
