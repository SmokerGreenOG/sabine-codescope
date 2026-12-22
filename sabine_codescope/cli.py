"""JSON CLI for existing analyzers and opt-in snapshots."""

import argparse
import json
import os
import sys
from pathlib import Path

from . import (
    AgentTask,
    EditRejected,
    analyze,
    build_index,
    compare_revisions,
    compare_snapshots,
    open_index,
    quick_health,
    scan_security,
)
from .context import ScanCancelledError, ScanTimeoutError
from .insights import render


def main(argv=None):
    cli = argparse.ArgumentParser(prog="codescope")
    cli.add_argument(
        "command",
        choices=[
            "analyze",
            "health",
            "security",
            "index",
            "update",
            "symbols",
            "impact",
            "context",
            "dependencies",
            "architecture",
            "graph",
            "fivem",
            "benchmark",
            "learn",
            "regressions",
            "recommend-tests",
            "review-edit",
        ],
    )
    cli.add_argument("root")
    cli.add_argument("--cache-dir")
    cli.add_argument("--format", choices=["json", "markdown", "sarif"], default="json")
    cli.add_argument("--allowed-root")
    cli.add_argument("--max-workers", type=int)
    cli.add_argument("--timeout", type=float)
    cli.add_argument("--changed", action="append", default=[])
    cli.add_argument("--symbol")
    cli.add_argument("--file")
    cli.add_argument("--no-git", action="store_true")
    cli.add_argument("--task")
    cli.add_argument("--level", default="symbols")
    cli.add_argument("--profile", choices=["eco", "balanced", "performance"], default="balanced")
    cli.add_argument("--budget", type=int, default=1000)
    cli.add_argument("--before-cache")
    cli.add_argument("--revisions", nargs=2, metavar=("BEFORE", "AFTER"))
    cli.add_argument("--reverse", action="store_true")
    cli.add_argument("--transitive", action="store_true")
    cli.add_argument("--action", choices=["cycle", "inspect", "rollback", "reset", "export",
                                           "import", "context", "page", "knowledge"], default="cycle")
    cli.add_argument("--strategy", choices=["stable", "direct", "callers", "closure", "balanced", "calls"])
    cli.add_argument("--learning-config", default="{}", help="JSON LearningConfig options")
    args = cli.parse_args(argv)
    cmd = args.command
    if args.strategy and (cmd != "learn" or args.action != "page"):
        cli.error("--strategy requires learn --action page")
    legacy = {"analyze": analyze, "health": quick_health, "security": scan_security}
    try:
        if args.allowed_root and not Path(args.root).resolve().is_relative_to(
            Path(args.allowed_root).resolve()
        ):
            raise ValueError("outside allowed root")
        if args.format != "json" and cmd not in {
            "architecture",
            "impact",
            "graph",
            "fivem",
            "dependencies",
        }:
            raise ValueError("this command supports JSON only")
        if cmd == "learn":
            from .learning import LearningConfig, LearningEngine

            if len(args.learning_config) > 4096:
                raise ValueError("configuration exceeds budget")
            try:
                cfg = LearningConfig(**json.loads(args.learning_config))
            except (TypeError, RecursionError) as exc:
                raise ValueError("invalid learning configuration") from exc
            opts = dict(allowed_root=args.allowed_root, cache_dir=args.cache_dir)
            if args.action == "cycle" and cfg.mode not in ("disabled", "evaluation"):
                engine = LearningEngine.open(args.root, config=cfg, **opts)
            else:
                engine = open_index(args.root, **opts).learning(config=cfg, state_dir=args.cache_dir)
            if args.action == "page" and args.symbol:
                from ._learning_page import encoded

                result = engine.context_page(args.symbol, budget=args.budget, strategy=args.strategy)
                sys.stdout.write(encoded(result))
                return int(result["truncated"])
            if args.action == "context" and args.symbol:
                result = engine.context(args.symbol, level=args.level, budget=args.budget)
            elif args.action == "knowledge" and args.symbol:
                result = engine.knowledge(args.symbol)
            elif args.action == "cycle":
                result = engine.cycle()
            elif args.action == "export":
                result = json.loads(engine.export_state())
            elif args.action in ("inspect", "reset", "import", "rollback"):
                if args.action == "import":
                    engine.import_state(sys.stdin.buffer.read(2_000_001))
                elif args.action == "reset":
                    engine.reset()
                elif args.action == "rollback":
                    engine.rollback()
                result = engine.inspect()
            else:
                raise ValueError("missing symbol")
        elif cmd in legacy:
            result = (
                analyze(args.root, include_git=False)
                if cmd == "analyze" and args.no_git
                else legacy[cmd](args.root)
            )
        elif cmd == "regressions" and args.revisions:
            result = compare_revisions(
                args.root,
                *args.revisions,
                allowed_root=args.allowed_root,
                timeout=60 if args.timeout is None else args.timeout,
            )
        elif cmd in ("index", "update"):
            result = build_index(
                args.root,
                cache_dir=args.cache_dir,
                rebuild=cmd == "index",
                profile=args.profile,
                max_workers=args.max_workers,
                timeout=args.timeout,
                allowed_root=args.allowed_root,
            )
        elif cmd == "review-edit" and args.symbol and args.file:
            if "CODESCOPE_EDIT_ROOT" in os.environ or "CODESCOPE_EDIT_SYMBOL" in os.environ:
                if args.cache_dir or args.symbol != os.environ.get("CODESCOPE_EDIT_SYMBOL"):
                    raise ValueError("conflicting host task")
                task = AgentTask.from_host(args.root)
            else:
                task = open_index(args.root, cache_dir=args.cache_dir).agent_task(args.symbol)
            try:
                result = task.review(args.file, sys.stdin.buffer.read(1_000_001))
            except EditRejected as exc:
                print(render(dict(exc.decision, success=False, status="rejected"), args.format))
                return 1
            result["success"] = True
        else:
            project = open_index(
                args.root, cache_dir=args.cache_dir, allowed_root=args.allowed_root
            )
            if cmd == "symbols" and args.symbol:
                result = project.query_symbols(args.symbol)
            elif cmd in ("impact", "recommend-tests"):
                result = project.analyze_impact(args.symbol, paths=[args.file] if args.file else [])
            elif cmd == "dependencies" and args.file:
                result = project.get_dependencies(
                    args.file, reverse=args.reverse, transitive=args.transitive
                )
            elif cmd == "benchmark" and args.symbol and args.file:
                phases = []
                for mode in ("first", "repeat"):
                    operations = {
                        "symbols": project.query_symbols(args.symbol),
                        "dependencies": project.get_dependencies(args.file),
                        "impact": project.analyze_impact(args.symbol),
                        "context": project.get_relevant_context(
                            args.task or args.symbol, budget=args.budget
                        ),
                    }
                    phases.append(
                        {
                            "mode": mode,
                            "seconds": {k: v["seconds"] for k, v in operations.items()},
                            "truncated": operations["context"]["truncated"],
                        }
                    )
                complete = not any(phase["truncated"] for phase in phases)
                result = {
                    "schema": 1,
                    "status": "ok" if complete else "partial",
                    "complete": complete,
                    "measurements": phases,
                }
            elif cmd == "graph":
                result = project.export_graph()
            elif cmd == "fivem":
                result = project.analyze_fivem()
            elif cmd == "architecture":
                result = project.analyze_architecture()
            elif cmd == "regressions" and args.before_cache:
                result = compare_snapshots(
                    open_index(args.root, cache_dir=args.before_cache), project
                )
            elif cmd == "context" and args.task:
                result = project.get_relevant_context(
                    args.task, budget=args.budget, level=args.level, changed=args.changed
                )
            else:
                raise ValueError("missing command argument")
        print(render(result, args.format))
        return int(
            result.get("status") == "aborted"
            or result.get("success") is False
            or result.get("complete") is False
            or bool(result.get("errors"))
            or bool(result.get("truncated"))
        )
    except (OSError, ValueError, RuntimeError, ScanTimeoutError, ScanCancelledError) as exc:
        message = str(exc) if type(exc) is ValueError else type(exc).__name__
        print(
            json.dumps({"status": "error", "complete": False, "errors": [message]}), file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
