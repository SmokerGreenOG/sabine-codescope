"""
Sabine CodeScope v2.3 — Codebase Intelligence Engine
======================================================
Pure-Python multi-dimensional project analysis.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
import os
import time
import signal
from pathlib import Path
from datetime import datetime
from collections import Counter
from importlib.metadata import PackageNotFoundError, version as _v

try:
    __version__ = _v("sabine-codescope")
except PackageNotFoundError:
    __version__ = "2.3.0.post21"  # P0.14: matches pyproject.toml

from . import dead_code
from . import deps
from . import git_churn
from . import security
from . import complexity
from . import health
from . import report as report_gen
from .inventory import collect_project_files, FileInventory, find_changed_files
from .context import (
    ScanContext, ScanCancelledError, ScanTimeoutError,
    ModuleExecution, run_module,
    register_request, unregister_request,
)
from .suppression import load_suppressions, filter_suppressed
from .baseline import load_baseline, save_baseline, compute_delta
from .content_cache import DEFAULT_CONTENT_CACHE_BYTES, FileContentCache
from .security_cache import SecurityScanCache


# ── Scan policy (dataclass-free, zero-dependency) ──────────────────

class ScanPolicy:
    """Central configuration for scan behavior and limits.

    All limits are soft defaults; they can be tightened per invocation.
    """

    def __init__(self, **kwargs):
        self._raw_kwargs = dict(kwargs)  # P0 R6: store for unknown-key validation
        self.max_files = kwargs.get("max_files", 100_000)
        self.max_total_bytes = kwargs.get("max_total_bytes", 5_000_000_000)
        self.max_file_bytes = kwargs.get("max_file_bytes", 1_000_000)
        self.timeout_seconds = kwargs.get("timeout_seconds", 300)
        self.follow_symlinks = kwargs.get("follow_symlinks", False)
        self.security_cache = kwargs.get("security_cache", False)
        self.cache_dir = kwargs.get("cache_dir", None)
        self.security_workers = kwargs.get("security_workers", 0)
        self.content_cache_bytes = kwargs.get(
            "content_cache_bytes", DEFAULT_CONTENT_CACHE_BYTES
        )

    def validate(self) -> list[str]:
        """P0.5 R4: Validate all policy values. Returns list of error messages.

        Empty list means the policy is valid.
        """
        errors = []
        # P0 R6: Check for unknown keys
        known = {"max_files", "max_total_bytes", "max_file_bytes",
                 "timeout_seconds", "follow_symlinks",
                 "security_cache", "cache_dir", "security_workers",
                 "content_cache_bytes"}
        # Use internal attribute to detect unknown kwargs
        for key in getattr(self, '_raw_kwargs', {}):
            if key not in known:
                errors.append(f"Unknown policy key: '{key}'")

        for name, val, min_v, max_v in [
            ("max_files", self.max_files, 1, 1_000_000),
            ("max_file_bytes", self.max_file_bytes, 1, 100_000_000),
            ("max_total_bytes", self.max_total_bytes, 1, 50_000_000_000),
        ]:
            if not isinstance(val, int) or isinstance(val, bool):
                errors.append(f"{name} must be an integer, got {type(val).__name__}: {val}")
            elif val < min_v:
                errors.append(f"{name} must be >= {min_v}, got {val}")
            elif val > max_v:
                errors.append(f"{name} must be <= {max_v}, got {val}")

        ts = self.timeout_seconds
        if not isinstance(ts, (int, float)) or isinstance(ts, bool):
            errors.append(f"timeout_seconds must be numeric, got {type(ts).__name__}: {ts}")
        elif ts < 0:
            errors.append(f"timeout_seconds must be >= 0, got {ts}")
        elif ts > 3600:
            errors.append(f"timeout_seconds must be <= 3600, got {ts}")

        if not isinstance(self.follow_symlinks, bool):
            errors.append(f"follow_symlinks must be a boolean, got {type(self.follow_symlinks).__name__}: {self.follow_symlinks}")

        if not isinstance(self.security_cache, bool):
            errors.append(f"security_cache must be a boolean, got {type(self.security_cache).__name__}: {self.security_cache}")

        if self.cache_dir is not None:
            if not isinstance(self.cache_dir, (str, os.PathLike)):
                errors.append(f"cache_dir must be a path string or None, got {type(self.cache_dir).__name__}: {self.cache_dir}")
            elif not str(self.cache_dir).strip():
                errors.append("cache_dir must not be empty")

        sw = self.security_workers
        if not isinstance(sw, int) or isinstance(sw, bool):
            errors.append(f"security_workers must be an integer, got {type(sw).__name__}: {sw}")
        elif sw < 0:
            errors.append(f"security_workers must be >= 0, got {sw}")
        elif sw > 32:
            errors.append(f"security_workers must be <= 32, got {sw}")

        ccb = self.content_cache_bytes
        if not isinstance(ccb, int) or isinstance(ccb, bool):
            errors.append(f"content_cache_bytes must be an integer, got {type(ccb).__name__}: {ccb}")
        elif ccb < 0:
            errors.append(f"content_cache_bytes must be >= 0, got {ccb}")
        elif ccb > 1_000_000_000:
            errors.append(f"content_cache_bytes must be <= 1000000000, got {ccb}")

        return errors

    def should_skip_symlink(self, path: Path) -> bool:
        if self.follow_symlinks:
            return False
        try:
            return path.is_symlink()
        except OSError:
            return True

    def should_skip_file(self, path: Path) -> tuple[bool, str]:
        """Check if a file exceeds limits. Returns (skip, reason)."""
        if not self.max_file_bytes:
            return False, ""
        try:
            if path.stat().st_size > self.max_file_bytes:
                return True, "file exceeds max_file_bytes"
        except OSError:
            return True, "file not accessible"
        return False, ""


_SKIP_DIRS = {'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv',
              '.venv', 'target', '.gradle', '.idea', 'vendor', 'bower_components',
              '.tox', '.eggs', 'site-packages', '.pytest_cache', '.mypy_cache'}


def _should_skip_dir(part: str) -> bool:
    return part in _SKIP_DIRS or part.startswith('.')


# ── Public API ─────────────────────────────────────────────────────

def analyze(project_path: str, include_git: bool = True, include_security: bool = True,
            policy: ScanPolicy | None = None, include_reports: bool = True,
            request_id: str | None = None) -> dict:
    """Full project analysis — all dimensions.

    Args:
        project_path: Path to the project root.
        include_git: Whether to run git churn analysis.
        include_security: Whether to run security scan.
        policy: ScanPolicy with limits. Uses defaults if None.
        include_reports: Generate JSON/Markdown/Terminal reports (set False for fast scans).
        request_id: Optional caller-provided request ID for cancellation (P0.9).

    Returns:
        Complete analysis dict with health_score, files, languages, security,
        dead_code, complexity, git, dependencies_graph, scan metadata, and reports.
    """
    t0 = time.monotonic()
    policy = policy or ScanPolicy()
    policy_errors = policy.validate()
    if policy_errors:
        return {
            "success": False, "error_code": "INVALID_POLICY",
            "error": "Invalid scan policy",
            "policy_errors": policy_errors,
        }
    root = Path(project_path).resolve()
    if not root.exists():
        return {"success": False, "error": f"Path not found: {project_path}"}
    if not root.is_dir():
        return {
            "success": False, "error_code": "NOT_A_DIRECTORY",
            "error": f"Project path must be a directory, not a file: {project_path}",
        }

    # ── P0.9: Use caller request_id or generate internal one ───────
    req_id = request_id or f"codescope-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"
    deadline = time.monotonic() + policy.timeout_seconds if policy.timeout_seconds > 0 else None
    scan_ctx = ScanContext(request_id=req_id, deadline=deadline)
    # P0.12: Reject duplicate request IDs — a collision would corrupt
    # the registry and allow one scan to unregister another's context.
    if not register_request(req_id, scan_ctx):
        return {
            "success": False,
            "status": "failed",
            "error_code": "DUPLICATE_REQUEST_ID",
            "error": f"Request already active: {req_id}",
        }

    result = {
        "success": True,
        "project": str(root),
        "analyzed_at": datetime.now().isoformat(),
        "scan_policy": {
            "max_files": policy.max_files,
            "max_total_bytes": policy.max_total_bytes,
            "max_file_bytes": policy.max_file_bytes,
            "timeout_seconds": policy.timeout_seconds,
            "follow_symlinks": policy.follow_symlinks,
            "security_cache": policy.security_cache,
            "security_workers": policy.security_workers,
            "content_cache_bytes": policy.content_cache_bytes,
        },
    }

    warnings: list = []
    errors: list = []
    skipped: list = []       # P0.9: intentionally excluded, not errors
    files_scanned = 0
    files_skipped: list = []
    files_skipped_count = 0
    total_bytes = 0
    scanner_versions = {"codescope": __version__}
    module_results: dict[str, ModuleExecution] = {}
    cancelled = False
    timed_out = False
    analysis_complete = True
    inventory: FileInventory | None = None
    changed_files: list[dict] = []

    # ── P0.9: Outer try/finally — ALWAYS unregister ────────────────
    try:
        # ── Phase 1: Collect file inventory ────────────────────────
        try:
            inventory = collect_project_files(root, policy, include_hidden=True, context=scan_ctx)
        except ScanTimeoutError:
            timed_out = True
            analysis_complete = False
            inventory = FileInventory(root=root, included=[], skipped=[],
                                      total_discovered=0, total_bytes=0,
                                      languages={}, truncated=True, errors=[])
        except ScanCancelledError as e:
            cancelled = True
            analysis_complete = False
            errors.append(str(e))
            inventory = FileInventory(root=root, included=[], skipped=[],
                                      total_discovered=0, total_bytes=0,
                                      languages={}, truncated=True, errors=[])

        # Record skipped files from inventory
        for sf_skipped in inventory.skipped:
            files_skipped.append({"file": sf_skipped.relative, "reason": sf_skipped.reason})
        files_skipped_count = len(inventory.skipped)
        total_bytes = inventory.total_bytes
        errors.extend(inventory.errors)

        # P0.14: Permission-denied subdirectories → inventory is incomplete.
        # A scan that could not read part of the project must not report
        # complete/success or a clean security score.
        permission_skipped = any(
            s.reason == "permission_denied" for s in inventory.skipped
        )
        if permission_skipped and not analysis_complete:
            # Already marked incomplete by root-level error; just add detail
            pass
        elif permission_skipped:
            analysis_complete = False
            errors.append(
                "Inventory is incomplete: permission denied on one or "
                "more subdirectories — some files could not be scanned"
            )

        # Pre-initialize ALL result sections
        _RESULT_DEFAULTS = {
            "security": {"total": 0, "risk": "UNKNOWN", "secrets": [],
                         "unsafe_patterns": [], "warnings": []},
            "dead_code": {"total": 0, "functions": [], "classes": [], "imports": [],
                          "warnings": []},
            "complexity": {"files_analyzed": 0, "total_loc": 0, "complex_files": [],
                           "complex_callables": [], "warnings": []},
            "dependencies_graph": {"nodes": 0, "edges": 0, "circular": [],
                                   "orphans": [], "most_depended": [], "warnings": []},
            "git": {"error": "not_run"},
        }
        for key, default in _RESULT_DEFAULTS.items():
            result[key] = dict(default)

        # ── Phase 2: Run analyzer modules ──────────────────────────
        content_cache = FileContentCache(max_bytes=policy.content_cache_bytes)
        scan_cache = None
        if include_security and policy.security_cache:
            try:
                scan_cache = SecurityScanCache(
                    root, security.rules_fingerprint(), cache_dir=policy.cache_dir,
                )
            except Exception as e:  # optional cache must never block a scan
                warnings.append({
                    "file": str(policy.cache_dir or ""), "module": "security_cache",
                    "error": f"Security cache unavailable: {e}",
                })
        try:
            result["languages"] = dict(inventory.languages)
            result["files"] = _count_files_from_inventory(inventory)
            file_list = inventory.included

            # Security
            if include_security and not scan_ctx.is_cancelled:
                mr = run_module("security", security.scan, str(root),
                               files=file_list, context=scan_ctx,
                               content_cache=content_cache,
                               security_cache=scan_cache,
                               workers=policy.security_workers)
                module_results["security"] = mr
                if mr.status == "success" and mr.result:
                    result["security"] = mr.result
                    warnings.extend(mr.result.pop("warnings", []))
                else:
                    result["security"]["error"] = mr.error_message
            else:
                result["security"]["status"] = "not_run"
                module_results["security"] = ModuleExecution.skipped("security",
                    "cancelled" if scan_ctx.is_cancelled else "excluded by config")

            # Dead code
            if not scan_ctx.is_cancelled:
                mr = run_module("dead_code", dead_code.find_unused, str(root),
                               files=file_list, context=scan_ctx,
                               content_cache=content_cache)
                module_results["dead_code"] = mr
                if mr.status == "success" and mr.result:
                    result["dead_code"] = mr.result
                    warnings.extend(mr.result.pop("warnings", []))
                else:
                    result["dead_code"]["error"] = mr.error_message or "failure"

            # Complexity
            if not scan_ctx.is_cancelled:
                mr = run_module("complexity", complexity.analyze, str(root),
                               files=file_list, context=scan_ctx,
                               max_file_bytes=policy.max_file_bytes,
                               content_cache=content_cache)
                module_results["complexity"] = mr
                if mr.status == "success" and mr.result:
                    result["complexity"] = mr.result
                    warnings.extend(mr.result.pop("warnings", []))
                    files_scanned = mr.result.get("files_analyzed", 0)
                else:
                    result["complexity"]["error"] = mr.error_message or "failure"

            # Dependencies
            if not scan_ctx.is_cancelled:
                mr = run_module("deps", deps.build_graph, str(root),
                               files=file_list, context=scan_ctx,
                               content_cache=content_cache)
                module_results["deps"] = mr
                if mr.status == "success" and mr.result:
                    result["dependencies_graph"] = mr.result
                    warnings.extend(mr.result.pop("warnings", []))
                else:
                    result["dependencies_graph"]["error"] = mr.error_message or "failure"

            # Git
            if not scan_ctx.is_cancelled and include_git:
                mr = run_module("git", git_churn.analyze, str(root),
                               context=scan_ctx)
                module_results["git"] = mr
                if mr.status == "success" and mr.result:
                    result["git"] = mr.result
                    git_warnings = mr.result.pop("warnings", [])
                    if isinstance(git_warnings, list):
                        warnings.extend(git_warnings)
                else:
                    result["git"]["error"] = mr.error_message or "git analysis failed"
            else:
                module_results["git"] = ModuleExecution.skipped("git",
                    "cancelled" if scan_ctx.is_cancelled else "excluded by config")

        except ScanCancelledError as e:
            cancelled = True
            analysis_complete = False
            errors.append(str(e))
            result["cancelled"] = True
            result["cancel_reason"] = str(e)
        except ScanTimeoutError as e:
            timed_out = True
            analysis_complete = False
            errors.append(str(e))
            result["timed_out"] = True
            result["timeout_reason"] = str(e)

        # Inventory truncation check
        if inventory.truncated:
            analysis_complete = False
            # P0.15: Distinguish permission truncation from policy truncation
            has_perm_error = any(
                "permission" in e.lower() for e in inventory.errors
            )
            reason = (
                "Inventory is incomplete due to permission errors"
                if has_perm_error else
                "Inventory was truncated by scan policy limits"
            )
            errors.append(reason)

        # P0.15: Read-failure check — modules that couldn't read source
        # files log warnings. If ANY file was unreadable, the scan is
        # incomplete and security risk must be UNKNOWN.
        read_failure_count = sum(
            1 for w in warnings
            if "cannot read file" in str(w.get("error", "")).lower()
        )
        if read_failure_count > 0:
            analysis_complete = False
            errors.append(
                f"Scan is incomplete: {read_failure_count} file(s) "
                f"could not be read (permission denied or I/O error)"
            )
            # Mark security risk as UNKNOWN when files couldn't be read
            if result.get("security", {}).get("files_processed", 0) == 0:
                result.setdefault("security", {})["risk"] = "UNKNOWN"

        # P0.16: Detect files modified, removed or replaced between inventory
        # and the end of the analysis. Metadata-based and cheap; changed files
        # make the scan partial instead of returning a trustworthy clean result.
        if inventory is not None and not cancelled and not timed_out:
            try:
                changed_files = find_changed_files(inventory)
            except Exception as exc:  # defensive: stability check is best-effort
                warnings.append({
                    "file": str(root), "module": "inventory",
                    "error": f"File stability check failed: {type(exc).__name__}: {exc}",
                })
            if changed_files:
                analysis_complete = False
                for item in changed_files[:20]:
                    warnings.append({
                        "file": item["file"],
                        "module": "inventory",
                        "error": f"File changed during scan: {item['reason']}",
                    })
                errors.append(
                    f"Scan is incomplete: {len(changed_files)} file(s) changed "
                    "during the scan; results may be inconsistent"
                )
                sec = result.setdefault("security", {})
                if sec.get("status") != "not_run":
                    sec["risk"] = "UNKNOWN"

        # ── P0.9: Build module stats + separate skipped from errors ──
        module_stats = {}
        for name, mr in module_results.items():
            module_stats[name] = {
                "status": mr.status,
                "duration_ms": mr.duration_ms,
                "files_processed": mr.files_processed,
                "bytes_processed": mr.bytes_processed,
                "error": mr.error_message if mr.status != "success" else None,
            }
            if mr.status == "failure":
                errors.append(f"Module '{name}' failed: {mr.error_message or 'unknown error'}")
                analysis_complete = False  # P0.9: module failure → partial
            elif mr.status == "skipped":
                # P0.9: intentionally skipped → skipped list, NOT errors
                skipped.append(f"Module '{name}' skipped: {mr.error_message or 'config'}")

        # ── Phase 3: Post-processing (with checkpoints!) ────────────
        # P0.9: Every post-processing step is checkpointed for deadline/cancel

        # Suppressions (permission-safe)
        scan_ctx.checkpoint()
        try:
            suppressions = load_suppressions(str(root))
        except (PermissionError, OSError) as e:
            suppressions = {}
            errors.append(f"Cannot load suppressions: {e}")

        # Filter security
        _apply_suppression_filters(result, suppressions)
        if changed_files:
            sec_result = result.setdefault("security", {})
            if sec_result.get("status") != "not_run":
                sec_result["risk"] = "UNKNOWN"

        # Health score
        scan_ctx.checkpoint()
        result["health_score"] = health.calculate(
            str(root), result["files"], result["security"],
            result["dead_code"], result["complexity"],
            result["dependencies_graph"], result["git"],
            analysis_complete=analysis_complete,
            timed_out=timed_out,
            module_stats=module_stats,
        )

        # Build scan_metadata
        scan_ctx.checkpoint()
        # P0.14: Deduplicate errors before finalizing metadata.
        # Cancellation/timeout can add the same error via analyzer
        # exception AND post-processing checkpoint.
        errors = list(dict.fromkeys(errors))
        result["scan_metadata"] = {
            "analysis_complete": analysis_complete,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "complexity_files_analyzed": files_scanned,  # P0.9: renamed for clarity
            "files_total": len(inventory.included),
            "files_skipped": files_skipped_count,
            "files_skipped_detail": files_skipped[:20],
            "total_bytes": total_bytes,
            "inventory_truncated": inventory.truncated,
            "module_stats": module_stats,
            "warnings": warnings[:50],
            "errors": errors,
            "files_changed_during_scan": len(changed_files),
            "files_changed_detail": changed_files[:20],
            "skipped": skipped,  # P0.9: new field for intentional exclusions
            "duration_ms": round((time.monotonic() - t0) * 1000),
            "scanner_versions": scanner_versions,
            "content_cache": content_cache.stats(),
            "request_id": req_id,  # P0.9: expose for caller cancellation
        }

        # Baseline / delta (permission-safe)
        scan_ctx.checkpoint()
        if analysis_complete:
            try:
                baseline = load_baseline(str(root))
            except (PermissionError, OSError) as e:
                baseline = None
                errors.append(f"Cannot load baseline: {e}")
            delta = compute_delta(result, baseline)
        else:
            delta = {
                "status": "not_computed",
                "reason": (
                    "analysis_incomplete" if inventory.truncated else
                    "timed_out" if timed_out else
                    "cancelled" if cancelled else
                    "module_failure" if any(
                        mr.status == "failure" for mr in module_results.values()
                    ) else "unknown"
                ),
                "new_count": 0, "resolved_count": 0, "unchanged_count": 0,
                "new": [], "resolved": [], "unchanged": [],
            }
        result["delta"] = delta

        # Execution status — success only when complete
        scan_ctx.checkpoint()
        if cancelled:
            result["status"] = "cancelled"
            result["success"] = False
        elif timed_out:
            result["status"] = "timed_out"
            result["success"] = False
        elif not analysis_complete:
            result["status"] = "partial"
            result["success"] = False
        else:
            result["status"] = "complete"
            result["success"] = True

        # Reports (optional) — P0.11: per-renderer checkpoints enforce
        # deadline/cancellation inside AND after the report phase.
        # Post-SARIF checkpoint is critical: if the last renderer exceeded
        # the deadline, we must catch it before marking status=complete.
        if include_reports:
            scan_ctx.checkpoint()
            result["report_json"] = report_gen.to_json(result)
            scan_ctx.checkpoint()
            result["report_markdown"] = report_gen.to_markdown(result)
            scan_ctx.checkpoint()
            result["report_terminal"] = report_gen.to_terminal(result)
            scan_ctx.checkpoint()
            result["report_sarif"] = report_gen.to_sarif(result)
            scan_ctx.checkpoint()  # P0.11: catch deadline/cancel AFTER final renderer

        # Final duration
        result["scan_metadata"]["duration_ms"] = round((time.monotonic() - t0) * 1000)

    except ScanCancelledError as e:
        cancelled = True
        analysis_complete = False
        result["status"] = "cancelled"
        result["success"] = False
        result["cancelled"] = True
        result["cancel_reason"] = str(e)
        errors.append(str(e))
        result["health_score"] = {"score": None, "grade": "PROVISIONAL"}
        # P0.12: sync scan_metadata after late cancellation
        sm = result.get("scan_metadata", {})
        sm["analysis_complete"] = False
        sm["cancelled"] = True
        sm["errors"] = errors
        sm["duration_ms"] = round((time.monotonic() - t0) * 1000)
        result["scan_metadata"] = sm
        # P0.12: regenerate reports so they reflect the cancelled state,
        # not the stale "complete" state from before the exception.
        _regenerate_reports(result, include_reports)
    except ScanTimeoutError as e:
        timed_out = True
        analysis_complete = False
        result["status"] = "timed_out"
        result["success"] = False
        result["timed_out"] = True
        result["timeout_reason"] = str(e)
        errors.append(str(e))
        result["health_score"] = {"score": None, "grade": "PROVISIONAL"}
        sm = result.get("scan_metadata", {})
        sm["analysis_complete"] = False
        sm["timed_out"] = True
        sm["errors"] = errors
        sm["duration_ms"] = round((time.monotonic() - t0) * 1000)
        result["scan_metadata"] = sm
        _regenerate_reports(result, include_reports)
    except Exception as exc:
        analysis_complete = False
        result["status"] = "failed"
        result["success"] = False
        result["error_code"] = "INTERNAL_ERROR"
        result["error"] = f"Unexpected error during analysis: {type(exc).__name__}: {exc}"
        errors.append(f"Internal error: {type(exc).__name__}: {exc}")
        sm = result.get("scan_metadata", {})
        sm["analysis_complete"] = False
        sm["errors"] = errors
        sm["duration_ms"] = round((time.monotonic() - t0) * 1000)
        result["scan_metadata"] = sm
        result["health_score"] = {"score": None, "grade": "PROVISIONAL"}
        _regenerate_reports(result, include_reports)
    finally:
        # P0.9: ALWAYS unregister — no request leaks
        result["scan_metadata"] = result.get("scan_metadata", {
            "analysis_complete": analysis_complete,
            "errors": errors,
            "skipped": skipped,
            "duration_ms": round((time.monotonic() - t0) * 1000),
            "request_id": req_id,
        })
        unregister_request(req_id, scan_ctx)

    return result


def _regenerate_reports(result: dict, include_reports: bool) -> None:
    """P0.15: Generate a minimal failure report after a late exception.

    Must NOT call any normal renderer. Build a hardcoded JSON envelope
    with status-specific error codes matching the plugin ToolResult.
    """
    if not include_reports:
        return

    for key in ("report_json", "report_markdown", "report_terminal", "report_sarif"):
        result.pop(key, None)

    # P0.15: Status-specific error codes consistent with plugin
    status = result.get("status", "failed")
    error_code = {
        "timed_out": "ANALYSIS_TIMED_OUT",
        "cancelled": "ANALYSIS_CANCELLED",
        "partial": "ANALYSIS_PARTIAL",
    }.get(status, result.get("error_code", "EXECUTION_ERROR"))

    import json as _json
    try:
        result["report_json"] = _json.dumps({
            "status": status,
            "success": False,
            "error_code": error_code,
            "error": result.get("error", result.get("cancel_reason",
                       result.get("timeout_reason", "Scan failed"))),
            "analyzed_at": result.get("analyzed_at", ""),
            "scan_metadata": result.get("scan_metadata", {}),
        }, default=str, ensure_ascii=False)
    except Exception:
        pass


def _apply_suppression_filters(result: dict, suppressions: dict) -> None:
    """P0.9: Extract suppression filtering to a helper for clarity."""
    # Filter security secrets
    sec_secrets = result.get("security", {}).get("secrets", [])
    active_secrets, suppressed_secrets = filter_suppressed(sec_secrets, suppressions)
    result.setdefault("security", {})["secrets"] = active_secrets
    result.setdefault("security", {})["secrets_suppressed"] = suppressed_secrets

    # Filter security unsafe
    sec_unsafe = result.get("security", {}).get("unsafe_patterns", [])
    active_unsafe, suppressed_unsafe = filter_suppressed(sec_unsafe, suppressions)
    result.setdefault("security", {})["unsafe_patterns"] = active_unsafe
    result.setdefault("security", {})["unsafe_patterns_suppressed"] = suppressed_unsafe

    # Recompute security total and risk
    active_sec_total = len(active_secrets) + len(active_unsafe)
    suppressed_sec_total = len(suppressed_secrets) + len(suppressed_unsafe)
    result.setdefault("security", {})["total"] = active_sec_total
    result.setdefault("security", {})["suppressed_total"] = suppressed_sec_total
    prior_risk = result.setdefault("security", {}).get("risk")
    if prior_risk == "UNKNOWN" and active_sec_total == 0:
        # The scan could not read every file; an UNKNOWN risk must not
        # be downgraded to LOW/SUPPRESSED just because nothing was found.
        result["security"]["risk"] = "UNKNOWN"
    elif active_sec_total == 0 and suppressed_sec_total > 0:
        result.setdefault("security", {})["risk"] = "SUPPRESSED"
    elif active_sec_total == 0:
        result.setdefault("security", {})["risk"] = "LOW"
    elif len(active_secrets) > 0:
        result.setdefault("security", {})["risk"] = "CRITICAL"
    elif len(active_unsafe) > 5:
        result.setdefault("security", {})["risk"] = "HIGH"
    elif len(active_unsafe) > 0:
        result.setdefault("security", {})["risk"] = "MEDIUM"

    # Filter dead code functions
    dc_funcs = result.get("dead_code", {}).get("functions", [])
    active_dc_funcs, suppressed_dc_funcs = filter_suppressed(dc_funcs, suppressions)
    result.setdefault("dead_code", {})["functions"] = active_dc_funcs
    result.setdefault("dead_code", {})["functions_suppressed"] = suppressed_dc_funcs

    # Filter dead code classes
    dc_classes = result.get("dead_code", {}).get("classes", [])
    active_dc_classes, suppressed_dc_classes = filter_suppressed(dc_classes, suppressions)
    result.setdefault("dead_code", {})["classes"] = active_dc_classes
    result.setdefault("dead_code", {})["classes_suppressed"] = suppressed_dc_classes

    # Filter dead code imports
    dc_imports = result.get("dead_code", {}).get("imports", [])
    active_dc_imports, suppressed_dc_imports = filter_suppressed(dc_imports, suppressions)
    result.setdefault("dead_code", {})["imports"] = active_dc_imports
    result.setdefault("dead_code", {})["imports_suppressed"] = suppressed_dc_imports

    # Filter complex callables
    cx_callables = result.get("complexity", {}).get("complex_callables", [])
    active_cx_callables, suppressed_cx_callables = filter_suppressed(cx_callables, suppressions)
    result.setdefault("complexity", {})["complex_callables"] = active_cx_callables
    result.setdefault("complexity", {})["complex_callables_suppressed"] = suppressed_cx_callables

    # Filter circular deps
    circ_raw = result.get("dependencies_graph", {}).get("circular", [])
    if circ_raw:
        from sabine_codescope.fingerprint import circular_dep_fingerprint
        circ_dicts = []
        for circ in circ_raw:
            if isinstance(circ, str):
                circ_dicts.append({"fingerprint": circular_dep_fingerprint(circ), "cycle": circ})
            else:
                circ_dicts.append(circ)
        active_circ_dicts, suppressed_circ_dicts = filter_suppressed(circ_dicts, suppressions)
        result.setdefault("dependencies_graph", {})["circular"] = [
            c.get("cycle", str(c)) for c in active_circ_dicts
        ]
        result.setdefault("dependencies_graph", {})["circular_suppressed"] = [
            c.get("cycle", str(c)) for c in suppressed_circ_dicts
        ]

    # Recompute dead_code totals
    result.setdefault("dead_code", {})["total"] = (
        len(active_dc_funcs) + len(active_dc_classes) + len(active_dc_imports)
    )
    result.setdefault("dead_code", {})["suppressed_total"] = (
        len(suppressed_dc_funcs) + len(suppressed_dc_classes) + len(suppressed_dc_imports)
    )


def quick_health(project_path: str) -> dict:
    """Fast health check — no full analysis, no git, no security, no reports.

    Only checks: structure (README/LICENSE/.gitignore), language detection,
    basic file counts, and verified gates. Runs in <50ms for typical projects.
    """
    from .health import _check_verified_gates
    from .inventory import collect_project_files

    root = Path(project_path).resolve()
    if not root.exists():
        return {"score": 0, "grade": "N/A", "error": f"Path not found: {project_path}"}
    if not root.is_dir():
        return {"score": 0, "grade": "N/A", "error_code": "NOT_A_DIRECTORY",
                "error": f"Project path must be a directory, not a file: {project_path}"}

    # Use inventory for fast file counting (single walk)
    policy = ScanPolicy()
    try:
        inventory = collect_project_files(root, policy, include_hidden=True)
    except (PermissionError, OSError) as e:
        return {
            "score": 0, "grade": "N/A",
            "error_code": "PERMISSION_DENIED",
            "error": f"Cannot read project directory: {e}",
        }

    # P0.13: Check inventory status — truncated or errored inventory
    # means we couldn't fully read the project.
    if inventory.truncated or inventory.errors:
        return {
            "score": 0, "grade": "N/A",
            "error_code": "INVENTORY_INCOMPLETE",
            "error": "Project directory could not be fully read",
            "inventory_errors": inventory.errors[:10],
            "inventory_truncated": inventory.truncated,
        }

    files = _count_files_from_inventory(inventory)
    languages = dict(inventory.languages)

    # P0.13: Permission-safe gate checks
    try:
        gates = _check_verified_gates(root)
    except (PermissionError, OSError):
        gates = {
            "package_config_exists": False, "has_readme": False,
            "has_license": False, "has_gitignore": False,
            "package_builds": False, "clean_install": False,
            "package_imports": False, "tests_pass": None,
            "entry_point_discovered": False,
            "note": "Gates could not be verified — permission denied",
        }

    # Quick score: structure only (no deep analysis)
    score = 0
    if gates["has_readme"]: score += 30
    if gates["has_license"]: score += 20
    if gates["has_gitignore"]: score += 10
    if gates["package_config_exists"]: score += 15
    if files["code_files"] > 0: score += 15
    if languages: score += 10

    grade = "A+" if score >= 90 else "A" if score >= 75 else "B" if score >= 55 else "C" if score >= 35 else "D"

    return {
        "score": score,
        "grade": grade,
        "files": files,
        "languages": languages,
        "verified_gates": gates,
        "heuristic_score": score,
        "heuristic_grade": grade,
        "heuristic_note": (
            "Quick health uses structure metadata only — no complexity, "
            "dead-code, security, dependency, or git analysis. "
            "Run full analyze() for deep assessment."
        ),
        "release_ready": False,
        "duration_ms": 0,  # filled post-hoc by caller if needed
    }


def scan_security(project_path: str) -> dict:
    """Quick security-only scan — routed through central inventory."""
    from .inventory import collect_project_files

    root = Path(project_path).resolve()
    if not root.exists():
        return {"error": f"Path not found: {project_path}"}
    if not root.is_dir():
        return {"error_code": "NOT_A_DIRECTORY", "error": f"Project path must be a directory, not a file: {project_path}"}

    # P0.8: Route through central inventory (single walk, policy, dedup)
    policy = ScanPolicy()
    try:
        inventory = collect_project_files(root, policy, include_hidden=True)
    except (PermissionError, OSError) as e:
        return {
            "success": False, "error_code": "PERMISSION_DENIED",
            "error": f"Cannot read project directory: {e}",
        }

    # P0.13: Never report clean when nothing could be read
    if inventory.truncated or inventory.errors:
        return {
            "success": False, "status": "partial",
            "error_code": "INVENTORY_INCOMPLETE",
            "error": "Project directory could not be fully read — security scan is incomplete",
            "total": 0, "risk": "UNKNOWN",
            "secrets": [], "unsafe_patterns": [],
            "inventory_errors": inventory.errors[:10],
        }

    return security.scan(project_path, files=inventory.included)


def find_dead_code(project_path: str) -> dict:
    """Quick dead-code-only scan — routed through central inventory."""
    from .inventory import collect_project_files

    root = Path(project_path).resolve()
    if not root.exists():
        return {"error": f"Path not found: {project_path}"}
    if not root.is_dir():
        return {"error_code": "NOT_A_DIRECTORY", "error": f"Project path must be a directory, not a file: {project_path}"}

    # P0.8: Route through central inventory (single walk, policy, dedup)
    policy = ScanPolicy()
    try:
        inventory = collect_project_files(root, policy, include_hidden=True)
    except (PermissionError, OSError) as e:
        return {
            "success": False, "error_code": "PERMISSION_DENIED",
            "error": f"Cannot read project directory: {e}",
        }

    # P0.13: Never report clean when nothing could be read
    if inventory.truncated or inventory.errors:
        return {
            "success": False, "status": "partial",
            "error_code": "INVENTORY_INCOMPLETE",
            "error": "Project directory could not be fully read — dead code scan is incomplete",
            "total": 0,
            "functions": [], "classes": [], "imports": [],
            "inventory_errors": inventory.errors[:10],
        }

    return dead_code.find_unused(project_path, files=inventory.included)


def _detect_languages(root: Path) -> dict:
    ext_map = {
        '.py': 'Python', '.js': 'JavaScript', '.ts': 'TypeScript',
        '.java': 'Java', '.kt': 'Kotlin', '.kts': 'Kotlin',
        '.c': 'C', '.cpp': 'C++', '.h': 'C/C++ Header',
        '.go': 'Go', '.rs': 'Rust', '.rb': 'Ruby', '.php': 'PHP',
        '.swift': 'Swift', '.cs': 'C#', '.dart': 'Dart', '.lua': 'Lua',
        '.sh': 'Shell', '.bat': 'Batch',
        '.xml': 'XML', '.html': 'HTML', '.css': 'CSS',
        '.json': 'JSON', '.yaml': 'YAML', '.yml': 'YAML',
        '.toml': 'TOML', '.md': 'Markdown', '.sql': 'SQL',
    }
    c = Counter()
    for f in root.rglob("*"):
        if f.is_file() and not any(p.startswith('.') for p in f.parts):
            ext = f.suffix.lower()
            if ext in ext_map:
                c[ext_map[ext]] += 1
    return dict(c.most_common(15))


def _count_files(root: Path) -> dict:
    total = code = docs = config = 0
    code_exts = {'.py', '.js', '.ts', '.java', '.kt', '.kts', '.c', '.cpp', '.go', '.rs', '.rb', '.php'}
    doc_exts = {'.md', '.rst', '.txt'}
    config_exts = {'.json', '.yaml', '.yml', '.toml', '.xml', '.ini', '.cfg'}
    for f in root.rglob("*"):
        if f.is_file() and not any(p.startswith('.') for p in f.parts):
            total += 1
            ext = f.suffix.lower()
            if ext in code_exts: code += 1
            elif ext in doc_exts: docs += 1
            elif ext in config_exts: config += 1
    return {"total": total, "code_files": code, "documentation": docs,
            "config_files": config, "other": total - code - docs - config}


def version() -> str:
    return __version__


def _count_files_from_inventory(inventory: FileInventory) -> dict:
    """Compute file counts from inventory (no extra walk)."""
    code_exts = {'.py', '.js', '.ts', '.tsx', '.java', '.kt', '.kts',
                 '.c', '.cpp', '.go', '.rs', '.rb', '.php'}
    doc_exts = {'.md', '.rst', '.txt'}
    config_exts = {'.json', '.yaml', '.yml', '.toml', '.xml', '.ini', '.cfg'}

    total = len(inventory.included)
    code = sum(1 for f in inventory.included if f.ext in code_exts)
    docs = sum(1 for f in inventory.included if f.ext in doc_exts)
    config = sum(1 for f in inventory.included if f.ext in config_exts)

    return {
        "total": total,
        "code_files": code,
        "documentation": docs,
        "config_files": config,
        "other": total - code - docs - config,
    }
